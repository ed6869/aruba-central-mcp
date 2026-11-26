from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations
from tools.utils import redact_secrets, is_missing_object_error, path_seg
from tools.utils import to_json
from auth import CentralAPIError, CentralAuth
from tools.utils import (
    fetch_config_hierarchy,
    fetch_config_hierarchy_data,
    resolve_scope_and_persona,
    is_wireless_capable,
    validate_vlan_id,
    validate_ssid_name,
    validate_wpa_passphrase,
    CONFIG_API_BASE,
)


# Maps the friendly security_mode parameter to the API opmode enum.
_OPMODE_MAP = {
    "open":            "OPEN",
    "wpa2-personal":   "WPA2_PERSONAL",
    "wpa3-personal":   "WPA3_SAE",
    "wpa2-enterprise": "WPA2_ENTERPRISE",
    "wpa3-enterprise": "WPA3_ENTERPRISE_CCM_128",
}
_PERSONAL_MODES = {"wpa2-personal", "wpa3-personal"}
_ENTERPRISE_MODES = {"wpa2-enterprise", "wpa3-enterprise"}

# Maps the friendly forward_mode parameter to the API enum.
_FORWARD_MAP = {
    "bridge": "FORWARD_MODE_BRIDGE",
    "tunnel": "FORWARD_MODE_TUNNEL",
    "mixed":  "FORWARD_MODE_MIXED",
}

# Only access points broadcast WLAN SSIDs, so a WLAN-SSID profile may only be
# assigned to an AP persona. Switch/gateway personas are rejected before the
# call reaches the API.
_WIRELESS_DEVICE_FUNCTIONS = {"CAMPUS_AP", "MICROBRANCH_AP"}


def _validate_wireless_device_function(device_function):
    """
    Return None if `device_function` is an AP persona that can broadcast a WLAN,
    else a clear error. Rejects switch/gateway personas and generic values.
    """
    if device_function in _WIRELESS_DEVICE_FUNCTIONS:
        return None
    return (
        f"Invalid device_function '{device_function}' for a WLAN SSID. Only access "
        f"points broadcast WLANs; must be one of: "
        f"{', '.join(sorted(_WIRELESS_DEVICE_FUNCTIONS))} (do NOT use switch or "
        f"gateway personas, nor generic values like AP)."
    )



def _ssid_security(ssid: dict) -> dict:
    """Summarise one SSID's security posture and flag weaknesses."""
    opmode = ssid.get("opmode")
    transition = bool(ssid.get("wpa3-transition-mode-enable"))
    mac_auth = ssid.get("mac-authentication") not in (None, {}, False)
    warnings = []

    om = (opmode or "").upper()
    if not om or om in ("OPEN", "OPMODE_OPEN"):
        warnings.append("open network: no encryption")
    elif "WPA3" not in om and "SAE" not in om:
        warnings.append(f"no WPA3 (opmode {opmode})")
    if transition:
        warnings.append("WPA3 transition mode: downgrade to WPA2 possible")
    if ssid.get("hide-ssid"):
        warnings.append("hidden SSID (security-by-obscurity, not a control)")
    if om and "SAE" in om and not mac_auth and not ssid.get("personal-security"):
        # SAE without a passphrase object is unusual; informational only
        pass

    return {
        "ssid": ssid.get("ssid"),
        "enabled": ssid.get("enable"),
        "type": ssid.get("type"),
        "opmode": opmode,
        "wpa3_transition": transition,
        "mac_auth": mac_auth,
        "cloud_auth": bool(ssid.get("cloud-auth")),
        "hide_ssid": bool(ssid.get("hide-ssid")),
        "client_isolation": bool(ssid.get("client-isolation")),
        "enforce_dhcp": ssid.get("enforce-dhcp"),
        "forward_mode": ssid.get("forward-mode"),
        "vlan_id_range": ssid.get("vlan-id-range"),
        "warnings": warnings,
    }


def register(mcp: FastMCP, auth: CentralAuth):

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_wlan_ssids(serial_number: str) -> str:
        """
        Retrieve the WLAN SSID profiles applying to a device across its full scope
        hierarchy (device, site, site-collection, org/global), grouped by scope.
        Required:
        - serial_number: device serial number or device name (e.g. 'AP-635-Filipe')
        Each profile gives ESSID/name, enable state, forward mode, RF band,
        security/opmode, client role and VLAN, broadcast options. Only APs broadcast
        WLANs: switches/gateways return an empty result. Passphrases are masked
        ('***'). Reflects config intent in Central's hierarchy, NOT running config.
        """
        scope_id, _persona, device, err = await resolve_scope_and_persona(auth, serial_number)
        if err:
            return f"Error: {err}"
        if not is_wireless_capable(device):
            base = {
                "serial": device.get("serialNumber"),
                "name":   device.get("deviceName"),
                "device_type": device.get("deviceType"),
                "message": (
                    "No WLAN SSID configured: device is not wireless-capable "
                    "(only access points broadcast WLAN SSIDs). Any WLAN SSIDs at "
                    "this device's site/org scope apply to the access points there, "
                    "not to this device."
                ),
                "wlan_ssids": [],
            }
            return to_json(base)
        return await fetch_config_hierarchy(auth, serial_number, "wlan-ssids", "wlan_ssids")

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_wlan_security_audit(serial_number: str) -> str:
        """
        Security posture summary of every WLAN SSID applying to an access point,
        across its full scope hierarchy - an audit view of get_wlan_ssids.
        Required:
        - serial_number: device serial number or device name (e.g. 'AP-635-Filipe')
        Per SSID: enabled, type, opmode (encryption), WPA3 transition, mac/cloud
        auth, client isolation, hidden, enforce-dhcp, forward mode, VLAN range, and
        a 'warnings' list (open network, missing WPA3, WPA3-transition downgrade,
        hidden SSID). A summary counts SSIDs and how many have warnings. Only APs
        broadcast WLANs (switch/gateway returns empty). Secrets excluded. Reflects
        config intent in Central's hierarchy, NOT running config.
        """
        scope_id, _persona, device, err = await resolve_scope_and_persona(auth, serial_number)
        if err:
            return f"Error: {err}"
        if not is_wireless_capable(device):
            return to_json({
                "serial": device.get("serialNumber"),
                "name": device.get("deviceName"),
                "device_type": device.get("deviceType"),
                "message": (
                    "No WLAN security audit: device is not wireless-capable "
                    "(only access points broadcast WLAN SSIDs)."
                ),
                "ssids": [],
            })

        data = await fetch_config_hierarchy_data(auth, serial_number, "wlan-ssids", "wlan_ssids")
        if "error" in data:
            return f"Error: {data['error']}"

        key = next((k for k in data if k.endswith("_by_scope")), None)
        audited = []
        seen = set()
        if key:
            for block in data[key]:
                for ssid in block.get("profiles", []):
                    name = ssid.get("ssid")
                    if name in seen:
                        continue
                    seen.add(name)
                    row = _ssid_security(ssid)
                    row["scope_type"] = block.get("scope_type")
                    row["scope_name"] = block.get("scope_name")
                    audited.append(row)

        result = {
            "serial": data.get("serial"),
            "name": data.get("name"),
            "summary": {
                "total_ssids": len(audited),
                "ssids_with_warnings": sum(1 for r in audited if r["warnings"]),
            },
            "ssids": audited,
        }
        if not audited:
            result["message"] = "No WLAN SSID applies to this access point."
        return to_json(result)

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False))
    async def create_wlan_ssid(
        ssid_name: str,
        security_mode: str,
        passphrase: str = "",
        auth_server_group: str = "",
        vlan_id: int = 1,
        forward_mode: str = "bridge",
        enable: bool = True,
        hide_ssid: bool = False,
    ) -> str:
        """
        Create a WLAN SSID profile in the Aruba Central library (SHARED). It is NOT
        broadcast until assigned to a scope (use assign_wlan_ssid_to_scope).
        Required:
        - ssid_name: broadcast name / ESSID (1-32 chars), also the profile name.
        - security_mode: 'open' (no encryption, discouraged), 'wpa2-personal' or
          'wpa3-personal' (require passphrase), 'wpa2-enterprise' or
          'wpa3-enterprise' (require auth_server_group).
        Conditional:
        - passphrase: WPA PSK, 8-63 printable ASCII. Required for personal modes,
          must be empty otherwise. Never logged or echoed back.
        - auth_server_group: name of an EXISTING RADIUS auth-server-group. Required
          for enterprise modes, must be empty otherwise.
        Optional:
        - vlan_id: client VLAN (1-4094, default 1).
        - forward_mode: 'bridge' (default), 'tunnel' or 'mixed'.
        - enable: broadcast state once assigned to a scope (default True).
        - hide_ssid: do not broadcast the ESSID (default False).
        """
        try:
            mode = (security_mode or "").strip().lower()
            if mode not in _OPMODE_MAP:
                return (
                    f"Error: Invalid security_mode '{security_mode}'. Must be one "
                    f"of: {', '.join(sorted(_OPMODE_MAP))}."
                )
            fwd = (forward_mode or "").strip().lower()
            if fwd not in _FORWARD_MAP:
                return (
                    f"Error: Invalid forward_mode '{forward_mode}'. Must be one "
                    f"of: {', '.join(sorted(_FORWARD_MAP))}."
                )
            err = validate_ssid_name(ssid_name)
            if err:
                return f"Error: {err}"
            err = validate_vlan_id(vlan_id)
            if err:
                return f"Error: {err}"

            if mode in _PERSONAL_MODES:
                err = validate_wpa_passphrase(passphrase)
                if err:
                    return f"Error: {err}"
                if auth_server_group:
                    return ("Error: auth_server_group does not apply to a personal "
                            "(PSK/SAE) SSID; leave it empty.")
            elif mode in _ENTERPRISE_MODES:
                if not (auth_server_group or "").strip():
                    return ("Error: auth_server_group is required for an enterprise "
                            "(802.1X) SSID (name of an existing RADIUS "
                            "auth-server-group in Central).")
                if passphrase:
                    return ("Error: passphrase does not apply to an enterprise "
                            "(802.1X) SSID; leave it empty.")
            else:  # open
                if passphrase:
                    return "Error: passphrase does not apply to an open SSID; leave it empty."
                if auth_server_group:
                    return "Error: auth_server_group does not apply to an open SSID; leave it empty."

            payload = {
                "ssid": ssid_name,
                "enable": enable,
                "forward-mode": _FORWARD_MAP[fwd],
                "essid": {"name": ssid_name},
                "opmode": _OPMODE_MAP[mode],
                "hide-ssid": hide_ssid,
                "rf-band": "BAND_ALL",
                "vlan-selector": "VLAN_RANGES",
                "vlan-id-range": [str(vlan_id)],
            }
            if mode in _PERSONAL_MODES:
                payload["personal-security"] = {
                    "passphrase-format": "STRING",
                    "wpa-passphrase": passphrase,
                }
            elif mode in _ENTERPRISE_MODES:
                payload["auth-server-group"] = auth_server_group.strip()

            data = await auth.post(
                f"{CONFIG_API_BASE}/wlan-ssids/{path_seg(ssid_name)}",
                payload=payload,
            )
            result = {
                "ssid": ssid_name,
                "security_mode": mode,
                "opmode": _OPMODE_MAP[mode],
                "forward_mode": _FORWARD_MAP[fwd],
                "vlan_id": vlan_id,
                "enable": enable,
                "hide_ssid": hide_ssid,
                "response": redact_secrets(data),
            }
            if mode == "open":
                result["warning"] = ("open network: clients connect without "
                                     "encryption. Prefer WPA3/WPA2.")
            return to_json(result)
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True))
    async def delete_wlan_ssid(ssid_name: str) -> str:
        """
        Delete a WLAN SSID profile from the Aruba Central library (SHARED).
        Required:
        - ssid_name: the SSID/profile name to delete.
        The SSID is removed from the shared library. If it is still assigned to a
        scope, Central may refuse the delete; unassign it from every scope first.
        """
        try:
            if not (ssid_name or "").strip():
                return "Error: ssid_name is required."
            name = ssid_name.strip()
            try:
                data = await auth.delete(f"{CONFIG_API_BASE}/wlan-ssids/{path_seg(name)}")
            except Exception as e:
                msg = str(e)
                if "doesn't exist" in msg or "not found" in msg.lower() or "req_xpath" in msg:
                    return f"Error: WLAN SSID '{name}' doesn't exist."
                if "referred" in msg or "referred by" in msg or "still" in msg:
                    return (f"Error: delete blocked: WLAN SSID '{name}' is still "
                            "assigned to a scope. Unassign it from every scope first, "
                            "then delete.")
                raise
            return to_json({"ssid": name, "deleted": True, "response": data})
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False))
    async def assign_wlan_ssid_to_scope(
        ssid_name: str,
        scope_id: str,
        device_function: str = "CAMPUS_AP",
    ) -> str:
        """
        Assign a library WLAN SSID to a scope so the APs in that scope broadcast it
        (the step that pushes a create_wlan_ssid profile to devices). Resolve the
        scope_id first with get_global_scope_id / get_site_scope_id /
        get_site_collections / get_device_scope_id.
        Required:
        - ssid_name: name of an EXISTING WLAN SSID in the library.
        - scope_id: target scope ID (org/global, site-collection, site or device group).
        Optional:
        - device_function: AP persona that broadcasts it, CAMPUS_AP (default) or
          MICROBRANCH_AP. Switch/gateway personas are rejected.
        """
        try:
            if not (ssid_name or "").strip():
                return "Error: ssid_name is required."
            if not (scope_id or "").strip():
                return "Error: scope_id is required."
            err = _validate_wireless_device_function(device_function)
            if err:
                return f"Error: {err}"
            name = ssid_name.strip()
            try:
                data = await auth.post(
                    f"{CONFIG_API_BASE}/config-assignments",
                    payload={
                        "config-assignment": [
                            {
                                "scope-id":         scope_id,
                                "device-function":  device_function,
                                "profile-type":     "wlan-ssids",
                                "profile-instance": name,
                            }
                        ]
                    },
                )
            except Exception as e:
                msg = str(e)
                if "Cannot find" in msg or "doesn't exist" in msg or "not found" in msg.lower():
                    return (f"Error: WLAN SSID '{name}' was not found in the library. "
                            "Create it with create_wlan_ssid first.")
                raise
            return to_json({
                "ssid": name,
                "scope_id": scope_id,
                "device_function": device_function,
                "assigned": True,
                "response": data,
            })
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True))
    async def unassign_wlan_ssid_from_scope(
        ssid_name: str,
        scope_id: str,
        device_function: str = "CAMPUS_AP",
    ) -> str:
        """
        Unassign a WLAN SSID library profile from a scope and AP persona. The access
        points in that scope stop broadcasting the SSID. Must be done for every
        scope before the SSID can be deleted from the library with delete_wlan_ssid.
        Required:
        - ssid_name: name of the WLAN SSID to unassign.
        - scope_id: scope ID where the SSID is currently assigned.
        Optional:
        - device_function: AP persona it was assigned to (CAMPUS_AP default or
          MICROBRANCH_AP).
        """
        try:
            if not (ssid_name or "").strip():
                return "Error: ssid_name is required."
            if not (scope_id or "").strip():
                return "Error: scope_id is required."
            err = _validate_wireless_device_function(device_function)
            if err:
                return f"Error: {err}"
            name = ssid_name.strip()
            try:
                data = await auth.delete(
                    f"{CONFIG_API_BASE}/config-assignments/{path_seg(scope_id)}/{path_seg(device_function)}/wlan-ssids/{path_seg(name)}",
                )
            except Exception as e:
                msg = str(e)
                if ("doesn't exist" in msg or "not found" in msg.lower()
                        or "req_xpath" in msg or "scope-mapped" in msg):
                    return (f"Error: WLAN SSID '{name}' is not assigned to scope "
                            f"{scope_id} for persona {device_function}.")
                raise
            return to_json({
                "ssid": name,
                "scope_id": scope_id,
                "device_function": device_function,
                "unassigned": True,
                "response": data,
            })
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True))
    async def update_wlan_ssid_at_scope(
        ssid_name: str,
        scope_id: str,
        vlan_id: int,
        device_function: str = "CAMPUS_AP",
    ) -> str:
        """
        Override the client VLAN of an existing WLAN SSID at a specific child scope
        (site, site-collection or device group) WITHOUT touching the shared/global
        profile. The APs in that scope broadcast the same SSID but place clients on
        the given VLAN; every other scope keeps the inherited VLAN. This writes a
        scope-LOCAL override (object-type=LOCAL), the same mechanism used by
        set_device_system_info / set_interface_access.
        Resolve scope_id first with get_site_scope_id / get_site_collections /
        get_device_scope_id.
        Required:
        - ssid_name: name of an EXISTING WLAN SSID already assigned to this scope or
          an ancestor (see assign_wlan_ssid_to_scope).
        - scope_id: target child scope ID where the VLAN should differ.
        - vlan_id: client VLAN id to apply at this scope (1-4094). The VLAN must
          exist and be assigned to this scope (create_vlan + assign_vlan_to_scope).
        Optional:
        - device_function: AP persona, CAMPUS_AP (default) or MICROBRANCH_AP.
        Verify the result per scope with get_wlan_ssids / get_wlan_security_audit.
        """
        try:
            if not (ssid_name or "").strip():
                return "Error: ssid_name is required."
            if not (scope_id or "").strip():
                return "Error: scope_id is required."
            err = validate_vlan_id(vlan_id)
            if err:
                return f"Error: {err}"
            err = _validate_wireless_device_function(device_function)
            if err:
                return f"Error: {err}"
            name = ssid_name.strip()

            payload = {
                "ssid": name,
                "vlan-selector": "VLAN_RANGES",
                "vlan-id-range": [str(vlan_id)],
            }
            params = {
                "object-type":     "LOCAL",
                "scope-id":        scope_id,
                "device-function": device_function,
            }
            # First override at a scope has no LOCAL object yet: PATCH then returns
            # "...doesn't exist", so POST creates it. Subsequent overrides PATCH the
            # existing LOCAL object. Mirror set_device_system_info: always fall back
            # to POST on any PATCH failure.
            try:
                data = await auth.patch(
                    f"{CONFIG_API_BASE}/wlan-ssids/{path_seg(name)}",
                    params=params,
                    payload=payload,
                )
            except CentralAPIError as e:
                if not is_missing_object_error(e):
                    raise
                data = await auth.post(
                    f"{CONFIG_API_BASE}/wlan-ssids/{path_seg(name)}",
                    params=params,
                    payload=payload,
                )
            return to_json({
                "ssid": name,
                "scope_id": scope_id,
                "device_function": device_function,
                "vlan_id": vlan_id,
                "override": "LOCAL",
                "response": data,
            })
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True))
    async def delete_wlan_ssid_override_at_scope(
        ssid_name: str,
        scope_id: str,
        device_function: str = "CAMPUS_AP",
    ) -> str:
        """
        Remove a scope-LOCAL override of a WLAN SSID previously created with
        update_wlan_ssid_at_scope, so the scope returns to the inherited (global)
        VLAN. This is the teardown counterpart of update_wlan_ssid_at_scope.
        IMPORTANT: this is NOT the same as delete_wlan_ssid (which only removes the
        SHARED library profile) nor unassign_wlan_ssid_from_scope (which removes a
        SHARED assignment). Deleting the library profile does NOT purge the LOCAL
        override fragment left at a child scope; use THIS tool for that.
        Required:
        - ssid_name: name of the WLAN SSID whose scope override must be removed.
        - scope_id: scope ID holding the LOCAL override.
        Optional:
        - device_function: AP persona of the override, CAMPUS_AP (default) or
          MICROBRANCH_AP.
        """
        try:
            if not (ssid_name or "").strip():
                return "Error: ssid_name is required."
            if not (scope_id or "").strip():
                return "Error: scope_id is required."
            err = _validate_wireless_device_function(device_function)
            if err:
                return f"Error: {err}"
            name = ssid_name.strip()
            params = {
                "object-type":     "LOCAL",
                "scope-id":        scope_id,
                "device-function": device_function,
            }
            try:
                data = await auth.delete(
                    f"{CONFIG_API_BASE}/wlan-ssids/{path_seg(name)}",
                    params=params,
                )
            except Exception as e:
                msg = str(e)
                if ("doesn't exist" in msg or "not found" in msg.lower()
                        or "req_xpath" in msg):
                    return (f"Error: no LOCAL override of WLAN SSID '{name}' found at "
                            f"scope {scope_id} for persona {device_function} "
                            f"(nothing to remove).")
                raise
            return to_json({
                "ssid": name,
                "scope_id": scope_id,
                "device_function": device_function,
                "override_removed": True,
                "response": data,
            })
        except Exception as e:
            return f"Error: {str(e)}"



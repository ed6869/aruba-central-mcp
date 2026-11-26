from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations
from tools.utils import path_seg
from tools.utils import to_json
from auth import CentralAuth
from tools.utils import (
    fetch_config_hierarchy,
    fetch_config_hierarchy_data,
    resolve_scope_and_persona,
    validate_vlan_id,
    validate_device_function,
    CONFIG_API_BASE,
)


def _vlan_in_ranges(vlan_id: int, ranges) -> bool:
    """True if vlan_id falls in any 'N' or 'N-M' range string in ranges."""
    if not isinstance(ranges, list):
        return False
    for r in ranges:
        s = str(r).strip()
        if "-" in s:
            lo, _, hi = s.partition("-")
            try:
                if int(lo) <= vlan_id <= int(hi):
                    return True
            except ValueError:
                continue
        else:
            try:
                if int(s) == vlan_id:
                    return True
            except ValueError:
                continue
    return False


def register(mcp: FastMCP, auth: CentralAuth):

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False))
    async def create_vlan(
        vlan_id: int,
        name: str = "",
        description: str = "",
        enable: bool = True,
    ) -> str:
        """
        Create a VLAN profile in the Aruba Central library (SHARED).
        The VLAN is created in the library and can then be assigned to any scope.
        Required:
        - vlan_id: VLAN identifier (1-4094)
        Optional:
        - name: VLAN name (max 32 chars)
        - description: VLAN description (max 64 chars)
        - enable: administrative state (default True)
        After creation, use assign_vlan_to_scope to apply it to a site or device.
        """
        try:
            err = validate_vlan_id(vlan_id)
            if err:
                return f"Error: {err}"
            if len(name) > 32:
                return "Error: name must be at most 32 characters."
            if len(description) > 64:
                return "Error: description must be at most 64 characters."
            payload = {"enable": enable}
            if name:
                payload["name"] = name
            if description:
                payload["description"] = description

            data = await auth.post(
                f"{CONFIG_API_BASE}/layer2-vlan/{path_seg(vlan_id)}",
                payload=payload
            )
            return to_json({
                "vlan_id": vlan_id,
                "name": name,
                "description": description,
                "response": data,
            })
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True))
    async def update_vlan(
        vlan_id: int,
        name: str = "",
        description: str = "",
        enable: bool = True,
        voice_enable: bool = False,
        wired_aaa_profile: str = "",
        client_ip_tracker_enable: bool = False,
    ) -> str:
        """
        Update an existing VLAN profile in the Aruba Central library (SHARED).
        Required:
        - vlan_id: VLAN identifier to update (1-4094)
        Optional:
        - name: new VLAN name (max 32 chars)
        - description: new VLAN description (max 64 chars for CX)
        - enable: administrative state (default True)
        - voice_enable: set VLAN type to voice (default False)
        - wired_aaa_profile: wired authentication AAA profile name (max 63 chars)
        - client_ip_tracker_enable: enable client IP tracking (CX switches only)
        """
        try:
            err = validate_vlan_id(vlan_id)
            if err:
                return f"Error: {err}"
            if len(name) > 32:
                return "Error: name must be at most 32 characters."
            if len(description) > 64:
                return "Error: description must be at most 64 characters."
            payload = {"enable": enable}
            if name:
                payload["name"] = name
            if description:
                payload["description"] = description
            if voice_enable:
                payload["voice-enable"] = voice_enable
            if wired_aaa_profile:
                payload["wired-aaa-profile"] = wired_aaa_profile
            if client_ip_tracker_enable:
                payload["client-ip-tracker-enable"] = client_ip_tracker_enable

            data = await auth.patch(
                f"{CONFIG_API_BASE}/layer2-vlan/{path_seg(vlan_id)}",
                params={"object-type": "SHARED"},
                payload=payload
            )
            return to_json({
                "vlan_id": vlan_id,
                "updated": payload,
                "response": data,
            })
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False))
    async def assign_vlan_to_scope(
        vlan_id: int,
        scope_id: str,
        device_function: str,
    ) -> str:
        """
        Assign a library VLAN profile to a scope and device function.
        Use get_site_scope_id or get_device_scope_id first to resolve the scope_id.
        Required:
        - vlan_id: VLAN identifier to assign (must exist in library)
        - scope_id: scope ID (site, site-collection, device or org)
        - device_function: exact device function. Must be one of:
          ACCESS_SWITCH, CORE_SWITCH, AGG_SWITCH (for switches),
          CAMPUS_AP, MICROBRANCH_AP (for access points),
          BRANCH_GW, MOBILITY_GW, VPNC (for gateways).
          Do NOT use generic values like SWITCH, AP or GATEWAY.
        Example workflow:
          1. create_vlan(vlan_id=100, name='MGMT', description='Management VLAN')
          2. get_site_scope_id(site_name='Paris-HQ') → scope_id
          3. assign_vlan_to_scope(vlan_id=100, scope_id=scope_id, device_function='ACCESS_SWITCH')
        """
        try:
            err = validate_vlan_id(vlan_id)
            if err:
                return f"Error: {err}"
            err = validate_device_function(device_function)
            if err:
                return f"Error: {err}"
            if not scope_id:
                return "Error: scope_id is required."
            data = await auth.post(
                f"{CONFIG_API_BASE}/config-assignments",
                payload={
                    "config-assignment": [
                        {
                            "scope-id":         scope_id,
                            "device-function":  device_function,
                            "profile-type":     "layer2-vlan",
                            "profile-instance": str(vlan_id),
                        }
                    ]
                }
            )
            return to_json({
                "vlan_id": vlan_id,
                "scope_id": scope_id,
                "device_function": device_function,
                "response": data,
            })
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True))
    async def unassign_vlan_from_scope(
        vlan_id: int,
        scope_id: str,
        device_function: str,
    ) -> str:
        """
        Unassign a VLAN library profile from a scope and device function.
        Must be done before deleting the VLAN from the library.
        Required:
        - vlan_id: VLAN identifier to unassign
        - scope_id: scope ID where the VLAN is currently assigned
        - device_function: exact device function (ACCESS_SWITCH, CAMPUS_AP, etc.)
        """
        try:
            err = validate_vlan_id(vlan_id)
            if err:
                return f"Error: {err}"
            err = validate_device_function(device_function)
            if err:
                return f"Error: {err}"
            if not scope_id:
                return "Error: scope_id is required."
            data = await auth.delete(
                f"{CONFIG_API_BASE}/config-assignments/{path_seg(scope_id)}/{path_seg(device_function)}/layer2-vlan/{path_seg(vlan_id)}",
            )
            return to_json({
                "vlan_id": vlan_id,
                "scope_id": scope_id,
                "device_function": device_function,
                "response": data,
            })
        except Exception as e:
            msg = str(e)
            if "referred by" in msg:
                return (
                    f"Error: unassign blocked: VLAN {vlan_id} is still referenced "
                    f"by configuration at scope {scope_id} (e.g. an interface using "
                    f"this VLAN). Restore/clear the referencing config first, then "
                    f"unassign."
                )
            return f"Error: {msg}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True))
    async def delete_vlan(vlan_id: int) -> str:
        """
        Delete a VLAN profile from the Aruba Central library (SHARED).
        IMPORTANT: The VLAN must be unassigned from ALL scopes before deletion.
        Use unassign_vlan_from_scope first for each scope where the VLAN is assigned.
        Workflow:
          1. get_config_assignments(scope_id=...) → find all scopes where VLAN is assigned
          2. unassign_vlan_from_scope(vlan_id, scope_id, device_function) → for each scope
          3. delete_vlan(vlan_id) → only once all assignments are removed
        Required:
        - vlan_id: VLAN identifier to delete from library (1-4094)
        """
        try:
            err = validate_vlan_id(vlan_id)
            if err:
                return f"Error: {err}"
            data = await auth.delete(
                f"{CONFIG_API_BASE}/layer2-vlan/{path_seg(vlan_id)}",
                params={"object-type": "SHARED"}
            )
            return to_json({
                "vlan_id": vlan_id,
                "response": data,
            })
        except Exception as e:
            msg = str(e)
            if "req_xpath" in msg or "Delete for unexpected" in msg:
                return f"Error: VLAN {vlan_id} doesn't exist."
            return f"Error: {msg}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_vlans(serial_number: str) -> str:
        """
        Retrieve the Layer-2 VLANs that apply to a device across its full scope
        hierarchy (device, site, site-collection, org/global).
        Required:
        - serial_number: device serial number or device name (e.g. 'Paris-Access2')
        Returns L2 VLAN profiles grouped by scope. Each entry describes a VLAN as
        configured in Aruba Central: vlan id, name, enable state, voice flag,
        whether it is an L3 (SVI) VLAN, and IGMP/MLD/DHCP-snooping / ARP-inspection
        options. The org/global scope holds shared/default VLANs (e.g. DEFAULT_VLAN)
        while site or device scopes hold location- or device-specific VLANs.
        Note: this reflects the configuration intent stored in Aruba Central's
        hierarchy, NOT the device running/operational config. Configuration applied
        outside Central (e.g. via device CLI) does not appear here.
        """
        return await fetch_config_hierarchy(auth, serial_number, "layer2-vlan", "vlans")

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_named_vlans(serial_number: str) -> str:
        """
        Retrieve the named-VLAN profiles that apply to a device across its full
        scope hierarchy (device, site, site-collection, org/global).
        Required:
        - serial_number: device serial number or device name (e.g. 'Paris-Access2')
        Returns named-VLAN profiles grouped by scope. A named VLAN maps a name to a
        set of VLAN id ranges; it is referenced by roles / SSIDs / ports to assign
        clients to one or more VLANs without hard-coding the id. Distinct from
        get_vlans (Layer-2 VLAN definitions); use this for the named/aliased VLAN
        objects.
        Note: this reflects the configuration intent stored in Aruba Central's
        hierarchy, NOT the device running/operational config.
        """
        return await fetch_config_hierarchy(auth, serial_number, "named-vlan", "named_vlans")

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_vlan_usage(serial_number: str, vlan_id: int) -> str:
        """
        Show where a VLAN is defined and consumed across a device's full scope
        hierarchy, to assess impact before changing or removing it.
        Required:
        - serial_number: device serial number or device name (e.g. 'Paris-Access2')
        - vlan_id: numeric VLAN id to trace (e.g. 80)
        Reports: defined_at (L2 VLAN definitions: scope, name, enable, is-l3-vlan),
        named_vlans (named-VLAN profiles covering this id), used_by_ssids (WLANs
        whose vlan-id-range includes it), used_by_ports (switch ports using it as
        access VLAN or in trunk ranges - catches orphan trunk refs, since Central
        blocks deletion on access-vlan use but NOT on trunk-range use).
        used_by_ports is scanned at device scope for switches only. Reflects config
        intent in Central's hierarchy, NOT running config.
        """
        result = {
            "serial": None,
            "name": None,
            "vlan_id": vlan_id,
            "defined_at": [],
            "named_vlans": [],
            "used_by_ssids": [],
            "used_by_ports": [],
        }

        def _meta(d):
            if result["serial"] is None and isinstance(d, dict):
                result["serial"] = d.get("serial")
                result["name"] = d.get("name")

        # Layer-2 VLAN definitions matching the id.
        d = await fetch_config_hierarchy_data(auth, serial_number, "layer2-vlan", "vlans")
        # The first store doubles as a resolution check: if the device is unknown /
        # unreachable, surface an explicit error instead of an empty success report.
        if "error" in d:
            return f"Error: {d['error']}"
        _meta(d)
        key = next((k for k in d if k.endswith("_by_scope")), None)
        if key:
            for block in d[key]:
                for v in block.get("profiles", []):
                    if v.get("vlan") == vlan_id:
                        result["defined_at"].append({
                            "scope_type": block.get("scope_type"),
                            "scope_name": block.get("scope_name"),
                            "name": v.get("name"),
                            "enable": v.get("enable"),
                            "is-l3-vlan": v.get("is-l3-vlan"),
                        })

        # Named VLANs whose ranges include the id.
        d = await fetch_config_hierarchy_data(auth, serial_number, "named-vlan", "named_vlans")
        if "error" not in d:
            _meta(d)
            key = next((k for k in d if k.endswith("_by_scope")), None)
            if key:
                for block in d[key]:
                    for nv in block.get("profiles", []):
                        ranges = (nv.get("vlan") or {}).get("vlan-id-ranges")
                        if _vlan_in_ranges(vlan_id, ranges):
                            result["named_vlans"].append({
                                "scope_type": block.get("scope_type"),
                                "scope_name": block.get("scope_name"),
                                "name": nv.get("name"),
                                "vlan-id-ranges": ranges,
                            })

        # SSIDs whose vlan-id-range includes the id.
        d = await fetch_config_hierarchy_data(auth, serial_number, "wlan-ssids", "wlan_ssids")
        if "error" not in d:
            _meta(d)
            key = next((k for k in d if k.endswith("_by_scope")), None)
            if key:
                for block in d[key]:
                    for s in block.get("profiles", []):
                        if _vlan_in_ranges(vlan_id, s.get("vlan-id-range")):
                            result["used_by_ssids"].append({
                                "scope_type": block.get("scope_type"),
                                "scope_name": block.get("scope_name"),
                                "ssid": s.get("ssid"),
                                "vlan-selector": s.get("vlan-selector"),
                                "vlan-id-range": s.get("vlan-id-range"),
                            })

        # Switch ports referencing the VLAN (access-vlan or trunk-vlan-ranges).
        # Best-effort: device scope, switches only. Failures here must NOT mask the
        # profile-level report above, so they are swallowed.
        try:
            scope_id, persona, device, err = await resolve_scope_and_persona(auth, serial_number)
            if not err and device.get("deviceType") == "SWITCH" and persona:
                idata = await auth.get(
                    f"{CONFIG_API_BASE}/ethernet-interfaces",
                    params={
                        "view-type":       "LOCAL",
                        "scope-id":        scope_id,
                        "device-function": persona,
                        "effective":       "false",
                        "detailed":        "false",
                    },
                )
                for iface in idata.get("interface", []):
                    sw = iface.get("switchport", {})
                    mode = sw.get("interface-mode")
                    if sw.get("access-vlan") == vlan_id:
                        result["used_by_ports"].append({
                            "interface": iface.get("name"),
                            "mode": mode,
                            "role": "access-vlan",
                        })
                    elif _vlan_in_ranges(vlan_id, sw.get("trunk-vlan-ranges")):
                        result["used_by_ports"].append({
                            "interface": iface.get("name"),
                            "mode": mode,
                            "role": "trunk-vlan-ranges",
                            "native_vlan": sw.get("native-vlan"),
                            "trunk_vlan_ranges": sw.get("trunk-vlan-ranges"),
                        })
        except Exception:
            pass

        if (not result["defined_at"] and not result["named_vlans"]
                and not result["used_by_ssids"] and not result["used_by_ports"]):
            result["message"] = (
                f"VLAN {vlan_id} is not defined or referenced at any scope for this device."
            )
        return to_json(result)

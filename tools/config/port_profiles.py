from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations
from tools.utils import path_seg
from tools.utils import to_json
from auth import CentralAuth
from tools.utils import (
    CONFIG_API_BASE,
    validate_port_profile_name,
    validate_vlan_id,
    validate_trunk_ranges,
    validate_port_range,
)

PORT_PROFILES_EP = f"{CONFIG_API_BASE}/sw-port-profiles"
INTERFACE_PROFILES_EP = f"{CONFIG_API_BASE}/interface-profiles"

_VALID_MODES = {"access", "trunk"}
_VALID_DIRECTIONS = {"uplink", "downlink"}


def _summarize_profile(p: dict) -> dict:
    """Condense a sw-port-profile dict to the most useful curated fields."""
    sw = p.get("switchport", {}) or {}
    out = {
        "name":        p.get("profile-name"),
        "description": p.get("description", ""),
        "enable":      p.get("enable"),
        "mode":        sw.get("interface-mode"),
    }
    if sw.get("interface-mode") == "ACCESS":
        out["access_vlan"] = sw.get("access-vlan")
    elif sw.get("interface-mode") == "TRUNK":
        out["native_vlan"] = sw.get("native-vlan")
        out["trunk_vlan_all"] = sw.get("trunk-vlan-all")
        if "trunk-vlan-ranges" in sw:
            out["trunk_vlan_ranges"] = sw.get("trunk-vlan-ranges")
    if "poe" in p:
        out["poe_enabled"] = (p.get("poe") or {}).get("enabled")
    if "aaa-profile" in p:
        out["aaa_profile"] = p.get("aaa-profile")
    return out


def _build_switchport(mode, access_vlan, native_vlan, trunk_vlan_ranges, trunk_vlan_all):
    """
    Build a switchport dict from curated params. Returns (switchport, error).
    `mode` is 'access' or 'trunk' (already lowercased).
    """
    if mode == "access":
        err = validate_vlan_id(access_vlan)
        if err:
            return None, err.replace("VLAN ID", "access VLAN")
        return {"interface-mode": "ACCESS", "access-vlan": int(access_vlan)}, None
    # trunk
    err = validate_vlan_id(native_vlan)
    if err:
        return None, err.replace("VLAN ID", "native VLAN")
    if not trunk_vlan_all and not trunk_vlan_ranges:
        return None, ("trunk_vlan_ranges must be a non-empty list "
                      "(or set trunk_vlan_all=True).")
    sw = {
        "interface-mode": "TRUNK",
        "native-vlan":    int(native_vlan),
        "trunk-vlan-all": bool(trunk_vlan_all),
    }
    if not trunk_vlan_all:
        err = validate_trunk_ranges(trunk_vlan_ranges)
        if err:
            return None, err
        sw["trunk-vlan-ranges"] = trunk_vlan_ranges
    return sw, None


def _find_portmap_block(ip: dict):
    """
    Locate the device-type sub-block of an interface-profile that holds the
    uplink/downlink port maps (e.g. 'switch-standalone'). Returns (key, block)
    or (None, None) if no editable block is found.
    """
    for k, v in ip.items():
        if isinstance(v, dict) and (
            "switch-model" in v or "port-type" in v
            or any("port-map" in kk for kk in v)
        ):
            return k, v
    return None, None


def register(mcp: FastMCP, auth: CentralAuth):

    async def _list_port_profiles():
        data = await auth.get(PORT_PROFILES_EP)
        return data.get("profile", []) if isinstance(data, dict) else []

    async def _get_port_profile(name):
        # single GET returns {} (not 404) when the profile does not exist
        data = await auth.get(f"{PORT_PROFILES_EP}/{path_seg(name)}")
        return data if isinstance(data, dict) and data else None

    # ---------------------------------------------------------------- reads ---
    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_port_profiles() -> str:
        """
        List all switch port profiles (sw-port-profiles) in the configuration
        library. A port profile is a reusable, named bundle of switch-port
        settings (mode/VLAN/PoE/QoS/STP...) that is applied to physical ports by
        referencing it from an interface profile's port map.
        Returns a curated summary per profile (name, description, enable, mode,
        VLAN, PoE). Use get_port_profile(name) for the full content.
        """
        try:
            profiles = await _list_port_profiles()
            return to_json({
                "total":    len(profiles),
                "profiles": [_summarize_profile(p) for p in profiles],
            })
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_port_profile(name: str) -> str:
        """
        Show the full content of one switch port profile (sw-port-profile).
        Required:
        - name: port profile name (e.g. 'AP', 'Telephony', 'Access-switch profile')
        """
        try:
            err = validate_port_profile_name(name)
            if err:
                return f"Error: {err}"
            prof = await _get_port_profile(name.strip())
            if prof is None:
                return f"Error: port profile '{name}' doesn't exist."
            return to_json(prof)
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_interface_profiles() -> str:
        """
        List interface profiles (per switch model/template) and the port maps that
        bind physical ports to switch port profiles. Use this to discover the
        interface profile to target with attach/detach_port_profile, and to see
        which sw-port-profile is currently mapped to which ports.
        """
        try:
            data = await auth.get(INTERFACE_PROFILES_EP)
            items = data.get("interface-profile", []) if isinstance(data, dict) else []
            out = []
            for ip in items:
                _, block = _find_portmap_block(ip)
                entry = {
                    "name":        ip.get("name"),
                    "device_type": ip.get("device-type"),
                }
                if isinstance(block, dict):
                    entry["switch_model"] = block.get("switch-model")
                    entry["port_type"] = block.get("port-type")
                    entry["uplink_port_map"] = block.get("uplink-port-map", [])
                    entry["downlink_port_map"] = block.get("downlink-port-map", [])
                out.append(entry)
            return to_json({"total": len(out), "interface_profiles": out})
        except Exception as e:
            return f"Error: {str(e)}"

    # --------------------------------------------------------------- writes ---
    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False))
    async def create_port_profile(
        name: str,
        mode: str = "access",
        access_vlan: int = 1,
        description: str = "",
        enable: bool = True,
        native_vlan: int = 1,
        trunk_vlan_ranges: list = None,
        trunk_vlan_all: bool = False,
        poe_enabled: bool = None,
        advanced: dict = None,
    ) -> str:
        """
        Create a reusable switch port profile (sw-port-profile) in the library. It
        is INERT until referenced from an interface profile's port map (see
        attach_port_profile_to_interface_profile).
        Required:
        - name: profile name (1-63 chars, spaces allowed, e.g. 'zzz-mcp-port')
        Settings:
        - mode: 'access' (default) or 'trunk'
        - access_vlan: access VLAN id (ACCESS mode, default 1)
        - native_vlan: native VLAN id (TRUNK mode)
        - trunk_vlan_ranges: VLAN ranges for TRUNK (e.g. ['80-83','100'])
        - trunk_vlan_all: allow all VLANs on the trunk (default False)
        - description, enable (default True), poe_enabled (optional)
        - advanced: optional dict merged on top for fields not exposed here (e.g.
          {'qos':{'trust':'DSCP'}, 'stp':{'bpdu-guard':True}}); overrides curated keys.
        Example: create_port_profile('zzz-mcp-port', mode='access', access_vlan=80)
        """
        try:
            err = validate_port_profile_name(name)
            if err:
                return f"Error: {err}"
            m = (mode or "").strip().lower()
            if m not in _VALID_MODES:
                return "Error: mode must be 'access' or 'trunk'."
            sw, err = _build_switchport(m, access_vlan, native_vlan,
                                        trunk_vlan_ranges, trunk_vlan_all)
            if err:
                return f"Error: {err}"
            if advanced is not None and not isinstance(advanced, dict):
                return "Error: advanced must be a dict of additional profile settings."
            pname = name.strip()
            body = {
                "profile-name": pname,
                "enable":       bool(enable),
                "switchport":   sw,
            }
            if description:
                body["description"] = description
            if poe_enabled is not None:
                body["poe"] = {"enabled": bool(poe_enabled)}
            if advanced:
                body.update(advanced)
            try:
                data = await auth.post(f"{PORT_PROFILES_EP}/{path_seg(pname)}", payload=body)
            except Exception as e:
                msg = str(e)
                if "already exists" in msg.lower() or "duplicate" in msg.lower():
                    return f"Error: port profile '{pname}' already exists."
                return f"Error: {msg}"
            return to_json({
                "profile": pname,
                "mode":    m,
                "created": True,
                "response": data,
            })
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True))
    async def update_port_profile(
        name: str,
        mode: str = None,
        access_vlan: int = None,
        description: str = None,
        enable: bool = None,
        native_vlan: int = None,
        trunk_vlan_ranges: list = None,
        trunk_vlan_all: bool = None,
        poe_enabled: bool = None,
        advanced: dict = None,
    ) -> str:
        """
        Update an existing switch port profile (sw-port-profile). Read-modify-write:
        only the parameters you provide are changed; the rest are preserved.
        Required:
        - name: existing profile name
        Optional (only set what you want to change):
        - mode ('access'/'trunk'), access_vlan, native_vlan, trunk_vlan_ranges,
          trunk_vlan_all, description, enable, poe_enabled
        - advanced: dict merged on top for fields not exposed here
        Note: changing any switchport field rebuilds the switchport block from the
        provided values plus the profile's current ones.
        """
        try:
            err = validate_port_profile_name(name)
            if err:
                return f"Error: {err}"
            if advanced is not None and not isinstance(advanced, dict):
                return "Error: advanced must be a dict of additional profile settings."
            pname = name.strip()
            prof = await _get_port_profile(pname)
            if prof is None:
                return f"Error: port profile '{pname}' doesn't exist."

            if description is not None:
                prof["description"] = description
            if enable is not None:
                prof["enable"] = bool(enable)
            if poe_enabled is not None:
                prof.setdefault("poe", {})["enabled"] = bool(poe_enabled)

            touch_sw = any(x is not None for x in
                           (mode, access_vlan, native_vlan, trunk_vlan_ranges, trunk_vlan_all))
            if touch_sw:
                cur = prof.get("switchport", {}) or {}
                eff_mode = (mode or cur.get("interface-mode", "ACCESS")).strip().lower()
                if eff_mode not in _VALID_MODES:
                    return "Error: mode must be 'access' or 'trunk'."
                if eff_mode == "access":
                    av = access_vlan if access_vlan is not None else cur.get("access-vlan", 1)
                    sw, err = _build_switchport("access", av, None, None, False)
                else:
                    nv = native_vlan if native_vlan is not None else cur.get("native-vlan", 1)
                    ta = trunk_vlan_all if trunk_vlan_all is not None else cur.get("trunk-vlan-all", False)
                    tr = trunk_vlan_ranges if trunk_vlan_ranges is not None else cur.get("trunk-vlan-ranges")
                    sw, err = _build_switchport("trunk", None, nv, tr, ta)
                if err:
                    return f"Error: {err}"
                prof["switchport"] = sw

            if advanced:
                prof.update(advanced)

            try:
                data = await auth.patch(f"{PORT_PROFILES_EP}/{path_seg(pname)}", payload=prof)
            except Exception as e:
                return f"Error: {str(e)}"
            return to_json({
                "profile": pname,
                "updated": True,
                "response": data,
            })
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True))
    async def delete_port_profile(name: str) -> str:
        """
        Delete a switch port profile (sw-port-profile) from the library.
        The profile must NOT be referenced by any interface profile's port map
        (detach it first). Required:
        - name: profile name to delete
        """
        try:
            err = validate_port_profile_name(name)
            if err:
                return f"Error: {err}"
            pname = name.strip()
            try:
                data = await auth.delete(f"{PORT_PROFILES_EP}/{path_seg(pname)}")
            except Exception as e:
                msg = str(e)
                low = msg.lower()
                if "xpath" in low or "not found" in low or "doesn't exist" in low:
                    return f"Error: port profile '{pname}' doesn't exist."
                if ("referenced" in low or "cannot be deleted" in low
                        or "referred" in low or "in use" in low):
                    detail = msg.split("API error 400:", 1)[-1].strip()
                    return (f"Error: delete blocked: {detail}. Detach it from that "
                            f"interface profile's port map first.")
                return f"Error: {msg}"
            return to_json({"profile": pname, "deleted": True, "response": data})
        except Exception as e:
            return f"Error: {str(e)}"

    # --------------------------------------------------- attach / detach ---
    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False))
    async def attach_port_profile_to_interface_profile(
        interface_profile_name: str,
        port_range: str,
        sw_port_profile_name: str,
        direction: str = "downlink",
    ) -> str:
        """
        Apply a switch port profile to physical ports by mapping a port range to it
        inside an interface profile's port map (read-modify-write). This is how a
        sw-port-profile actually reaches switch ports.
        Required:
        - interface_profile_name: target interface profile (see get_interface_profiles)
        - port_range: a single port ('5') or inclusive range ('1-12')
        - sw_port_profile_name: an existing port profile (see get_port_profiles)
        Optional:
        - direction: 'downlink' (default) or 'uplink'
        If the port range already has a mapping, its port profile is replaced.
        """
        try:
            d = (direction or "").strip().lower()
            if d not in _VALID_DIRECTIONS:
                return "Error: direction must be 'uplink' or 'downlink'."
            err = validate_port_profile_name(interface_profile_name, "interface_profile_name")
            if err:
                return f"Error: {err}"
            err = validate_port_profile_name(sw_port_profile_name, "sw_port_profile_name")
            if err:
                return f"Error: {err}"
            err = validate_port_range(port_range)
            if err:
                return f"Error: {err}"
            ipn = interface_profile_name.strip()
            ppn = sw_port_profile_name.strip()
            pr = port_range.strip()

            # the referenced port profile must exist in the library
            if await _get_port_profile(ppn) is None:
                return (f"Error: port profile '{ppn}' was not found in the library. "
                        f"Create it first.")

            ip = await auth.get(f"{INTERFACE_PROFILES_EP}/{path_seg(ipn)}")
            if not isinstance(ip, dict) or not ip:
                return f"Error: interface profile '{ipn}' doesn't exist."
            _, block = _find_portmap_block(ip)
            if block is None:
                return (f"Error: interface profile '{ipn}' has no editable port map "
                        f"(unsupported device-type {ip.get('device-type')}).")

            map_key = f"{d}-port-map"
            port_key = f"{d}-port"
            entries = block.setdefault(map_key, [])
            replaced = False
            for e in entries:
                if str(e.get(port_key)) == pr:
                    e["sw-port-profile"] = ppn
                    replaced = True
                    break
            if not replaced:
                entries.append({port_key: pr, "sw-port-profile": ppn})

            data = await auth.patch(f"{INTERFACE_PROFILES_EP}/{path_seg(ipn)}", payload=ip)
            return to_json({
                "interface_profile": ipn,
                "direction":         d,
                "port_range":        pr,
                "port_profile":      ppn,
                "action":            "replaced" if replaced else "added",
                "attached":          True,
                "response":          data,
            })
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True))
    async def detach_port_profile_from_interface_profile(
        interface_profile_name: str,
        port_range: str,
        direction: str = "downlink",
    ) -> str:
        """
        Remove a port-range -> port-profile mapping from an interface profile's port
        map (read-modify-write), so those ports no longer use that port profile.
        Required:
        - interface_profile_name: target interface profile
        - port_range: the exact port range to remove ('5' or '1-12')
        Optional:
        - direction: 'downlink' (default) or 'uplink'
        """
        try:
            d = (direction or "").strip().lower()
            if d not in _VALID_DIRECTIONS:
                return "Error: direction must be 'uplink' or 'downlink'."
            err = validate_port_profile_name(interface_profile_name, "interface_profile_name")
            if err:
                return f"Error: {err}"
            err = validate_port_range(port_range)
            if err:
                return f"Error: {err}"
            ipn = interface_profile_name.strip()
            pr = port_range.strip()

            ip = await auth.get(f"{INTERFACE_PROFILES_EP}/{path_seg(ipn)}")
            if not isinstance(ip, dict) or not ip:
                return f"Error: interface profile '{ipn}' doesn't exist."
            _, block = _find_portmap_block(ip)
            if block is None:
                return (f"Error: interface profile '{ipn}' has no editable port map "
                        f"(unsupported device-type {ip.get('device-type')}).")

            map_key = f"{d}-port-map"
            port_key = f"{d}-port"
            entries = block.get(map_key, []) or []
            kept = [e for e in entries if str(e.get(port_key)) != pr]
            if len(kept) == len(entries):
                return (f"Error: interface profile '{ipn}' has no {d} port-map entry "
                        f"for port '{pr}'.")
            block[map_key] = kept

            data = await auth.patch(f"{INTERFACE_PROFILES_EP}/{path_seg(ipn)}", payload=ip)
            return to_json({
                "interface_profile": ipn,
                "direction":         d,
                "port_range":        pr,
                "detached":          True,
                "response":          data,
            })
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False))
    async def create_interface_profile(
        name: str,
        switch_model: str,
        port_type: str,
        device_type: str = "SWITCH_STANDALONE",
    ) -> str:
        """
        Create an interface profile (a per-switch-model template that binds physical
        ports to switch port profiles). The profile is created with EMPTY port maps;
        populate them with attach_port_profile_to_interface_profile.
        Required:
        - name: interface profile name (1-63 chars, spaces allowed)
        - switch_model: switch model code (e.g. 'SW_CX_6000' — see an existing
          profile via get_interface_profiles for valid values)
        - port_type: port layout code (e.g. 'SW_CX_24G_PoE_4SFP')
        Optional:
        - device_type: 'SWITCH_STANDALONE' (default)
        Example: create_interface_profile('zzz-mcp-ip', 'SW_CX_6000', 'SW_CX_24G_PoE_4SFP')
        """
        try:
            err = validate_port_profile_name(name, "name")
            if err:
                return f"Error: {err}"
            if not (switch_model or "").strip():
                return "Error: switch_model is required (e.g. 'SW_CX_6000')."
            if not (port_type or "").strip():
                return "Error: port_type is required (e.g. 'SW_CX_24G_PoE_4SFP')."
            if not (device_type or "").strip():
                return "Error: device_type is required (e.g. 'SWITCH_STANDALONE')."
            ipn = name.strip()
            dt = device_type.strip()
            block_key = dt.lower().replace("_", "-")
            body = {
                "name":        ipn,
                "device-type": dt,
                block_key: {
                    "switch-model":      switch_model.strip(),
                    "port-type":         port_type.strip(),
                    "uplink-port-map":   [],
                    "downlink-port-map": [],
                },
            }
            try:
                data = await auth.post(f"{INTERFACE_PROFILES_EP}/{path_seg(ipn)}", payload=body)
            except Exception as e:
                msg = str(e)
                if "already exists" in msg.lower() or "duplicate" in msg.lower():
                    return f"Error: interface profile '{ipn}' already exists."
                return f"Error: {msg}"
            return to_json({
                "interface_profile": ipn,
                "device_type":       dt,
                "switch_model":      switch_model.strip(),
                "port_type":         port_type.strip(),
                "created":           True,
                "response":          data,
            })
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True))
    async def delete_interface_profile(name: str) -> str:
        """
        Delete an interface profile from the library. It must not be in use by a
        scope assignment (unassign it first if so). Required:
        - name: interface profile name to delete
        """
        try:
            err = validate_port_profile_name(name, "name")
            if err:
                return f"Error: {err}"
            ipn = name.strip()
            try:
                data = await auth.delete(f"{INTERFACE_PROFILES_EP}/{path_seg(ipn)}")
            except Exception as e:
                msg = str(e)
                low = msg.lower()
                if "xpath" in low or "not found" in low or "doesn't exist" in low:
                    return f"Error: interface profile '{ipn}' doesn't exist."
                if ("referenced" in low or "cannot be deleted" in low
                        or "referred" in low or "in use" in low):
                    detail = msg.split("API error 400:", 1)[-1].strip()
                    return (f"Error: delete blocked: {detail}. Unassign it first.")
                return f"Error: {msg}"
            return to_json({"interface_profile": ipn, "deleted": True, "response": data})
        except Exception as e:
            return f"Error: {str(e)}"


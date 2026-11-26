from mcp.server.fastmcp import FastMCP
from tools.utils import select_fields
from tools.utils import path_seg
from mcp.types import ToolAnnotations
from tools.utils import to_json
from auth import CentralAuth
from tools.utils import resolve_device_typed, odata_quote, clamp_limit

MON_API_BASE = "/network-monitoring/v1"


async def resolve_device_serial(auth, serial_number):
    """Resolve a serial OR device name to a serial, enforcing that the device
    is a switch so switch endpoints don't 404 or crash on an AP/gateway."""
    return await resolve_device_typed(auth, serial_number, "SWITCH")

def register(mcp: FastMCP, auth: CentralAuth):

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_switches(
        site_id: str = "",
        site_name: str = "",
        model: str = "",
        status: str = "",
        deployment: str = "",
        sort: str = "",
        limit: int = 100,
        fields: str = "",
    ) -> str:
        """
        Retrieve a list of switches from Aruba Central.
        Optional filters:
        - site_id: filter by site ID
        - site_name: filter by site name
        - model: filter by model (e.g. 'CX-6300F')
        - status: Online or Offline
        - deployment: Standalone, Stack, etc.
        - sort: sort field + direction (e.g. 'deviceName desc')
        - limit: max number of switches (1-1000, default 100)
        - fields: comma-separated fields to return (e.g. 'name,serial,status'); omit for all.
        Returns each switch with model, IP, status, firmware, deployment,
        switch type (CX/PVOS), role and site.
        """
        try:
            params = {"limit": clamp_limit(limit, maximum=1000)}
            filters = []
            if site_id:
                filters.append(f"siteId eq '{odata_quote(site_id)}'")
            if site_name:
                filters.append(f"siteName eq '{odata_quote(site_name)}'")
            if model:
                filters.append(f"model eq '{odata_quote(model)}'")
            if status:
                filters.append(f"status eq '{odata_quote(status)}'")
            if deployment:
                filters.append(f"deployment eq '{odata_quote(deployment)}'")
            if filters:
                params["filter"] = " and ".join(filters)
            if sort:
                params["sort"] = sort

            data = await auth.get(f"{MON_API_BASE}/switches", params=params)
            items = data.get("items", [])

            switches = [{
                "name":         s.get("deviceName"),
                "serial":       s.get("serialNumber"),
                "model":        s.get("model"),
                "ip":           s.get("ipv4"),
                "mac":          s.get("macAddress"),
                "status":       s.get("status"),
                "site":         s.get("siteName"),
                "deployment":   s.get("deployment"),
                "switch_type":  s.get("switchType"),
                "switch_role":  s.get("switchRole"),
                "firmware":     s.get("firmwareVersion"),
                "stack_id":     s.get("stackId"),
            } for s in items]

            return to_json({
                "total": data.get("total", len(switches)),
                "returned": len(switches),
                "switches": select_fields(switches, fields),
            })
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_switch_details(serial_number: str) -> str:
        """
        Retrieve detailed information about a specific switch.
        Required:
        - serial_number: switch serial number, stack ID or device name
          (the conductor serial can also be used for a stack)
        Returns model, status, health and health reasons, firmware, IP,
        switch type, role, deployment, config status and last restart reason.
        """
        try:
            serial, err = await resolve_device_serial(auth, serial_number)
            if err:
                return f"Error: {err}"
            data = await auth.get(f"{MON_API_BASE}/switches/{path_seg(serial)}")
            health_reasons = data.get("healthReasons", {})
            return to_json({
                "name":             data.get("deviceName"),
                "serial":           data.get("serialNumber"),
                "model":            data.get("model"),
                "manufacturer":     data.get("manufacturer"),
                "status":           data.get("status"),
                "health":           data.get("health"),
                "poor_reasons":     health_reasons.get("poorReasons", []),
                "fair_reasons":     health_reasons.get("fairReasons", []),
                "ip":               data.get("ipv4"),
                "mac":              data.get("macAddress"),
                "firmware":         data.get("firmwareVersion"),
                "switch_type":      data.get("switchType"),
                "switch_role":      data.get("switchRole"),
                "deployment":       data.get("deployment"),
                "config_status":    data.get("configStatus"),
                "last_restart":     data.get("lastRestartReason"),
                "site":             data.get("siteName"),
                "stack_id":         data.get("stackId"),
            })
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_switch_hardware(serial_number: str, fields: str = "") -> str:
        """
        Retrieve the hardware health of a switch (or each stack member):
        CPU, memory, temperature, power supplies, fans and PoE slots.
        Required:
        - serial_number: switch serial number, stack ID or device name
        - fields: comma-separated fields to return (e.g. 'name,status'); omit for all.
        Returns per-unit hardware health. Note: an offline switch returns
        no hardware data.
        """
        try:
            serial, err = await resolve_device_serial(auth, serial_number)
            if err:
                return f"Error: {err}"
            data = await auth.get(f"{MON_API_BASE}/switches/{path_seg(serial)}/hardware-categories")
            items = data.get("items", [])

            units = []
            for h in items:
                psu = h.get("powerSupplies") or {}
                units.append({
                    "serial":         h.get("serialNumber"),
                    "model":          h.get("model"),
                    "status":         h.get("status"),
                    "role":           h.get("role"),
                    "stack_member_id": h.get("stackMemberId"),
                    "cpu_health":     (h.get("cpu") or {}).get("health"),
                    "memory_health":  (h.get("memory") or {}).get("health"),
                    "temperature_health": (h.get("temperature") or {}).get("health"),
                    "psu_health":     psu.get("health"),
                    "psu_up":         psu.get("upCount"),
                    "psu_total":      psu.get("totalCount"),
                    "psu_failed":     psu.get("failedIds", []),
                    "fans":           h.get("fans"),
                    "poe_slots":      h.get("poeSlots"),
                })

            return to_json({
                "serial": serial,
                "count": data.get("count", len(units)),
                "returned": len(units),
                "units": select_fields(units, fields),
            })
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_switch_stack_members(serial_number: str, fields: str = "") -> str:
        """
        Retrieve the members of a switch stack from Aruba Central.
        Required:
        - serial_number: stack ID, conductor serial, a NON-conductor member serial,
        - fields: comma-separated fields to return (e.g. 'name,status'); omit for all.
          or a device name. The stack API only answers on the stack ID / conductor
          serial (a member serial returns 404); this tool auto-resolves a member
          serial or name to its stack and retries, so any of them works.
        Returns the stack type (VSF, etc.), topology (Ring, Chain),
        and each member with its role, status, health, model and uptime.
        """
        try:
            raw = serial_number.strip()
            try:
                data = await auth.get(f"{MON_API_BASE}/stack/{path_seg(raw)}/members")
            except Exception as e:
                # The stack endpoint 404s on a non-conductor member serial. The
                # /switches list carries the stackId for every member (the detail
                # endpoint 404s too), so resolve the member serial/name to its
                # stack there and retry.
                if "404" not in str(e):
                    raise
                stack_id = None
                try:
                    lst = await auth.get(f"{MON_API_BASE}/switches", params={"limit": 1000})
                    for s in lst.get("items", []):
                        if raw in (s.get("serialNumber"), s.get("deviceName")):
                            stack_id = s.get("stackId")
                            if stack_id:
                                break
                except Exception:
                    pass
                if not stack_id or stack_id == raw:
                    return (f"Error: no stack found for '{serial_number}'. The stack "
                            f"endpoint needs the stack ID or the CONDUCTOR's serial "
                            f"(a non-conductor member serial returns 404). Use "
                            f"get_switches (deployment=Stack) or get_switch_details "
                            f"to find the stack ID / conductor serial.")
                data = await auth.get(f"{MON_API_BASE}/stack/{path_seg(stack_id)}/members")
            items = data.get("items", [])

            stacks = []
            for st in items:
                members = [{
                    "serial":       m.get("serialNumber"),
                    "role":         m.get("switchRole"),
                    "status":       m.get("status"),
                    "health":       m.get("health"),
                    "model":        m.get("model"),
                    "member_id":    m.get("stackMemberId"),
                    "mac":          m.get("macAddress"),
                } for m in st.get("members", [])]
                stacks.append({
                    "stack_id":     st.get("id"),
                    "stack_type":   st.get("stackType"),
                    "topology":     st.get("topology"),
                    "member_count": len(members),
                    "members":      members,
                })

            return to_json({
                "serial": serial_number,
                "returned": len(stacks),
                "stacks": select_fields(stacks, fields),
            })
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_switch_vsx(serial_number: str) -> str:
        """
        Retrieve the VSX (Virtual Switching Extension) status of a switch.
        Required:
        - serial_number: switch serial number or device name
        Returns the VSX role (Primary/Secondary), peer name and serial,
        ISL port, keepalive status/health, config sync state and overall
        VSX health. Returns empty/404 if the switch does not support VSX
        or VSX is not configured (e.g. CX-6100/6200).
        """
        try:
            serial, err = await resolve_device_serial(auth, serial_number)
            if err:
                return f"Error: {err}"
            data = await auth.get(f"{MON_API_BASE}/switches/{path_seg(serial)}/vsx")

            if not data or all(v is None for v in data.values()):
                return to_json({
                    "serial": serial,
                    "vsx_configured": False,
                    "note": "VSX is not configured or not supported on this switch.",
                })

            vsx_health = data.get("vsxHealth") or {}
            return to_json({
                "serial":            serial,
                "vsx_configured":    True,
                "role":              data.get("role"),
                "peer_role":         data.get("peerRole"),
                "peer_name":         data.get("vsxPeerName"),
                "peer_serial":       data.get("vsxPeerSerial"),
                "isl_port":          data.get("islPort"),
                "peer_isl_port":     data.get("peerIslPort"),
                "keepalive_status":  data.get("keepaliveStatus"),
                "keepalive_health":  data.get("keepaliveHealth"),
                "keepalive_source_ip": data.get("keepaliveSourceIp"),
                "keepalive_peer_ip": data.get("keepalivePeerIp"),
                "config_sync_state": data.get("configSyncStateValue"),
                "config_health":     data.get("configHealth"),
                "isl_mgmt_state":    data.get("islMgmtStateValue"),
                "vsx_health":        vsx_health.get("health"),
                "vsx_health_desc":   vsx_health.get("healthDescription"),
                "last_sync":         data.get("lastSyncTimestamp"),
            })
        except Exception as e:
            # 404 = VSX not supported / not configured
            if "404" in str(e):
                return to_json({
                    "serial": serial,
                    "vsx_configured": False,
                    "note": "VSX is not configured or not supported on this switch.",
                })
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_switch_interfaces(serial_number: str, fields: str = "") -> str:
        """
        Retrieve the interfaces of a switch (or stack) from Aruba Central.
        Required:
        - serial_number: switch serial number, stack ID or device name
        - fields: comma-separated fields to return (e.g. 'name,status'); omit for all.
        Returns each interface with admin/oper status, speed, duplex, MTU,
        VLAN mode, native and allowed VLANs, LAG membership, PoE class/status,
        uplink flag, STP role/state, LLDP neighbour and any port errors.
        """
        try:
            serial, err = await resolve_device_serial(auth, serial_number)
            if err:
                return f"Error: {err}"
            data = await auth.get(f"{MON_API_BASE}/switches/{path_seg(serial)}/interfaces")
            items = data.get("items", [])

            interfaces = [{
                "name":           i.get("name"),
                "module":         i.get("module"),
                "admin_status":   i.get("adminStatus"),
                "oper_status":    i.get("operStatus"),
                "status":         i.get("status"),
                "speed":          i.get("speed"),
                "duplex":         i.get("duplex"),
                "mtu":            i.get("mtu"),
                "connector":      i.get("connector"),
                "vlan_mode":      i.get("vlanMode"),
                "native_vlan":    i.get("nativeVlan"),
                "allowed_vlans":  i.get("allowedVlanIds"),
                "lag":            i.get("lag"),
                "uplink":         i.get("uplink"),
                "poe_class":      i.get("poeClass"),
                "poe_status":     i.get("poeStatus"),
                "stp_role":       i.get("stpPortRole"),
                "stp_state":      i.get("stpPortState"),
                "neighbour":      i.get("neighbour"),
                "neighbour_port": i.get("neighbourPort"),
                "neighbour_type": i.get("neighbourType"),
                "neighbour_health": i.get("neighbourHealth"),
                "peer_port":      i.get("peerPort"),
                "error_reason":   i.get("errorReason"),
                "port_error":     i.get("portError", []),
                "ipv4":           i.get("ipv4"),
            } for i in items]

            return to_json({
                "serial": serial,
                "count": data.get("count", len(interfaces)),
                "returned": len(interfaces),
                "interfaces": select_fields(interfaces, fields),
            })
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_switch_vlans(serial_number: str, fields: str = "") -> str:
        """
        Retrieve the VLANs of a switch (or stack) from Aruba Central.
        Required:
        - serial_number: switch serial number, stack ID or device name
        - fields: comma-separated fields to return (e.g. 'name,status'); omit for all.
        Returns each VLAN with id, name, type, status, voice flag, IPv4,
        member interfaces and tagged/untagged ports.
        """
        try:
            serial, err = await resolve_device_serial(auth, serial_number)
            if err:
                return f"Error: {err}"
            data = await auth.get(f"{MON_API_BASE}/switches/{path_seg(serial)}/vlans")
            items = data.get("items", [])

            vlans = [{
                "vlan_id":        v.get("id"),
                "name":           v.get("name"),
                "type":           v.get("type"),
                "status":         v.get("status"),
                "voice":          v.get("voice"),
                "ipv4":           v.get("ipv4"),
                "interfaces":     v.get("interfaces", []),
                "tagged_ports":   v.get("taggedPorts", []),
                "untagged_ports": v.get("untaggedPorts"),
            } for v in items]

            return to_json({
                "serial": serial,
                "count": data.get("count", len(vlans)),
                "returned": len(vlans),
                "vlans": select_fields(vlans, fields),
            })
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_switch_lag(serial_number: str, fields: str = "") -> str:
        """
        Retrieve the link aggregation groups (LAGs) of a switch from Aruba Central.
        Required:
        - serial_number: switch serial number, stack ID or device name
        - fields: comma-separated fields to return (e.g. 'name,status'); omit for all.
        Returns each LAG with its name, member port count and member ports.
        Returns an empty list if no LAG is configured.
        """
        try:
            serial, err = await resolve_device_serial(auth, serial_number)
            if err:
                return f"Error: {err}"
            data = await auth.get(f"{MON_API_BASE}/switches/{path_seg(serial)}/lag")
            items = data.get("items", [])

            lags = [{
                "name":        l.get("name"),
                "type":        l.get("type"),
                "port_count":  l.get("count"),
                "ports":       l.get("ports", []),
            } for l in items]

            return to_json({
                "serial": serial,
                "count": data.get("count", len(lags)),
                "returned": len(lags),
                "lags": select_fields(lags, fields),
            })
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_switch_interface_poe(serial_number: str, fields: str = "") -> str:
        """
        Retrieve the PoE power usage per interface for a switch.
        Required:
        - serial_number: switch serial number, stack ID or device name
        - fields: comma-separated fields to return (e.g. 'name,status'); omit for all.
        Returns each PoE-enabled interface with the power drawn (watts) and
        the power-denied count. Returns an empty list if the switch has no
        PoE-powered ports (e.g. non-PoE models).
        """
        try:
            serial, err = await resolve_device_serial(auth, serial_number)
            if err:
                return f"Error: {err}"
            data = await auth.get(f"{MON_API_BASE}/switches/{path_seg(serial)}/interface-poe")
            # Response is wrapped in {"response": {"items": [...], "count": N}}
            inner = data.get("response", {}) if isinstance(data, dict) else {}
            items = inner.get("items", [])

            interfaces = [{
                "interface":     p.get("interfaceId"),
                "power_watts":   p.get("powerDrawnInWatts"),
                "power_denied_count": p.get("powerDeniedCount"),
            } for p in items]

            return to_json({
                "serial": serial,
                "count": inner.get("count", len(interfaces)),
                "returned": len(interfaces),
                "interfaces": select_fields(interfaces, fields),
            })
        except Exception as e:
            return f"Error: {str(e)}"
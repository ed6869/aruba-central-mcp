from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations
from tools.utils import to_json
from auth import CentralAuth
from tools.utils import resolve_scope_and_persona, CONFIG_API_BASE

def _format_interface(iface: dict) -> dict:
    switchport = iface.get("switchport", {})
    poe        = iface.get("poe", {})
    stp        = iface.get("stp", {})
    aaa        = iface.get("aaa", {})
    auth_cfg   = aaa.get("authentication", {})
    bpdu_auth  = auth_cfg.get("bpdu-auth", {})
    dhcpv4     = iface.get("dhcpv4-snooping", {})
    dhcpv6     = iface.get("dhcpv6-snooping", {})
    dai        = iface.get("dynamic-arp-inspection", {})
    ipsl       = iface.get("ip-source-lockdown", {})
    loop       = iface.get("loop-protect", {})

    return {
        "name":                     iface.get("name"),
        "enable":                   iface.get("enable"),
        "speed_duplex":             iface.get("speed-duplex"),
        "mtu":                      iface.get("mtu"),
        "routing":                  iface.get("routing"),
        "dpi_enable":               iface.get("dpi-enable"),
        "mode":                     switchport.get("interface-mode"),
        "access_vlan":              switchport.get("access-vlan"),
        "native_vlan":              switchport.get("native-vlan"),
        "trunk_vlan_ranges":        switchport.get("trunk-vlan-ranges"),
        "trunk_vlan_all":           switchport.get("trunk-vlan-all"),
        "poe_enabled":              poe.get("enabled"),
        "poe_priority":             poe.get("priority"),
        "poe_allocation_method":    poe.get("allocation-method"),
        "stp_bpdu_guard":           stp.get("bpdu-guard"),
        "stp_bpdu_filter":          stp.get("bpdu-filter"),
        "stp_root_guard":           stp.get("root-guard"),
        "stp_admin_edge_port":      stp.get("admin-edge-port"),
        "stp_priority":             stp.get("priority"),
        "loop_protect":             loop.get("enable"),
        "lldp_mode":                iface.get("lldp", {}).get("mode"),
        "cdp_enable":               iface.get("cdp", {}).get("enable"),
        "udld_enable":              iface.get("udld", {}).get("enable"),
        "dhcpv4_snooping_trust":    dhcpv4.get("trust"),
        "dhcpv6_snooping_trust":    dhcpv6.get("trust"),
        "dai_trust":                dai.get("trust"),
        "ip_source_lockdown_ipv4":  ipsl.get("ipv4"),
        "ip_source_lockdown_ipv6":  ipsl.get("ipv6"),
        "bpdu_auth_lldp":           bpdu_auth.get("lldp"),
        "bpdu_auth_cdp":            bpdu_auth.get("cdp"),
        "shutdown_recovery":        aaa.get("security-violation", {}).get("shutdown-recovery-enable"),
    }

def register(mcp: FastMCP, auth: CentralAuth):

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_device_interfaces(
        serial_number: str,
        effective: bool = False,
    ) -> str:
        """
        Retrieve ethernet interface configurations of a switch from Aruba Central.
        Required:
        - serial_number: device serial number or device name (e.g. 'SG03KW500G' or 'SW-PARIS-01')
        Optional:
        - effective: True returns effective (hierarchically merged) config,
                     False returns committed config at device scope (default)
        Returns list of interfaces with mode, VLAN, PoE, speed, STP, security settings.
        """
        try:
            scope_id, persona, device, err = await resolve_scope_and_persona(auth, serial_number)
            if err:
                return f"Error: {err}"

            data = await auth.get(
                f"{CONFIG_API_BASE}/ethernet-interfaces",
                params={
                    "view-type":       "LOCAL",
                    "scope-id":        scope_id,
                    "device-function": persona,
                    "effective":       str(effective).lower(),
                    "detailed":        "false",
                }
            )
            interfaces = data.get("interface", [])
            total = data.get("metadata", {}).get("count_objects_in_module", {}).get("LOCAL", 0)

            return to_json({
                "serial":     device.get("serialNumber"),
                "name":       device.get("deviceName"),
                "scope_id":   scope_id,
                "persona":    persona,
                "total":      total,
                "interfaces": [_format_interface(i) for i in interfaces]
            })
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_device_interface(
        serial_number: str,
        interface_name: str,
    ) -> str:
        """
        Retrieve configuration of a specific interface on a switch.
        Required:
        - serial_number: device serial number or device name (e.g. 'SG03KW500G' or 'SW-PARIS-01')
        - interface_name: interface name (e.g. '1/1/1', '2/1/5')
        Returns full interface configuration including VLAN, PoE, STP, security settings.
        """
        try:
            scope_id, persona, device, err = await resolve_scope_and_persona(auth, serial_number)
            if err:
                return f"Error: {err}"

            data = await auth.get(
                f"{CONFIG_API_BASE}/ethernet-interfaces",
                params={
                    "view-type":       "LOCAL",
                    "scope-id":        scope_id,
                    "device-function": persona,
                    "effective":       "false",
                    "detailed":        "false",
                }
            )
            for iface in data.get("interface", []):
                if iface.get("name") == interface_name:
                    return to_json({
                        "serial":    device.get("serialNumber"),
                        "name":      device.get("deviceName"),
                        "interface": _format_interface(iface),
                    })
            return f"Interface '{interface_name}' not found on device '{serial_number}'."
        except Exception as e:
            return f"Error: {str(e)}"
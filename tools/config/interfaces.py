from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations
from tools.utils import path_seg
from tools.utils import to_json
from auth import CentralAuth
from tools.utils import resolve_scope_and_persona, validate_vlan_id, validate_trunk_ranges, CONFIG_API_BASE

def register(mcp: FastMCP, auth: CentralAuth):

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True))
    async def set_interface_access(
        serial_number: str,
        interface_name: str,
        vlan_id: int,
    ) -> str:
        """
        Configure a switch interface in ACCESS mode with a specific VLAN.
        Required:
        - serial_number: device serial number or device name (e.g. 'SG03KW500G' or 'SW-PARIS-01')
        - interface_name: interface name (e.g. '1/1/1', '2/1/5')
        - vlan_id: access VLAN ID (1-4094)
        Example: set_interface_access('SG03KW500G', '1/1/1', 82)
        """
        try:
            err = validate_vlan_id(vlan_id)
            if err:
                return f"Error: {err}"
            scope_id, persona, device, err = await resolve_scope_and_persona(auth, serial_number)
            if err:
                return f"Error: {err}"
            if device.get("deviceType") != "SWITCH":
                label = (device.get("deviceType") or "unknown type").lower().replace("_", " ")
                return (f"Error: interface configuration applies to switches only; "
                        f"'{serial_number}' is a {label}.")
            if not persona:
                return (f"Error: device '{serial_number}' is not config-managed by "
                        f"Aruba Central (no resolved device-function); cannot push "
                        f"interface configuration.")

            data = await auth.patch(
                f"{CONFIG_API_BASE}/ethernet-interfaces/{path_seg(interface_name)}",
                params={
                    "object-type":     "LOCAL",
                    "scope-id":        scope_id,
                    "device-function": persona,
                },
                payload={
                    "switchport": {
                        "interface-mode": "ACCESS",
                        "access-vlan":    vlan_id,
                    }
                }
            )
            return to_json({
                "serial":      device.get("serialNumber"),
                "name":        device.get("deviceName"),
                "interface":   interface_name,
                "mode":        "ACCESS",
                "access_vlan": vlan_id,
                "response":    data,
            })
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True))
    async def set_interface_trunk(
        serial_number: str,
        interface_name: str,
        native_vlan: int,
        trunk_vlan_ranges: list,
        trunk_vlan_all: bool = False,
    ) -> str:
        """
        Configure a switch interface in TRUNK mode.
        Required:
        - serial_number: device serial number or device name (e.g. 'SG03KW500G' or 'SW-PARIS-01')
        - interface_name: interface name (e.g. '1/1/1', '2/1/5')
        - native_vlan: native/untagged VLAN ID (e.g. 80)
        - trunk_vlan_ranges: list of VLAN ranges (e.g. ['80-83', '100', '200-210'])
        Optional:
        - trunk_vlan_all: allow all VLANs on trunk (default False)
        Example: set_interface_trunk('SG03KW500G', '1/1/1', 80, ['80-83'])
        """
        try:
            err = validate_vlan_id(native_vlan)
            if err:
                return f"Error: {err.replace('VLAN ID', 'native VLAN')}"
            if not trunk_vlan_all and not trunk_vlan_ranges:
                return ("Error: trunk_vlan_ranges must be a non-empty list "
                        "(or set trunk_vlan_all=True).")
            if not trunk_vlan_all:
                err = validate_trunk_ranges(trunk_vlan_ranges)
                if err:
                    return f"Error: {err}"
            scope_id, persona, device, err = await resolve_scope_and_persona(auth, serial_number)
            if err:
                return f"Error: {err}"
            if device.get("deviceType") != "SWITCH":
                label = (device.get("deviceType") or "unknown type").lower().replace("_", " ")
                return (f"Error: interface configuration applies to switches only; "
                        f"'{serial_number}' is a {label}.")
            if not persona:
                return (f"Error: device '{serial_number}' is not config-managed by "
                        f"Aruba Central (no resolved device-function); cannot push "
                        f"interface configuration.")

            data = await auth.patch(
                f"{CONFIG_API_BASE}/ethernet-interfaces/{path_seg(interface_name)}",
                params={
                    "object-type":     "LOCAL",
                    "scope-id":        scope_id,
                    "device-function": persona,
                },
                payload={
                    "switchport": {
                        "interface-mode":    "TRUNK",
                        "native-vlan":       native_vlan,
                        "trunk-vlan-all":    trunk_vlan_all,
                        "trunk-vlan-ranges": trunk_vlan_ranges,
                    }
                }
            )
            return to_json({
                "serial":            device.get("serialNumber"),
                "name":              device.get("deviceName"),
                "interface":         interface_name,
                "mode":              "TRUNK",
                "native_vlan":       native_vlan,
                "trunk_vlan_ranges": trunk_vlan_ranges,
                "trunk_vlan_all":    trunk_vlan_all,
                "response":          data,
            })
        except Exception as e:
            return f"Error: {str(e)}"
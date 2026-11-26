import ipaddress
import re

from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations
from auth import CentralAuth
from tools.utils import (
    path_seg,
    to_json,
    resolve_scope_and_persona,
    validate_vlan_id,
    CONFIG_API_BASE,
)

_PARENT_RE = re.compile(r"^\d+/\d+/\d+$")


def validate_parent_interface(name):
    if not isinstance(name, str) or not _PARENT_RE.match(name.strip()):
        return (f"Invalid parent_interface '{name}': must be a physical port "
                f"like '1/1/22'.")
    return None


def validate_sub_id(sub_id):
    try:
        n = int(sub_id)
    except (TypeError, ValueError):
        return f"Invalid sub_id '{sub_id}': must be an integer between 1 and 4094."
    if not 1 <= n <= 4094:
        return f"Invalid sub_id {sub_id}: must be between 1 and 4094."
    return None


def validate_ipv4_cidr(addr):
    """'a.b.c.d/nn' or 'DHCP'. Returns (normalized_value, error)."""
    if not isinstance(addr, str) or not addr.strip():
        return None, "ipv4_address is required ('a.b.c.d/nn' or 'DHCP')."
    s = addr.strip()
    if s.upper() == "DHCP":
        return "DHCP", None
    if "/" not in s:
        return None, (f"Invalid ipv4_address '{addr}': prefix length required "
                      f"(e.g. '10.10.100.1/30').")
    try:
        iface = ipaddress.IPv4Interface(s)
    except ValueError:
        return None, f"Invalid ipv4_address '{addr}': must be 'a.b.c.d/nn' or 'DHCP'."
    if iface.ip == iface.network.network_address and iface.network.prefixlen < 31:
        return None, (f"Invalid ipv4_address '{addr}': this is the network address, "
                      f"use a host address.")
    return str(iface), None


def _sub_key(parent_interface: str, sub_id) -> str:
    # Central composite key is '<parent>~<id>' (e.g. '1/1/22~100'), URL-encoded.
    return path_seg(f"{parent_interface.strip()}~{int(sub_id)}")


async def _resolve_switch(auth, serial_number):
    scope_id, persona, device, err = await resolve_scope_and_persona(auth, serial_number)
    if err:
        return None, None, None, err
    if device.get("deviceType") != "SWITCH":
        label = (device.get("deviceType") or "unknown type").lower().replace("_", " ")
        return None, None, None, (f"sub-interfaces apply to AOS-CX switches only; "
                                  f"'{serial_number}' is a {label}.")
    if not persona:
        return None, None, None, (f"device '{serial_number}' is not config-managed by "
                                  f"Aruba Central (no resolved device-function); "
                                  f"assign a persona first.")
    return scope_id, persona, device, None


def _write_params(scope_id, persona):
    return {"object-type": "LOCAL", "scope-id": scope_id, "device-function": persona}


def register(mcp: FastMCP, auth: CentralAuth):

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_sub_interfaces(serial_number: str) -> str:
        """
        List the L3 sub-interfaces (e.g. 1/1/22.100) configured in Aruba Central
        for an AOS-CX switch.
        Required:
        - serial_number: device serial number or device name
        Returns per sub-interface: parent port, id, 802.1Q encapsulation VLAN,
        IPv4 address, VRF, description and enable state. Reflects the config
        intent stored in Central (device scope), NOT the running config.
        """
        try:
            scope_id, persona, device, err = await _resolve_switch(auth, serial_number)
            if err:
                return f"Error: {err}"
            data = await auth.get(
                f"{CONFIG_API_BASE}/sub-interfaces",
                params={"view-type": "LOCAL", "scope-id": scope_id,
                        "device-function": persona},
            )
            items = data.get("interface", []) if isinstance(data, dict) else []
            subs = [{
                "name":                  f"{i.get('parent-name')}.{i.get('id')}",
                "parent_interface":      i.get("parent-name"),
                "sub_id":                i.get("id"),
                "encapsulation_vlan_id": i.get("encapsulation-vlan-id"),
                "ipv4_address":          (i.get("ipv4") or {}).get("address"),
                "vrf":                   i.get("vrf-forwarding"),
                "description":           i.get("description"),
                "enable":                i.get("enable"),
            } for i in items]
            return to_json({
                "serial":         device.get("serialNumber"),
                "name":           device.get("deviceName"),
                "count":          len(subs),
                "sub_interfaces": subs,
            })
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True))
    async def create_sub_interface(
        serial_number: str,
        parent_interface: str,
        sub_id: int,
        vlan_id: int,
        ipv4_address: str,
        description: str = "",
        vrf: str = "",
        enable: bool = True,
        set_parent_routed: bool = True,
    ) -> str:
        """
        Create an L3 sub-interface (CLI 'interface <parent>.<sub_id>' with
        'encapsulation dot1q <vlan_id>') on an AOS-CX switch via Aruba Central.
        Not available in the Central UI: this tool is the way to configure it.
        Required:
        - serial_number: device serial number or device name (must be config-managed)
        - parent_interface: physical parent port (e.g. '1/1/22')
        - sub_id: sub-interface number, 1-4094 (e.g. 100 -> '1/1/22.100')
        - vlan_id: 802.1Q encapsulation VLAN, 1-4094 (unique on the parent)
        - ipv4_address: 'a.b.c.d/nn' (e.g. '10.10.100.1/30') or 'DHCP'
        Optional:
        - description: interface description
        - vrf: VRF name (default VRF if empty)
        - enable: admin state (default True)
        - set_parent_routed: first switch the parent port to L3 'routing'
          (default True; required by AOS-CX - removes its L2 VLAN config)
        Supported on CX 6300/6400/83xx (not 8320)/9300/10000.
        Example: create_sub_interface('SG03KN504Z', '1/1/22', 100, 100, '10.10.100.1/30')
        """
        try:
            for err in (validate_parent_interface(parent_interface),
                        validate_sub_id(sub_id),
                        validate_vlan_id(vlan_id)):
                if err:
                    return f"Error: {err}"
            address, err = validate_ipv4_cidr(ipv4_address)
            if err:
                return f"Error: {err}"
            scope_id, persona, device, err = await _resolve_switch(auth, serial_number)
            if err:
                return f"Error: {err}"
            parent = parent_interface.strip()
            params = _write_params(scope_id, persona)

            parent_response = None
            if set_parent_routed:
                parent_response = await auth.patch(
                    f"{CONFIG_API_BASE}/ethernet-interfaces/{path_seg(parent)}",
                    params=params,
                    payload={"routing": True},
                )

            payload = {
                "enable":                bool(enable),
                "routing":               True,
                "encapsulation-vlan-id": int(vlan_id),
                "ipv4":                  {"address": address},
            }
            if description.strip():
                payload["description"] = description.strip()
            if vrf.strip():
                payload["vrf-forwarding"] = vrf.strip()

            data = await auth.post(
                f"{CONFIG_API_BASE}/sub-interfaces/{_sub_key(parent, sub_id)}",
                params=params,
                payload=payload,
            )
            return to_json({
                "serial":                device.get("serialNumber"),
                "name":                  device.get("deviceName"),
                "sub_interface":         f"{parent}.{int(sub_id)}",
                "encapsulation_vlan_id": int(vlan_id),
                "ipv4_address":          address,
                "vrf":                   vrf.strip() or None,
                "parent_set_routed":     bool(set_parent_routed),
                "parent_response":       parent_response,
                "response":              data,
            })
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True))
    async def update_sub_interface(
        serial_number: str,
        parent_interface: str,
        sub_id: int,
        vlan_id: int = 0,
        ipv4_address: str = "",
        description: str = "",
        vrf: str = "",
        enable: bool = None,
    ) -> str:
        """
        Update an existing L3 sub-interface of an AOS-CX switch. Only the
        provided fields are changed.
        Required:
        - serial_number: device serial number or device name
        - parent_interface: parent port (e.g. '1/1/22')
        - sub_id: sub-interface number (e.g. 100 for '1/1/22.100')
        Optional (at least one):
        - vlan_id: new 802.1Q encapsulation VLAN (1-4094)
        - ipv4_address: new 'a.b.c.d/nn' or 'DHCP'
        - description: new description
        - vrf: new VRF name
        - enable: True/False admin state
        """
        try:
            for err in (validate_parent_interface(parent_interface),
                        validate_sub_id(sub_id)):
                if err:
                    return f"Error: {err}"
            payload = {}
            if vlan_id:
                err = validate_vlan_id(vlan_id)
                if err:
                    return f"Error: {err}"
                payload["encapsulation-vlan-id"] = int(vlan_id)
            if ipv4_address:
                address, err = validate_ipv4_cidr(ipv4_address)
                if err:
                    return f"Error: {err}"
                payload["ipv4"] = {"address": address}
            if description.strip():
                payload["description"] = description.strip()
            if vrf.strip():
                payload["vrf-forwarding"] = vrf.strip()
            if enable is not None:
                payload["enable"] = bool(enable)
            if not payload:
                return ("Error: nothing to update; provide vlan_id, ipv4_address, "
                        "description, vrf or enable.")
            scope_id, persona, device, err = await _resolve_switch(auth, serial_number)
            if err:
                return f"Error: {err}"
            parent = parent_interface.strip()
            data = await auth.patch(
                f"{CONFIG_API_BASE}/sub-interfaces/{_sub_key(parent, sub_id)}",
                params=_write_params(scope_id, persona),
                payload=payload,
            )
            return to_json({
                "serial":        device.get("serialNumber"),
                "name":          device.get("deviceName"),
                "sub_interface": f"{parent}.{int(sub_id)}",
                "changes":       payload,
                "response":      data,
            })
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True))
    async def delete_sub_interface(
        serial_number: str,
        parent_interface: str,
        sub_id: int,
        restore_parent_access_vlan: int = 0,
    ) -> str:
        """
        Delete an L3 sub-interface of an AOS-CX switch.
        Required:
        - serial_number: device serial number or device name
        - parent_interface: parent port (e.g. '1/1/22')
        - sub_id: sub-interface number (e.g. 100 for '1/1/22.100')
        Optional:
        - restore_parent_access_vlan: if set (1-4094), also switch the parent
          port back to L2 access mode on this VLAN (only do it once the parent
          has no remaining sub-interface)
        """
        try:
            for err in (validate_parent_interface(parent_interface),
                        validate_sub_id(sub_id)):
                if err:
                    return f"Error: {err}"
            if restore_parent_access_vlan:
                err = validate_vlan_id(restore_parent_access_vlan)
                if err:
                    return f"Error: {err}"
            scope_id, persona, device, err = await _resolve_switch(auth, serial_number)
            if err:
                return f"Error: {err}"
            parent = parent_interface.strip()
            params = _write_params(scope_id, persona)
            data = await auth.delete(
                f"{CONFIG_API_BASE}/sub-interfaces/{_sub_key(parent, sub_id)}",
                params=params,
            )
            parent_response = None
            if restore_parent_access_vlan:
                parent_response = await auth.patch(
                    f"{CONFIG_API_BASE}/ethernet-interfaces/{path_seg(parent)}",
                    params=params,
                    payload={"routing": False,
                             "switchport": {"interface-mode": "ACCESS",
                                            "access-vlan": int(restore_parent_access_vlan)}},
                )
            return to_json({
                "serial":          device.get("serialNumber"),
                "name":            device.get("deviceName"),
                "deleted":         f"{parent}.{int(sub_id)}",
                "parent_restored": bool(restore_parent_access_vlan),
                "parent_response": parent_response,
                "response":        data,
            })
        except Exception as e:
            return f"Error: {str(e)}"

from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations
from tools.utils import path_seg
from tools.utils import to_json
from auth import CentralAuth
from tools.utils import (
    fetch_config_hierarchy,
    validate_profile_name,
    validate_ipv4,
    validate_device_function,
    CONFIG_API_BASE,
)


async def _service_get(auth: CentralAuth, serial_number: str, endpoint: str, label: str) -> str:
    """Read a network-service config endpoint across the device's full scope hierarchy."""
    return await fetch_config_hierarchy(auth, serial_number, endpoint, label)


async def _assign_profile(auth, profile_type, name, scope_id, device_function):
    """
    Assign a library profile (ntp/dns/...) to a scope+persona via config-assignments.
    Returns a result dict on success; raises on unexpected upstream errors. Maps a
    'profile not found' upstream error to a clear 'create it first' message.
    """
    if not (name or "").strip():
        return {"error": f"{profile_type} profile name is required."}
    if not (scope_id or "").strip():
        return {"error": "scope_id is required."}
    err = validate_device_function(device_function)
    if err:
        return {"error": err}
    pname = name.strip()
    try:
        data = await auth.post(
            f"{CONFIG_API_BASE}/config-assignments",
            payload={
                "config-assignment": [
                    {
                        "scope-id":         scope_id,
                        "device-function":  device_function,
                        "profile-type":     profile_type,
                        "profile-instance": pname,
                    }
                ]
            },
        )
    except Exception as e:
        msg = str(e)
        if "Cannot find" in msg or "doesn't exist" in msg or "not found" in msg.lower():
            return {"error": (f"{profile_type.upper()} profile '{pname}' was not found "
                              f"in the library. Create it first.")}
        return {"error": msg}
    return {
        "profile": pname,
        "profile_type": profile_type,
        "scope_id": scope_id,
        "device_function": device_function,
        "assigned": True,
        "response": data,
    }


async def _unassign_profile(auth, profile_type, name, scope_id, device_function):
    """Unassign a library profile from a scope+persona via config-assignments."""
    if not (name or "").strip():
        return {"error": f"{profile_type} profile name is required."}
    if not (scope_id or "").strip():
        return {"error": "scope_id is required."}
    err = validate_device_function(device_function)
    if err:
        return {"error": err}
    pname = name.strip()
    try:
        data = await auth.delete(
            f"{CONFIG_API_BASE}/config-assignments/{path_seg(scope_id)}/{path_seg(device_function)}/{profile_type}/{path_seg(pname)}",
        )
    except Exception as e:
        msg = str(e)
        if ("doesn't exist" in msg or "not found" in msg.lower()
                or "xpath" in msg.lower() or "scope-mapped" in msg):
            return {"error": (f"{profile_type.upper()} profile '{pname}' is not assigned "
                              f"to scope {scope_id} for persona {device_function}.")}
        return {"error": msg}
    return {
        "profile": pname,
        "profile_type": profile_type,
        "scope_id": scope_id,
        "device_function": device_function,
        "unassigned": True,
        "response": data,
    }


def register(mcp: FastMCP, auth: CentralAuth):

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_dns(serial_number: str) -> str:
        """
        Retrieve the DNS configuration of a device.
        Required:
        - serial_number: device serial number or device name (e.g. 'CP0070889' or 'Berlin-GW1')
        Returns DNS profiles (resolver name servers, domain name, resolver-alias).
        Empty if DNS is not configured.
        Note: this reflects the configuration intent stored in Aruba Central's
        hierarchy for this scope, NOT the device running/operational config. Config
        applied outside Central (e.g. via device CLI) will not appear here.
        """
        return await _service_get(auth, serial_number, "dns", "dns")

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_ntp(serial_number: str) -> str:
        """
        Retrieve the NTP (time synchronization) configuration of a device.
        Required:
        - serial_number: device serial number or device name
        Returns NTP profiles (server addresses, authentication). Empty if NTP is not configured.
        Note: this reflects the configuration intent stored in Aruba Central's
        hierarchy for this scope, NOT the device running/operational config. Config
        applied outside Central (e.g. via device CLI) will not appear here.
        """
        return await _service_get(auth, serial_number, "ntp", "ntp")

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_snmp(serial_number: str) -> str:
        """
        Retrieve the SNMP configuration of a device.
        Required:
        - serial_number: device serial number or device name
        Returns SNMP profiles (community strings, v3 users, trap hosts). Empty if SNMP is not configured.
        Note: this reflects the configuration intent stored in Aruba Central's
        hierarchy for this scope, NOT the device running/operational config. Config
        applied outside Central (e.g. via device CLI) will not appear here.
        """
        return await _service_get(auth, serial_number, "snmp", "snmp")

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_dhcp_server(serial_number: str) -> str:
        """
        Retrieve the DHCP server configuration of a device.
        Required:
        - serial_number: device serial number or device name
        Returns DHCP server profiles (pools, scopes, options). Empty if no DHCP server is configured.
        Note: this reflects the configuration intent stored in Aruba Central's
        hierarchy for this scope, NOT the device running/operational config. Config
        applied outside Central (e.g. via device CLI) will not appear here.
        """
        return await _service_get(auth, serial_number, "dhcp-server", "dhcp_server")

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_logging(serial_number: str) -> str:
        """
        Retrieve the logging / syslog configuration of a device.
        Required:
        - serial_number: device serial number or device name
        Returns logging profiles (syslog servers, severity, facilities). Empty if logging is not configured.
        Note: this reflects the configuration intent stored in Aruba Central's
        hierarchy for this scope, NOT the device running/operational config. Config
        applied outside Central (e.g. via device CLI) will not appear here.
        """
        return await _service_get(auth, serial_number, "logging", "logging")

    # ----------------------------------------------------------------- NTP write

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False))
    async def create_ntp_profile(
        name: str,
        servers: list,
        vrf: str = "default",
    ) -> str:
        """
        Create an NTP (time synchronization) profile in the Aruba Central library
        (SHARED). The profile is inert until assigned to a scope with
        assign_ntp_profile_to_scope; creating it alone never pushes it to a device.
        Required:
        - name: profile name (1-63 chars, no whitespace).
        - servers: list of NTP server IPv4 addresses (e.g. ['192.0.2.10']).
        Optional:
        - vrf: VRF the servers are reached through (default 'default').
        After creation, assign the profile to a scope and device function so the
        switches / APs / gateways there use it.
        """
        try:
            err = validate_profile_name(name)
            if err:
                return f"Error: {err}"
            if not isinstance(servers, list) or not servers:
                return "Error: servers is required (a non-empty list of NTP server IPv4 addresses)."
            for ip in servers:
                err = validate_ipv4(ip, "server address")
                if err:
                    return f"Error: {err}"
            payload = {
                "name": name.strip(),
                "servers": [{"address": str(ip).strip()} for ip in servers],
                "vrf": (vrf or "default").strip() or "default",
            }
            data = await auth.post(f"{CONFIG_API_BASE}/ntp/{path_seg(name)}", payload=payload)
            return to_json({
                "profile": name.strip(),
                "servers": [str(ip).strip() for ip in servers],
                "vrf": payload["vrf"],
                "response": data,
            })
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True))
    async def delete_ntp_profile(name: str) -> str:
        """
        Delete an NTP profile from the Aruba Central library (SHARED).
        Required:
        - name: NTP profile name to delete.
        The profile must be unassigned from every scope first; otherwise Central
        refuses the delete and this returns a clear 'still assigned' error.
        """
        try:
            if not (name or "").strip():
                return "Error: name is required."
            pname = name.strip()
            try:
                data = await auth.delete(f"{CONFIG_API_BASE}/ntp/{path_seg(pname)}")
            except Exception as e:
                msg = str(e)
                if "doesn't exist" in msg or "not found" in msg.lower() or "xpath" in msg.lower():
                    return f"Error: NTP profile '{pname}' doesn't exist."
                if "referred" in msg or "still" in msg:
                    return (f"Error: delete blocked: NTP profile '{pname}' is still "
                            "assigned to a scope. Unassign it from every scope first.")
                raise
            return to_json({"profile": pname, "deleted": True, "response": data})
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False))
    async def assign_ntp_profile_to_scope(
        name: str,
        scope_id: str,
        device_function: str,
    ) -> str:
        """
        Assign a library NTP profile to a scope so the devices of the given persona
        in that scope use it. NTP applies to any device type, so device_function may
        be a switch, AP or gateway persona (e.g. ACCESS_SWITCH, CAMPUS_AP,
        MOBILITY_GW). Assign once per persona you want covered.
        Use get_global_scope_id / get_site_scope_id / get_device_scope_id to resolve
        scope_id first.
        Required:
        - name: name of an EXISTING NTP profile in the library.
        - scope_id: scope ID (org/global, site-collection, site or device group).
        - device_function: persona to apply it to (ACCESS_SWITCH, CAMPUS_AP, ...).
        """
        res = await _assign_profile(auth, "ntp", name, scope_id, device_function)
        if "error" in res:
            return f"Error: {res['error']}"
        return to_json(res)

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True))
    async def unassign_ntp_profile_from_scope(
        name: str,
        scope_id: str,
        device_function: str,
    ) -> str:
        """
        Unassign an NTP profile from a scope and persona. Must be done for every
        scope/persona before the profile can be deleted with delete_ntp_profile.
        Required:
        - name: NTP profile name to unassign.
        - scope_id: scope ID where it is currently assigned.
        - device_function: persona it was assigned to (ACCESS_SWITCH, CAMPUS_AP, ...).
        """
        res = await _unassign_profile(auth, "ntp", name, scope_id, device_function)
        if "error" in res:
            return f"Error: {res['error']}"
        return to_json(res)

    # ----------------------------------------------------------------- DNS write

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False))
    async def create_dns_profile(
        name: str,
        name_servers: list,
        domain_name: str = "",
        vrf: str = "default",
    ) -> str:
        """
        Create a DNS resolver profile in the Aruba Central library (SHARED). The
        profile is inert until assigned to a scope with assign_dns_profile_to_scope.
        Required:
        - name: profile name (1-63 chars, no whitespace).
        - name_servers: list of DNS resolver IPv4 addresses, in priority order
          (first = priority 1). e.g. ['192.0.2.10', '8.8.8.8'].
        Optional:
        - domain_name: default domain name appended to unqualified hostnames
          (e.g. 'example.com'). Omit for none.
        - vrf: VRF the resolvers are reached through (default 'default').
        After creation, assign the profile to a scope and device function.
        """
        try:
            err = validate_profile_name(name)
            if err:
                return f"Error: {err}"
            if not isinstance(name_servers, list) or not name_servers:
                return "Error: name_servers is required (a non-empty list of resolver IPv4 addresses)."
            for ip in name_servers:
                err = validate_ipv4(ip, "name server")
                if err:
                    return f"Error: {err}"
            v = (vrf or "default").strip() or "default"
            payload = {
                "name": name.strip(),
                "resolver": [{
                    "vrf": v,
                    "name-server": [
                        {"ip": str(ip).strip(), "priority": i + 1}
                        for i, ip in enumerate(name_servers)
                    ],
                }],
            }
            if (domain_name or "").strip():
                payload["domain"] = [{"vrf": v, "name": domain_name.strip()}]
            data = await auth.post(f"{CONFIG_API_BASE}/dns/{path_seg(name)}", payload=payload)
            return to_json({
                "profile": name.strip(),
                "name_servers": [str(ip).strip() for ip in name_servers],
                "domain_name": domain_name.strip() if domain_name else "",
                "vrf": v,
                "response": data,
            })
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True))
    async def delete_dns_profile(name: str) -> str:
        """
        Delete a DNS profile from the Aruba Central library (SHARED).
        Required:
        - name: DNS profile name to delete.
        The profile must be unassigned from every scope first; otherwise this
        returns a clear 'still assigned' error.
        """
        try:
            if not (name or "").strip():
                return "Error: name is required."
            pname = name.strip()
            try:
                data = await auth.delete(f"{CONFIG_API_BASE}/dns/{path_seg(pname)}")
            except Exception as e:
                msg = str(e)
                if "doesn't exist" in msg or "not found" in msg.lower() or "xpath" in msg.lower():
                    return f"Error: DNS profile '{pname}' doesn't exist."
                if "referred" in msg or "still" in msg:
                    return (f"Error: delete blocked: DNS profile '{pname}' is still "
                            "assigned to a scope. Unassign it from every scope first.")
                raise
            return to_json({"profile": pname, "deleted": True, "response": data})
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False))
    async def assign_dns_profile_to_scope(
        name: str,
        scope_id: str,
        device_function: str,
    ) -> str:
        """
        Assign a library DNS profile to a scope so the devices of the given persona
        in that scope use it. DNS applies to any device type, so device_function may
        be a switch, AP or gateway persona (ACCESS_SWITCH, CAMPUS_AP, MOBILITY_GW,
        ...). Assign once per persona you want covered.
        Required:
        - name: name of an EXISTING DNS profile in the library.
        - scope_id: scope ID (org/global, site-collection, site or device group).
        - device_function: persona to apply it to.
        """
        res = await _assign_profile(auth, "dns", name, scope_id, device_function)
        if "error" in res:
            return f"Error: {res['error']}"
        return to_json(res)

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True))
    async def unassign_dns_profile_from_scope(
        name: str,
        scope_id: str,
        device_function: str,
    ) -> str:
        """
        Unassign a DNS profile from a scope and persona. Must be done for every
        scope/persona before the profile can be deleted with delete_dns_profile.
        Required:
        - name: DNS profile name to unassign.
        - scope_id: scope ID where it is currently assigned.
        - device_function: persona it was assigned to.
        """
        res = await _unassign_profile(auth, "dns", name, scope_id, device_function)
        if "error" in res:
            return f"Error: {res['error']}"
        return to_json(res)

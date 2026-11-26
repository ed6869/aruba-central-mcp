from typing import Optional

from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations
from auth import CentralAuth
from tools.utils import to_json
from tools.troubleshooting_utils import (
    FAMILY_LABELS,
    call_device,
    clamp_output_chars,
    describe_target,
    explain_error,
    family_options,
    normalize_show_commands,
    resolve_target,
    run_test,
    validate_destination,
    validate_int_range,
    validate_vrf,
)

# Tool option -> (API field, families that accept it).
_PING_OPTIONS = {
    "use_ipv6":                 ("useIpv6", {"cx", "aos-s", "gateways"}),
    "vrf":                      ("vrfName", {"cx"}),
    "use_management_interface": ("useManagementInterface", {"cx"}),
}
_TRACEROUTE_OPTIONS = {
    "use_ipv6":                 ("useIpv6", {"cx"}),
    "vrf":                      ("vrfName", {"cx"}),
    "use_management_interface": ("useManagementInterface", {"cx"}),
}


def _reachability_payload(target, supported, destination, raw_output, use_ipv6, vrf,
                          use_management_interface):
    """Build the request body shared by ping and traceroute. Returns (payload, err)."""
    err = validate_destination(destination)
    if not err and vrf:
        err = validate_vrf(vrf)
    if err:
        return None, err
    fields, err = family_options(target, {
        "use_ipv6": use_ipv6,
        "vrf": (vrf or "").strip(),
        "use_management_interface": use_management_interface,
    }, supported)
    if err:
        return None, err
    payload = {"destination": destination.strip(), **fields}
    if raw_output:
        payload["includeRawOutput"] = True
    return payload, None


def register(mcp: FastMCP, auth: CentralAuth):

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False))
    async def ping_from_device(
        serial_number: str,
        destination: str,
        count: int = 5,
        packet_size: Optional[int] = None,
        use_ipv6: bool = False,
        vrf: str = "",
        use_management_interface: bool = False,
        raw_output: bool = False,
    ) -> str:
        """
        Run a ping FROM a device (switch, access point or gateway) to a
        destination, through Aruba Central. Use it to check reachability as the
        device itself sees it (DNS/RADIUS server, gateway, Internet, ...).
        Required:
        - serial_number: device serial number or device name (a stack is one device)
        - destination: IP address or hostname to ping
        Optional:
        - count: number of echo requests (1-100, default 5)
        - packet_size: payload size in bytes (10-2000)
        - use_ipv6: ping over IPv6 (AOS-CX, AOS-S, gateways)
        - vrf: VRF to ping from (AOS-CX only)
        - use_management_interface: ping from the OOBM port (AOS-CX only)
        - raw_output: also return the raw CLI output
        Returns packet loss and round-trip times. The device must be online. A
        long test may come back with status RUNNING and a task_id: read it later
        with get_troubleshooting_result.
        """
        try:
            err = validate_int_range(count, "count", 1, 100)
            if not err and packet_size is not None:
                err = validate_int_range(packet_size, "packet_size", 10, 2000)
            if err:
                return f"Error: {err}"
            target, err = await resolve_target(auth, serial_number)
            if err:
                return f"Error: {err}"
            payload, err = _reachability_payload(
                target, _PING_OPTIONS, destination, raw_output, use_ipv6, vrf,
                use_management_interface)
            if err:
                return f"Error: {err}"
            payload["count"] = count
            if packet_size is not None:
                payload["packetSize"] = packet_size
            result, err = await run_test(auth, target, "ping", payload)
            return f"Error: {err}" if err else to_json(result)
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False))
    async def traceroute_from_device(
        serial_number: str,
        destination: str,
        use_ipv6: bool = False,
        vrf: str = "",
        use_management_interface: bool = False,
        raw_output: bool = False,
    ) -> str:
        """
        Run a traceroute FROM a device (switch, access point or gateway) to a
        destination, through Aruba Central, to see the path and where it stops.
        Required:
        - serial_number: device serial number or device name (a stack is one device)
        - destination: IP address or hostname to trace
        Optional (AOS-CX only):
        - use_ipv6, vrf, use_management_interface
        - raw_output: also return the raw CLI output (any device)
        Returns the hops with their probes. The device must be online. A trace
        towards an unreachable host is slow and may come back with status RUNNING
        and a task_id: read it later with get_troubleshooting_result.
        """
        try:
            target, err = await resolve_target(auth, serial_number)
            if err:
                return f"Error: {err}"
            payload, err = _reachability_payload(
                target, _TRACEROUTE_OPTIONS, destination, raw_output, use_ipv6, vrf,
                use_management_interface)
            if err:
                return f"Error: {err}"
            result, err = await run_test(auth, target, "traceroute", payload)
            return f"Error: {err}" if err else to_json(result)
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_supported_show_commands(
        serial_number: str,
        category: str = "",
        search: str = "",
    ) -> str:
        """
        List the 'show' commands Aruba Central can run on a device (the catalog
        depends on the device type and holds several hundred commands).
        Required:
        - serial_number: device serial number or device name
        Optional:
        - category: return the commands of this category (e.g. 'Security')
        - search: return the commands containing this text (e.g. 'lldp')
        Without category or search, only the categories and their command counts
        are returned. A '{{name}}' in a command is a placeholder to replace with
        a value before calling run_show_commands.
        """
        try:
            target, err = await resolve_target(auth, serial_number)
            if err:
                return f"Error: {err}"
            try:
                catalog = await call_device(auth, target, "GET", "show-commands")
            except Exception as e:
                return f"Error: {explain_error(e, target)}"
            groups = catalog if isinstance(catalog, list) else []
            result = {
                "device": describe_target(target),
                "categories": [{"category": g.get("categoryName"), "count": g.get("count")}
                               for g in groups],
            }
            wanted = (category or "").strip().lower()
            needle = (search or "").strip().lower()
            if wanted or needle:
                commands = []
                for g in groups:
                    if wanted and (g.get("categoryName") or "").lower() != wanted:
                        continue
                    for c in g.get("commands", []):
                        cmd = c.get("command") or ""
                        if needle in cmd.lower():
                            commands.append({"category": g.get("categoryName"), "command": cmd})
                result["commands"] = commands
            return to_json(result)
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def run_show_commands(
        serial_number: str,
        commands: list,
        max_output_chars: int = 20000,
    ) -> str:
        """
        Run one or more 'show' CLI commands on a device (switch, access point or
        gateway) through Aruba Central and return their output. Read-only: only
        commands starting with 'show ' are accepted.
        Required:
        - serial_number: device serial number or device name (a stack is one device)
        - commands: list of commands, e.g. ['show version', 'show lldp neighbor-info']
          (1-20 per call; use get_supported_show_commands to find them)
        Optional:
        - max_output_chars: size limit per command output (500-100000, default
          20000); a longer output is cut and flagged 'truncated'.
        Passwords, keys, shared secrets and SNMP communities found in the output
        are masked ('***') on a best-effort basis. The device must be online.
        """
        try:
            cmds, err = normalize_show_commands(commands)
            if err:
                return f"Error: {err}"
            target, err = await resolve_target(auth, serial_number)
            if err:
                return f"Error: {err}"
            result, err = await run_test(
                auth, target, "showCommands", {"commands": cmds},
                max_output_chars=clamp_output_chars(max_output_chars))
            return f"Error: {err}" if err else to_json(result)
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_device_arp_table(serial_number: str) -> str:
        """
        Read the live ARP table of a device through Aruba Central: the IP/MAC
        pairs it currently knows, with the port or VLAN they were learned on.
        Required:
        - serial_number: device serial number or device name
        Supported on AOS-S switches, access points and gateways (not on AOS-CX
        switches: use run_show_commands with 'show arp' there). The device must
        be online.
        """
        try:
            target, err = await resolve_target(auth, serial_number)
            if err:
                return f"Error: {err}"
            if target["family"] == "cx":
                return (f"Error: the ARP table test is not available on an "
                        f"{FAMILY_LABELS['cx']}; use run_show_commands with ['show arp'].")
            result, err = await run_test(auth, target, "getArpTable")
            return f"Error: {err}" if err else to_json(result)
        except Exception as e:
            return f"Error: {str(e)}"

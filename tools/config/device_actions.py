from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations
from auth import CentralAuth
from tools.utils import to_json
from tools.troubleshooting_utils import (
    SWITCH_FAMILIES,
    call_device,
    describe_target,
    explain_error,
    normalize_ports,
    resolve_target,
    run_test,
    uplink_ports,
)


async def _run_port_test(auth, serial_number, ports, test, verb, allow_uplink=True):
    """
    Run a per-port test (port bounce, PoE bounce, cable test). When
    `allow_uplink` is False, a switch uplink among the ports blocks the request:
    taking an uplink down isolates the switch and everything behind it. The check
    fails closed if the uplinks cannot be determined.
    """
    names, err = normalize_ports(ports)
    if err:
        return f"Error: {err}"
    target, err = await resolve_target(auth, serial_number)
    if err:
        return f"Error: {err}"
    if not allow_uplink and target["family"] in SWITCH_FAMILIES:
        try:
            uplinks = await uplink_ports(auth, target, names)
        except Exception as e:
            return (f"Error: could not verify that the ports are not uplinks ({e}); "
                    "nothing was done. Retry, or pass allow_uplink=True if you are "
                    "sure no uplink is involved.")
        if uplinks:
            return (f"Error: refusing to {verb} uplink port(s) {', '.join(uplinks)}: it "
                    "would cut the switch and everything behind it off the network. "
                    "Nothing was done. Pass allow_uplink=True to do it anyway.")
    result, err = await run_test(auth, target, test, {"ports": names})
    return f"Error: {err}" if err else to_json(result)


def register(mcp: FastMCP, auth: CentralAuth):

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True))
    async def bounce_port(serial_number: str, ports: list, allow_uplink: bool = False) -> str:
        """
        Bounce (disable then re-enable) one or more ports of a switch or gateway
        through Aruba Central. DISRUPTIVE: every device on these ports loses its
        link for a few seconds and re-authenticates.
        Required:
        - serial_number: device serial number or device name (a stack is one device)
        - ports: list of port names as shown by the device, e.g. ['1/1/5'] on
          AOS-CX, ['8'] on AOS-S, ['GE 0/0/1'] on a gateway
        Optional:
        - allow_uplink: by default a switch port flagged as an uplink is refused,
          since bouncing it isolates the whole switch; set True to override.
          (Gateway ports are not checked: never bounce a gateway WAN/uplink port
          unless that is the intent.)
        Supported on AOS-CX and AOS-S switches and on gateways. Returns the
        per-port outcome. The device must be online.
        """
        try:
            return await _run_port_test(auth, serial_number, ports, "portBounce",
                                        "bounce", allow_uplink)
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True))
    async def bounce_poe(serial_number: str, ports: list) -> str:
        """
        Power-cycle PoE (cut then restore power) on one or more ports of a switch
        or gateway through Aruba Central. DISRUPTIVE: the powered devices (access
        points, phones, cameras...) reboot.
        Required:
        - serial_number: device serial number or device name (a stack is one device)
        - ports: list of port names, e.g. ['1/1/5'] on AOS-CX, ['8'] on AOS-S,
          ['GE 0/0/1'] on a gateway
        Supported on AOS-CX and AOS-S switches and on gateways. Returns the
        per-port outcome. The device must be online.
        """
        try:
            return await _run_port_test(auth, serial_number, ports, "poeBounce",
                                        "power-cycle")
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True))
    async def run_cable_test(serial_number: str, ports: list, allow_uplink: bool = False) -> str:
        """
        Run a cable diagnostic (TDR) on one or more copper ports of a switch
        through Aruba Central, to find an open, short or impedance mismatch and
        its distance. DISRUPTIVE: the link of a tested port can drop during the test.
        Required:
        - serial_number: switch serial number or device name (a stack is one device)
        - ports: list of port names, e.g. ['1/1/5'] on AOS-CX, ['8'] on AOS-S
        Optional:
        - allow_uplink: by default a port flagged as an uplink is refused; set
          True to override.
        Supported on AOS-CX and AOS-S switches only. Returns the diagnostic per
        cable pair. The switch must be online.
        """
        try:
            return await _run_port_test(auth, serial_number, ports, "cableTest",
                                        "cable-test", allow_uplink)
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True))
    async def reboot_device(serial_number: str) -> str:
        """
        Reboot a device (switch, access point or gateway) through Aruba Central.
        DISRUPTIVE: the device and everything that depends on it are down for
        several minutes. Rebooting a stack reboots all its members.
        Required:
        - serial_number: device serial number or device name. A name shared by
          several devices is refused: use the serial number.
        Returns the device that was rebooted and the time the reboot was
        accepted; follow its return with get_devices. The device must be online.
        """
        try:
            target, err = await resolve_target(auth, serial_number)
            if err:
                return f"Error: {err}"
            try:
                data = await call_device(auth, target, "POST", "reboot")
            except Exception as e:
                return f"Error: {explain_error(e, target)}"
            return to_json({
                "device": describe_target(target),
                "action": "reboot",
                "status": data.get("status"),
                "started_at": data.get("startTime"),
            })
        except Exception as e:
            return f"Error: {str(e)}"

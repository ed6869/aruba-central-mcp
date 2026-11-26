import re

from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

from auth import CentralAuth
from tools.utils import to_json, path_seg, odata_quote

# Device functions (personas) supported by the New Central persona-assignment API.
_PERSONAS = {
    "ACCESS_SWITCH", "AGG_SWITCH", "ALL", "AOSS_ACCESS_SWITCH", "AOSS_AGG_SWITCH",
    "AOSS_CORE_SWITCH", "BRANCH_GW", "BRIDGE", "CAMPUS_AP", "CORE_SWITCH",
    "HYBRID_NAC", "IOT", "MICROBRANCH_AP", "MOBILITY_GW", "SERVICE_PERSONA", "VPNC",
}
_SERIAL_RE = re.compile(r"^[A-Za-z0-9-]{1,64}$")
_STACK_ID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


def register(mcp: FastMCP, auth: CentralAuth):

    async def _resolve_stack_id(serial: str) -> str | None:
        """Return the stack ID if the serial is a stack member, else None."""
        data = await auth.get(
            "/network-monitoring/v1/device-inventory",
            params={"filter": f"serialNumber eq '{odata_quote(serial)}'"})
        items = data.get("items") or []
        if not items:
            return None
        dev = items[0]
        if (dev.get("deployment") or "").lower() == "stack" and dev.get("stackId"):
            return dev["stackId"]
        return None

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False))
    async def assign_device_persona(serials: str, persona: str = "ACCESS_SWITCH") -> str:
        """
        Assign a persona (device function) to one or more devices in Aruba Central.
        Assigning a persona lets the devices be configured in the New Central scope
        hierarchy (device / site / collection / global).
        Required:
        - serials: one or more device serials (or switch stack IDs), comma-separated.
        Optional:
        - persona: the device function (default 'ACCESS_SWITCH'). One of:
          ACCESS_SWITCH, AGG_SWITCH, CORE_SWITCH, AOSS_ACCESS_SWITCH, AOSS_AGG_SWITCH,
          AOSS_CORE_SWITCH (switches); CAMPUS_AP, MICROBRANCH_AP (APs);
          BRANCH_GW, MOBILITY_GW, VPNC (gateways); BRIDGE, IOT, HYBRID_NAC,
          SERVICE_PERSONA, ALL.
        Stacks (VSF): any member serial (conductor or not) or the stack ID can be
        given; it is resolved to the stack ID and assigned as a stack, which the
        API requires (a member serial alone returns 'Device info not found').
        Returns the assignment result.
        """
        try:
            p = (persona or "").strip().upper()
            if p not in _PERSONAS:
                return (f"Error: invalid persona '{persona}'. Valid: "
                        f"{', '.join(sorted(_PERSONAS))}.")
            serial_list = [s.strip() for s in (serials or "").split(",") if s.strip()]
            if not serial_list:
                return "Error: at least one serial is required."
            for s in serial_list:
                if not _SERIAL_RE.match(s):
                    return f"Error: invalid serial '{s}'."

            standalone, stacks, stack_map = [], [], {}
            for s in serial_list:
                sid = s if _STACK_ID_RE.match(s) else await _resolve_stack_id(s)
                if sid:
                    stack_map[s] = sid
                    if sid not in stacks:
                        stacks.append(sid)
                else:
                    standalone.append(s)

            path = f"/network-config/v1alpha1/persona-assignment/{path_seg(p)}"
            result = {"persona": p, "serials": serial_list}
            if standalone:
                result["standalone"] = {
                    "device_ids": standalone,
                    "response": await auth.post(path, payload={"persona-device-list": [
                        {"device-function": p, "device-id": standalone}]}),
                }
            if stacks:
                result["stacks"] = {
                    "resolved": stack_map,
                    "response": await auth.post(path, payload={
                        "device-function": p,
                        "device-id-list-v2": [
                            {"device-id-v2": sid,
                             "deployment-type": "DEPLOYMENT_TYPE_STACK"}
                            for sid in stacks]}),
                }
            return to_json(result)
        except Exception as e:
            return f"Error: {str(e)}"

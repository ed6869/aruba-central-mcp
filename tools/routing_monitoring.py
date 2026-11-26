import ipaddress

from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

from auth import CentralAPIError, CentralAuth
from tools.utils import clamp_limit, resolve_device_record, to_json

MON = "/network-monitoring/v1"

# (protocol, view) -> (endpoint suffix, needs neighbor address, needs device-type)
ROUTING_VIEWS = {
    ("routes", "table"): ("routing-routes", False, True),
    ("bgp", "neighbors"): ("routing-bgp-neighbors", False, False),
    ("bgp", "routes"): ("routing-bgp-routes", False, False),
    ("bgp", "neighbor_details"): ("routing-bgp-neighbor-details", True, False),
    ("bgp", "advertised_routes"): ("routing-bgp-advertised-routes", True, False),
    ("bgp", "learned_routes"): ("routing-bgp-learned-routes", True, False),
    ("ospf", "neighbors"): ("routing-ospf-neighbors", False, False),
    ("ospf", "interfaces"): ("routing-ospf-interfaces", False, False),
    ("ospf", "areas"): ("routing-ospf-areas", False, False),
    ("ospf", "database"): ("routing-ospf-databases", False, False),
    ("overlay", "connections"): ("routing-overlay-connections", False, True),
    ("overlay", "interfaces"): ("routing-overlay-interfaces", False, True),
    ("overlay", "best_routes"): ("routing-overlay-best-routes", False, True),
    ("overlay", "learned_routes"): ("routing-overlay-learned-routes", False, True),
    ("overlay", "advertised_routes"): ("routing-overlay-advertised-routes", False, True),
    ("rip", "neighbors"): ("routing-rip-neighbors", False, False),
    ("rip", "interfaces"): ("routing-rip-interfaces", False, False),
    ("rip", "routes"): ("routing-rip-routes", False, False),
    ("rip", "neighbor_routes"): ("routing-rip-neighbor-routes", True, False),
}
DEFAULT_VIEW = {"routes": "table", "bgp": "neighbors", "ospf": "neighbors",
                "overlay": "connections", "rip": "neighbors"}
_DEVICE_TYPE = {"GATEWAY": "GW", "SWITCH": "SWITCH"}


def _filter_routes(payload, prefix):
    """Keep only routes whose prefix contains / equals `prefix` (an IP or
    CIDR). Works on the {routes:{routes:[{prefix,length,...}]}} shape."""
    try:
        target = ipaddress.ip_network(prefix.strip(), strict=False)
    except ValueError:
        return payload, f"ignored invalid prefix filter '{prefix}'"
    box = payload.get("routes") if isinstance(payload, dict) else None
    inner = box.get("routes") if isinstance(box, dict) else None
    if not isinstance(inner, list):
        return payload, ""
    kept = []
    for r in inner:
        try:
            net = ipaddress.ip_network(f"{r.get('prefix')}/{r.get('length')}", strict=False)
        except ValueError:
            continue
        if net.version == target.version and (target.subnet_of(net) or net.subnet_of(target)):
            kept.append(r)
    box = dict(box, routes=kept)
    return dict(payload, routes=box), ""


def register(mcp: FastMCP, auth: CentralAuth):

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_device_routing(
        device: str,
        protocol: str = "routes",
        view: str = "",
        neighbor_address: str = "",
        prefix: str = "",
        limit: int = 200,
        next_cursor: str = "",
    ) -> str:
        """
        Live ROUTING state of a gateway (or CX switch where supported): routing
        table, BGP, OSPF, SD-WAN overlay (OAP) and RIP, as reported to Central.
        Required:
        - device: device name or serial.
        Optional:
        - protocol: 'routes' (default), 'bgp', 'ospf', 'overlay', 'rip'.
        - view (default depends on protocol):
          * routes: table
          * bgp: neighbors | routes | neighbor_details | advertised_routes | learned_routes
          * ospf: neighbors | interfaces | areas | database
          * overlay: connections | interfaces | best_routes | learned_routes | advertised_routes
          * rip: neighbors | interfaces | routes | neighbor_routes
        - neighbor_address: neighbor IP, required for bgp neighbor_details /
          advertised_routes / learned_routes and rip neighbor_routes.
        - prefix: for protocol 'routes', keep only routes overlapping this IP
          or CIDR (e.g. '10.1.0.0/16' or '8.8.8.8' for a route lookup).
        - limit: max entries requested from the API (default 200, max 1000).
        - next_cursor: pagination cursor returned by a previous call.
        Returns the API payload (summary + entries). 'null' lists mean the
        protocol is not running / not reported for that device.
        """
        try:
            proto = (protocol or "routes").strip().lower()
            if proto not in DEFAULT_VIEW:
                return f"Error: unknown protocol '{protocol}'. Use one of: {sorted(DEFAULT_VIEW)}."
            v = (view or DEFAULT_VIEW[proto]).strip().lower()
            key = (proto, v)
            if key not in ROUTING_VIEWS:
                valid = sorted(vv for (p, vv) in ROUTING_VIEWS if p == proto)
                return f"Error: unknown view '{view}' for {proto}. Use one of: {valid}."
            suffix, needs_addr, needs_type = ROUTING_VIEWS[key]
            if needs_addr and not neighbor_address.strip():
                return f"Error: neighbor_address is required for {proto} {v}."

            rec, err = await resolve_device_record(auth, device)
            if err:
                return f"Error: {err}"
            dtype = rec.get("deviceType")
            if dtype not in _DEVICE_TYPE:
                return (f"Error: routing monitoring is only available for gateways and "
                        f"switches; '{device}' is a {dtype}.")
            serial = rec.get("serialNumber")
            params = {"serial": serial, "limit": clamp_limit(limit, default=200, maximum=1000)}
            if needs_type:
                params["device-type"] = _DEVICE_TYPE[dtype]
            if needs_addr:
                params["address"] = neighbor_address.strip()
            if next_cursor.strip():
                params["next"] = next_cursor.strip()
            try:
                data = await auth.get(f"{MON}/{suffix}", params=params)
            except CentralAPIError as e:
                if e.status_code == 400 and dtype == "SWITCH":
                    return to_json({
                        "device": rec.get("deviceName"), "serial": serial,
                        "protocol": proto, "view": v,
                        "error": str(e),
                        "hint": ("Central does not report this routing view for this "
                                 "switch (routing monitoring is primarily populated by "
                                 "gateways). Use run_show_commands with e.g. "
                                 "'show ip route' / 'show bgp all summary' instead."),
                    })
                raise
            out = {"device": rec.get("deviceName"), "serial": serial,
                   "device_type": dtype, "protocol": proto, "view": v}
            if proto == "routes" and prefix.strip():
                data, warn = _filter_routes(data, prefix)
                out["prefix_filter"] = prefix.strip()
                if warn:
                    out["warning"] = warn
            out["data"] = data
            return to_json(out)
        except Exception as e:
            return f"Error: {str(e)}"

from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

from auth import CentralAuth
from tools.mon_common import iso_s, summarize_series, time_window, timestamp_filter
from tools.utils import path_seg, resolve_device_record, resolve_device_typed, to_json

MON = "/network-monitoring/v1"

GATEWAY_METRICS = {
    "cpu": "cpu-utilization-trends",
    "memory": "memory-utilization-trends",
    "temperature": "hardware-temperature-trends",
    "wan_availability": "wan-availability-trends",
    "vpn_availability": "vpn-availability-trends",
}
# -1 = 'no data' marker in availability series
_AVAIL = {"wan_availability", "vpn_availability"}


def _window(hours, start_at, end_at):
    if not (hours or start_at or end_at):
        return None, None, None
    start, end, note = time_window(hours or None, start_at, end_at, 3)
    if start is None:
        return None, None, note
    return timestamp_filter(start, end), {"start_at": iso_s(start), "end_at": iso_s(end)}, None


def register(mcp: FastMCP, auth: CentralAuth):

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_gateway_trend(
        serial_number: str,
        metric: str,
        hours: float = 0,
        start_at: str = "",
        end_at: str = "",
    ) -> str:
        """
        Performance trend of a GATEWAY summarized as min / max / avg / last.
        Required:
        - serial_number: gateway serial or name.
        - metric: 'cpu' (%), 'memory' (%), 'temperature' (°C per sensor),
          'wan_availability' / 'vpn_availability' (1 = up, 0 = down; ratio
          over the window is returned as availability_percent).
        Optional:
        - hours (e.g. 24) or start_at / end_at (RFC 3339 UTC). Default: the
          API's default window (about the last 3 hours).
        For per-uplink / per-tunnel / per-port trends use central_api_get.
        """
        try:
            m = (metric or "").strip().lower()
            if m not in GATEWAY_METRICS:
                return f"Error: unknown metric '{metric}'. Use one of: {', '.join(GATEWAY_METRICS)}."
            serial, err = await resolve_device_typed(auth, serial_number, "GATEWAY")
            if err:
                return f"Error: {err}"
            flt, window, err = _window(hours, start_at, end_at)
            if err:
                return f"Error: {err}"
            data = await auth.get(f"{MON}/gateways/{path_seg(serial)}/{GATEWAY_METRICS[m]}",
                                  params={"filter": flt} if flt else None)
            blocks = data if isinstance(data, list) else [data]
            series = []
            for b in blocks:
                g = (b or {}).get("graph") or {}
                summ = summarize_series(g.get("samples"), g.get("keys"),
                                        ignore_values=(-1.0,) if m in _AVAIL else ())
                if m in _AVAIL:
                    st = next(iter((summ.get("stats") or {}).values()), None)
                    if st:
                        summ["availability_percent"] = round(st["avg"] * 100, 2)
                series.append({"metric": b.get("metric"), "keys": g.get("keys"), "summary": summ})
            out = {"serial": serial, "metric": m, "series": series}
            if window:
                out["window"] = window
            return to_json(out)
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_switch_trend(
        serial_number: str,
        metric: str = "hardware",
        interface: str = "",
        uplink_only: bool = False,
        hours: float = 0,
        start_at: str = "",
        end_at: str = "",
    ) -> str:
        """
        Performance trend of a SWITCH (standalone, or stack aggregated when a
        conductor serial / stack is given), summarized per counter.
        Required:
        - serial_number: switch serial or name.
        Optional:
        - metric: 'hardware' (default: CPU %, memory %, temperature, PoE
          available / consumed, power) or 'interface' (rx / tx bytes, in/out
          errors, discards, CRC/FCS, runts, giants, collisions).
        - interface: interface name for metric 'interface' (e.g. '1/1/49');
          omitted = all interfaces aggregated.
        - uplink_only: aggregate only uplink interfaces (metric 'interface').
        - hours (e.g. 24) or start_at / end_at. Default: last ~3 hours.
        """
        try:
            m = (metric or "hardware").strip().lower()
            if m not in ("hardware", "interface"):
                return "Error: metric must be 'hardware' or 'interface'."
            rec, err = await resolve_device_record(auth, serial_number)
            if err:
                return f"Error: {err}"
            if rec.get("deviceType") != "SWITCH":
                return f"Error: Device '{serial_number}' is not a switch."
            serial = rec.get("serialNumber")
            flt, window, err = _window(hours, start_at, end_at)
            if err:
                return f"Error: {err}"
            params = {}
            if flt:
                params["filter"] = flt
            if m == "interface":
                if interface.strip():
                    params["interface-id"] = interface.strip()
                if uplink_only:
                    params["uplink"] = "true"
            data = await auth.get(f"{MON}/switches/{path_seg(serial)}/{m}-trends",
                                  params=params or None)
            resp = data.get("response", data) if isinstance(data, dict) else {}
            keys = resp.get("keys")
            out = {"device": rec.get("deviceName"), "serial": serial, "metric": m}
            if m == "hardware":
                members = resp.get("switchMetrics") or []
                out["members"] = [{"serial": sm.get("serialNumber"),
                                   "summary": summarize_series(sm.get("samples"), keys)}
                                  for sm in members]
            else:
                out["interface"] = interface.strip() or ("uplinks" if uplink_only else "all")
                out["summary"] = summarize_series(resp.get("samples"), keys)
            if window:
                out["window"] = window
            return to_json(out)
        except Exception as e:
            return f"Error: {str(e)}"

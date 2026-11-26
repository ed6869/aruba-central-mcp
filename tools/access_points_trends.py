from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

from auth import CentralAuth
from tools.mon_common import iso_s, summarize_series, time_window, timestamp_filter
from tools.utils import path_seg, resolve_device_typed, to_json

MON_API_BASE = "/network-monitoring/v1"

# metric -> (endpoint suffix, per-radio)
METRIC_ENDPOINTS = {
    "throughput":          ("throughput-trends", False),
    "cpu":                 ("cpu-utilization-trends", False),
    "memory":              ("memory-utilization-trends", False),
    "power":               ("power-consumption-trends", False),
    "channel_utilization": ("channel-utilization-trends", True),
    "noise_floor":         ("noise-floor-trends", True),
    "channel_quality":     ("channel-quality-trends", True),
    "radio_throughput":    ("throughput-trends", True),
    "radio_frames":        ("frames-trends", True),
}

# Key names when the API omits graph.keys (AP throughput returns [rx, tx]).
_DEFAULT_KEYS = {"throughput": ["rx_bps", "tx_bps"]}


def register(mcp: FastMCP, auth: CentralAuth):

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_access_point_trend(
        serial_number: str,
        metric: str,
        interface_type: str = "WIRELESS",
        radio_number: int = -1,
        hours: float = 0,
        start_at: str = "",
        end_at: str = "",
    ) -> str:
        """
        Retrieve a performance trend for an access point (or one of its
        radios), summarized as min / max / average / last per series.
        Required:
        - serial_number: AP serial number or device name (e.g. 'CNABCD1234')
        - metric:
          * AP level: 'throughput' (rx/tx bps), 'cpu' / 'memory' (%),
            'power' (W)
          * radio level (need radio_number): 'channel_utilization' (tx / rx /
            non-Wi-Fi interference %), 'noise_floor' (dBm), 'channel_quality'
            (%), 'radio_throughput' (tx / rx bps), 'radio_frames' (drops,
            retries and their %)
        Optional:
        - interface_type: for 'throughput' only — WIRELESS, WIRED or LTE
          (default WIRELESS)
        - radio_number: 0, 1 or 2 (see get_access_point_radios; typically
          0 = 5 GHz, 1 = 2.4 GHz, 2 = 6 GHz on tri-radio APs)
        - hours: look-back window (e.g. 24). Default: the API's default
          window (about the last 3 hours).
        - start_at / end_at: explicit RFC 3339 UTC range instead of hours.
        """
        try:
            metric_key = metric.strip().lower()
            if metric_key not in METRIC_ENDPOINTS:
                return (f"Error: unknown metric '{metric}'. Use one of: "
                        f"{', '.join(METRIC_ENDPOINTS)}.")
            endpoint, per_radio = METRIC_ENDPOINTS[metric_key]
            if per_radio and (radio_number is None or int(radio_number) < 0):
                return (f"Error: metric '{metric_key}' is per radio; set radio_number "
                        "(0, 1 or 2 — see get_access_point_radios).")

            serial, err = await resolve_device_typed(auth, serial_number, "ACCESS_POINT")
            if err:
                return f"Error: {err}"

            params = {}
            window = None
            if hours or start_at or end_at:
                start, end, note = time_window(hours or None, start_at, end_at, 3)
                if start is None:
                    return f"Error: {note}"
                params["filter"] = timestamp_filter(start, end)
                window = {"start_at": iso_s(start), "end_at": iso_s(end)}
            if metric_key == "throughput":
                params["interface-type"] = interface_type

            base = f"{MON_API_BASE}/aps/{path_seg(serial)}"
            if per_radio:
                base += f"/radios/{int(radio_number)}"
            data = await auth.get(f"{base}/{endpoint}", params=params or None)
            graph = data.get("graph", {}) or {}
            keys = graph.get("keys") or _DEFAULT_KEYS.get(metric_key)
            summary = summarize_series(graph.get("samples", []), keys)

            result = {
                "serial":           serial,
                "metric":           data.get("metric", metric_key),
                "interval_minutes": data.get("samplingIntervalInMinutes"),
                "summary":          summary,
            }
            if per_radio:
                result["radio_number"] = int(radio_number)
            if window:
                result["window"] = window
            if metric_key == "throughput":
                result["interface_type"] = interface_type
            return to_json(result)
        except Exception as e:
            return f"Error: {str(e)}"

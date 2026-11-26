from mcp.server.fastmcp import FastMCP
from tools.utils import select_fields
from mcp.types import ToolAnnotations
from tools.utils import to_json
from auth import CentralAuth
from tools.utils import odata_quote, clamp_limit

MON_API_BASE = "/network-monitoring/v1"


def _normalize_band(band: str) -> str:
    """Normalize a user-supplied band to the API format ('2.4 GHz', '5 GHz', '6 GHz')."""
    digits = band.strip().lower().replace("ghz", "").replace("g", "").replace(" ", "")
    mapping = {"2.4": "2.4 GHz", "2": "2.4 GHz", "24": "2.4 GHz",
               "5": "5 GHz", "6": "6 GHz"}
    return mapping.get(digits, band.strip())


def _is_number(v) -> bool:
    """True if v can be interpreted as a number (incl. numeric strings)."""
    try:
        float(v)
        return True
    except (TypeError, ValueError):
        return False


# Maps API/camelCase sort field names to the snake_case keys of the radio dict.
_RADIO_SORT_ALIASES = {
    "clientcount": "client_count",
    "channelutilization": "channel_util",
    "channelutil": "channel_util",
    "txutilization": "tx_util",
    "rxutilization": "rx_util",
    "noisefloor": "noise_floor",
    "channelquality": "channel_quality",
    "nonwifiinterference": "non_wifi_interference",
    "devicename": "ap_name",
    "serialnumber": "serial",
    "macaddress": "mac",
    "radiotype": "radio_type",
    "channelchangecount": "channel_changes",
    "powerchangecount": "power_changes",
    "spatialstream": "spatial_stream",
    "sitename": "site",
}


def _sort_radios(radios: list, sort: str) -> list:
    """Sort radios client-side. The /radios API only allows sorting on a few
    fields (deviceName, band, serialNumber) and rejects metric fields with 400,
    so sorting is done here. Accepts 'field [asc|desc]' with camelCase or
    snake_case field names."""
    parts = sort.strip().split()
    if not parts:
        return radios
    raw = parts[0]
    descending = len(parts) > 1 and parts[1].lower() in ("desc", "descending", "-")
    key = raw if (radios and raw in radios[0]) else _RADIO_SORT_ALIASES.get(
        raw.lower().replace("_", ""), raw
    )
    if not radios or key not in radios[0]:
        return radios

    # Keep entries with a missing (None) value at the end regardless of order.
    present = [r for r in radios if r.get(key) is not None]
    missing = [r for r in radios if r.get(key) is None]

    def _coerce(v):
        try:
            return float(v)
        except (TypeError, ValueError):
            return v

    # Use numeric ordering when every present value is numeric (metric fields
    # like channelUtilization come back as strings, e.g. '37').
    if present and all(_is_number(r.get(key)) for r in present):
        present.sort(key=lambda r: _coerce(r.get(key)), reverse=descending)
    else:
        present.sort(key=lambda r: str(r.get(key)), reverse=descending)
    return present + missing


def register(mcp: FastMCP, auth: CentralAuth):

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_wlans(
        wlan_name: str = "",
        status: str = "",
        security_level: str = "",
        sort: str = "",
        limit: int = 100,
        fields: str = "",
    ) -> str:
        """
        Retrieve the list of WLANs (SSIDs) configured across the network.
        Optional filters:
        - wlan_name: filter by SSID name (case-insensitive substring match)
        - status: ENABLED or DISABLED (case-insensitive)
        - security_level: filter by security level (e.g. 'Enterprise', 'Personal', 'Open')
        - sort: sort field + direction (e.g. 'wlanName asc')
        - limit: max number of WLANs (1-1000, default 100)
        - fields: comma-separated fields to return (e.g. 'name,serial,status'); omit for all.
        Returns each WLAN with its name, status, security level, security
        type, band and VLAN.
        """
        try:
            params = {"limit": clamp_limit(limit, maximum=1000)}
            if sort:
                params["sort"] = sort

            data = await auth.get(f"{MON_API_BASE}/wlans", params=params)
            items = data.get("items", [])

            wlans = [{
                "wlan_name":      w.get("wlanName"),
                "status":         w.get("status"),
                "security_level": w.get("securityLevel"),
                "security":       w.get("security"),
                "band":           w.get("band"),
                "vlan":           w.get("vlan"),
            } for w in items]

            # The API does not support server-side filtering on 'wlanName',
            # 'status' or 'securityLevel' (all return 500), so filter client-side.
            if wlan_name:
                want_n = wlan_name.strip().lower()
                wlans = [w for w in wlans
                         if want_n in (w["wlan_name"] or "").lower()]
            if status:
                want = status.strip().upper()
                wlans = [w for w in wlans if (w["status"] or "").upper() == want]
            if security_level:
                want_sl = security_level.strip().lower()
                wlans = [w for w in wlans
                         if (w["security_level"] or "").lower() == want_sl]

            return to_json({
                "total": len(wlans) if (wlan_name or status or security_level)
                         else data.get("total", len(wlans)),
                "returned": len(wlans),
                "wlans": select_fields(wlans, fields),
            })
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_radios(
        serial_number: str = "",
        site_name: str = "",
        band: str = "",
        status: str = "",
        sort: str = "",
        limit: int = 100,
        fields: str = "",
    ) -> str:
        """
        Retrieve the RF radios of access points across the network.
        Optional filters:
        - serial_number: filter by AP serial number
        - site_name: filter by site name
        - band: 2.4, 5 or 6 (GHz); accepts '5', '5GHz', '5 GHz'
        - status: UP, DOWN or DISABLED (case-insensitive)
        - sort: sort field + direction (e.g. 'client_count desc',
          'channel_util desc'). Sorting is applied client-side, so any returned
          field can be used (the API only allows sorting on a few base fields).
        - limit: max number of radios (1-1000, default 100)
        - fields: comma-separated fields to return (e.g. 'name,serial,status'); omit for all.
        Returns each radio with its AP, band, radio type, channel, bandwidth,
        power, client count, channel/tx/rx utilization, noise floor, non-WiFi
        interference, channel quality and change counts.
        """
        try:
            params = {"limit": clamp_limit(limit, maximum=1000)}
            filters = []
            if serial_number:
                filters.append(f"serialNumber eq '{odata_quote(serial_number.strip())}'")
            if site_name:
                filters.append(f"siteName eq '{odata_quote(site_name)}'")
            if band:
                filters.append(f"band eq '{odata_quote(_normalize_band(band))}'")
            if status:
                filters.append(f"status eq '{odata_quote(status.strip().upper())}'")
            if filters:
                params["filter"] = " and ".join(filters)

            data = await auth.get(f"{MON_API_BASE}/radios", params=params)
            items = data.get("items", [])

            radios = [{
                "ap_name":        r.get("deviceName"),
                "serial":         r.get("serialNumber"),
                "mac":            r.get("macAddress"),
                "radio_number":   r.get("radioNumber"),
                "band":           r.get("band"),
                "radio_type":     r.get("radioType"),
                "status":         r.get("status"),
                "mode":           r.get("mode"),
                "channel":        r.get("channel"),
                "bandwidth":      r.get("bandwidth"),
                "power":          r.get("power"),
                "client_count":   r.get("clientCount"),
                "channel_util":   r.get("channelUtilization"),
                "tx_util":        r.get("txUtilization"),
                "rx_util":        r.get("rxUtilization"),
                "noise_floor":    r.get("noiseFloor"),
                "non_wifi_interference": r.get("nonWifiInterference"),
                "channel_quality": r.get("channelQuality"),
                "channel_changes": r.get("channelChangeCount"),
                "power_changes":  r.get("powerChangeCount"),
                "retries":        r.get("retries"),
                "drops":          r.get("drops"),
                "antenna":        r.get("antenna"),
                "spatial_stream": r.get("spatialStream"),
                "site":           r.get("siteName"),
            } for r in items]

            # The /radios API rejects sorting on metric fields (400), so sort
            # client-side to allow any returned field.
            if sort:
                radios = _sort_radios(radios, sort)

            return to_json({
                "total": data.get("total", len(radios)),
                "returned": len(radios),
                "radios": select_fields(radios, fields),
            })
        except Exception as e:
            return f"Error: {str(e)}"

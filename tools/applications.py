from mcp.server.fastmcp import FastMCP
from tools.utils import select_fields
from mcp.types import ToolAnnotations
from tools.utils import to_json
from auth import CentralAuth
from datetime import datetime, timedelta, timezone
from tools.utils import clamp_limit

MON_API_BASE = "/network-monitoring/v1"

def _default_window(start_at: str, end_at: str):
    """Return (start, end) RFC3339. Default = last 24h if not provided."""
    now = datetime.now(timezone.utc)
    if not end_at:
        end_at = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    if not start_at:
        start_at = (now - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return start_at, end_at

def _format_app(a: dict) -> dict:
    tx = a.get("txBytes", 0) or 0
    rx = a.get("rxBytes", 0) or 0
    countries = [d.get("countryCode") for d in a.get("destLocation", [])]
    return {
        "name":              a.get("name"),
        "categories":        a.get("categories", []),
        "state":             a.get("state"),
        "risk":              a.get("risk"),
        "host_type":         a.get("applicationHostType"),
        "tx_bytes":          tx,
        "rx_bytes":          rx,
        "total_bytes":       tx + rx,
        "tls_version":       a.get("tlsVersion") or None,
        "dest_countries":    countries,
        "last_used":         a.get("lastUsedTime"),
    }

def register(mcp: FastMCP, auth: CentralAuth):

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_applications(
        site_id: str,
        client_mac: str = "",
        start_at: str = "",
        end_at: str = "",
        limit: int = 50,
        fields: str = "",
    ) -> str:
        """
        Retrieve the applications accessed on a site (DPI / Application Visibility)
        from Aruba Central, optionally filtered to a single client.
        Required:
        - site_id: site scope ID (use get_site_scope_id to resolve from a site name)
        Optional:
        - client_mac: MAC address to see applications for a single client
        - start_at / end_at: RFC 3339 timestamps. Must be within 7 days of each
          other. If omitted, the last 24 hours are used by default.
        - limit: max number of applications (1-1000, default 50)
        - fields: comma-separated fields to return (e.g. 'name,serial,status'); omit for all.
        Returns each application with category, data usage (tx/rx bytes),
        permission state (ALLOWED/BLOCKED), risk level, host type and
        destination countries. Requires DPI to be enabled on the site.
        """
        try:
            start_at, end_at = _default_window(start_at, end_at)
            try:
                ds = datetime.fromisoformat(start_at.replace("Z", "+00:00"))
                de = datetime.fromisoformat(end_at.replace("Z", "+00:00"))
                if ds >= de:
                    return ("Error: invalid time window (start_at must be before "
                            f"end_at). Got start={start_at}, end={end_at}.")
                if (de - ds).days > 7:
                    return ("Error: time window too large (must be <= 7 days). "
                            f"Got {(de - ds).days} days.")
            except ValueError:
                pass  # let the API surface a format error
            params = {
                "site-id": site_id,
                "start-at": start_at,
                "end-at": end_at,
                "limit": clamp_limit(limit, default=50, maximum=1000),
                "offset": 0,
            }
            if client_mac:
                params["client-id"] = client_mac.strip()

            data = await auth.get(f"{MON_API_BASE}/applications", params=params)
            block = data.get("applicationsV1", {})
            items = block.get("items", [])

            apps = [_format_app(a) for a in items]
            # Sort by total usage, descending
            apps.sort(key=lambda x: x["total_bytes"], reverse=True)

            result = {
                "site_id":     site_id,
                "client_mac":  client_mac or None,
                "window":      {"start": start_at, "end": end_at},
                "total":       block.get("total", len(apps)),
                "returned":    len(apps),
                "applications": select_fields(apps, fields),
            }
            return to_json(result)
        except Exception as e:
            return f"Error: {str(e)}"
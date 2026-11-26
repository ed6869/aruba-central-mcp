from mcp.server.fastmcp import FastMCP
from tools.utils import select_fields
from mcp.types import ToolAnnotations
from tools.utils import to_json
from auth import CentralAuth
from datetime import datetime, timedelta, timezone
from tools.utils import odata_quote, clamp_limit

MON_API_BASE = "/network-monitoring/v1"

def _default_window(start_at: str, end_at: str):
    """Return (start, end) RFC3339. Default = last 24h. Max window = 24h."""
    now = datetime.now(timezone.utc)
    if not end_at:
        end_at = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    if not start_at:
        start_at = (now - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return start_at, end_at

def _format_session(s: dict) -> dict:
    tx = s.get("txBytes", 0) or 0
    rx = s.get("rxBytes", 0) or 0
    return {
        "timestamp":         s.get("timestamp"),
        "session_type":      s.get("sessionType"),
        "blocked_reason":    s.get("blockedSessionReason"),
        "client_mac":        s.get("clientMac"),
        "client_username":   s.get("clientUsername"),
        "client_hostname":   s.get("clientHostname"),
        "client_role":       s.get("clientRole"),
        "source_ip":         s.get("sourceIp"),
        "destination_ip":    s.get("destinationIp"),
        "destination_country": s.get("destinationLocation"),
        "application":       s.get("applicationName"),
        "app_categories":    s.get("applicationCategories", []),
        "web_url":           s.get("webUrl"),
        "web_categories":    s.get("webCategories"),
        "web_reputation":    s.get("webReputation"),
        "device_type":       s.get("deviceType"),
        "device_serial":     s.get("serialNumber"),
        "ssid":              s.get("ssidName"),
        "vlan":              s.get("vlanId"),
        "connection_type":   s.get("clientConnectionType"),
        "tx_bytes":          tx,
        "rx_bytes":          rx,
        "session_count":     s.get("sessionCount"),
    }

def register(mcp: FastMCP, auth: CentralAuth):

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_site_firewall_sessions(
        site_id: str,
        device_type: str = "",
        deduplication: bool = True,
        start_at: str = "",
        end_at: str = "",
        limit: int = 100,
        fields: str = "",
    ) -> str:
        """
        Retrieve blocked/denied firewall session logs for a site (sessions denied by
        access points, CX switches or gateways).
        Required:
        - site_id: site scope ID (use get_site_scope_id to resolve from a site name)
        - fields: comma-separated fields to return (e.g. 'name,status'); omit for all.
        Optional:
        - device_type: 'AP', 'GATEWAY' or 'SWITCH'.
        - deduplication: if true (default), unique session logs only.
        - start_at / end_at: RFC 3339 timestamps, window <= 24h (default last 24h).
        - limit: max sessions (1-1000, default 100)
        Returns each blocked session with client, source/dest IP, application, web
        category/reputation, blocked reason and reporting device. May be empty.
        """
        try:
            start_at, end_at = _default_window(start_at, end_at)
            params = {
                "site-id": site_id,
                "start-at": start_at,
                "end-at": end_at,
                "limit": clamp_limit(limit, maximum=500),
                "offset": 0,
            }

            # Construction du filtre OData
            filters = []
            if device_type:
                dt = device_type.strip().upper()
                dt_map = {
                    "AP": "DEVICE_TYPE_AP",
                    "GATEWAY": "DEVICE_TYPE_GATEWAY",
                    "SWITCH": "DEVICE_TYPE_SWITCH",
                }
                dt_value = dt_map.get(dt, dt)
                filters.append(f"'deviceType' eq '{odata_quote(dt_value)}'")
            filters.append(f"'deduplication' eq '{str(deduplication).lower()}'")
            if filters:
                params["filter"] = " and ".join(filters)

            data = await auth.get(f"{MON_API_BASE}/site-firewall-sessions", params=params)
            block = data.get("firewallSessionLogsV1", {})
            items = block.get("items", [])

            if not items:
                return to_json({
                    "site_id": site_id,
                    "window": {"start": start_at, "end": end_at},
                    "total": 0,
                    "sessions": [],
                    "note": "No blocked firewall sessions found in this period.",
                })

            sessions = [_format_session(s) for s in items]

            return to_json({
                "site_id":  site_id,
                "window":   {"start": start_at, "end": end_at},
                "total":    block.get("total", len(sessions)),
                "returned": len(sessions),
                "sessions": select_fields(sessions, fields),
            })
        except Exception as e:
            return f"Error: {str(e)}"
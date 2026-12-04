from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

from auth import CentralAuth
from tools.mon_common import (collect_cursor, iso_ms, resolve_event_context,
                              time_window)
from tools.utils import clamp_limit, odata_quote, select_fields, to_json

TS = "/network-troubleshooting/v1"
SVC = "/network-services/v1"

_EVENT_FIELDS = ("timeAt", "eventName", "eventId", "category", "severity",
                 "sourceType", "sourceName", "serialNumber", "clientMacAddress",
                 "deviceMacAddress", "bssid", "stackId", "reason", "description")


# Friendly / guessed names -> real event field names (the API uses timeAt,
# so 'timestamp' used to be silently dropped by the fields filter).
_EVENT_FIELD_ALIASES = {
    "timestamp": "timeAt", "time": "timeAt", "date": "timeAt", "datetime": "timeAt",
    "occurred_at": "timeAt", "time_at": "timeAt",
    "name": "eventName", "event": "eventName", "event_name": "eventName",
    "event_id": "eventId", "id": "eventId",
    "source": "sourceName", "device": "sourceName", "device_name": "sourceName",
    "source_name": "sourceName", "source_type": "sourceType", "type": "sourceType",
    "serial": "serialNumber", "serial_number": "serialNumber",
    "client": "clientMacAddress", "client_mac": "clientMacAddress", "mac": "clientMacAddress",
    "device_mac": "deviceMacAddress", "message": "description", "details": "description",
}


def _event_fields(fields):
    """Resolve a user 'fields' list to real event field names. Returns
    (field_list_or_empty, unknown_names). timeAt is always kept: an event
    without its timestamp is useless."""
    asked = [f.strip() for f in str(fields or "").split(",") if f.strip()]
    if not asked:
        return [], []
    by_lower = {k.lower(): k for k in _EVENT_FIELDS}
    resolved, unknown = [], []
    for f in asked:
        real = by_lower.get(f.lower()) or _EVENT_FIELD_ALIASES.get(f.lower())
        if real:
            if real not in resolved:
                resolved.append(real)
        else:
            unknown.append(f)
    if "timeAt" not in resolved:
        resolved.insert(0, "timeAt")
    return resolved, unknown


def _is_client_source(source_type):
    return "client" in str(source_type or "").lower()


def _in_or_eq(field, raw):
    vals = [v.strip() for v in str(raw or "").split(",") if v.strip()]
    if not vals:
        return None
    if len(vals) == 1:
        return f"{field} eq '{odata_quote(vals[0])}'"
    return f"{field} in (" + ", ".join(f"'{odata_quote(v)}'" for v in vals) + ")"


def register(mcp: FastMCP, auth: CentralAuth):

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_events(
        context: str,
        context_type: str = "",
        hours: float = 24,
        start_at: str = "",
        end_at: str = "",
        category: str = "",
        source_type: str = "",
        event_id: str = "",
        search: str = "",
        exclude_clients: bool = False,
        limit: int = 100,
        fields: str = "",
    ) -> str:
        """
        Retrieve network EVENTS (the 'Events' tab of Central): client
        association / authentication / DHCP failures, port flaps, LLDP, NTP,
        STP, PoE, reboots, config changes... for a site, a device or a client.
        Use it to answer "what happened on site X / switch Y / client Z".
        Required:
        - context: site name or id, device name or serial, or client MAC.
          The type is auto-detected (device first, then site; MAC -> client).
        Optional:
        - context_type: force SITE, ACCESS_POINT, SWITCH, GATEWAY, BRIDGE,
          WIRELESS_CLIENT or WIRED_CLIENT.
        - hours: look-back window (default 24, max 720 = 30 days), or
        - start_at / end_at: RFC 3339 UTC (e.g. 2026-11-26T08:00:00Z).
        - category: comma list (e.g. 'Clients,Services,System'); exact names
          are listed by get_events_summary.
        - source_type: comma list (e.g. 'Switch,Access Point,Client').
        - event_id: comma list of event ids (e.g. '55' = DHCP timeout).
        - search: name, serial, hostname, client or device MAC.
        - exclude_clients: drop client events (Wi-Fi / wired client
          association, auth, DHCP...), which are usually the bulk of the
          volume. Use it for infrastructure questions such as "what happened
          on site X last night" (e.g. hours=12, exclude_clients=true).
          Ignored when source_type is given explicitly.
        - limit: max events (default 100, max 1000). Newest first.
        - fields: comma-separated fields to keep, among timeAt, eventName,
          eventId, category, severity, sourceType, sourceName, serialNumber,
          clientMacAddress, deviceMacAddress, bssid, stackId, reason,
          description (common aliases such as 'timestamp' are accepted;
          timeAt is always returned).
        Tip: call get_events_summary first to see which categories and
        source types dominate, then filter here.
        """
        try:
            start, end, note = time_window(hours, start_at, end_at, 24, max_hours=720)
            if start is None:
                return f"Error: {note}"
            ctype, cid, site_id, label, err = await resolve_event_context(auth, context, context_type)
            if err:
                return f"Error: {err}"
            base = {"context-type": ctype, "context-identifier": cid, "site-id": site_id,
                    "start-at": iso_ms(start), "end-at": iso_ms(end)}
            excluded = []
            # An explicit source_type always wins over exclude_clients.
            drop_clients = exclude_clients and not source_type.strip()
            if drop_clients:
                # The filter API has no 'not': list the non-client source types
                # present in the window and ask for those only (server-side).
                facets = await auth.get(f"{TS}/event-filters", params=base)
                types = [t.get("sourceType") for t in (facets.get("sourceTypes") or []) if t.get("sourceType")]
                excluded = [t for t in types if _is_client_source(t)]
                kept = [t for t in types if not _is_client_source(t)]
                if not kept:
                    return to_json({"context": label, "context_type": ctype, "site_id": site_id,
                                    "start_at": iso_ms(start), "end_at": iso_ms(end), "returned": 0,
                                    "excluded_source_types": excluded, "events": [],
                                    "hint": "Only client events in this window."})
                source_type = ",".join(kept)
            filters = [f for f in (_in_or_eq("category", category),
                                   _in_or_eq("sourceType", source_type),
                                   _in_or_eq("eventId", event_id)) if f]
            params = dict(base, sort="timeAt desc")
            if filters:
                params["filter"] = " and ".join(filters)
            if search.strip():
                params["search"] = search.strip()
            n = clamp_limit(limit, default=100, maximum=1000)
            events, _, nxt = await collect_cursor(auth, f"{TS}/events", params, "events",
                                                  n, page_size=min(n, 1000))
            if drop_clients:
                events = [e for e in events if not _is_client_source(e.get("sourceType"))]
            keep, unknown = _event_fields(fields)
            cols = keep or _EVENT_FIELDS
            rows = [{k: e.get(k) for k in cols if e.get(k) not in (None, "")} for e in events]
            out = {"context": label, "context_type": ctype, "site_id": site_id,
                   "start_at": iso_ms(start), "end_at": iso_ms(end),
                   "returned": len(rows), "more_available": bool(nxt),
                   "events": rows}
            if excluded:
                out["excluded_source_types"] = excluded
            if unknown:
                out["unknown_fields"] = unknown
                out["available_fields"] = list(_EVENT_FIELDS)
            if note:
                out["note"] = note
            if not rows:
                out["hint"] = ("No event in this window. Widen 'hours' or check the "
                               "category/source_type names with get_events_summary.")
            return to_json(out)
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_events_summary(
        context: str,
        context_type: str = "",
        hours: float = 24,
        start_at: str = "",
        end_at: str = "",
        top: int = 25,
    ) -> str:
        """
        Summarize events for a site, device or client: counts per event name,
        category and source type over the window. Best first step to spot the
        dominant problem (e.g. 'Client DHCP Timeout' x244) before drilling down
        with get_events(event_id=...).
        Required:
        - context: site name/id, device name/serial or client MAC (auto-detected).
        Optional:
        - context_type: force SITE / ACCESS_POINT / SWITCH / GATEWAY / BRIDGE /
          WIRELESS_CLIENT / WIRED_CLIENT.
        - hours (default 24, max 720) or start_at / end_at (RFC 3339 UTC).
        - top: max entries per breakdown (default 25).
        """
        try:
            start, end, note = time_window(hours, start_at, end_at, 24, max_hours=720)
            if start is None:
                return f"Error: {note}"
            ctype, cid, site_id, label, err = await resolve_event_context(auth, context, context_type)
            if err:
                return f"Error: {err}"
            data = await auth.get(f"{TS}/event-filters", params={
                "context-type": ctype, "context-identifier": cid, "site-id": site_id,
                "start-at": iso_ms(start), "end-at": iso_ms(end)})
            top_n = clamp_limit(top, default=25, maximum=500)

            def _top(key):
                items = data.get(key) or []
                items = sorted(items, key=lambda x: -(x.get("count") or 0))
                return items[:top_n]

            out = {"context": label, "context_type": ctype, "site_id": site_id,
                   "start_at": iso_ms(start), "end_at": iso_ms(end),
                   "total_events": sum((x.get("count") or 0) for x in (data.get("eventNames") or [])),
                   "by_event_name": _top("eventNames"),
                   "by_category": _top("categories"),
                   "by_source_type": _top("sourceTypes")}
            if note:
                out["note"] = note
            return to_json(out)
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_audit_logs(
        hours: float = 24,
        start_at: str = "",
        end_at: str = "",
        category: str = "",
        sub_category: str = "",
        destination: str = "",
        search: str = "",
        limit: int = 100,
        fields: str = "",
    ) -> str:
        """
        Retrieve the Central AUDIT TRAIL: who changed what and when
        (configuration changes, device assignments, firmware upgrades, user
        logins, alert status changes...). Use it for "who modified the config
        of X yesterday" or change-management reviews.
        Optional:
        - hours: look-back window (default 24, max 2160 = 90 days), or
        - start_at / end_at: RFC 3339 UTC.
        - category / sub_category / destination: comma lists, exact API values
          (e.g. category 'Configuration' or 'Alert Management').
        - search: case-insensitive text matched locally on description,
          target name, user and category (applied after retrieval).
        - limit: max entries (default 100, max 1000). Newest first.
        - fields: comma-separated fields to keep.
        """
        try:
            start, end, note = time_window(hours, start_at, end_at, 24, max_hours=2160)
            if start is None:
                return f"Error: {note}"
            filters = [f for f in (_in_or_eq("category", category),
                                   _in_or_eq("subCategory", sub_category),
                                   _in_or_eq("destination", destination)) if f]
            n = clamp_limit(limit, default=100, maximum=1000)
            needle = search.strip().lower()
            page = 100 if needle else min(n, 100)
            # Upstream quirk: 'offset' is a 1-based PAGE number (offset=0 -> HTTP 500).
            params = {"start-at": iso_ms(start), "end-at": iso_ms(end),
                      "limit": page, "sort": "occurredOn desc"}
            page_no = 1
            if filters:
                params["filter"] = " and ".join(filters)
            rows, total, scanned = [], None, 0
            for _ in range(20):
                data = await auth.get(f"{SVC}/audits", params=dict(params))
                items = data.get("items") or []
                total = data.get("total", total)
                scanned += len(items)
                for a in items:
                    row = {
                        "occurred_on": a.get("occurredOn"),
                        "source": a.get("source"),
                        "action": a.get("action"),
                        "category": a.get("category"),
                        "sub_category": a.get("subCategory"),
                        "target_type": a.get("destination"),
                        "target": a.get("destinationName"),
                        "service": a.get("serviceName"),
                        "ip_address": a.get("ipAddress") or None,
                        "description": a.get("description"),
                        "audit_id": a.get("auditId") or a.get("id"),
                        "has_cli_output": a.get("hasCliOutput"),
                    }
                    if needle and needle not in " ".join(
                            str(row.get(k) or "") for k in
                            ("description", "target", "user", "category", "sub_category")).lower():
                        continue
                    rows.append(row)
                if len(rows) >= n or len(items) < page:
                    break
                page_no += 1
                params["offset"] = page_no
            rows = rows[:n]
            out = {"start_at": iso_ms(start), "end_at": iso_ms(end), "total_in_window": total,
                   "scanned": scanned, "returned": len(rows),
                   "audit_logs": select_fields(rows, fields)}
            if note:
                out["note"] = note
            return to_json(out)
        except Exception as e:
            return f"Error: {str(e)}"

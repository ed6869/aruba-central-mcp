import collections
import re

from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

from auth import CentralAuth
from tools.mon_common import epoch_ms, iso_s, resolve_site, time_window
from tools.utils import (clamp_limit, odata_quote, resolve_device_record,
                         select_fields, to_json)

MON = "/network-monitoring/v1"
SVC = "/network-services/v1"
NOTIF = "/network-notifications/v1"
CFG = "/network-config/v1alpha1"
SCOPE = "/network-config/v1"

_VERSION_RE = re.compile(r"\d+(?:\.\d+)+")


def version_key(version):
    """Comparable key of a firmware string, whatever its vendor prefix /
    build suffix: 'FL.10.13.1040' / '10.13.1040' -> (10, 13, 1040),
    '10.8.0.0_94533' -> (10, 8, 0, 0), 'WC.16.10.0025' -> (16, 10, 25).
    None when no dotted number is found."""
    m = _VERSION_RE.search(str(version or ""))
    if not m:
        return None
    key = [int(x) for x in m.group(0).split(".")]
    while len(key) > 1 and key[-1] == 0:
        key.pop()  # 10.8.0.0 == 10.8
    return tuple(key)


def version_status(installed, recommended):
    """'upgrade_available' / 'up_to_date' / 'ahead_of_recommended' /
    'no_recommendation' (Central gives no target version) / 'unknown' (no
    installed version reported) from the real versions, not from Central's
    classification."""
    a, b = version_key(installed), version_key(recommended)
    if a is None:
        return "unknown"
    if b is None:
        return "no_recommendation"
    if a < b:
        return "upgrade_available"
    return "up_to_date" if a == b else "ahead_of_recommended"


def _eq_in(field, raw):
    vals = [v.strip() for v in str(raw or "").split(",") if v.strip()]
    if not vals:
        return None
    if len(vals) == 1:
        return f"{field} eq '{odata_quote(vals[0])}'"
    return f"{field} in (" + ", ".join(f"'{odata_quote(v)}'" for v in vals) + ")"


async def _site_id(auth, site):
    if not (site or "").strip():
        return None, None
    sid, _, err = await resolve_site(auth, site)
    return sid, err


def register(mcp: FastMCP, auth: CentralAuth):

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_firmware_details(
        device_type: str = "",
        site: str = "",
        device: str = "",
        classification: str = "",
        upgrade_status: str = "",
        only_upgrade_recommended: bool = False,
        limit: int = 1000,
        fields: str = "",
    ) -> str:
        """
        FIRMWARE compliance of devices: running version, recommended version,
        the computed version_status (installed vs recommended version:
        upgrade_available / up_to_date / ahead_of_recommended /
        no_recommendation / unknown = no version reported),
        Central's own classification (informative only: it does not always
        match the real versions) and the last upgrade status. Answers "which
        devices are not on the recommended firmware / have a failed upgrade".
        Optional:
        - device_type: ACCESS_POINT, SWITCH, GATEWAY (comma list allowed).
        - site: site name or id.
        - device: device name or serial (single device).
        - classification / upgrade_status: exact API values (comma lists),
          e.g. upgrade_status 'DEVICE_UPGRADE_STATE_FAILED'.
        - only_upgrade_recommended: keep only devices whose installed version
          is OLDER than the recommended version (real version comparison).
        - limit (default 1000), fields.
        Returns a summary (per type / classification / upgrade status) + list.
        """
        try:
            filters = []
            if device_type.strip():
                filters.append(_eq_in("deviceType", device_type.upper()))
            if site.strip():
                sid, err = await _site_id(auth, site)
                if err:
                    return f"Error: {err}"
                filters.append(f"siteId eq '{odata_quote(sid)}'")
            if device.strip():
                rec, err = await resolve_device_record(auth, device)
                if err:
                    return f"Error: {err}"
                filters.append(f"serialNumber eq '{odata_quote(rec.get('serialNumber'))}'")
            if classification.strip():
                filters.append(_eq_in("firmwareClassification", classification))
            if upgrade_status.strip():
                filters.append(_eq_in("upgradeStatus", upgrade_status))
            n = clamp_limit(limit, default=1000, maximum=5000)
            params = {"limit": min(n, 1000)}
            if filters:
                params["filter"] = " and ".join(filters)
            items, total = [], None
            for _ in range(10):
                data = await auth.get(f"{SVC}/firmware-details", params=params)
                total = data.get("total", total)
                items.extend(data.get("items") or [])
                nxt = data.get("next")
                if not nxt or len(items) >= n:
                    break
                params["next"] = nxt
            rows = []
            for i in items:
                cls = i.get("firmwareClassification")
                installed = i.get("firmwareVersion") or None
                recommended = i.get("recommendedVersion") or None
                status = version_status(installed, recommended)
                if only_upgrade_recommended and status != "upgrade_available":
                    continue
                rows.append({
                    "device_name": i.get("deviceName") or None,
                    "serial": i.get("serialNumber"),
                    "device_type": i.get("deviceType"),
                    "site": i.get("siteName"),
                    "firmware_version": installed,
                    "recommended_version": recommended,
                    "version_status": status,
                    "central_classification": cls,
                    "upgrade_status": i.get("upgradeStatus"),
                    "last_upgraded_at": i.get("lastUpgradedTimeAt"),
                })
            rows = rows[:n]
            summary = {
                "by_device_type": dict(collections.Counter(r["device_type"] for r in rows)),
                "by_version_status": dict(collections.Counter(r["version_status"] for r in rows)),
                "by_central_classification": dict(collections.Counter(
                    r["central_classification"] or "unknown" for r in rows)),
                "classification_mismatches": sum(
                    1 for r in rows
                    if (r["version_status"] == "upgrade_available"
                        and r["central_classification"] in ("Firmware up to date", "No recommendation"))
                    or (r["version_status"] == "up_to_date"
                        and r["central_classification"] not in (None, "Firmware up to date", "No recommendation"))),
                "by_upgrade_status": dict(collections.Counter(r["upgrade_status"] or "none" for r in rows)),
                "by_version": dict(collections.Counter(
                    f"{r['device_type']} {r['firmware_version']}" for r in rows if r["firmware_version"]).most_common(20)),
            }
            return to_json({"total": total, "returned": len(rows), "summary": summary,
                            "devices": select_fields(rows, fields)})
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_insights(site: str = "", insight_id: str = "", limit: int = 50) -> str:
        """
        AI INSIGHTS / recommendations computed by Central (firmware
        recommendations, high channel utilization, DHCP/DNS/auth issues,
        PoE, roaming, capacity...). Answers "what does Central recommend /
        what are the main issues detected network-wide or on site X".
        Optional:
        - site: site name or id (requires insight_id: Central only returns
          site-level details for one insight at a time). Omit for global.
        - insight_id: an insight id from the global list.
        - limit (default 50).
        """
        try:
            params = {"limit": clamp_limit(limit, default=50, maximum=200), "offset": 0}
            if site.strip():
                if not insight_id.strip():
                    return ("Error: site-level insights need insight_id. Call get_insights() "
                            "without arguments first to get the insight ids.")
                sid, err = await _site_id(auth, site)
                if err:
                    return f"Error: {err}"
                params["site-id"] = sid
            if insight_id.strip():
                params["insight-id"] = insight_id.strip()
            data = await auth.get(f"{NOTIF}/insights", params=params)
            rows = []
            for i in data.get("items") or []:
                sites = i.get("impactedSites") or []
                rows.append({
                    "insight_id": i.get("insightId"),
                    "title": i.get("title"),
                    "category": i.get("category"),
                    "severity": i.get("severity"),
                    "description": i.get("description"),
                    "impacted_site_count": len(sites),
                    "impacted_sites": [s.get("siteName") for s in sites][:25],
                    "impacted_devices": sum(s.get("impactedDeviceCount") or 0 for s in sites),
                    "impacted_clients": sum(s.get("impactedClientCount") or 0 for s in sites),
                    "data": i.get("data"),
                    "timestamp": i.get("timestamp"),
                })
            return to_json({"count": data.get("count", len(rows)), "insights": rows})
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_wids_events(
        kind: str = "monitored_aps",
        hours: float = 3,
        site: str = "",
        classification: str = "",
        level: str = "",
        category: str = "",
        limit: int = 100,
        fields: str = "",
    ) -> str:
        """
        Wireless security (WIDS / RAPIDS): rogue & interfering APs and
        wireless intrusion signatures detected by the APs.
        Optional:
        - kind: 'monitored_aps' (default; rogue / suspect rogue / interfering
          neighbour APs) or 'intrusions' (attack signatures, floods, spoofing).
        - hours: look-back (default 3), site: site name or id.
        - classification (monitored_aps): ROGUE, SUSPECT_ROGUE, INTERFERING,
          KNOWN_INTERFERING, VALID, DOS, UNKNOWN (comma list).
        - level (intrusions): LOW, MEDIUM, HIGH; category: CLIENT, INFRASTRUCTURE.
        - limit (default 100), fields.
        """
        try:
            k = (kind or "").strip().lower().replace("-", "_")
            if k not in ("monitored_aps", "intrusions"):
                return "Error: kind must be 'monitored_aps' or 'intrusions'."
            start, end, note = time_window(hours, "", "", 3)
            if start is None:
                return f"Error: {note}"
            filters = []
            if site.strip():
                sid, err = await _site_id(auth, site)
                if err:
                    return f"Error: {err}"
                filters.append(f"siteId eq '{odata_quote(sid)}'")
            if k == "monitored_aps" and classification.strip():
                filters.append(_eq_in("classification", classification.upper()))
            if k == "intrusions":
                if level.strip():
                    filters.append(_eq_in("level", level.upper()))
                if category.strip():
                    filters.append(_eq_in("category", category.upper()))
            params = {"start-at": epoch_ms(start), "end-at": epoch_ms(end),
                      "limit": clamp_limit(limit, default=100, maximum=1000), "offset": 0}
            if filters:
                params["filter"] = " and ".join(filters)
            path = "wids-monitored-aps" if k == "monitored_aps" else "wids-intrusions"
            data = await auth.get(f"{SVC}/{path}", params=params)
            items = data.get("items") or []
            out = {"kind": k, "start_at": iso_s(start), "end_at": iso_s(end),
                   "total": data.get("total", len(items)), "returned": len(items)}
            if k == "monitored_aps":
                out["by_classification"] = dict(collections.Counter(i.get("classification") for i in items))
            else:
                out["by_event_type"] = dict(collections.Counter(i.get("eventType") for i in items))
            out["items"] = select_fields(items, fields)
            return to_json(out)
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_idps_threats(
        hours: float = 24,
        start_at: str = "",
        end_at: str = "",
        site: str = "",
        severity: str = "",
        client_mac: str = "",
        limit: int = 100,
        fields: str = "",
    ) -> str:
        """
        IDS/IPS THREATS detected by the gateways' Suricata engine (malware,
        exploits, scans...) with source/destination, signature, action.
        Optional:
        - hours (default 24) or start_at / end_at (RFC 3339 UTC).
        - site: site name or id; severity: exact value; client_mac.
        - limit (default 100), fields.
        """
        try:
            start, end, note = time_window(hours, start_at, end_at, 24)
            if start is None:
                return f"Error: {note}"
            filters = []
            if site.strip():
                sid, err = await _site_id(auth, site)
                if err:
                    return f"Error: {err}"
                filters.append(f"siteId eq '{odata_quote(sid)}'")
            if severity.strip():
                filters.append(f"severity eq '{odata_quote(severity.strip())}'")
            if client_mac.strip():
                filters.append(f"clientMacaddr eq '{odata_quote(client_mac.strip().lower())}'")
            params = {"start-at": iso_s(start), "end-at": iso_s(end),
                      "limit": clamp_limit(limit, default=100, maximum=1000), "offset": 0,
                      "sort": "occurredAt desc"}
            if filters:
                params["filter"] = " and ".join(filters)
            data = await auth.get(f"{MON}/threats", params=params)
            items = data.get("items") or []
            return to_json({
                "start_at": iso_s(start), "end_at": iso_s(end),
                "total": data.get("total", len(items)), "returned": len(items),
                "by_severity": dict(collections.Counter(i.get("severity") for i in items)),
                "threats": select_fields(items, fields)})
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_subscription_expiring_summary() -> str:
        """
        LICENSES / subscriptions expiring over the next 12 months, month by
        month, per tier (Foundation / Advanced / other) and device type (AP,
        switch, gateway, other). Answers "which licenses expire soon".
        """
        try:
            data = await auth.get(f"{MON}/subscription-expiring-summary")
            months = []
            for m in data.get("items") or []:
                total = (m.get("foundationExpCount") or 0) + (m.get("advancedExpCount") or 0) + (m.get("otherExpCount") or 0)
                months.append({
                    "month": m.get("monthYear"),
                    "total_expiring": total,
                    "foundation": {"total": m.get("foundationExpCount"), "ap": m.get("foundationExpCountAp"),
                                   "switch": m.get("foundationExpCountSw"), "gateway": m.get("foundationExpCountGw"),
                                   "other": m.get("foundationExpCountOt")},
                    "advanced": {"total": m.get("advancedExpCount"), "ap": m.get("advancedExpCountAp"),
                                 "switch": m.get("advancedExpCountSw"), "gateway": m.get("advancedExpCountGw"),
                                 "other": m.get("advancedExpCountOt")},
                    "other": {"total": m.get("otherExpCount"), "ap": m.get("otherExpCountAp"),
                              "switch": m.get("otherExpCountSw"), "gateway": m.get("otherExpCountGw"),
                              "other": m.get("otherExpCountOt")},
                })
            months.sort(key=lambda x: next((i.get("sequence") for i in data.get("items") or []
                                            if i.get("monthYear") == x["month"]), 0))
            return to_json({"total_expiring_12_months": sum(m["total_expiring"] for m in months),
                            "months": months})
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_app_visibility(
        view: str = "application_categories",
        hours: float = 24,
        start_at: str = "",
        end_at: str = "",
        site: str = "",
        device: str = "",
        client_mac: str = "",
        ssid: str = "",
        top: int = 20,
    ) -> str:
        """
        Application visibility (DPI) aggregates: top application categories,
        top web-site categories, or application security-risk breakdown,
        by traffic volume. Complements get_applications (per-application).
        Optional:
        - view: 'application_categories' (default), 'website_categories',
          'security_risks'.
        - hours (default 24, max 168 = 7 days) or start_at / end_at.
        - site (name or id), device (name/serial), client_mac, ssid filters.
        - top: number of entries (default 20, max 500).
        """
        try:
            paths = {"application_categories": "application-categories",
                     "website_categories": "website-categories",
                     "security_risks": "security-risks"}
            v = (view or "").strip().lower().replace("-", "_")
            if v not in paths:
                return f"Error: view must be one of {sorted(paths)}."
            start, end, note = time_window(hours, start_at, end_at, 24, max_hours=168)
            if start is None:
                return f"Error: {note}"
            n = clamp_limit(top, default=20, maximum=500)
            params = {"start-at": iso_s(start), "end-at": iso_s(end), "limit": n, "offset": 0}
            if v != "security_risks":
                params["top"] = n
            if site.strip():
                sid, err = await _site_id(auth, site)
                if err:
                    return f"Error: {err}"
                params["site-id"] = sid
            if device.strip():
                rec, err = await resolve_device_record(auth, device)
                if err:
                    return f"Error: {err}"
                params["serial-number"] = rec.get("serialNumber")
            if client_mac.strip():
                params["client-id"] = client_mac.strip().lower()
            if ssid.strip():
                params["ssid"] = ssid.strip()
            data = await auth.get(f"{MON}/{paths[v]}", params=params)
            rows = []
            for i in data.get("items") or []:
                r = {"name": i.get("displayName")}
                if "rxBytes" in i or "txBytes" in i:
                    rx, tx = i.get("rxBytes") or 0, i.get("txBytes") or 0
                    r.update(rx_bytes=rx, tx_bytes=tx, total_bytes=rx + tx,
                             total_mb=round((rx + tx) / 1e6, 1))
                if "count" in i:
                    r["application_count"] = i.get("count")
                rows.append(r)
            if rows and "total_bytes" in rows[0]:
                rows.sort(key=lambda r: -r["total_bytes"])
            out = {"view": v, "start_at": iso_s(start), "end_at": iso_s(end),
                   "total": data.get("total", len(rows)), "items": rows}
            if note:
                out["note"] = note
            return to_json(out)
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_top_aps_by_usage(
        usage: str = "total",
        site: str = "",
        hours: float = 24,
        limit: int = 10,
    ) -> str:
        """
        Top ACCESS POINTS ranked by bandwidth consumed (bytes).
        Optional:
        - usage: 'total' (default, wired + wireless), 'wireless' or 'wired'.
        - site: site name or id (default: whole tenant).
        - hours: look-back (default 24).
        - limit: number of APs (default 10, max 100).
        """
        try:
            paths = {"total": "top-aps-by-usage", "wireless": "top-aps-by-wireless-usage",
                     "wired": "top-aps-by-wired-usage"}
            u = (usage or "total").strip().lower()
            if u not in paths:
                return f"Error: usage must be one of {sorted(paths)}."
            start, end, note = time_window(hours, "", "", 24)
            if start is None:
                return f"Error: {note}"
            params = {"limit": clamp_limit(limit, default=10, maximum=100),
                      "start-at": iso_s(start), "end-at": iso_s(end)}
            if site.strip():
                sid, err = await _site_id(auth, site)
                if err:
                    return f"Error: {err}"
                params["site-id"] = sid
            data = await auth.get(f"{MON}/{paths[u]}", params=params)
            rows = [{"rank": n + 1, "device_name": i.get("deviceName"),
                     "serial": i.get("serialNumber"), "bytes": i.get("totalValue"),
                     "gb": round((i.get("totalValue") or 0) / 1e9, 3)}
                    for n, i in enumerate(data.get("items") or [])]
            return to_json({"usage": u, "start_at": iso_s(start), "end_at": iso_s(end),
                            "access_points": rows})
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_config_health(
        device: str = "",
        config_status: str = "",
        device_type: str = "",
        search: str = "",
        only_issues: bool = False,
        limit: int = 200,
        fields: str = "",
    ) -> str:
        """
        CONFIGURATION HEALTH of managed devices: whether Central's intended
        config is in sync with the device (SYNCHRONIZED / OUT_OF_SYNC...),
        active config issues (push / pull failures...), top-priority issue and
        recommended action. Answers "which devices failed a config push".
        Optional:
        - device: device name or serial (single device).
        - config_status: exact value(s), e.g. 'OUT_OF_SYNC' (comma list).
        - device_type: Switch, Access Point, Gateway (API 'type' values).
        - search: free text on name, serial, site, issue, recommended action.
        - only_issues: keep only devices with at least one active issue.
        - limit (default 200), fields.
        """
        try:
            filters = []
            if device.strip():
                rec, err = await resolve_device_record(auth, device)
                if err:
                    return f"Error: {err}"
                filters.append(f"serial eq '{odata_quote(rec.get('serialNumber'))}'")
            if config_status.strip():
                filters.append(_eq_in("configStatus", config_status.upper()))
            if device_type.strip():
                filters.append(_eq_in("type", device_type))
            n = clamp_limit(limit, default=200, maximum=1000)
            params = {"limit": min(n, 100), "offset": 0}
            if filters:
                params["filter"] = " and ".join(filters)
            if search.strip():
                params["search"] = search.strip()
            items, total = [], None
            for _ in range(20):
                data = await auth.get(f"{CFG}/config-health/devices", params=params)
                chunk = data.get("devices") or []
                total = data.get("total", total)
                items.extend(chunk)
                if len(items) >= n or len(chunk) < params["limit"]:
                    break
                params["offset"] += len(chunk)
            rows = []
            for d in items:
                if only_issues and not d.get("activeIssues"):
                    continue
                rows.append({
                    "name": d.get("name"), "serial": d.get("serialNumber") or d.get("serial"),
                    "type": d.get("type"), "model": d.get("model"),
                    "device_function": d.get("deviceFunction"), "site": d.get("siteName"),
                    "device_group": d.get("deviceGroupName"), "deployment": d.get("deployment"),
                    "config_status": d.get("configStatus"), "active_issues": d.get("activeIssues"),
                    "top_priority_issue": d.get("topPriorityIssue"),
                    "recommended_action": d.get("recommendedAction"),
                    "last_config_timestamp": d.get("lastConfigTimestamp"),
                })
            rows = rows[:n]
            out = {}
            if device.strip() and not rows:
                out["note"] = ("No config-health record for this device: it is probably not "
                               "managed by Central configuration (monitor-only / brownfield).")
            return to_json({
                **out,
                "total": total, "returned": len(rows),
                "by_config_status": dict(collections.Counter(r["config_status"] for r in rows)),
                "devices": select_fields(rows, fields)})
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_device_groups(name: str = "", limit: int = 100) -> str:
        """
        List DEVICE GROUPS (New Central device collections used to share
        configuration) with their scope id and device count.
        Optional:
        - name: exact group name filter (case-sensitive).
        - limit: default 100.
        """
        try:
            n = clamp_limit(limit, default=100, maximum=1000)
            params = {"limit": min(n, 100), "offset": 0}
            if name.strip():
                params["filter"] = f"scopeName eq '{odata_quote(name.strip())}'"
            items, total = [], None
            for _ in range(20):
                data = await auth.get(f"{SCOPE}/device-groups", params=params)
                chunk = data.get("items") or []
                total = data.get("total", total)
                items.extend(chunk)
                if len(items) >= n or len(chunk) < params["limit"]:
                    break
                params["offset"] += len(chunk)
            rows = [{"name": g.get("scopeName"), "scope_id": g.get("scopeId") or g.get("id"),
                     "device_count": g.get("deviceCount"), "description": g.get("description") or None,
                     "is_iap_8x": g.get("isIap8x")} for g in items[:n]]
            return to_json({"total": total, "returned": len(rows), "device_groups": rows})
        except Exception as e:
            return f"Error: {str(e)}"

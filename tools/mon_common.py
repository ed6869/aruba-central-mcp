"""Shared helpers for the monitoring tools added on top of the original set
(events, audit, routing, services/insights, extra trends, API catalog)."""
import datetime as dt
import re

from tools.utils import (normalize_mac, path_seg, resolve_device_record,
                         SCOPE_API_BASE)

MON = "/network-monitoring/v1"

# deviceType (inventory) -> context-type expected by the events API
EVENT_CONTEXT_BY_DEVICE_TYPE = {
    "ACCESS_POINT": "ACCESS_POINT",
    "SWITCH": "SWITCH",
    "GATEWAY": "GATEWAY",
    "BRIDGE": "BRIDGE",
}

_MAC_RE = re.compile(r"^[0-9a-fA-F]{2}([:-]?[0-9a-fA-F]{2}){5}$|^[0-9a-fA-F]{4}(\.[0-9a-fA-F]{4}){2}$")


def utcnow():
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0)


def parse_time(value):
    """Parse an RFC 3339 / ISO 8601 string ('2026-11-26T10:00:00Z',
    '2026-11-26 10:00', '2026-11-26') or epoch seconds/milliseconds into an
    aware UTC datetime. Returns None for empty input; raises ValueError."""
    if value is None or str(value).strip() == "":
        return None
    s = str(value).strip()
    if re.fullmatch(r"\d{9,13}", s):
        n = int(s)
        if n > 10**11:
            n = n / 1000.0
        return dt.datetime.fromtimestamp(n, dt.timezone.utc).replace(microsecond=0)
    s = s.replace("Z", "+00:00").replace(" ", "T", 1)
    d = dt.datetime.fromisoformat(s)
    if d.tzinfo is None:
        d = d.replace(tzinfo=dt.timezone.utc)
    return d.astimezone(dt.timezone.utc).replace(microsecond=0)


def time_window(hours=None, start_at="", end_at="", default_hours=24.0,
                max_hours=None, now=None):
    """Build a (start, end, error) UTC window.
    - explicit start_at/end_at win over `hours`;
    - end defaults to now (minus a few seconds: several APIs require end < now);
    - start defaults to end - hours (or default_hours);
    - window longer than max_hours is clamped (start moved forward), and the
      clamp is reported back so the caller can tell the user.
    Returns (start, end, note) where note is '' or a human message, or
    (None, None, error) on invalid input."""
    now = now or utcnow()
    try:
        end = parse_time(end_at) or (now - dt.timedelta(seconds=5))
        start = parse_time(start_at)
    except ValueError as e:
        return None, None, f"invalid timestamp ({e}); use RFC 3339 like 2026-11-26T08:00:00Z"
    if end > now:
        end = now - dt.timedelta(seconds=5)
    if start is None:
        try:
            h = float(hours) if hours not in (None, "") else float(default_hours)
        except (TypeError, ValueError):
            return None, None, f"invalid hours '{hours}'"
        if h <= 0:
            return None, None, "hours must be > 0"
        start = end - dt.timedelta(hours=h)
    if start >= end:
        return None, None, "start_at must be earlier than end_at"
    note = ""
    if max_hours and (end - start) > dt.timedelta(hours=max_hours):
        start = end - dt.timedelta(hours=max_hours)
        note = f"time range clamped to the API maximum of {max_hours:g} hours"
    return start, end, note


def iso_ms(d):
    """RFC 3339 UTC with milliseconds (format required by events/audits)."""
    return d.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def iso_s(d):
    return d.strftime("%Y-%m-%dT%H:%M:%SZ")


def epoch_ms(d):
    return int(d.timestamp() * 1000)


def timestamp_filter(start, end):
    """OData timestamp range filter accepted by every *-trends endpoint."""
    return f"timestamp gt '{iso_s(start)}' and timestamp lt '{iso_s(end)}'"


def looks_like_mac(value):
    return bool(_MAC_RE.match((value or "").strip()))


async def resolve_site(auth, site):
    """Resolve a site name OR numeric site id to (site_id, site_name, err)."""
    ident = (site or "").strip()
    if not ident:
        return None, None, "site is required"
    items = []
    for _ in range(50):  # the sites API caps limit at 100
        data = await auth.get(f"{SCOPE_API_BASE}/sites", params={"limit": 100, "offset": len(items)})
        chunk = data.get("items", []) if isinstance(data, dict) else []
        items.extend(chunk)
        if len(chunk) < 100:
            break
    low = ident.lower()
    for s in items:
        if str(s.get("scopeId")) == ident or str(s.get("id")) == ident:
            return str(s.get("scopeId") or s.get("id")), s.get("scopeName"), None
    for s in items:
        if (s.get("scopeName") or "").strip().lower() == low:
            return str(s.get("scopeId") or s.get("id")), s.get("scopeName"), None
    if ident.isdigit():
        # Unknown to the scope list but numeric: let the API decide.
        return ident, None, None
    names = sorted(s.get("scopeName") for s in items if s.get("scopeName"))
    return None, None, f"Site '{site}' not found. Available sites: {names}"


async def resolve_event_context(auth, identifier, context_type=""):
    """Map a site / device / client identifier to the
    (context_type, context_identifier, site_id, label, err) tuple required by
    the events APIs (which always need site-id, even for device/client)."""
    ident = (identifier or "").strip()
    ctype = (context_type or "").strip().upper()
    if not ident:
        return None, None, None, None, "context is required (site, device or client MAC)"

    if ctype == "SITE" or (not ctype and not looks_like_mac(ident)):
        if ctype != "SITE":
            device, derr = await resolve_device_record(auth, ident)
            if not derr:
                dtype = EVENT_CONTEXT_BY_DEVICE_TYPE.get(device.get("deviceType"))
                if dtype and device.get("siteId"):
                    return (dtype, device.get("serialNumber"), str(device["siteId"]),
                            f"{dtype} {device.get('deviceName') or ''} ({device.get('serialNumber')})", None)
                if dtype:
                    return None, None, None, None, f"Device '{ident}' is not assigned to a site."
        sid, sname, err = await resolve_site(auth, ident)
        if err:
            return None, None, None, None, err
        return "SITE", sid, sid, f"site {sname or sid}", None

    if ctype in ("ACCESS_POINT", "SWITCH", "GATEWAY", "BRIDGE"):
        device, err = await resolve_device_record(auth, ident)
        if err:
            return None, None, None, None, err
        if not device.get("siteId"):
            return None, None, None, None, f"Device '{ident}' is not assigned to a site."
        return (ctype, device.get("serialNumber"), str(device["siteId"]),
                f"{ctype} {device.get('deviceName') or ''} ({device.get('serialNumber')})", None)

    # client
    mac = normalize_mac(ident)
    try:
        c = await auth.get(f"{MON}/clients/{path_seg(mac)}")
    except Exception as e:
        return None, None, None, None, f"Client '{ident}' not found ({e})"
    site_id = c.get("siteId")
    if not site_id:
        return None, None, None, None, f"Client '{ident}' has no site."
    if not ctype:
        ctype = "WIRED_CLIENT" if str(c.get("clientConnectionType", "")).lower() == "wired" else "WIRELESS_CLIENT"
    return ctype, mac, str(site_id), f"client {c.get('clientName') or mac}", None


def _num(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def summarize_series(samples, keys=None, ignore_values=()):
    """Summarize trend samples [{data:[...], timestamp|ts:...}] into per-key
    min / max / avg / last. `keys` names each column of data (falls back to
    value_0, value_1...). Values in ignore_values (e.g. -1 'no data') and
    non-numeric entries are skipped."""
    samples = samples or []
    if not samples:
        return {"sample_count": 0}
    width = max((len(s.get("data") or []) for s in samples), default=0)
    keys = list(keys or [])
    names = [keys[i] if i < len(keys) else f"value_{i}" for i in range(width)]
    out = {
        "sample_count": len(samples),
        "first_timestamp": samples[0].get("timestamp") or samples[0].get("ts"),
        "last_timestamp": samples[-1].get("timestamp") or samples[-1].get("ts"),
    }
    stats = {}
    for i, name in enumerate(names):
        vals = []
        for s in samples:
            d = s.get("data") or []
            if i < len(d):
                n = _num(d[i])
                if n is not None and n not in ignore_values:
                    vals.append(n)
        if vals:
            stats[name] = {"min": round(min(vals), 2), "max": round(max(vals), 2),
                           "avg": round(sum(vals) / len(vals), 2), "last": round(vals[-1], 2)}
        else:
            stats[name] = None
    out["stats"] = stats
    return out


async def collect_cursor(auth, path, params, list_key, limit, page_size=None):
    """Follow a 'next' cursor until `limit` items are collected. Returns
    (items, raw_first_page, next_cursor)."""
    params = dict(params or {})
    if page_size:
        params["limit"] = page_size
    items, first, nxt = [], None, None
    for _ in range(50):
        data = await auth.get(path, params=params)
        if first is None:
            first = data
        if not isinstance(data, dict):
            break
        chunk = data.get(list_key)
        if isinstance(chunk, dict):  # some routing APIs nest {routes:{routes:[...]}}
            chunk = chunk.get(list_key)
        items.extend(chunk or [])
        nxt = data.get("next")
        if not nxt or len(items) >= limit or not chunk:
            break
        params["next"] = nxt
    return items[:limit], first, nxt

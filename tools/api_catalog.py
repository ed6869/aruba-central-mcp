"""Generic, read-only access to every documented New Central GET endpoint
(monitoring, services, troubleshooting, notifications, reporting, MSP and the
network-config GETs). Covers the long tail of APIs that have no dedicated
tool, while keeping the surface strictly read-only: only paths matching a
documented GET template are allowed."""
import json
import os
import urllib.parse

from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

from auth import CentralAuth
from tools.utils import redact_secrets, to_json

_CATALOG_FILE = os.path.join(os.path.dirname(__file__), "data", "central_get_catalog.json")
_SAFE = "~:@!$&'()*+,;="
DEFAULT_MAX_CHARS = 20000


def load_catalog(path=_CATALOG_FILE):
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    eps = data["endpoints"]
    for e in eps:
        e["_segs"] = e["path"].strip("/").split("/")
    return data, eps


def match_template(endpoints, raw_path):
    """Validate a concrete path against documented GET templates.
    Returns (encoded_path, endpoint, error). Each segment is decoded then
    re-encoded so a value cannot introduce extra path segments, and '.'/'..'
    or empty segments are refused."""
    p = (raw_path or "").strip()
    if not p:
        return None, None, "path is required"
    if "?" in p or "#" in p:
        return None, None, "pass query parameters in 'params', not in the path"
    if p.lower().startswith("http"):
        return None, None, "give the API path only (e.g. /network-monitoring/v1/aps)"
    if not p.startswith("/"):
        p = "/" + p
    segs = p.strip("/").split("/")
    decoded = [urllib.parse.unquote(s) for s in segs]
    if any(s in ("", ".", "..") for s in decoded):
        return None, None, "invalid path segment"
    best, best_score = None, -1
    for e in endpoints:
        t = e["_segs"]
        if len(t) != len(decoded):
            continue
        score, ok = 0, True
        for ts, ds in zip(t, decoded):
            if ts.startswith("{") and ts.endswith("}"):
                continue
            if ts != ds:
                ok = False
                break
            score += 1
        if ok and score > best_score:
            best, best_score = e, score
    if best is None:
        return None, None, ("path does not match any documented New Central GET endpoint; "
                            "use list_central_api_endpoints to find the right one")
    enc = "/" + "/".join(urllib.parse.quote(s, safe=_SAFE) for s in decoded)
    return enc, best, None


def _brief(e, detail=False):
    req = [p["name"] for p in e.get("params", []) if p.get("required") and p.get("in") != "path"]
    opt = [p["name"] for p in e.get("params", []) if not p.get("required") and p.get("in") == "query"]
    out = {"path": e["path"], "title": e["title"], "api": e["api"], "group": e["group"]}
    if e.get("deprecated"):
        out["deprecated"] = True
    if detail:
        out["summary"] = e.get("summary")
        out["doc"] = e.get("doc")
        out["params"] = e.get("params")
    else:
        if req:
            out["required_query"] = req
        if opt:
            out["optional_query"] = opt
    return out


def search_catalog(endpoints, search="", api="", include_deprecated=False):
    toks = [t for t in (search or "").lower().split() if t]
    api = (api or "").strip().lower()
    res = []
    for e in endpoints:
        if e.get("deprecated") and not include_deprecated:
            continue
        if api and e["api"] != api:
            continue
        hay = " ".join((e["path"], e["title"], e["group"] or "", e.get("summary") or "")).lower()
        if all(t in hay for t in toks):
            res.append(e)
    return res


def register(mcp: FastMCP, auth: CentralAuth):
    meta, endpoints = load_catalog()

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def list_central_api_endpoints(
        search: str = "",
        api: str = "",
        path: str = "",
        include_deprecated: bool = False,
        limit: int = 40,
    ) -> str:
        """
        Search the catalog of ALL documented New Central GET endpoints (735:
        monitoring, services, troubleshooting, notifications, reporting, MSP
        and network-config). Use it when no dedicated tool answers the
        question, then call central_api_get with the path found.
        Optional:
        - search: words that must all appear in path / title / description
          (e.g. 'airmatch radio', 'floor', 'webhook', 'vsx', 'location').
        - api: monitoring | services | troubleshooting | notifications |
          reporting | msp | config.
        - path: an endpoint path (template or concrete) to get its full
          parameter documentation.
        - include_deprecated: default False.
        - limit: max results (default 40).
        """
        try:
            if path.strip():
                _, e, err = match_template(endpoints, path)
                if err:
                    exact = [x for x in endpoints if x["path"] == path.strip()]
                    if not exact:
                        return f"Error: {err}"
                    e = exact[0]
                return to_json(_brief(e, detail=True))
            res = search_catalog(endpoints, search, api, include_deprecated)
            n = max(1, min(int(limit or 40), 200))
            return to_json({"catalog_generated": meta.get("generated"), "matches": len(res),
                            "returned": min(n, len(res)),
                            "endpoints": [_brief(e) for e in res[:n]],
                            "hint": "Call list_central_api_endpoints(path=...) for parameter details."})
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def central_api_get(path: str, params: dict | str | None = None,
                              max_chars: int = DEFAULT_MAX_CHARS) -> str:
        """
        Read-only GET on any documented New Central endpoint (see
        list_central_api_endpoints). Prefer the dedicated tools when one
        exists; use this for the long tail (AirMatch, floor plans, location,
        webhooks, GDPR, live upgrades, AP/gateway port & tunnel trends,
        any network-config profile read, ...).
        Required:
        - path: concrete API path, e.g. '/network-services/v1/airmatch-radios'
          or '/network-monitoring/v1/gateways/CNK7KLB0GV/tunnels'. Path
          values are URL-encoded automatically.
        Optional:
        - params: query parameters as an object, e.g.
          {"limit": 50, "filter": "siteId eq '123'"}.
        - max_chars: truncate the JSON answer (default 20000).
        Only documented GET paths are accepted; secrets are masked.
        """
        try:
            enc, e, err = match_template(endpoints, path)
            if err:
                return f"Error: {err}"
            if isinstance(params, str):
                params = json.loads(params) if params.strip() else None
            if params is not None and not isinstance(params, dict):
                return "Error: params must be an object of query parameters"
            q = {str(k): (v if isinstance(v, (list, int, float)) else str(v))
                 for k, v in (params or {}).items() if v is not None}
            data = await auth.get(enc, params=q or None)
            body = to_json(redact_secrets(data))
            limit = max(1000, min(int(max_chars or DEFAULT_MAX_CHARS), 200000))
            out = {"endpoint": e["path"], "title": e["title"]}
            if e.get("deprecated"):
                out["deprecated"] = True
            if len(body) > limit:
                out["truncated"] = True
                out["total_chars"] = len(body)
                out["hint"] = "Narrow the query (limit / filter) or raise max_chars."
                out["data_partial"] = body[:limit]
            else:
                out["data"] = json.loads(body)
            return to_json(out)
        except Exception as ex:
            return f"Error: {str(ex)}"

#!/usr/bin/env python3
"""Regenerate central_get_catalog.json from developer.arubanetworks.com.

    .venv/bin/python tools/data/build_catalog.py

Reads the stable reference sidebars of 'new-central' and 'new-central-config',
downloads each GET endpoint page (<slug>.md embeds its OpenAPI) and writes the
compact catalog used by list_central_api_endpoints / central_api_get."""
import concurrent.futures as cf
import datetime as dt
import json
import os
import re
import time
import urllib.request

BASE = "https://developer.arubanetworks.com"
PROJECTS = ("new-central", "new-central-config")
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "central_get_catalog.json")
UA = {"User-Agent": "Mozilla/5.0 (aruba-central-mcp catalog builder)"}


def fetch(url, tries=5):
    for i in range(tries):
        try:
            return urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=30).read()
        except Exception:
            if i == tries - 1:
                raise
            time.sleep(3 * (i + 1))


def sidebar(project):
    data = json.loads(fetch(f"{BASE}/{project}/api-next/v2/branches/stable/sidebar?page_type=reference"))
    out = []

    def walk(pages, cat, grp):
        for n in pages:
            if n.get("api_method") == "get":
                out.append(dict(cat=cat, grp=grp, slug=n["slug"], title=n["title"],
                                dep=bool(n.get("deprecated"))))
            walk(n.get("pages", []), cat, grp if n.get("api_method") else n["title"])

    for c in data:
        walk(c["pages"], c["title"], None)
    return out


def _res(spec, x):
    while isinstance(x, dict) and "$ref" in x:
        r = spec
        for k in x["$ref"].lstrip("#/").split("/"):
            r = r.get(k, {})
        x = r
    return x


def endpoint(project, meta):
    text = fetch(f"{BASE}/{project}/reference/{meta['slug']}.md").decode("utf-8", "replace")
    m = re.search(r"```json\s*(\{.*\})\s*```", text, re.S)
    if not m:
        return []
    spec = json.loads(m.group(1))
    rows = []
    for path, ops in spec.get("paths", {}).items():
        op = ops.get("get")
        if not op or path.endswith("/image"):
            continue
        params = []
        for p in ops.get("parameters", []) + op.get("parameters", []):
            p = _res(spec, p)
            sc = _res(spec, p.get("schema", {}))
            item = {"name": p.get("name"), "in": p.get("in"),
                    "required": bool(p.get("required")) or None,
                    "enum": sc.get("enum") or (sc.get("items") or {}).get("enum"),
                    "desc": re.sub(r"\s+", " ", p.get("description") or "")[:220]}
            params.append({k: v for k, v in item.items() if v})
        rows.append({
            "path": path,
            "api": "config" if project == "new-central-config" else meta["cat"].lower(),
            "group": meta["grp"] or meta["cat"], "title": meta["title"],
            "deprecated": meta["dep"] or bool(op.get("deprecated")),
            "doc": f"{BASE}/{project}/reference/{meta['slug']}",
            "summary": re.sub(r"\s+", " ", op.get("description") or op.get("summary") or "")[:240],
            "params": params,
        })
    return rows


def main():
    endpoints, seen = [], set()
    for project in PROJECTS:
        metas = sidebar(project)
        with cf.ThreadPoolExecutor(4) as ex:
            for rows in ex.map(lambda m: endpoint(project, m), metas):
                for r in rows:
                    if r["path"] not in seen:
                        seen.add(r["path"])
                        endpoints.append(r)
    with open(OUT, "w", encoding="utf-8") as fh:
        json.dump({"generated": dt.date.today().isoformat(),
                   "source": "developer.arubanetworks.com sidebar API (new-central, new-central-config), stable branch",
                   "endpoints": endpoints}, fh, separators=(",", ":"), ensure_ascii=False)
    print(f"{len(endpoints)} GET endpoints written to {OUT}")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Live QA battery for the MONITORING MCP server (port 8001).

Runs every read tool through a real MCP client session against the live
tenant, with realistic customer questions, and prints a PASS/WARN/FAIL table.
Values (serials, MACs, sites...) are discovered at runtime from the tenant
(set QA_SITE to choose the site; default = site with the most devices).

    .venv/bin/python qa/qa_live_monitoring.py [--url http://127.0.0.1:8001/mcp] [--only substr]

PASS = valid answer with data, WARN = valid answer but empty / informative
message, FAIL = 'Error...' answer or exception. Write tools (create/update/
delete_site) are never called.
"""
import argparse
import asyncio
import json
import os
import time

from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

def _auth_headers():
    """Bearer token for the MCP endpoint, read from MCP_AUTH_TOKEN."""
    tok = os.environ.get("MCP_AUTH_TOKEN", "")
    return {"Authorization": f"Bearer {tok}"} if tok else {}


URL = os.environ.get("MCP_URL", "http://127.0.0.1:8001/mcp")


def _text(res):
    return "".join(getattr(b, "text", "") or "" for b in res.content)


def _is_empty(obj):
    if obj in (None, "", [], {}):
        return True
    if isinstance(obj, dict):
        for k in ("returned", "count", "total"):
            if k in obj and obj[k] in (0, "0"):
                return True
        lists = [v for v in obj.values() if isinstance(v, list)]
        if lists and all(len(v) == 0 for v in lists) and not any(
                isinstance(v, dict) and v for v in obj.values()):
            return True
    return False


class Battery:
    def __init__(self, session, only=""):
        self.s = session
        self.only = only
        self.rows = []
        self.ctx = {}

    async def call(self, tool, args=None, label="", expect_error=False):
        if self.only and self.only not in tool and self.only not in label:
            return None
        t0 = time.time()
        try:
            res = await self.s.call_tool(tool, args or {})
            txt = _text(res)
            dur = time.time() - t0
            if res.isError or txt.startswith("Error"):
                status = "PASS" if expect_error else "FAIL"
                data = None
            else:
                try:
                    data = json.loads(txt)
                    status = "WARN" if _is_empty(data) else "PASS"
                except ValueError:
                    data = txt
                    status = "WARN" if ("not found" in txt.lower() or "no " in txt.lower()[:40]) else "PASS"
                if expect_error:
                    status = "FAIL"
        except Exception as e:  # transport / protocol failure
            txt, data, dur, status = f"EXC {e}", None, time.time() - t0, "FAIL"
        self.rows.append((status, tool, label or json.dumps(args or {})[:60], round(dur, 1),
                          txt.replace("\n", " ")[:160]))
        return data

    def report(self):
        w = max(len(r[1]) for r in self.rows)
        for st, tool, label, dur, snip in self.rows:
            print(f"{st:4} {tool:<{w}} {dur:5.1f}s  {label[:55]:<55} | {snip[:110]}")
        c = {k: sum(1 for r in self.rows if r[0] == k) for k in ("PASS", "WARN", "FAIL")}
        print(f"\nTOTAL {len(self.rows)} calls: {c}")
        tools = {r[1] for r in self.rows}
        print(f"Distinct tools exercised: {len(tools)}")
        return c["FAIL"]


async def discover(b):
    """Pick live objects to test with."""
    c = b.ctx
    aps = await b.s.call_tool("get_access_points", {"status": "ONLINE", "limit": 5})
    aps = json.loads(_text(aps)).get("access_points") or []
    c["ap"] = aps[0]["serial"] if aps else None
    c["ap_site"] = aps[0].get("site") if aps else None
    sw = json.loads(_text(await b.s.call_tool("get_switches", {"limit": 100})))
    sws = sw.get("switches") or []
    online = [x for x in sws if str(x.get("status", "")).upper() == "ONLINE"]
    pick = lambda pred: next((x for x in online if pred(x)), None)
    core = pick(lambda x: "Core" in (x.get("name") or x.get("device_name") or "")) or (online[0] if online else None)
    c["switch"] = core and (core.get("serial") or core.get("serial_number"))
    vsx = pick(lambda x: "VSX" in (x.get("name") or x.get("device_name") or ""))
    c["vsx"] = vsx and (vsx.get("serial") or vsx.get("serial_number"))
    stk = pick(lambda x: str(x.get("deployment", "")).lower() == "stack")
    c["stack"] = stk and (stk.get("serial") or stk.get("serial_number"))
    gw = json.loads(_text(await b.s.call_tool("get_gateways", {"limit": 50})))
    gws = [g for g in gw.get("gateways") or [] if str(g.get("status", "")).upper() == "ONLINE"]
    c["gw"] = gws[0].get("serial") if gws else None
    vpnc = next((g for g in gws if "VPNC" in (g.get("name") or g.get("device_name") or "")), None)
    c["vpnc"] = (vpnc or (gws[-1] if gws else {})).get("serial")
    c["cluster"] = next((g.get("cluster") for g in gws if g.get("cluster")), None)
    cl = json.loads(_text(await b.s.call_tool("get_clients", {"connection_type": "Wireless", "limit": 5})))
    cls = cl.get("clients") or []
    c["wclient"] = cls[0].get("mac") if cls else None
    if not cls:  # no Wi-Fi client right now: fall back to any connected client
        anyc = json.loads(_text(await b.s.call_tool("get_clients", {"limit": 5})))
        cls = anyc.get("clients") or []
    c["client"] = cls[0].get("mac") if cls else None
    sites = json.loads(_text(await b.s.call_tool("get_sites", {"limit": 100})))
    slist = sites.get("sites") or sites.get("items") or []
    wanted = os.environ.get("QA_SITE", "")
    paris = next((s for s in slist if (s.get("name") or s.get("scopeName") or "") == wanted), None) \
        or max(slist, key=lambda s: s.get("device_count") or 0, default={})
    c["site"] = paris.get("name") or paris.get("scopeName")
    c["site_id"] = str(paris.get("id") or paris.get("scope_id") or paris.get("scopeId") or "")
    wl = json.loads(_text(await b.s.call_tool("get_wlans", {"limit": 5})))
    c["wlan"] = next((w.get("wlan_name") or w.get("name") for w in (wl.get("wlans") or [])), None)
    if c["gw"]:
        up = json.loads(_text(await b.s.call_tool("get_gateway_uplinks", {"serial_number": c["gw"]})))
        c["link_tag"] = next((u.get("link_tag") or u.get("linkTag") for u in (up.get("uplinks") or [])), None)
    print("Discovered:", json.dumps(c))


async def run(b):
    c = b.ctx
    ap, sw, gw, site, sid = c["ap"], c["switch"], c["gw"], c["site"], c["site_id"]
    # --- inventory / sites / health
    await b.call("get_devices", {"limit": 20}, "inventory overview")
    await b.call("get_devices", {"device_type": "SWITCH", "status": "OFFLINE"}, "offline switches")
    await b.call("get_device_inventory", {"limit": 20})
    await b.call("get_sites", {"limit": 50})
    await b.call("get_site_collections")
    await b.call("get_site_scope_id", {"site_name": site})
    await b.call("get_global_scope_id", {"serial_number": sw})
    await b.call("get_scope_hierarchy", {"scope_id": sid, "scope_type": "site"})
    await b.call("get_sites_health", {"limit": 50}, "worst sites")
    await b.call("get_sites_device_health")
    await b.call("get_sites_client_health")
    await b.call("get_site_health", {"site_id": sid})
    await b.call("get_tenant_device_health")
    await b.call("get_tenant_client_health")
    await b.call("get_site_topology", {"site_id": sid})
    await b.call("get_isolated_devices", {"site_id": sid})
    await b.call("get_alerts", {"status": "Active", "limit": 20}, "active alerts")
    # --- new: events / audit
    await b.call("get_events_summary", {"context": site}, "what happened on site (24h)")
    await b.call("get_events", {"context": site, "category": "Clients", "limit": 20}, "client events on site")
    await b.call("get_events", {"context": sw, "hours": 48, "limit": 20}, "switch events 48h")
    if ap:
        await b.call("get_events", {"context": ap, "limit": 10}, "AP events")
    if c.get("wclient"):
        await b.call("get_events", {"context": c["wclient"], "hours": 72}, "client MAC events")
    await b.call("get_events", {"context": site, "event_id": "55", "hours": 72}, "DHCP timeouts")
    night = await b.call("get_events", {"context": site, "hours": 12, "exclude_clients": True,
                                        "fields": "timestamp,eventName,sourceName,description"},
                         "last night, infra only")
    if isinstance(night, dict):
        bad = [e for e in night.get("events", []) if "timeAt" not in e]
        if bad:
            b.rows.append(("FAIL", "get_events", "timestamp alias -> timeAt missing", 0, str(bad[:1])))
    await b.call("get_audit_logs", {"hours": 24, "limit": 20}, "who changed what (24h)")
    await b.call("get_audit_logs", {"hours": 168, "search": "config", "limit": 10}, "config changes 7d")
    # --- access points / wifi
    await b.call("get_access_points", {"limit": 20})
    await b.call("get_access_points", {"status": "OFFLINE"}, "offline APs")
    if ap:
        await b.call("get_access_point_details", {"serial_number": ap})
        await b.call("get_access_point_radios", {"serial_number": ap})
        await b.call("get_access_point_ports", {"serial_number": ap})
        await b.call("get_access_point_wlans", {"serial_number": ap})
        await b.call("get_access_point_tunnels", {"serial_number": ap})
        await b.call("get_access_point_trend", {"serial_number": ap, "metric": "cpu"}, "AP cpu default window")
        await b.call("get_access_point_trend", {"serial_number": ap, "metric": "throughput", "hours": 24}, "AP throughput 24h")
        await b.call("get_access_point_trend", {"serial_number": ap, "metric": "channel_utilization", "radio_number": 0, "hours": 24}, "5GHz channel util 24h")
        await b.call("get_access_point_trend", {"serial_number": ap, "metric": "noise_floor", "radio_number": 1}, "2.4GHz noise floor")
        await b.call("get_access_point_trend", {"serial_number": ap, "metric": "radio_frames", "radio_number": 0}, "retries/drops")
        await b.call("get_access_point_trend", {"serial_number": ap, "metric": "channel_utilization"}, "missing radio -> error", expect_error=True)
    await b.call("get_radios", {"limit": 20})
    await b.call("get_bssids", {"limit": 20})
    await b.call("get_wlans", {"limit": 20})
    await b.call("get_swarms")
    sw_ = await b.call("get_swarms", {"limit": 1}, "swarm id")
    sid_sw = None
    if isinstance(sw_, dict):
        sid_sw = next((x.get("cluster_id") or x.get("id") for x in (sw_.get("swarms") or [])), None)
    if sid_sw:
        await b.call("get_swarm_details", {"cluster_id": sid_sw})
    await b.call("get_top_aps_by_usage", {}, "top APs total 24h")
    await b.call("get_top_aps_by_usage", {"usage": "wireless", "site": c.get("ap_site") or site, "limit": 5}, "top wireless APs site")
    await b.call("get_wids_events", {"hours": 24}, "rogue APs 24h")
    await b.call("get_wids_events", {"kind": "intrusions", "hours": 24}, "wireless intrusions")
    # --- clients
    await b.call("get_clients", {"limit": 20})
    await b.call("get_clients", {"site_name": site, "connection_type": "Wired"}, "wired clients site")
    if c.get("client"):
        await b.call("get_client_details", {"mac_address": c["client"]})
        await b.call("get_client_mobility_trail", {"mac_address": c["client"]})
        await b.call("get_events", {"context": c["client"], "hours": 72}, "client events (any type)")
    await b.call("get_clients_trend", {})
    await b.call("get_top_clients_by_usage", {"limit": 5})
    await b.call("get_client_onboarding_score", {})
    await b.call("get_client_onboarding_reasons", {})
    await b.call("get_client_onboarding_stage_count", {})
    await b.call("get_client_onboarding_stage_export", {})
    await b.call("get_applications", {"site_id": sid, "limit": 10}, "top applications site")
    await b.call("get_app_visibility", {}, "top app categories 24h")
    await b.call("get_app_visibility", {"view": "website_categories", "site": site}, "web categories site")
    await b.call("get_app_visibility", {"view": "security_risks", "hours": 168}, "app risk 7d")
    await b.call("get_site_firewall_sessions", {"site_id": sid, "limit": 10})
    await b.call("get_idps_threats", {"hours": 168}, "IDPS threats 7d")
    # --- switches
    await b.call("get_switches", {"limit": 20})
    await b.call("get_switch_details", {"serial_number": sw})
    await b.call("get_switch_hardware", {"serial_number": sw})
    await b.call("get_switch_interfaces", {"serial_number": sw})
    await b.call("get_switch_vlans", {"serial_number": sw})
    await b.call("get_switch_lag", {"serial_number": sw})
    await b.call("get_switch_interface_poe", {"serial_number": sw})
    if c.get("vsx"):
        await b.call("get_switch_vsx", {"serial_number": c["vsx"]})
    if c.get("stack"):
        await b.call("get_switch_stack_members", {"serial_number": c["stack"]})
    await b.call("get_switch_trend", {"serial_number": sw}, "switch cpu/mem/temp 3h")
    await b.call("get_switch_trend", {"serial_number": sw, "metric": "interface", "hours": 24}, "switch traffic/errors 24h")
    await b.call("get_device_interfaces", {"serial_number": sw})
    await b.call("get_device_interface", {"serial_number": sw, "interface_name": "1/1/1"})
    await b.call("get_device_neighbours", {"serial_number": sw})
    await b.call("get_unmanaged_device", {"mac": "00:00:00:00:00:01", "site_id": sid}, "unknown mac -> 404", expect_error=True)
    # --- gateways
    if gw:
        await b.call("get_gateways", {"limit": 20})
        await b.call("get_gateway_details", {"serial_number": gw})
        await b.call("get_gateway_ports", {"serial_number": gw})
        await b.call("get_gateway_uplinks", {"serial_number": gw})
        if c.get("link_tag"):
            await b.call("get_gateway_uplink_probes", {"serial_number": gw, "link_tag": c["link_tag"]})
        await b.call("get_gateway_vlans", {"serial_number": gw})
        await b.call("get_gateway_tunnels", {"serial_number": gw})
        await b.call("get_gateway_dhcp_pools", {"serial_number": gw})
        await b.call("get_gateway_dhcp_clients", {"serial_number": gw})
        for m in ("cpu", "memory", "temperature", "wan_availability", "vpn_availability"):
            await b.call("get_gateway_trend", {"serial_number": gw, "metric": m, "hours": 24}, f"gw {m} 24h")
        await b.call("get_device_routing", {"device": gw}, "gw routing table")
        await b.call("get_device_routing", {"device": gw, "prefix": "0.0.0.0/0"}, "default route lookup")
        await b.call("get_device_routing", {"device": gw, "protocol": "overlay"}, "SD-WAN overlay peers")
        await b.call("get_device_routing", {"device": gw, "protocol": "overlay", "view": "best_routes"}, "overlay best routes")
    if c.get("vpnc"):
        bgp = await b.call("get_device_routing", {"device": c["vpnc"], "protocol": "bgp"}, "VPNC BGP neighbors")
        nb = None
        try:
            nb = bgp["data"]["neighbors"]["neighbors"][0]["address"]
        except Exception:
            pass
        if nb:
            await b.call("get_device_routing", {"device": c["vpnc"], "protocol": "bgp", "view": "learned_routes", "neighbor_address": nb}, "BGP learned routes")
        await b.call("get_device_routing", {"device": c["vpnc"], "protocol": "ospf"}, "VPNC OSPF neighbors")
    await b.call("get_device_routing", {"device": sw}, "switch routing -> hint")
    if c.get("cluster"):
        cl = c["cluster"]
        await b.call("get_cluster_members", {"cluster_name": cl})
        await b.call("get_cluster_tunnels", {"cluster_name": cl})
        await b.call("get_cluster_vlan_mismatch", {"cluster_name": cl})
        await b.call("get_cluster_capacity_trends", {"cluster_name": cl})
    # --- config / compliance / licences
    fw = await b.call("get_firmware_details", {"only_upgrade_recommended": True, "fields": "device_name,device_type,firmware_version,recommended_version,version_status"}, "devices to upgrade")
    if isinstance(fw, dict):
        wrong = [d for d in fw.get("devices", []) if d.get("version_status") != "upgrade_available"]
        if wrong:
            b.rows.append(("FAIL", "get_firmware_details", "upgrade list contains non-outdated device", 0, str(wrong[:1])))
    await b.call("get_firmware_details", {"device_type": "SWITCH", "site": site}, "switch firmware on site")
    await b.call("get_insights", {}, "Central AI insights")
    await b.call("get_subscription_expiring_summary", {}, "licences expiring 12m")
    await b.call("get_config_health", {"only_issues": True}, "config push failures")
    await b.call("get_config_health", {"device": sw}, "config health unmanaged device")
    await b.call("get_config_health", {"config_status": "OUT_OF_SYNC"}, "out of sync devices")
    await b.call("get_device_groups", {})
    await b.call("get_config_managed_devices", {})
    await b.call("get_device_scope_id", {"serial_number": sw})
    await b.call("get_config_assignments", {"scope_id": sid})
    await b.call("get_device_effective_config", {"serial_number": sw})
    await b.call("get_profile_details", {"serial_number": sw, "profile_type": "layer2-vlan"})
    # --- troubleshooting (non-disruptive)
    await b.call("get_supported_show_commands", {"serial_number": sw, "search": "version"})
    await b.call("run_show_commands", {"serial_number": sw, "commands": ["show version"]}, "show version")
    ping = await b.call("ping_from_device", {"serial_number": sw, "destination": "8.8.8.8", "count": 2}, "ping 8.8.8.8")
    tr = await b.call("traceroute_from_device", {"serial_number": sw, "destination": "8.8.8.8"}, "traceroute 8.8.8.8")
    for res, test in ((ping, "ping"), (tr, "traceroute")):
        tid = res.get("task_id") if isinstance(res, dict) else None
        if tid:
            await b.call("get_troubleshooting_result", {"serial_number": sw, "test": test, "task_id": tid},
                         f"{test} result by task id")
            break
    await b.call("get_device_arp_table", {"serial_number": sw}, "CX -> use show arp", expect_error=True)
    if gw:
        await b.call("get_device_arp_table", {"serial_number": gw}, "gateway ARP")
    await b.call("get_troubleshooting_tasks", {"serial_number": sw})
    # --- generic catalog
    await b.call("list_central_api_endpoints", {"search": "airmatch radio"}, "catalog search")
    await b.call("list_central_api_endpoints", {"path": "/network-troubleshooting/v1/events"}, "catalog detail")
    await b.call("central_api_get", {"path": "/network-services/v1/airmatch-radios", "params": {"limit": 5}}, "AirMatch radios")
    await b.call("central_api_get", {"path": "/network-monitoring/v1/sitemaps/sites"}, "floor plans")
    await b.call("central_api_get", {"path": "/network-services/v1/webhooks"}, "webhooks")
    await b.call("central_api_get", {"path": "/network-config/v1alpha1/vxlan"}, "config GET vxlan")
    await b.call("central_api_get", {"path": "/network-config/v1alpha1/auth-servers"}, "config GET auth servers (masked)")
    await b.call("central_api_get", {"path": "/network-reporting/v1/reports"}, "reports")
    if gw:
        await b.call("central_api_get", {"path": f"/network-monitoring/v1/gateways/{gw}/wan-tunnels-health-summary"}, "gw WAN tunnel health")
    await b.call("central_api_get", {"path": "/network-monitoring/v1/../../etc/passwd"}, "traversal refused", expect_error=True)
    await b.call("central_api_get", {"path": "/network-config/v1alpha1/sites/bulk"}, "non-GET path refused", expect_error=True)


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default=URL)
    ap.add_argument("--only", default="")
    a = ap.parse_args()
    async with streamablehttp_client(a.url, headers=_auth_headers(), timeout=120, sse_read_timeout=300) as (r, w, _):
        async with ClientSession(r, w) as s:
            await s.initialize()
            b = Battery(s, a.only)
            await discover(b)
            await run(b)
            fails = b.report()
    raise SystemExit(1 if fails else 0)


if __name__ == "__main__":
    asyncio.run(main())

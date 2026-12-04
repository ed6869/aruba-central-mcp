import asyncio
import datetime as dt
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mcp.server.fastmcp import FastMCP

from tools import access_points_trends, api_catalog, events_audit, routing_monitoring, services_insights
from tools.mon_common import summarize_series, time_window

NOW = dt.datetime(2026, 11, 26, 12, 0, 0, tzinfo=dt.timezone.utc)

INVENTORY = {
    "SGABCD0001": {"deviceType": "SWITCH", "deviceName": "Core", "serialNumber": "SGABCD0001", "siteId": "227"},
    "CNAP000001": {"deviceType": "ACCESS_POINT", "deviceName": "AP-1", "serialNumber": "CNAP000001", "siteId": "227"},
    "CNGW000001": {"deviceType": "GATEWAY", "deviceName": "GW-1", "serialNumber": "CNGW000001", "siteId": "227"},
}


class _FakeAuth:
    def __init__(self, responses=None):
        self.calls = []
        self.responses = responses or {}

    async def get(self, path, params=None):
        self.calls.append((path, params))
        if path.endswith("/device-inventory"):
            flt = (params or {}).get("filter", "")
            items = [d for s, d in INVENTORY.items() if f"'{s}'" in flt or f"'{d['deviceName']}'" in flt]
            return {"items": items}
        if path == "/network-config/v1/sites":
            return {"items": [{"scopeId": "227", "scopeName": "Branch-Paris"}]}
        if path.startswith("/network-monitoring/v1/clients/"):
            return {"siteId": "227", "clientConnectionType": "Wired", "clientName": "pc"}
        for prefix, resp in self.responses.items():
            if path.startswith(prefix):
                return resp
        return {}


def _tool(module, auth, name):
    mcp = FastMCP("test")
    module.register(mcp, auth)
    return mcp._tool_manager.get_tool(name).fn


class TestTimeWindow(unittest.TestCase):
    def test_hours_and_clamp(self):
        s, e, note = time_window(1000, now=NOW, max_hours=720)
        self.assertEqual(e - s, dt.timedelta(hours=720))
        self.assertIn("clamped", note)

    def test_explicit_range_and_epoch(self):
        s, e, note = time_window(None, "2026-11-25T10:00:00Z", "1795694400000", now=NOW)
        self.assertEqual(s, dt.datetime(2026, 11, 25, 10, tzinfo=dt.timezone.utc))
        self.assertEqual(note, "")
        self.assertLess(s, e)

    def test_invalid(self):
        self.assertIsNone(time_window(None, "garbage", now=NOW)[0])
        self.assertIsNone(time_window(None, "2026-11-26T11:00:00Z", "2026-11-26T10:00:00Z", now=NOW)[0])

    def test_summarize_ignores_no_data_marker(self):
        samples = [{"data": [1], "timestamp": "a"}, {"data": [-1]}, {"data": [0], "timestamp": "c"}]
        st = summarize_series(samples, ["wan"], ignore_values=(-1.0,))["stats"]["wan"]
        self.assertEqual(st["avg"], 0.5)


class TestCatalogGuard(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.meta, cls.eps = api_catalog.load_catalog()

    def test_known_paths_accepted_and_encoded(self):
        enc, e, err = api_catalog.match_template(self.eps, "/network-monitoring/v1/aps/CN123/radios")
        self.assertIsNone(err)
        self.assertEqual(enc, "/network-monitoring/v1/aps/CN123/radios")
        enc, e, err = api_catalog.match_template(self.eps, "network-config/v1alpha1/vxlan/my%2Fvx")
        self.assertIsNone(err)
        self.assertEqual(enc, "/network-config/v1alpha1/vxlan/my%2Fvx")

    def test_rejects_traversal_unknown_and_query(self):
        for bad in ("/network-monitoring/v1/aps/../../network-config/v1alpha1/vxlan",
                    "/network-monitoring/v1/aps/%2e%2e/x",
                    "/network-monitoring/v1/nothing-here",
                    "/network-monitoring/v1/aps?limit=1",
                    "https://evil/network-monitoring/v1/aps"):
            self.assertIsNotNone(api_catalog.match_template(self.eps, bad)[2], bad)

    def test_catalog_is_get_only_and_covers_config(self):
        apis = {e["api"] for e in self.eps}
        self.assertIn("config", apis)
        self.assertIn("monitoring", apis)

    def test_central_api_get_masks_secrets(self):
        auth = _FakeAuth({"/network-config/v1alpha1/auth-servers": {"items": [{"name": "r", "shared-secret": "abc"}]}})
        out = json.loads(asyncio.run(_tool(api_catalog, auth, "central_api_get")(
            "/network-config/v1alpha1/auth-servers", {"limit": 5})))
        self.assertEqual(out["data"]["items"][0]["shared-secret"], "***")
        self.assertEqual(auth.calls[-1][1], {"limit": 5})


class TestEvents(unittest.TestCase):
    def test_device_context_resolves_site_and_type(self):
        auth = _FakeAuth({"/network-troubleshooting/v1/events": {"events": [
            {"timeAt": "t", "eventName": "LLDP", "category": "Connectivity", "bssid": None}], "next": None}})
        out = json.loads(asyncio.run(_tool(events_audit, auth, "get_events")(
            "SGABCD0001", category="Connectivity,System", hours=2)))
        path, params = auth.calls[-1]
        self.assertEqual(path, "/network-troubleshooting/v1/events")
        self.assertEqual(params["context-type"], "SWITCH")
        self.assertEqual(params["site-id"], "227")
        self.assertEqual(params["filter"], "category in ('Connectivity', 'System')")
        self.assertTrue(params["start-at"].endswith(".000Z"))
        self.assertEqual(out["events"], [{"timeAt": "t", "eventName": "LLDP", "category": "Connectivity"}])

    def test_site_and_client_context(self):
        auth = _FakeAuth({"/network-troubleshooting/v1/event-filters": {"eventNames": []}})
        asyncio.run(_tool(events_audit, auth, "get_events_summary")("branch-paris"))
        self.assertEqual(auth.calls[-1][1]["context-type"], "SITE")
        self.assertEqual(auth.calls[-1][1]["context-identifier"], "227")
        asyncio.run(_tool(events_audit, auth, "get_events_summary")("AA-BB-CC-DD-EE-FF"))
        self.assertEqual(auth.calls[-1][1]["context-type"], "WIRED_CLIENT")
        self.assertEqual(auth.calls[-1][1]["context-identifier"], "aa:bb:cc:dd:ee:ff")


class TestEventsFeedback(unittest.TestCase):
    EVENTS = {"events": [
        {"timeAt": "t1", "eventName": "Client DHCP Timeout", "sourceType": "Wireless Client", "description": "c"},
        {"timeAt": "t2", "eventName": "LLDP", "sourceType": "Switch", "description": "s"}], "next": None}
    FACETS = {"sourceTypes": [{"sourceType": "Wireless Client", "count": 600},
                              {"sourceType": "Switch", "count": 40},
                              {"sourceType": "Wired Client", "count": 2}]}

    def _auth(self):
        return _FakeAuth({"/network-troubleshooting/v1/event-filters": self.FACETS,
                          "/network-troubleshooting/v1/events": self.EVENTS})

    def test_timestamp_alias_keeps_time_and_reports_unknown(self):
        auth = self._auth()
        out = json.loads(asyncio.run(_tool(events_audit, auth, "get_events")(
            "SGABCD0001", fields="timestamp,eventName,bogus")))
        self.assertEqual(out["events"][0], {"timeAt": "t1", "eventName": "Client DHCP Timeout"})
        self.assertEqual(out["unknown_fields"], ["bogus"])
        out = json.loads(asyncio.run(_tool(events_audit, auth, "get_events")(
            "SGABCD0001", fields="description")))
        self.assertIn("timeAt", out["events"][0])

    def test_exclude_clients_is_server_side(self):
        auth = self._auth()
        out = json.loads(asyncio.run(_tool(events_audit, auth, "get_events")(
            "SGABCD0001", exclude_clients=True)))
        params = auth.calls[-1][1]
        self.assertEqual(params["filter"], "sourceType eq 'Switch'")
        self.assertEqual([e["eventName"] for e in out["events"]], ["LLDP"])
        self.assertEqual(out["excluded_source_types"], ["Wireless Client", "Wired Client"])

    def test_explicit_source_type_wins_over_exclude_clients(self):
        auth = self._auth()
        out = json.loads(asyncio.run(_tool(events_audit, auth, "get_events")(
            "SGABCD0001", exclude_clients=True, source_type="Wireless Client")))
        self.assertEqual(auth.calls[-1][1]["filter"], "sourceType eq 'Wireless Client'")
        self.assertEqual(out["returned"], 2)


class TestFirmwareVersions(unittest.TestCase):
    def test_version_key_and_status(self):
        vs = services_insights.version_status
        self.assertEqual(services_insights.version_key("FL.10.13.1040"), (10, 13, 1040))
        self.assertEqual(vs("FL.10.13.1040", "10.13.1040"), "up_to_date")
        self.assertEqual(vs("10.8.0.0_94533", "10.8.1.1"), "upgrade_available")
        self.assertEqual(vs("WC.16.11.0021", "WC.16.10.0025"), "ahead_of_recommended")
        self.assertEqual(vs("10.10.0.0", "10.9.2.1"), "ahead_of_recommended")
        self.assertEqual(vs("", "10.8.1.1"), "unknown")
        self.assertEqual(vs("WC.16.11.0030", None), "no_recommendation")
        self.assertEqual(vs("FL.10.19.0001AX", "10.19.0001"), "up_to_date")
        self.assertEqual(vs("10.8", "10.8.0.0"), "up_to_date")

    def test_filter_uses_real_versions_not_classification(self):
        items = [
            # Central says "up to date" but it is behind -> must be listed
            {"serialNumber": "A", "deviceType": "SWITCH", "firmwareVersion": "FL.10.13.1000",
             "recommendedVersion": "10.13.1040", "firmwareClassification": "Firmware up to date"},
            # Central says "security fixes" but it is already on the recommended -> excluded
            {"serialNumber": "B", "deviceType": "ACCESS_POINT", "firmwareVersion": "10.8.1.1_96846",
             "recommendedVersion": "10.8.1.1", "firmwareClassification": "Minimizing firmware security vulnerabilities"},
            {"serialNumber": "C", "deviceType": "GATEWAY", "firmwareVersion": "",
             "recommendedVersion": None, "firmwareClassification": None}]
        auth = _FakeAuth({"/network-services/v1/firmware-details": {"items": items, "total": 3}})
        out = json.loads(asyncio.run(_tool(services_insights, auth, "get_firmware_details")(
            only_upgrade_recommended=True)))
        self.assertEqual([d["serial"] for d in out["devices"]], ["A"])
        self.assertEqual(out["summary"]["classification_mismatches"], 1)
        out = json.loads(asyncio.run(_tool(services_insights, auth, "get_firmware_details")()))
        self.assertEqual(out["summary"]["by_version_status"],
                         {"upgrade_available": 1, "up_to_date": 1, "unknown": 1})
        items[2]["firmwareVersion"] = "10.8.1.2_97223"
        out = json.loads(asyncio.run(_tool(services_insights, auth, "get_firmware_details")()))
        self.assertEqual(out["summary"]["by_version_status"]["no_recommendation"], 1)
        self.assertEqual(out["summary"]["classification_mismatches"], 2)


class TestAudit(unittest.TestCase):
    def test_offset_is_one_based_page_and_absent_on_first_call(self):
        page = {"items": [{"auditId": str(i), "description": "x"} for i in range(100)], "total": 150}
        auth = _FakeAuth({"/network-services/v1/audits": page})
        asyncio.run(_tool(events_audit, auth, "get_audit_logs")(limit=150))
        calls = [p for path, p in auth.calls if path.endswith("/audits")]
        self.assertNotIn("offset", calls[0])
        self.assertEqual(calls[1]["offset"], 2)


class TestRouting(unittest.TestCase):
    def test_gateway_routes_with_prefix_lookup(self):
        routes = {"routes": {"routes": [
            {"prefix": "0.0.0.0", "length": 0}, {"prefix": "10.1.0.0", "length": 16},
            {"prefix": "192.168.1.0", "length": 24}]}}
        auth = _FakeAuth({"/network-monitoring/v1/routing-routes": routes})
        out = json.loads(asyncio.run(_tool(routing_monitoring, auth, "get_device_routing")(
            "CNGW000001", prefix="10.1.2.3")))
        self.assertEqual(auth.calls[-1][1]["device-type"], "GW")
        kept = [r["prefix"] for r in out["data"]["routes"]["routes"]]
        self.assertEqual(kept, ["0.0.0.0", "10.1.0.0"])

    def test_validation(self):
        fn = _tool(routing_monitoring, _FakeAuth(), "get_device_routing")
        self.assertIn("neighbor_address is required",
                      asyncio.run(fn("CNGW000001", protocol="bgp", view="learned_routes")))
        self.assertIn("only available for gateways and switches",
                      asyncio.run(fn("CNAP000001")))


class TestApTrend(unittest.TestCase):
    def test_radio_metric_needs_radio_and_sends_time_filter(self):
        auth = _FakeAuth({"/network-monitoring/v1/aps/": {"graph": {
            "keys": ["tx", "rx", "non_wifi_interference"], "samples": [{"data": [2, 1, 3]}]}}})
        fn = _tool(access_points_trends, auth, "get_access_point_trend")
        self.assertIn("radio_number", asyncio.run(fn("CNAP000001", "channel_utilization")))
        out = json.loads(asyncio.run(fn("CNAP000001", "channel_utilization", radio_number=1, hours=24)))
        path, params = auth.calls[-1]
        self.assertEqual(path, "/network-monitoring/v1/aps/CNAP000001/radios/1/channel-utilization-trends")
        self.assertIn("timestamp gt '", params["filter"])
        self.assertEqual(out["summary"]["stats"]["non_wifi_interference"]["max"], 3)


if __name__ == "__main__":
    unittest.main()

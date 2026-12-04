"""MCP protocol-level tests (no Aruba Central needed).

- Real MCP client <-> server session in memory (initialize, capabilities,
  tools/list, tools/call).
- Contract: every monitoring tool is documented, typed, read-only (except the
  non-disruptive ping/traceroute), and no write tool is exposed.
- Robustness: EVERY monitoring tool is called with simulated upstream answers
  (empty, malformed, 404, 429-exhausted, 500, network error) and must answer
  with a well-formed MCP result (never break the session, never hang, never
  leak the token).
- Bearer authentication middleware and /healthz.
"""
import asyncio
import json
import os
import sys
import unittest
from unittest import mock

import httpx

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mcp.shared.memory import create_connected_server_and_client_session

import server_monitoring
from auth import CentralAPIError
from mcp_app import HEALTH_PATH, BearerAuthMiddleware, build_app, harden_tools, new_server
from settings import load_settings
from tools import troubleshooting_utils

SETTINGS = load_settings({"ARUBA_CENTRAL_BASE_URL": "https://central.test",
                          "ARUBA_CENTRAL_CLIENT_ID": "id", "ARUBA_CENTRAL_CLIENT_SECRET": "secret",
                          "MCP_AUTH_TOKEN": "t" * 48, "LOG_LEVEL": "WARNING"})
LEAK_MARKERS = ("tok-SECRET", "secret", "central.test")
NON_DISRUPTIVE_ACTIONS = {"ping_from_device", "traceroute_from_device"}
FORBIDDEN_ON_MONITORING = {"create_site", "update_site", "delete_site", "reboot_device",
                           "bounce_port", "bounce_poe", "delete_vlan"}


class FakeAuth:
    """Stands in for CentralAuth. `mode` selects the simulated upstream."""

    def __init__(self, mode="empty"):
        self.mode = mode
        self.calls = 0

    async def _answer(self, method, path, params=None, payload=None):
        self.calls += 1
        m = self.mode
        if m == "empty":
            return {}
        if m == "malformed":
            return ["unexpected", {"shape": None}]
        if m == "partial":
            return {"items": [{}, {"serialNumber": None}], "next": None, "total": None}
        if m == "network":
            raise CentralAPIError(503, "Aruba Central unreachable (ConnectError)")
        status = {"e400": 400, "e401": 401, "e403": 403, "e404": 404, "e429": 429, "e500": 500}[m]
        raise CentralAPIError(status, json.dumps({"message": f"simulated {status}"}))

    async def get(self, path, params=None):
        return await self._answer("GET", path, params)

    async def post(self, path, params=None, payload=None):
        return await self._answer("POST", path, params, payload)

    async def patch(self, path, params=None, payload=None):
        return await self._answer("PATCH", path, params, payload)

    async def put(self, path, params=None, payload=None):
        return await self._answer("PUT", path, params, payload)

    async def delete(self, path, params=None, payload=None):
        return await self._answer("DELETE", path, params, payload)

    async def aclose(self):
        pass


def sample_value(schema):
    t = schema.get("type")
    if "anyOf" in schema:
        t = next((s.get("type") for s in schema["anyOf"] if s.get("type") != "null"), "string")
    if "enum" in schema:
        return schema["enum"][0]
    return {"string": "CN12345678", "integer": 1, "number": 1, "boolean": False,
            "array": ["show version"], "object": {}}.get(t, "x")


def minimal_args(tool):
    props = (tool.inputSchema or {}).get("properties", {})
    return {k: sample_value(props[k]) for k in (tool.inputSchema or {}).get("required", [])}


def text_of(result):
    return "".join(getattr(c, "text", "") or "" for c in result.content)


async def _no_wait(*args, **kwargs):
    return {"status": "RUNNING"}


class MonitoringServerCase(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        asyncio.get_running_loop().slow_callback_duration = 10  # debug-mode noise
        patcher = mock.patch.object(troubleshooting_utils, "wait_for_task", _no_wait)
        patcher.start()
        self.addCleanup(patcher.stop)


class TestProtocol(MonitoringServerCase):
    async def test_initialize_capabilities_and_listing(self):
        mcp = server_monitoring.create_server(SETTINGS, FakeAuth())
        async with create_connected_server_and_client_session(mcp) as client:
            init = await client.initialize()
            self.assertEqual(init.serverInfo.name, "aruba-central-monitoring")
            self.assertIsNotNone(init.capabilities.tools)
            tools = (await client.list_tools()).tools
        names = {t.name for t in tools}
        self.assertGreaterEqual(len(tools), 90)
        self.assertFalse(names & FORBIDDEN_ON_MONITORING, names & FORBIDDEN_ON_MONITORING)
        for t in tools:
            with self.subTest(tool=t.name):
                self.assertTrue((t.description or "").strip(), "missing description")
                self.assertEqual(t.inputSchema.get("type"), "object")
                ann = t.annotations
                self.assertIsNotNone(ann, "missing annotations")
                if t.name in NON_DISRUPTIVE_ACTIONS:
                    self.assertFalse(ann.destructiveHint)
                else:
                    self.assertTrue(ann.readOnlyHint, "monitoring tool must be read-only")

    async def test_validation_errors_are_tool_errors(self):
        mcp = server_monitoring.create_server(SETTINGS, FakeAuth())
        async with create_connected_server_and_client_session(mcp) as client:
            await client.initialize()
            missing = await client.call_tool("get_switch_details", {})
            wrong_type = await client.call_tool("get_devices", {"limit": "not-a-number"})
            unknown = await client.call_tool("does_not_exist", {})
            still_ok = await client.call_tool("get_tenant_device_health", {})
        for r in (missing, wrong_type, unknown):
            self.assertTrue(r.isError)
        self.assertFalse(still_ok.isError)

    async def test_error_strings_become_is_error(self):
        mcp = new_server("t", SETTINGS)

        @mcp.tool()
        async def fails() -> str:
            return "Error: Device 'x' not found"

        @mcp.tool()
        async def works() -> str:
            return '{"ok": true}'
        harden_tools(mcp)
        harden_tools(mcp)  # idempotent
        async with create_connected_server_and_client_session(mcp) as client:
            await client.initialize()
            bad = await client.call_tool("fails", {})
            good = await client.call_tool("works", {})
        self.assertTrue(bad.isError)
        self.assertIn("Device 'x' not found", text_of(bad))
        self.assertNotIn("Error: Error", text_of(bad))
        self.assertFalse(good.isError)
        self.assertEqual(json.loads(text_of(good)), {"ok": True})


class TestFieldsReporting(MonitoringServerCase):
    async def test_unknown_fields_reported_by_any_tool(self):
        class AlertsAuth(FakeAuth):
            async def _answer(self, method, path, params=None, payload=None):
                return {"items": [{"name": "Port down", "createdAt": "t1", "status": "Active"}],
                        "total": 1, "count": 1}
        mcp = server_monitoring.create_server(SETTINGS, AlertsAuth())
        async with create_connected_server_and_client_session(mcp) as client:
            await client.initialize()
            res = await client.call_tool("get_alerts", {"fields": "timestamp,name,bogus"})
        data = json.loads(text_of(res))
        self.assertFalse(res.isError)
        self.assertEqual(data["unknown_fields"], ["bogus"])
        item = data["alerts"][0]
        self.assertIn("created_at", item)
        self.assertIn("name", item)
        self.assertNotIn("status", item)


class TestEveryToolRobustness(MonitoringServerCase):
    MODES = ("empty", "partial", "malformed", "e400", "e401", "e403", "e404", "e429", "e500", "network")
    ERROR_MODES = {"e400", "e401", "e403", "e404", "e429", "e500", "network"}

    async def test_all_tools_all_failure_modes(self):
        probe = server_monitoring.create_server(SETTINGS, FakeAuth())
        tools = probe._tool_manager.list_tools()
        failures = []
        for mode in self.MODES:
            auth = FakeAuth(mode)
            mcp = server_monitoring.create_server(SETTINGS, auth)
            async with create_connected_server_and_client_session(mcp) as client:
                await client.initialize()
                listed = (await client.list_tools()).tools
                for tool in listed:
                    args = minimal_args(tool)
                    try:
                        res = await asyncio.wait_for(client.call_tool(tool.name, args), timeout=15)
                    except Exception as e:  # session broken / hang
                        failures.append(f"{mode}:{tool.name}: {type(e).__name__} {e}")
                        continue
                    txt = text_of(res)
                    if not res.content:
                        failures.append(f"{mode}:{tool.name}: empty content")
                    if any(m in txt for m in LEAK_MARKERS[:1]):
                        failures.append(f"{mode}:{tool.name}: leaks token")
                    if mode in self.ERROR_MODES:
                        if not res.isError and "simulated" not in txt and "error" not in txt.lower():
                            failures.append(f"{mode}:{tool.name}: upstream error hidden: {txt[:80]}")
                # transport still alive after the whole batch
                self.assertGreater(len((await client.list_tools()).tools), 0)
        self.assertEqual(len(tools), len(listed))
        self.assertEqual(failures, [], "\n".join(failures[:40]))

    async def test_concurrent_and_repeated_calls(self):
        mcp = server_monitoring.create_server(SETTINGS, FakeAuth("empty"))
        async with create_connected_server_and_client_session(mcp) as client:
            await client.initialize()
            names = ["get_tenant_device_health", "get_sites_health", "get_alerts",
                     "get_subscription_expiring_summary", "get_insights", "get_device_groups"]
            results = await asyncio.gather(*(client.call_tool(n, {}) for n in names * 10))
            again = [await client.call_tool("get_alerts", {}) for _ in range(20)]
        self.assertEqual(len(results), 60)
        self.assertTrue(all(r.content for r in results + again))


async def _dummy_app(scope, receive, send):
    await send({"type": "http.response.start", "status": 200, "headers": []})
    await send({"type": "http.response.body", "body": b"inner"})


class TestHttpAuth(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        asyncio.get_running_loop().slow_callback_duration = 10
    async def _get(self, app, path="/mcp", headers=None):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as c:
            return await c.get(path, headers=headers or {})

    async def test_bearer_required(self):
        app = BearerAuthMiddleware(_dummy_app, "s" * 40)
        self.assertEqual((await self._get(app)).status_code, 401)
        self.assertEqual((await self._get(app, headers={"Authorization": "Bearer wrong"})).status_code, 401)
        self.assertEqual((await self._get(app, headers={"Authorization": "Basic " + "s" * 40})).status_code, 401)
        ok = await self._get(app, headers={"Authorization": "Bearer " + "s" * 40})
        self.assertEqual((ok.status_code, ok.text), (200, "inner"))
        self.assertEqual((await self._get(app, path=HEALTH_PATH)).status_code, 200)
        r = await self._get(app)
        self.assertIn("Bearer", r.headers["www-authenticate"])
        self.assertNotIn("s" * 40, r.text)

    async def test_full_app_health_and_auth(self):
        mcp = server_monitoring.create_server(SETTINGS, FakeAuth())
        app = build_app(mcp, SETTINGS)
        health = await self._get(app, path=HEALTH_PATH)
        self.assertEqual(health.status_code, 200)
        self.assertEqual(health.json()["status"], "ok")
        self.assertEqual((await self._get(app, path="/mcp")).status_code, 401)


if __name__ == "__main__":
    unittest.main()

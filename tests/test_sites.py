import asyncio
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mcp.server.fastmcp import FastMCP

from tools import sites


class _FakeAuth:
    def __init__(self):
        self.calls = []

    async def _record(self, method, path, params=None, payload=None):
        self.calls.append((method, path, params, payload))
        return {"items": [], "total": 0}

    async def get(self, path, params=None):
        return await self._record("GET", path, params)

    async def delete(self, path, params=None, payload=None):
        return await self._record("DELETE", path, params, payload)


def _tool(auth, name):
    mcp = FastMCP("test")
    sites.register(mcp, auth)
    sites.register_writes(mcp, auth)
    return mcp._tool_manager.get_tool(name).fn


class TestSitesRoutes(unittest.TestCase):
    def test_get_sites_uses_v1(self):
        auth = _FakeAuth()
        asyncio.run(_tool(auth, "get_sites")())
        self.assertEqual(auth.calls[0][1], "/network-config/v1/sites")

    def test_delete_site_uses_v1_bulk_body(self):
        auth = _FakeAuth()
        out = asyncio.run(_tool(auth, "delete_site")(scope_id=" 123 "))
        method, path, params, payload = auth.calls[0]
        self.assertEqual((method, path), ("DELETE", "/network-config/v1/sites/bulk"))
        self.assertEqual(payload, {"items": [{"id": "123"}]})
        self.assertEqual(json.loads(out)["scope_id"], "123")


if __name__ == "__main__":
    unittest.main()

import asyncio
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mcp.server.fastmcp import FastMCP

from tools.config import subinterfaces

SWITCH = {"serialNumber": "SG03KN504Z", "deviceName": "Access2", "deviceType": "SWITCH",
          "deviceFunction": "Access Switch", "scopeId": "4582"}


class _FakeAuth:
    def __init__(self, device=SWITCH, listing=None):
        self.device = device
        self.listing = listing or {}
        self.calls = []

    async def get(self, path, params=None):
        if path.endswith("/device-inventory"):
            return {"items": [self.device] if self.device else []}
        self.calls.append(("GET", path, params, None))
        return self.listing

    async def post(self, path, params=None, payload=None):
        self.calls.append(("POST", path, params, payload))
        return {"httpStatusCode": 200}

    async def patch(self, path, params=None, payload=None):
        self.calls.append(("PATCH", path, params, payload))
        return {"httpStatusCode": 200}

    async def delete(self, path, params=None, payload=None):
        self.calls.append(("DELETE", path, params, payload))
        return {"httpStatusCode": 200}


def _run(auth, name, *args, **kwargs):
    mcp = FastMCP("test")
    subinterfaces.register(mcp, auth)
    return asyncio.run(mcp._tool_manager.get_tool(name).fn(*args, **kwargs))


class TestCreateSubInterface(unittest.TestCase):
    def test_sets_parent_routed_then_posts_composite_key(self):
        auth = _FakeAuth()
        out = json.loads(_run(auth, "create_sub_interface", "SG03KN504Z", "1/1/22", 100, 100,
                              "10.10.100.1/30", description="WAN", vrf="red"))
        (m1, p1, q1, b1), (m2, p2, q2, b2) = auth.calls
        self.assertEqual((m1, p1, b1), ("PATCH", subinterfaces.CONFIG_API_BASE
                                        + "/ethernet-interfaces/1%2F1%2F22", {"routing": True}))
        self.assertEqual(m2, "POST")
        self.assertEqual(p2, subinterfaces.CONFIG_API_BASE + "/sub-interfaces/1%2F1%2F22~100")
        self.assertEqual(q2, {"object-type": "LOCAL", "scope-id": "4582",
                              "device-function": "ACCESS_SWITCH"})
        self.assertEqual(b2, {"enable": True, "routing": True, "encapsulation-vlan-id": 100,
                              "ipv4": {"address": "10.10.100.1/30"},
                              "description": "WAN", "vrf-forwarding": "red"})
        self.assertEqual(out["sub_interface"], "1/1/22.100")

    def test_parent_untouched_when_disabled_and_dhcp_accepted(self):
        auth = _FakeAuth()
        _run(auth, "create_sub_interface", "SG03KN504Z", "1/1/22", 5, 50, "dhcp",
             set_parent_routed=False)
        self.assertEqual([c[0] for c in auth.calls], ["POST"])
        self.assertEqual(auth.calls[0][3]["ipv4"], {"address": "DHCP"})

    def test_rejects_bad_inputs_without_calling_api(self):
        for args in (("1/1/22.100", 100, 100, "10.0.0.1/30"),
                     ("1/1/22", 0, 100, "10.0.0.1/30"),
                     ("1/1/22", 100, 4095, "10.0.0.1/30"),
                     ("1/1/22", 100, 100, "10.0.0.1"),
                     ("1/1/22", 100, 100, "10.0.0.0/24")):
            auth = _FakeAuth()
            out = _run(auth, "create_sub_interface", "SG03KN504Z", *args)
            self.assertTrue(out.startswith("Error:"), (args, out))
            self.assertEqual(auth.calls, [])

    def test_rejects_unmanaged_switch(self):
        auth = _FakeAuth(device={**SWITCH, "deviceFunction": "-"})
        out = _run(auth, "create_sub_interface", "SG03KN504Z", "1/1/22", 100, 100, "10.0.0.1/30")
        self.assertIn("not config-managed", out)
        self.assertEqual(auth.calls, [])


class TestOtherSubInterfaceTools(unittest.TestCase):
    def test_get_formats_listing(self):
        auth = _FakeAuth(listing={"interface": [{
            "parent-name": "1/1/22", "id": 100, "encapsulation-vlan-id": 100,
            "ipv4": {"address": "10.10.100.1/30"}, "enable": True}]})
        out = json.loads(_run(auth, "get_sub_interfaces", "SG03KN504Z"))
        self.assertEqual(out["count"], 1)
        self.assertEqual(out["sub_interfaces"][0]["name"], "1/1/22.100")
        self.assertEqual(auth.calls[0][2]["view-type"], "LOCAL")

    def test_update_sends_only_given_fields(self):
        auth = _FakeAuth()
        _run(auth, "update_sub_interface", "SG03KN504Z", "1/1/22", 100, ipv4_address="10.1.1.1/31",
             enable=False)
        self.assertEqual(auth.calls[0][:2], ("PATCH", subinterfaces.CONFIG_API_BASE
                                             + "/sub-interfaces/1%2F1%2F22~100"))
        self.assertEqual(auth.calls[0][3], {"ipv4": {"address": "10.1.1.1/31"}, "enable": False})

    def test_update_requires_a_change(self):
        auth = _FakeAuth()
        self.assertIn("nothing to update",
                      _run(auth, "update_sub_interface", "SG03KN504Z", "1/1/22", 100))
        self.assertEqual(auth.calls, [])

    def test_delete_optionally_restores_parent(self):
        auth = _FakeAuth()
        _run(auth, "delete_sub_interface", "SG03KN504Z", "1/1/22", 100,
             restore_parent_access_vlan=1)
        (m1, p1, _, _), (m2, p2, _, b2) = auth.calls
        self.assertEqual((m1, p1), ("DELETE", subinterfaces.CONFIG_API_BASE
                                    + "/sub-interfaces/1%2F1%2F22~100"))
        self.assertEqual(m2, "PATCH")
        self.assertEqual(b2, {"routing": False,
                              "switchport": {"interface-mode": "ACCESS", "access-vlan": 1}})


if __name__ == "__main__":
    unittest.main()

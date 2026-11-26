import asyncio
import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mcp.server.fastmcp import FastMCP

from auth import CentralAPIError
from tools import troubleshooting, troubleshooting_utils as ts
from tools.config import device_actions
from tools.utils import resolve_device_records

MON = "/network-monitoring/v1"
TS = "/network-troubleshooting/v1"
STACK_ID = "4d1cfbb3-1a7b-4117-b8d2-fb1b4673da56"

INVENTORY = [
    {"deviceType": "SWITCH", "deviceName": "Paris-Access2", "serialNumber": "SGCX000001",
     "model": "6200", "siteName": "Paris", "stackId": None},
    {"deviceType": "SWITCH", "deviceName": "paris-stack", "serialNumber": "SGST000001",
     "model": "6200", "siteName": "Paris", "stackId": STACK_ID},
    {"deviceType": "SWITCH", "deviceName": "paris-stack", "serialNumber": "SGST000002",
     "model": "6200", "siteName": "Paris", "stackId": STACK_ID},
    {"deviceType": "SWITCH", "deviceName": "Lisbon-2930", "serialNumber": "CNAS000001",
     "model": "2930F", "siteName": "Lisbon", "stackId": None},
    {"deviceType": "ACCESS_POINT", "deviceName": "AP-1", "serialNumber": "CNAP000001",
     "model": "AP-615", "siteName": "Paris", "stackId": None},
    {"deviceType": "GATEWAY", "deviceName": "VPNC-1", "serialNumber": "CNGW000001",
     "model": "9004", "siteName": "DC", "stackId": None},
    {"deviceType": "GATEWAY", "deviceName": "VPNC-1", "serialNumber": "BAGW000002",
     "model": "7210", "siteName": None, "stackId": None},
]
SWITCH_TYPES = {"SGCX000001": "cx", STACK_ID: "cx", "CNAS000001": "pvos"}


def _not_found():
    return CentralAPIError(404, '{"message": "Device not found"}')


class FakeAuth:
    """
    Scripted Central API. `routes` maps (method, path) to a response, to an
    exception to raise, or to a list of those consumed one per call (the last
    one repeats). Inventory and switch-type lookups are served from the fixtures.
    """

    def __init__(self, routes=None):
        self.routes = routes or {}
        self.calls = []

    def posts(self):
        return [c for c in self.calls if c[0] == "POST"]

    async def _call(self, method, path, params=None, payload=None):
        self.calls.append((method, path, payload))
        if (method, path) in self.routes:
            resp = self.routes[(method, path)]
            if isinstance(resp, list):
                resp = resp.pop(0) if len(resp) > 1 else resp[0]
            if isinstance(resp, Exception):
                raise resp
            return resp
        if path == f"{MON}/device-inventory":
            flt = (params or {}).get("filter")
            if not flt:
                return {"items": INVENTORY}
            field, value = flt.split(" eq ")
            return {"items": [d for d in INVENTORY if d[field] == value.strip("'")]}
        if path.startswith(f"{MON}/switches/") and path.count("/") == 4:
            switch_type = SWITCH_TYPES.get(path.rsplit("/", 1)[-1])
            if switch_type:
                return {"switchType": switch_type}
        raise _not_found()

    async def get(self, path, params=None):
        return await self._call("GET", path, params)

    async def post(self, path, params=None, payload=None):
        return await self._call("POST", path, params, payload)


def run(coro):
    return asyncio.run(coro)


def tool(module, auth, name):
    mcp = FastMCP("test")
    module.register(mcp, auth)
    return mcp._tool_manager.get_tool(name).fn


def task_routes(family, device_id, test, states, task_id="task-1"):
    base = f"{TS}/{family}/{device_id}/{test}"
    return {
        ("POST", base): {"status": "INITIATED", "location": f"{base}/async-operations/{task_id}"},
        ("GET", f"{base}/async-operations/{task_id}"): states,
    }


class NoSleepTestCase(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.object(ts.asyncio, "sleep", new=mock.AsyncMock())
        patcher.start()
        self.addCleanup(patcher.stop)


class TestResolveTarget(NoSleepTestCase):
    def test_families(self):
        for ident, family in (("Paris-Access2", "cx"), ("CNAS000001", "aos-s"),
                              ("AP-1", "aps"), ("CNGW000001", "gateways")):
            target, err = run(ts.resolve_target(FakeAuth(), ident))
            self.assertIsNone(err)
            self.assertEqual(target["family"], family)

    def test_stack_member_is_addressed_by_stack_id(self):
        for ident in ("SGST000002", "paris-stack", "PARIS-STACK"):
            target, err = run(ts.resolve_target(FakeAuth(), ident))
            self.assertIsNone(err)
            self.assertEqual(target["api_ids"][0], STACK_ID)
            self.assertEqual(target["family"], "cx")

    def test_name_shared_by_distinct_devices_is_refused(self):
        target, err = run(ts.resolve_target(FakeAuth(), "VPNC-1"))
        self.assertIsNone(target)
        self.assertIn("BAGW000002, CNGW000001", err)

    def test_resolve_device_records_returns_every_match(self):
        records, err = run(resolve_device_records(FakeAuth(), "vpnc-1"))
        self.assertIsNone(err)
        self.assertEqual(len(records), 2)


class TestAsyncEngine(NoSleepTestCase):
    def _target(self, auth, ident="Paris-Access2"):
        target, err = run(ts.resolve_target(auth, ident))
        self.assertIsNone(err)
        return target

    def test_polls_until_completed(self):
        auth = FakeAuth(task_routes("cx", "SGCX000001", "ping", [
            {"status": "RUNNING", "progressPercent": 0},
            {"status": "COMPLETED", "output": {"packetLossPercent": "0"}, "failReason": None},
        ]))
        result, err = run(ts.run_test(auth, self._target(auth), "ping", {"destination": "8.8.8.8"}))
        self.assertIsNone(err)
        self.assertEqual(result["status"], "COMPLETED")
        self.assertEqual(result["output"], {"packetLossPercent": "0"})
        self.assertEqual(result["device"]["serial"], "SGCX000001")
        self.assertNotIn("hint", result)
        self.assertEqual(auth.posts()[0][2], {"destination": "8.8.8.8"})

    def test_still_running_when_wait_is_spent(self):
        auth = FakeAuth(task_routes("cx", "SGCX000001", "ping", [{"status": "RUNNING"}]))
        result, err = run(ts.run_test(auth, self._target(auth), "ping", {}, wait_s=0))
        self.assertIsNone(err)
        self.assertEqual((result["status"], result["task_id"]), ("RUNNING", "task-1"))
        self.assertIn("get_troubleshooting_result", result["hint"])

    def test_unsupported_test_is_refused_before_any_post(self):
        auth = FakeAuth()
        result, err = run(ts.run_test(auth, self._target(auth, "AP-1"), "cableTest", {}))
        self.assertIsNone(result)
        self.assertIn("not available", err)
        self.assertEqual(auth.posts(), [])

    def test_location_of_another_device_is_not_followed(self):
        base = f"{TS}/cx/SGCX000001/ping"
        auth = FakeAuth({("POST", base): {
            "location": f"{TS}/cx/OTHER/ping/async-operations/task-1"}})
        result, err = run(ts.run_test(auth, self._target(auth), "ping", {}))
        self.assertIsNone(result)
        self.assertIn("usable operation location", err)
        self.assertEqual([c for c in auth.calls if "async-operations" in c[1]], [])

    def test_offline_device_gets_a_clear_message(self):
        auth = FakeAuth({("POST", f"{TS}/cx/SGCX000001/ping"):
                         CentralAPIError(409, '{"message": "Device offline: SGCX000001"}')})
        result, err = run(ts.run_test(auth, self._target(auth), "ping", {}))
        self.assertIn("is offline", err)

    def test_falls_back_to_serial_when_stack_id_is_unknown(self):
        auth = FakeAuth(task_routes("cx", "SGST000001", "ping", [{"status": "COMPLETED"}]))
        result, err = run(ts.run_test(auth, self._target(auth, "SGST000001"), "ping", {}))
        self.assertIsNone(err)
        self.assertEqual(result["status"], "COMPLETED")
        self.assertEqual([c[1] for c in auth.posts()],
                         [f"{TS}/cx/{STACK_ID}/ping", f"{TS}/cx/SGST000001/ping"])

    def test_fetch_result_rejects_unsafe_task_reference(self):
        auth = FakeAuth()
        target = self._target(auth)
        for test, task_id in (("ping", "../../reboot"), ("ping/x", "task-1"), ("", "task-1")):
            result, err = run(ts.fetch_result(auth, target, test, task_id))
            self.assertIsNone(result)
            self.assertIsNotNone(err)
        self.assertEqual([c for c in auth.calls if c[1].startswith(TS)], [])


class TestValidation(unittest.TestCase):
    def test_destination(self):
        for ok in ("8.8.8.8", "2001:db8::1", "::1", "dns.google", "radius-1.corp.local."):
            self.assertIsNone(ts.validate_destination(ok), ok)
        for bad in ("", "8.8.8.8; reboot", "a b", "host|x", "$(id)", "-c", "a..b", "x" * 300):
            self.assertIsNotNone(ts.validate_destination(bad), bad)

    def test_show_commands(self):
        cmds, err = ts.normalize_show_commands(["  show version ", "show lldp neighbor-info"])
        self.assertEqual(cmds, ["show version", "show lldp neighbor-info"])
        for bad in (["configure terminal"], ["show version\nconfigure terminal"], ["show"],
                    ["show vlan {{vlan_id}}"], ["showx"], [], "show version",
                    ["show version"] * 21):
            self.assertIsNotNone(ts.normalize_show_commands(bad)[1], bad)

    def test_ports(self):
        self.assertEqual(ts.normalize_ports([" 1/1/5", "1/1/5", "GE 0/0/1", 8]),
                         (["1/1/5", "GE 0/0/1", "8"], None))
        for bad in ([], None, "1/1/5", ["1/1/5;reboot"], [""], ["a" * 40]):
            self.assertIsNotNone(ts.normalize_ports(bad)[1], bad)

    def test_family_options(self):
        supported = {"vrf": ("vrfName", {"cx"}), "use_ipv6": ("useIpv6", {"cx", "gateways"})}
        cx = {"family": "cx", "name": "sw", "serial": "S"}
        ap = {"family": "aps", "name": "ap", "serial": "A"}
        self.assertEqual(ts.family_options(cx, {"vrf": "mgmt", "use_ipv6": False}, supported),
                         ({"vrfName": "mgmt"}, None))
        fields, err = ts.family_options(ap, {"vrf": "mgmt", "use_ipv6": False}, supported)
        self.assertIsNone(fields)
        self.assertIn("'vrf' is not supported on access point", err)


class TestOutputHygiene(unittest.TestCase):
    SECRET_LINES = [
        "user admin group administrators password ciphertext AQBapSECRET1==",
        "radius-server host 10.1.1.1 key ciphertext AQBapSECRET2==",
        "tacacs-server host 10.1.1.2 key plaintext SECRET3",
        'radius-server host 10.0.0.5 key "SECRET4"',
        "snmp-server community SECRET5",
        'snmp-server community "SECRET6" unrestricted',
        "snmpv3 user mon auth sha auth-pass ciphertext SECRET7 priv aes priv-pass ciphertext SECRET8",
        "ntp authentication-key 1 md5 SECRET9",
        'password manager sha256 "SECRET10"',
        'password manager user-name "admin" sha1 "SECRET11"',
        " wpa-passphrase SECRET12",
        " key SECRET13",
        "mgmt-user admin root SECRET14",
        "mgmt-user admin SECRET15",
        "enable secret 5 SECRET16",
        "Shared-Secret : SECRET17",
        "virtual-controller-key SECRET18abcdef0123456789abcdef",
        'snmp-server host 10.1.1.1 community "SECRET19" trap-level all',
        "snmp-server host 10.1.1.1 trap version v2c community SECRET20",
        "snmp-server host 10.1.1.1 version 2c SECRET21 udp-port 162",
        "snmp-server user mon auth-prot sha SECRET22 priv-prot AES SECRET23",
    ]
    PLAIN_LINES = [
        "hostname Paris-Access2",
        "vlan 10",
        "ssh host-key rsa",
        "neighbor 10.0.0.1 send-community",
        "set community 65000:100",
        "interface 1/1/1",
        "    no shutdown",
        "key-chain OSPF",
        "Key Management : WPA2-Enterprise",
        "radius-server host 10.1.1.1",
        "ssh mgmt-auth public-key",
        "ssh host-key ecdsa-sha2-nistp256",
        "ssh public-key AAAAB3NzaC1yc2EAAAADAQABAAABAQ",
        "snmp-server trap enable wlsxNAccessPointIsUpTrap",
        "snmp-server host 10.1.1.1 version 3 monitor",
        "    hash sha2-256-128",
        'aaa authentication dot1x "default-psk"',
        "opmode wpa2-psk-aes",
    ]

    def test_secrets_are_masked(self):
        out = ts.redact_cli_output("\n".join(self.SECRET_LINES))
        self.assertNotIn("SECRET", out)
        self.assertEqual(out.count("\n"), len(self.SECRET_LINES) - 1)
        self.assertTrue(all("***" in line for line in out.splitlines()), out)

    def test_plain_lines_are_untouched(self):
        text = "\n".join(self.PLAIN_LINES)
        self.assertEqual(ts.redact_cli_output(text), text)

    def test_masking_never_crosses_a_line_break(self):
        self.assertEqual(ts.redact_cli_output("no password\nhostname sw1\nkey\nvlan 2"),
                         "no password\nhostname sw1\nkey\nvlan 2")

    def test_pem_block_is_collapsed(self):
        pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----"
        self.assertEqual(ts.redact_cli_output(f"a\n{pem}\nb"), "a\n<PEM block omitted>\nb")

    def test_show_results_are_redacted_and_truncated(self):
        state = {"status": "COMPLETED", "output": {"results": [
            {"command": "show running-config", "output": "password plaintext SECRET\n" + "x" * 900},
            {"command": "show clock", "output": "10:00"},
        ]}}
        target = {"family": "cx", "name": "sw", "serial": "S", "model": "6200",
                  "site": "Paris", "stack_id": None}
        results = ts.format_result(target, "showCommands", "t", state, 500)["output"]["results"]
        self.assertNotIn("SECRET", results[0]["output"])
        self.assertEqual((len(results[0]["output"]), results[0]["truncated"]), (500, True))
        self.assertEqual(results[1], {"command": "show clock", "output": "10:00"})


class TestDiagnosticTools(NoSleepTestCase):
    def test_ping_builds_the_family_payload(self):
        auth = FakeAuth(task_routes("cx", "SGCX000001", "ping", [{"status": "COMPLETED"}]))
        out = run(tool(troubleshooting, auth, "ping_from_device")(
            serial_number="Paris-Access2", destination=" 10.0.0.1 ", count=3, vrf="mgmt"))
        self.assertEqual(json.loads(out)["status"], "COMPLETED")
        self.assertEqual(auth.posts()[0][2],
                         {"destination": "10.0.0.1", "vrfName": "mgmt", "count": 3})

    def test_ping_refuses_bad_input_without_calling_the_device(self):
        ping = lambda auth, **kw: run(tool(troubleshooting, auth, "ping_from_device")(**kw))
        for kwargs in (
            {"serial_number": "AP-1", "destination": "10.0.0.1", "vrf": "mgmt"},
            {"serial_number": "AP-1", "destination": "10.0.0.1; reboot"},
            {"serial_number": "AP-1", "destination": "10.0.0.1", "count": 0},
            {"serial_number": "AP-1", "destination": "10.0.0.1", "packet_size": 9000},
        ):
            auth = FakeAuth()
            self.assertTrue(ping(auth, **kwargs).startswith("Error:"), kwargs)
            self.assertEqual(auth.posts(), [])

    def test_show_commands_catalog_filters(self):
        catalog = [
            {"categoryName": "Network", "count": 2,
             "commands": [{"command": "show lldp neighbor-info"}, {"command": "show arp"}]},
            {"categoryName": "Security", "count": 1, "commands": [{"command": "show radius-server"}]},
        ]
        auth = FakeAuth({("GET", f"{TS}/cx/SGCX000001/show-commands"): [catalog]})
        fn = tool(troubleshooting, auth, "get_supported_show_commands")
        overview = json.loads(run(fn(serial_number="Paris-Access2")))
        self.assertEqual(len(overview["categories"]), 2)
        self.assertNotIn("commands", overview)
        found = json.loads(run(fn(serial_number="Paris-Access2", search="LLDP")))["commands"]
        self.assertEqual(found, [{"category": "Network", "command": "show lldp neighbor-info"}])
        by_cat = json.loads(run(fn(serial_number="Paris-Access2", category="security")))["commands"]
        self.assertEqual([c["command"] for c in by_cat], ["show radius-server"])


class TestDeviceActions(NoSleepTestCase):
    INTERFACES = {"total": 2, "items": [{"name": "1/1/5", "uplink": False},
                                        {"name": "1/1/24", "uplink": True}]}

    def _auth(self, test, interfaces=INTERFACES):
        routes = task_routes("cx", "SGCX000001", test, [{"status": "COMPLETED"}])
        routes[("GET", f"{MON}/switches/SGCX000001/interfaces")] = interfaces
        return FakeAuth(routes)

    def test_bounce_port(self):
        auth = self._auth("portBounce")
        out = run(tool(device_actions, auth, "bounce_port")(
            serial_number="Paris-Access2", ports=["1/1/5"]))
        self.assertEqual(json.loads(out)["status"], "COMPLETED")
        self.assertEqual(auth.posts()[0][2], {"ports": ["1/1/5"]})

    def test_uplink_port_is_refused_unless_allowed(self):
        for name in ("bounce_port", "run_cable_test"):
            test = "portBounce" if name == "bounce_port" else "cableTest"
            auth = self._auth(test)
            fn = tool(device_actions, auth, name)
            out = run(fn(serial_number="Paris-Access2", ports=["1/1/5", "1/1/24"]))
            self.assertIn("uplink port(s) 1/1/24", out)
            self.assertEqual(auth.posts(), [])
            out = run(fn(serial_number="Paris-Access2", ports=["1/1/24"], allow_uplink=True))
            self.assertEqual(json.loads(out)["status"], "COMPLETED")

    def test_uplink_check_fails_closed(self):
        for interfaces in (CentralAPIError(500, "boom"), {"total": 0, "items": []},
                           {"total": 300, "items": [{"name": "1/1/5", "uplink": False}]}):
            auth = self._auth("portBounce", interfaces)
            out = run(tool(device_actions, auth, "bounce_port")(
                serial_number="Paris-Access2", ports=["1/1/5"]))
            self.assertIn("could not verify", out)
            self.assertEqual(auth.posts(), [])

    def test_cable_test_is_refused_on_a_gateway(self):
        auth = FakeAuth()
        out = run(tool(device_actions, auth, "run_cable_test")(
            serial_number="CNGW000001", ports=["GE 0/0/1"]))
        self.assertIn("not available", out)
        self.assertEqual(auth.posts(), [])

    def test_reboot(self):
        auth = FakeAuth({("POST", f"{TS}/aps/CNAP000001/reboot"):
                         {"status": "INITIATED", "startTime": "2026-11-18T10:00:00Z"}})
        out = json.loads(run(tool(device_actions, auth, "reboot_device")(serial_number="AP-1")))
        self.assertEqual((out["action"], out["status"]), ("reboot", "INITIATED"))
        self.assertEqual(out["device"]["serial"], "CNAP000001")
        self.assertEqual([c[1] for c in auth.posts()], [f"{TS}/aps/CNAP000001/reboot"])

    def test_reboot_refuses_an_ambiguous_name(self):
        auth = FakeAuth()
        out = run(tool(device_actions, auth, "reboot_device")(serial_number="VPNC-1"))
        self.assertIn("matches 2 different devices", out)
        self.assertEqual(auth.posts(), [])


if __name__ == "__main__":
    unittest.main()

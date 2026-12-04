import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tools.utils import (
    path_seg, odata_quote, ODataValueError, clamp_limit, to_json,
    validate_vlan_id, validate_ipv4, validate_ssid_name,
    validate_wpa_passphrase, normalize_mac, redact_secrets, select_fields,
)


class TestPathSeg(unittest.TestCase):
    def test_legit_values_unchanged(self):
        self.assertEqual(path_seg("SG30LNZ02R"), "SG30LNZ02R")
        self.assertEqual(path_seg("227102605762"), "227102605762")

    def test_traversal_is_encoded(self):
        out = path_seg("../tenant-device-health")
        self.assertNotIn("/", out)

    def test_strips_and_encodes(self):
        self.assertEqual(path_seg("  a b  "), "a%20b")


class TestOdataQuote(unittest.TestCase):
    def test_plain_value_ok(self):
        self.assertEqual(odata_quote("Branch-Paris"), "Branch-Paris")

    def test_single_quote_rejected(self):
        with self.assertRaises(ODataValueError):
            odata_quote("a' or '1'='1")

    def test_control_char_rejected(self):
        with self.assertRaises(ODataValueError):
            odata_quote("a\x00b")


class TestClampLimit(unittest.TestCase):
    def test_zero_and_negative_use_default(self):
        self.assertEqual(clamp_limit(0, default=100), 100)
        self.assertEqual(clamp_limit(-5, default=100), 100)

    def test_oversized_capped(self):
        self.assertEqual(clamp_limit(99999, maximum=1000), 1000)

    def test_valid_passthrough(self):
        self.assertEqual(clamp_limit(50), 50)

    def test_non_int_uses_default(self):
        self.assertEqual(clamp_limit("abc", default=100), 100)


class TestValidators(unittest.TestCase):
    def test_vlan_id(self):
        self.assertIsNone(validate_vlan_id(1))
        self.assertIsNone(validate_vlan_id(4094))
        self.assertIsNotNone(validate_vlan_id(0))
        self.assertIsNotNone(validate_vlan_id(4095))
        self.assertIsNotNone(validate_vlan_id("abc"))

    def test_ipv4(self):
        self.assertIsNone(validate_ipv4("192.0.2.10"))
        self.assertIsNotNone(validate_ipv4("999.1.1.1"))
        self.assertIsNotNone(validate_ipv4(""))

    def test_ssid_name(self):
        self.assertIsNone(validate_ssid_name("corp-wifi"))
        self.assertIsNotNone(validate_ssid_name(""))
        self.assertIsNotNone(validate_ssid_name("x" * 33))
        self.assertIsNotNone(validate_ssid_name("bad\x01name"))

    def test_wpa_passphrase(self):
        self.assertIsNone(validate_wpa_passphrase("12345678"))
        self.assertIsNotNone(validate_wpa_passphrase("short"))
        self.assertIsNotNone(validate_wpa_passphrase("x" * 64))
        self.assertIsNotNone(validate_wpa_passphrase("passw" + chr(0xF6) + "rd123"))


class TestNormalizeMac(unittest.TestCase):
    def test_formats(self):
        expected = "aa:bb:cc:dd:ee:ff"
        self.assertEqual(normalize_mac("AA:BB:CC:DD:EE:FF"), expected)
        self.assertEqual(normalize_mac("aabb.ccdd.eeff"), expected)
        self.assertEqual(normalize_mac("aabbccddeeff"), expected)
        self.assertEqual(normalize_mac("tpd_aabbccddeeff"), expected)

    def test_invalid_returned_stripped(self):
        self.assertEqual(normalize_mac("  not-a-mac  "), "not-a-mac")


class TestToJson(unittest.TestCase):
    def test_none_true_and_accents(self):
        out = to_json({"x": None, "ok": True, "n": chr(0xE9)})
        self.assertIn('"x": null', out)
        self.assertIn('"ok": true', out)
        self.assertIn(chr(0xE9), out)


class TestRedactSecrets(unittest.TestCase):
    def test_password_masked_metadata_kept(self):
        out = redact_secrets({"password": "s3cret", "secret-type": "wpa"})
        self.assertEqual(out["password"], "***")
        self.assertEqual(out["secret-type"], "wpa")

    def test_nested_under_secret_key_masked(self):
        out = redact_secrets({"psk": {"plaintext-value": "topsecret"}})
        self.assertEqual(out["psk"]["plaintext-value"], "***")

    def test_pem_collapsed(self):
        pem = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"
        out = redact_secrets({"cert": pem})
        self.assertIn("PEM", out["cert"])
        self.assertNotIn("AAAA", out["cert"])

    def test_snmp_community_masked_bgp_kept(self):
        self.assertEqual(redact_secrets({"community": "public"})["community"], "***")
        self.assertEqual(redact_secrets({"community": "65000:100"})["community"], "65000:100")


class TestSelectFields(unittest.TestCase):
    def test_empty_returns_all(self):
        items = [{"a": 1, "b": 2}]
        self.assertEqual(select_fields(items, ""), items)

    def test_restricts_to_named_fields(self):
        items = [{"a": 1, "b": 2, "c": 3}]
        self.assertEqual(select_fields(items, "a,c"), [{"a": 1, "c": 3}])

    def test_unknown_fields_ignored(self):
        self.assertEqual(select_fields([{"a": 1}], "a,zzz"), [{"a": 1}])

    def test_no_match_returns_full_item(self):
        # nested-list case: requested fields absent at top level -> keep full item
        item = {"stack_id": "x", "members": [{"serial": "S1"}]}
        self.assertEqual(select_fields([item], "serial,role"), [item])

    def test_non_dict_passthrough(self):
        self.assertEqual(select_fields(["a", 1], "x"), ["a", 1])

    def test_select_fields_time_alias_case_and_unknown_report(self):
        from tools.utils import UNKNOWN_FIELDS
        items = [{"name": "a", "created_at": "t1", "updated_at": "t2", "lastSeenAt": "t3", "status": "x"}]
        collector = {"unknown": [], "available": set()}
        tok = UNKNOWN_FIELDS.set(collector)
        try:
            out = select_fields(items, "timestamp,NAME,bogus")
        finally:
            UNKNOWN_FIELDS.reset(tok)
        self.assertEqual(out, [{"name": "a", "created_at": "t1", "updated_at": "t2", "lastSeenAt": "t3"}])
        self.assertEqual(collector["unknown"], ["bogus"])
        self.assertIn("status", collector["available"])
        self.assertEqual(select_fields([{"timeAt": 1, "x": 2}], "time_at"), [{"timeAt": 1}])


if __name__ == "__main__":
    unittest.main(verbosity=2)

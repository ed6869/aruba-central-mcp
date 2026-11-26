import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from settings import ConfigError, load_settings

BASE = {
    "ARUBA_CENTRAL_BASE_URL": "https://de1.api.central.arubanetworks.com/",
    "ARUBA_CENTRAL_CLIENT_ID": "cid",
    "ARUBA_CENTRAL_CLIENT_SECRET": "s3cr3t",
}


class TestSettings(unittest.TestCase):
    def test_minimal_and_defaults(self):
        s = load_settings(dict(BASE))
        self.assertEqual(s.base_url, "https://de1.api.central.arubanetworks.com")
        self.assertEqual(s.token_url, "https://sso.common.cloud.hpe.com/as/token.oauth2")
        self.assertEqual((s.mcp_port, s.max_retries, s.max_concurrency), (8001, 4, 8))
        self.assertNotIn("s3cr3t", repr(s))

    def test_all_missing_reported_at_once(self):
        with self.assertRaises(ConfigError) as cm:
            load_settings({"ARUBA_CENTRAL_BASE_URL": "http://insecure", "MCP_AUTH_TOKEN": "short",
                           "ARUBA_CENTRAL_HTTP_TIMEOUT": "x"}, require_mcp_auth=True)
        msg = str(cm.exception)
        for fragment in ("https://", "ARUBA_CENTRAL_CLIENT_ID", "ARUBA_CENTRAL_CLIENT_SECRET",
                         "at least 32", "ARUBA_CENTRAL_HTTP_TIMEOUT"):
            self.assertIn(fragment, msg)
        with self.assertRaises(ConfigError) as cm:
            load_settings({})
        msg = str(cm.exception)
        for name in ("ARUBA_CENTRAL_BASE_URL", "ARUBA_CENTRAL_CLIENT_ID", "ARUBA_CENTRAL_CLIENT_SECRET"):
            self.assertIn(name, msg)

    def test_legacy_aliases(self):
        s = load_settings({"CENTRAL_BASE_URL": "https://x.example", "GLP_CLIENT_ID": "a",
                           "GLP_CLIENT_SECRET": "b", "CENTRAL_CUSTOMER_ID": "c"})
        self.assertEqual((s.client_id, s.client_secret, s.customer_id), ("a", "b", "c"))

    def test_secret_from_file(self):
        with tempfile.NamedTemporaryFile("w", delete=False) as fh:
            fh.write("from-file\n")
        try:
            env = dict(BASE)
            del env["ARUBA_CENTRAL_CLIENT_SECRET"]
            env["ARUBA_CENTRAL_CLIENT_SECRET_FILE"] = fh.name
            self.assertEqual(load_settings(env).client_secret, "from-file")
            env["ARUBA_CENTRAL_CLIENT_SECRET_FILE"] = "/nonexistent/secret"
            with self.assertRaises(ConfigError):
                load_settings(env)
        finally:
            os.unlink(fh.name)

    def test_rejects_http_and_bad_numbers(self):
        for k, v in (("ARUBA_CENTRAL_BASE_URL", "http://insecure"),
                     ("ARUBA_CENTRAL_TOKEN_URL", "ftp://x"),
                     ("ARUBA_CENTRAL_HTTP_TIMEOUT", "abc"),
                     ("ARUBA_CENTRAL_MAX_CONCURRENCY", "0"),
                     ("MCP_AUTH_DISABLED", "maybe"),
                     ("LOG_LEVEL", "LOUD")):
            with self.subTest(k=k):
                with self.assertRaises(ConfigError):
                    load_settings({**BASE, k: v})

    def test_mcp_auth_required_and_strength(self):
        with self.assertRaises(ConfigError):
            load_settings(dict(BASE), require_mcp_auth=True)
        with self.assertRaises(ConfigError):
            load_settings({**BASE, "MCP_AUTH_TOKEN": "short"}, require_mcp_auth=True)
        s = load_settings({**BASE, "MCP_AUTH_TOKEN": "x" * 40}, require_mcp_auth=True)
        self.assertNotIn("x" * 40, repr(s))
        s = load_settings({**BASE, "MCP_AUTH_DISABLED": "true"}, require_mcp_auth=True)
        self.assertTrue(s.mcp_auth_disabled)

    def test_allowed_hosts_list(self):
        s = load_settings({**BASE, "MCP_ALLOWED_HOSTS": "mcp.example.com, localhost:*"})
        self.assertEqual(s.allowed_hosts, ("mcp.example.com", "localhost:*"))


if __name__ == "__main__":
    unittest.main()

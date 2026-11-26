"""CentralAuth / TokenManager against a simulated Aruba Central
(httpx.MockTransport): retries, 429, 5xx, 401 re-auth, invalid JSON,
network errors, concurrency, and secret/token confidentiality."""
import asyncio
import json
import logging
import os
import sys
import unittest
from urllib.parse import parse_qs

import httpx

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from auth import CentralAPIError, CentralAuth, CentralAuthError
from settings import load_settings

SECRET = "p&ss=w+rd%/ç"
TOKEN = "tok-AAAA-very-secret"


def make_settings(**over):
    env = {"ARUBA_CENTRAL_BASE_URL": "https://central.test",
           "ARUBA_CENTRAL_CLIENT_ID": "client-1",
           "ARUBA_CENTRAL_CLIENT_SECRET": SECRET,
           "ARUBA_CENTRAL_TOKEN_URL": "https://sso.test/token",
           "ARUBA_CENTRAL_MAX_RETRIES": "3"}
    env.update({k: str(v) for k, v in over.items()})
    return load_settings(env)


class Upstream:
    """Scriptable fake Central + SSO."""

    def __init__(self):
        self.token_calls = 0
        self.token_forms = []
        self.api_calls = []
        self.api_script = []      # list of callables(request) -> Response, consumed in order
        self.token_script = []
        self.default_api = lambda req: httpx.Response(200, json={"items": [1]})
        self.in_flight = 0
        self.max_in_flight = 0
        self.issued = 0

    async def handler(self, request: httpx.Request):
        if request.url.host == "sso.test":
            self.token_calls += 1
            self.token_forms.append(parse_qs(request.content.decode()))
            if self.token_script:
                return self.token_script.pop(0)(request)
            self.issued += 1
            return httpx.Response(200, json={"access_token": f"{TOKEN}-{self.issued}", "expires_in": 7200})
        self.api_calls.append(request)
        self.in_flight += 1
        self.max_in_flight = max(self.max_in_flight, self.in_flight)
        try:
            await asyncio.sleep(0.01)
            fn = self.api_script.pop(0) if self.api_script else self.default_api
            return fn(request)
        finally:
            self.in_flight -= 1


def build(**over):
    up = Upstream()
    auth = CentralAuth(make_settings(**over), transport=httpx.MockTransport(up.handler))
    auth._backoff = lambda attempt, retry_after: 0  # no real waiting in tests
    return up, auth


def run(coro):
    return asyncio.run(coro)


class TestToken(unittest.TestCase):
    def test_form_is_url_encoded_and_scope_optional(self):
        up, auth = build(ARUBA_CENTRAL_SCOPE="read")
        run(auth.get("/x"))
        form = up.token_forms[0]
        self.assertEqual(form["client_secret"], [SECRET])
        self.assertEqual(form["grant_type"], ["client_credentials"])
        self.assertEqual(form["scope"], ["read"])

    def test_single_refresh_under_concurrency_and_reuse(self):
        up, auth = build()

        async def many():
            await asyncio.gather(*(auth.get(f"/x/{i}") for i in range(25)))
            await auth.get("/again")
        run(many())
        self.assertEqual(up.token_calls, 1)
        self.assertEqual(len(up.api_calls), 26)

    def test_refresh_margin_triggers_early_renewal(self):
        up, auth = build(ARUBA_CENTRAL_TOKEN_REFRESH_MARGIN=600)
        up.token_script = [lambda r: httpx.Response(200, json={"access_token": "short", "expires_in": 300})] * 2

        async def two():
            await auth.get("/a")
            await auth.get("/b")
        run(two())
        self.assertEqual(up.token_calls, 2)

    def test_401_invalidates_and_retries_once(self):
        up, auth = build()
        up.api_script = [lambda r: httpx.Response(401, json={"message": "expired"})]
        self.assertEqual(run(auth.get("/x")), {"items": [1]})
        self.assertEqual(up.token_calls, 2)
        self.assertTrue(up.api_calls[1].headers["authorization"].endswith("-2"))

    def test_persistent_401_is_reported(self):
        up, auth = build()
        up.default_api = lambda r: httpx.Response(401, json={"message": "Unauthorized"})
        with self.assertRaises(CentralAPIError) as cm:
            run(auth.get("/x"))
        self.assertEqual(cm.exception.status_code, 401)
        self.assertEqual(up.token_calls, 2)

    def test_bad_credentials_error_is_explicit_and_secret_free(self):
        up, auth = build()
        up.token_script = [lambda r: httpx.Response(401, json={"error": "invalid_client",
                                                               "echo": SECRET})]
        with self.assertRaises(CentralAuthError) as cm:
            run(auth.get("/x"))
        msg = str(cm.exception)
        self.assertIn("ARUBA_CENTRAL_CLIENT_ID", msg)
        self.assertNotIn(SECRET, msg)

    def test_token_endpoint_unreachable_or_garbage(self):
        def boom(r):
            raise httpx.ConnectError("dns failure for sso.test", request=r)
        for script, status in (([boom], 503), ([lambda r: httpx.Response(200, text="<html>")], 502),
                               ([lambda r: httpx.Response(200, json={"no": "token"})], 502)):
            up, auth = build()
            up.token_script = list(script)
            with self.assertRaises(CentralAuthError) as cm:
                run(auth.get("/x"))
            self.assertEqual(cm.exception.status_code, status)
            self.assertNotIn("sso.test", str(cm.exception))


class TestRetries(unittest.TestCase):
    def test_429_retried_for_every_verb_with_retry_after(self):
        up, auth = build()
        up.api_script = [lambda r: httpx.Response(429, headers={"Retry-After": "0"})] * 2
        self.assertEqual(run(auth.post("/x", payload={"a": 1})), {"items": [1]})
        self.assertEqual(len(up.api_calls), 3)

    def test_5xx_retried_for_get_only(self):
        up, auth = build()
        up.api_script = [lambda r: httpx.Response(503)]
        self.assertEqual(run(auth.get("/x")), {"items": [1]})
        up, auth = build()
        up.api_script = [lambda r: httpx.Response(500, json={"message": "boom"})]
        with self.assertRaises(CentralAPIError) as cm:
            run(auth.post("/x"))
        self.assertEqual((cm.exception.status_code, len(up.api_calls)), (500, 1))

    def test_retries_exhausted(self):
        up, auth = build(ARUBA_CENTRAL_MAX_RETRIES=2)
        up.default_api = lambda r: httpx.Response(502)
        with self.assertRaises(CentralAPIError):
            run(auth.get("/x"))
        self.assertEqual(len(up.api_calls), 3)

    def test_network_error_and_timeout(self):
        for exc in (httpx.ConnectError, httpx.ReadTimeout):
            up, auth = build(ARUBA_CENTRAL_MAX_RETRIES=1)

            def fail(r, exc=exc):
                raise exc("upstream https://central.test/secret-path down", request=r)
            up.default_api = fail
            with self.assertRaises(CentralAPIError) as cm:
                run(auth.get("/x"))
            self.assertEqual(cm.exception.status_code, 503)
            self.assertNotIn("central.test", str(cm.exception))
            self.assertEqual(len(up.api_calls), 2)

    def test_client_errors_not_retried_and_sanitized(self):
        for status in (400, 403, 404):
            up, auth = build()
            up.default_api = lambda r, s=status: httpx.Response(s, json={"message": f"m{s}"})
            with self.assertRaises(CentralAPIError) as cm:
                run(auth.get("/x"))
            self.assertEqual(str(cm.exception), f"API error {status}: m{status}")
            self.assertEqual(len(up.api_calls), 1)

    def test_invalid_json_and_empty_body(self):
        up, auth = build()
        up.api_script = [lambda r: httpx.Response(200, text="not json"),
                         lambda r: httpx.Response(204)]

        async def go():
            with self.assertRaises(CentralAPIError) as cm:
                await auth.get("/x")
            self.assertEqual(cm.exception.status_code, 502)
            self.assertEqual(await auth.get("/x"), {})
        run(go())

    def test_concurrency_is_bounded(self):
        up, auth = build(ARUBA_CENTRAL_MAX_CONCURRENCY=3)

        async def many():
            await asyncio.gather(*(auth.get("/x") for _ in range(20)))
        run(many())
        self.assertLessEqual(up.max_in_flight, 3)

    def test_customer_header_only_when_configured(self):
        up, auth = build()
        run(auth.get("/x"))
        self.assertNotIn("x-customer-id", up.api_calls[0].headers)
        up, auth = build(ARUBA_CENTRAL_CUSTOMER_ID="cust")
        run(auth.get("/x"))
        self.assertEqual(up.api_calls[0].headers["x-customer-id"], "cust")

    def test_tokens_and_secret_never_logged(self):
        up, auth = build()
        up.api_script = [lambda r: httpx.Response(401), lambda r: httpx.Response(429)]
        with self.assertLogs("aruba_mcp", level=logging.DEBUG) as cm:
            run(auth.get("/x"))
        blob = "\n".join(cm.output)
        self.assertNotIn(TOKEN, blob)
        self.assertNotIn(SECRET, blob)

    def test_aclose_releases_client(self):
        up, auth = build()

        async def go():
            await auth.get("/x")
            await auth.aclose()
            self.assertIsNone(auth._client)
            await auth.get("/x")  # reopens transparently
            await auth.aclose()
        run(go())


if __name__ == "__main__":
    unittest.main()

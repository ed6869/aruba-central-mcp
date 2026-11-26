"""HTTP access to the Aruba Central (New Central) API for ONE tenant.

- TokenManager: OAuth2 client-credentials token kept in memory only, renewed
  ahead of expiry (configurable margin), single-flight under concurrency,
  invalidated on 401.
- CentralAuth: shared httpx client, bounded concurrency, retry with
  exponential backoff + jitter (429 for every verb, 5xx / transport errors
  for GET only), sanitized errors (no URL, header or token ever exposed).
"""
import asyncio
import json
import logging
import random
import time
import uuid

import httpx

from settings import Settings, load_dotenv_if_present, load_settings

logger = logging.getLogger("aruba_mcp.auth")


class CentralAPIError(Exception):
    """4xx/5xx from Central (or the token endpoint). The message is built from
    the upstream error body only, never from the request URL or headers."""

    def __init__(self, status_code: int, body: str = ""):
        self.status_code = status_code
        detail = ""
        try:
            data = json.loads(body)
            if isinstance(data, dict):
                detail = (data.get("message") or data.get("error_description")
                          or data.get("error") or data.get("errorCode") or "")
        except (ValueError, TypeError):
            pass
        if not detail and body:
            detail = body.strip()[:200]
        self.detail = str(detail)
        super().__init__(f"API error {status_code}" + (f": {self.detail}" if self.detail else ""))


class CentralAuthError(CentralAPIError):
    """The token could not be obtained (bad credentials, SSO unreachable...)."""


class TokenManager:
    """In-memory OAuth2 client-credentials token for one tenant."""

    def __init__(self, settings: Settings, client_factory):
        self._s = settings
        self._client_factory = client_factory
        self._token = None
        self._expiry = 0.0
        self._lock = asyncio.Lock()
        self.refresh_count = 0

    def _valid(self) -> bool:
        return bool(self._token) and time.time() < self._expiry - self._s.token_refresh_margin

    async def get_token(self) -> str:
        if self._valid():
            return self._token
        async with self._lock:
            # Another coroutine may have refreshed it while we waited.
            if self._valid():
                return self._token
            await self._fetch()
            return self._token

    def invalidate(self, token: str) -> None:
        """Drop `token` if it is still the current one (rejected upstream)."""
        if token and token == self._token:
            self._token = None
            self._expiry = 0.0

    async def _fetch(self) -> None:
        form = {"grant_type": "client_credentials",
                "client_id": self._s.client_id,
                "client_secret": self._s.client_secret}
        if self._s.scope:
            form["scope"] = self._s.scope
        client = await self._client_factory()
        try:
            r = await client.post(self._s.token_url, data=form,
                                  headers={"Accept": "application/json"})
        except httpx.TransportError as e:
            logger.error("token endpoint unreachable: %s", type(e).__name__)
            raise CentralAuthError(503, "authentication service unreachable "
                                        f"({type(e).__name__}); check network / ARUBA_CENTRAL_TOKEN_URL") from None
        if r.status_code in (400, 401, 403):
            logger.error("token request rejected status=%d", r.status_code)
            raise CentralAuthError(r.status_code, "authentication failed: the API client "
                                                  "credentials were rejected (check ARUBA_CENTRAL_CLIENT_ID / "
                                                  "ARUBA_CENTRAL_CLIENT_SECRET)")
        if r.status_code >= 400:
            raise CentralAuthError(r.status_code, "authentication service error")
        try:
            data = r.json()
            token = data["access_token"]
        except (ValueError, KeyError, TypeError):
            raise CentralAuthError(502, "authentication service returned an invalid response") from None
        try:
            expires_in = float(data.get("expires_in", 7200))
        except (TypeError, ValueError):
            expires_in = 7200.0
        self._token = token
        self._expiry = time.time() + expires_in
        self.refresh_count += 1
        logger.info("token obtained expires_in=%ds", int(expires_in))


class CentralAuth:
    _BACKOFF_BASE = 0.5   # seconds
    _BACKOFF_CAP = 8.0    # seconds
    _RETRY_AFTER_CAP = 30.0  # seconds

    def __init__(self, settings: Settings = None, transport: httpx.AsyncBaseTransport = None):
        if settings is None:
            # Convenience for ad-hoc scripts: read the local .env / environment.
            load_dotenv_if_present()
            settings = load_settings()
        self.settings = settings
        self.base_url = settings.base_url
        self._transport = transport
        self._client = None
        self._client_lock = asyncio.Lock()
        self._sem = asyncio.Semaphore(settings.max_concurrency)
        self.tokens = TokenManager(settings, self._get_client)

    async def _get_client(self) -> httpx.AsyncClient:
        if self._client is None:
            async with self._client_lock:
                if self._client is None:
                    self._client = httpx.AsyncClient(
                        timeout=self.settings.http_timeout,
                        limits=httpx.Limits(max_connections=max(10, self.settings.max_concurrency * 2),
                                            max_keepalive_connections=self.settings.max_concurrency),
                        transport=self._transport,
                        follow_redirects=False,
                    )
        return self._client

    async def aclose(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    async def get_token(self) -> str:
        return await self.tokens.get_token()

    def _headers(self, token: str) -> dict:
        h = {"Authorization": f"Bearer {token}",
             "Content-Type": "application/json",
             "Accept": "application/json"}
        if self.settings.customer_id:
            h["X-Customer-ID"] = self.settings.customer_id
        return h

    def _retry_after_seconds(self, r):
        value = r.headers.get("Retry-After")
        if not value:
            return None
        try:
            secs = float(value)
        except (TypeError, ValueError):
            return None
        if secs < 0:
            return None
        return min(secs, self._RETRY_AFTER_CAP)

    def _backoff(self, attempt: int, retry_after) -> float:
        if retry_after is not None:
            return retry_after
        delay = min(self._BACKOFF_CAP, self._BACKOFF_BASE * (2 ** attempt))
        return delay + random.uniform(0, delay / 2)  # noqa: S311 - jitter, not crypto

    async def _request(self, method: str, path: str,
                       params: dict = None, payload: dict = None) -> dict:
        """One API call with bounded concurrency, retry/backoff and a single
        re-authentication on 401. Returns parsed JSON ({} when empty)."""
        url = f"{self.base_url}{path}"
        idempotent = method == "GET"
        req_id = uuid.uuid4().hex[:8]
        max_retries = self.settings.max_retries
        reauthenticated = False
        attempt = 0
        while True:
            token = await self.tokens.get_token()
            client = await self._get_client()
            start = time.monotonic()
            try:
                async with self._sem:
                    r = await client.request(method, url, headers=self._headers(token),
                                             params=params or {},
                                             json=payload if payload is not None else None)
            except httpx.TransportError as e:
                logger.warning("api id=%s method=%s path=%s transport_error=%s attempt=%d",
                               req_id, method, path, type(e).__name__, attempt)
                if not idempotent or attempt >= max_retries:
                    raise CentralAPIError(503, f"Aruba Central unreachable ({type(e).__name__})") from None
                await asyncio.sleep(self._backoff(attempt, None))
                attempt += 1
                continue

            dur_ms = int((time.monotonic() - start) * 1000)
            if r.status_code == 401 and not reauthenticated:
                # Token revoked / expired early: renew once and replay.
                logger.warning("api id=%s method=%s path=%s status=401 re-authenticating",
                               req_id, method, path)
                self.tokens.invalidate(token)
                reauthenticated = True
                continue
            retryable = r.status_code == 429 or (idempotent and r.status_code in (500, 502, 503, 504))
            if retryable and attempt < max_retries:
                logger.warning("api id=%s method=%s path=%s status=%d dur_ms=%d attempt=%d retrying",
                               req_id, method, path, r.status_code, dur_ms, attempt)
                await asyncio.sleep(self._backoff(attempt, self._retry_after_seconds(r)))
                attempt += 1
                continue

            logger.info("api id=%s method=%s path=%s status=%d dur_ms=%d attempt=%d",
                        req_id, method, path, r.status_code, dur_ms, attempt)
            if r.status_code >= 400:
                raise CentralAPIError(r.status_code, r.text)
            if not r.content:
                return {}
            try:
                return r.json()
            except ValueError:
                raise CentralAPIError(502, "Aruba Central returned a non-JSON response") from None

    async def get(self, path: str, params: dict = None) -> dict:
        return await self._request("GET", path, params=params)

    async def post(self, path: str, params: dict = None, payload: dict = None) -> dict:
        return await self._request("POST", path, params=params, payload=payload or {})

    async def patch(self, path: str, params: dict = None, payload: dict = None) -> dict:
        return await self._request("PATCH", path, params=params, payload=payload or {})

    async def put(self, path: str, params: dict = None, payload: dict = None) -> dict:
        return await self._request("PUT", path, params=params, payload=payload or {})

    async def delete(self, path: str, params: dict = None, payload: dict = None) -> dict:
        return await self._request("DELETE", path, params=params, payload=payload)

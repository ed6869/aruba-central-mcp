"""Shared MCP runtime: HTTP app hardening and process lifecycle.

- harden_tools(): every tool answer starting with "Error" becomes a proper
  MCP error result (isError=true) so clients can tell failures from data.
- BearerAuthMiddleware: static bearer token required on the MCP endpoint
  (constant-time comparison); /healthz stays open for container probes.
- serve(): runs uvicorn, handles SIGTERM gracefully and closes the Central
  HTTP client on shutdown.
"""
import asyncio
import functools
import hmac
import json
import logging

import uvicorn
from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError
from mcp.server.transport_security import TransportSecuritySettings

from settings import Settings
from tools.utils import UNKNOWN_FIELDS
from version import __version__

logger = logging.getLogger("aruba_mcp.server")

HEALTH_PATH = "/healthz"


def configure_logging(level: str) -> None:
    logging.basicConfig(level=level,
                        format="%(asctime)s %(levelname)s %(name)s %(message)s")
    # httpx logs full request URLs (query strings may hold client MACs).
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)


def transport_security(settings: Settings) -> TransportSecuritySettings:
    """DNS-rebinding protection is enabled as soon as MCP_ALLOWED_HOSTS is set
    (it must then list every Host header the clients use)."""
    if not settings.allowed_hosts:
        return TransportSecuritySettings(enable_dns_rebinding_protection=False)
    return TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=list(settings.allowed_hosts),
        allowed_origins=list(settings.allowed_origins),
    )


def new_server(name: str, settings: Settings, instructions: str = "") -> FastMCP:
    return FastMCP(name, instructions=instructions or None, log_level=settings.log_level,
                   host=settings.mcp_host, port=settings.mcp_port,
                   transport_security=transport_security(settings))


def _error_text(result: str) -> str:
    text = result.strip()
    for prefix in ("Error:", "Error"):
        if text.startswith(prefix):
            return text[len(prefix):].strip() or "unknown error"
    return text


def _report_unknown_fields(result, collector):
    """Add unknown_fields / available_fields to a JSON object answer when the
    'fields' parameter named fields that do not exist."""
    unknown = list(dict.fromkeys(collector["unknown"]))
    if not unknown or not isinstance(result, str):
        return result
    try:
        data = json.loads(result)
    except ValueError:
        return result
    if not isinstance(data, dict) or "unknown_fields" in data:
        return result
    data["unknown_fields"] = unknown
    data["available_fields"] = sorted(collector["available"])
    return json.dumps(data, ensure_ascii=False, default=str)


def _wrap(original):
    @functools.wraps(original)
    async def wrapped(*args, **kwargs):
        collector = {"unknown": [], "available": set()}
        token = UNKNOWN_FIELDS.set(collector)
        try:
            result = await original(*args, **kwargs)
        finally:
            UNKNOWN_FIELDS.reset(token)
        if isinstance(result, str) and result.lstrip().startswith("Error"):
            raise ToolError(_error_text(result))
        return _report_unknown_fields(result, collector)

    wrapped._hardened = True
    return wrapped


def harden_tools(mcp: FastMCP) -> None:
    """Turn legacy 'Error: ...' string answers into MCP tool errors."""
    for tool in mcp._tool_manager.list_tools():
        if not getattr(tool.fn, "_hardened", False):
            tool.fn = _wrap(tool.fn)


def add_health_route(mcp: FastMCP, server_name: str) -> None:
    from starlette.responses import JSONResponse

    @mcp.custom_route(HEALTH_PATH, methods=["GET"])
    async def healthz(_request):
        return JSONResponse({"status": "ok", "server": server_name, "version": __version__})


class BearerAuthMiddleware:
    """Pure ASGI middleware: requires `Authorization: Bearer <token>`."""

    def __init__(self, app, token: str, exempt_paths=(HEALTH_PATH,)):
        self.app = app
        self._token = token.encode()
        self._exempt = set(exempt_paths)

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope.get("path") in self._exempt:
            return await self.app(scope, receive, send)
        provided = b""
        for k, v in scope.get("headers") or []:
            if k == b"authorization":
                if v[:7].lower() == b"bearer ":
                    provided = v[7:].strip()
                break
        if provided and hmac.compare_digest(provided, self._token):
            return await self.app(scope, receive, send)
        body = json.dumps({"error": "unauthorized",
                           "message": "missing or invalid bearer token"}).encode()
        await send({"type": "http.response.start", "status": 401,
                    "headers": [(b"content-type", b"application/json"),
                                (b"www-authenticate", b'Bearer realm="mcp"'),
                                (b"content-length", str(len(body)).encode())]})
        await send({"type": "http.response.body", "body": body})


def build_app(mcp: FastMCP, settings: Settings):
    app = mcp.streamable_http_app()
    if settings.mcp_auth_disabled:
        logger.warning("MCP endpoint authentication is DISABLED (MCP_AUTH_DISABLED=true)")
        return app
    return BearerAuthMiddleware(app, settings.mcp_auth_token)


def serve(mcp: FastMCP, settings: Settings, auth) -> None:
    app = build_app(mcp, settings)
    config = uvicorn.Config(app, host=settings.mcp_host, port=settings.mcp_port,
                            log_level=settings.log_level.lower(), proxy_headers=True,
                            forwarded_allow_ips="127.0.0.1", server_header=False,
                            timeout_graceful_shutdown=10, lifespan="on")
    server = uvicorn.Server(config)

    async def main():
        try:
            await server.serve()
        finally:
            await auth.aclose()
            logger.info("shutdown complete")

    logger.info("starting %s v%s on %s:%d (%d tools, auth=%s)", mcp.name, __version__,
                settings.mcp_host, settings.mcp_port, len(mcp._tool_manager.list_tools()),
                "disabled" if settings.mcp_auth_disabled else "bearer")
    asyncio.run(main())

"""Runtime configuration for one installation (= one customer tenant).

Every value comes from the environment (or a `<NAME>_FILE` pointing to a
Docker secret). Legacy variable names used by the first deployments are still
accepted as aliases so existing installations keep working.
"""
import os
from dataclasses import dataclass, field
from urllib.parse import urlparse

DEFAULT_TOKEN_URL = "https://sso.common.cloud.hpe.com/as/token.oauth2"


class ConfigError(Exception):
    """Raised when the configuration is missing or invalid."""


# canonical name -> legacy aliases (first match wins)
_ALIASES = {
    "ARUBA_CENTRAL_BASE_URL": ("CENTRAL_BASE_URL",),
    "ARUBA_CENTRAL_CLIENT_ID": ("GLP_CLIENT_ID",),
    "ARUBA_CENTRAL_CLIENT_SECRET": ("GLP_CLIENT_SECRET",),
    "ARUBA_CENTRAL_CUSTOMER_ID": ("CENTRAL_CUSTOMER_ID",),
}


def _raw(env, name):
    """Value of `name`, `<name>_FILE` (file content), or a legacy alias."""
    for key in (name,) + _ALIASES.get(name, ()):
        path = env.get(f"{key}_FILE")
        if path:
            try:
                with open(path, encoding="utf-8") as fh:
                    return fh.read().strip()
            except OSError as e:
                raise ConfigError(f"cannot read {key}_FILE ({path}): {e.strerror}") from None
        value = env.get(key)
        if value not in (None, ""):
            return value.strip()
    return ""


def _float(env, name, default, minimum, maximum):
    raw = _raw(env, name)
    if raw == "":
        return default
    try:
        v = float(raw)
    except ValueError:
        raise ConfigError(f"{name} must be a number (got '{raw}')") from None
    if not minimum <= v <= maximum:
        raise ConfigError(f"{name} must be between {minimum} and {maximum} (got {raw})")
    return v


def _bool(env, name, default=False):
    raw = _raw(env, name).lower()
    if raw == "":
        return default
    if raw in ("1", "true", "yes", "on"):
        return True
    if raw in ("0", "false", "no", "off"):
        return False
    raise ConfigError(f"{name} must be true or false (got '{raw}')")


def _list(env, name):
    return [x.strip() for x in _raw(env, name).split(",") if x.strip()]


def _https_url(name, value):
    u = urlparse(value)
    if u.scheme != "https" or not u.netloc:
        raise ConfigError(f"{name} must be an https:// URL (got '{value}')")
    return value.rstrip("/")


@dataclass(frozen=True)
class Settings:
    base_url: str
    client_id: str
    client_secret: str = field(repr=False)
    customer_id: str = ""
    token_url: str = DEFAULT_TOKEN_URL
    scope: str = ""
    http_timeout: float = 30.0
    max_retries: int = 4
    max_concurrency: int = 8
    token_refresh_margin: float = 300.0
    mcp_host: str = "127.0.0.1"
    mcp_port: int = 8001
    mcp_auth_token: str = field(default="", repr=False)
    mcp_auth_disabled: bool = False
    allowed_hosts: tuple = ()
    allowed_origins: tuple = ()
    log_level: str = "INFO"


def load_settings(env=None, require_mcp_auth=False, default_port=8001) -> Settings:
    """Build and validate the Settings. Raises ConfigError with every problem
    found so an operator can fix the .env in one pass."""
    env = os.environ if env is None else env
    errors = []

    def req(name):
        try:
            v = _raw(env, name)
        except ConfigError as e:
            errors.append(str(e))
            return ""
        if not v:
            errors.append(f"{name} is required")
        return v

    base_url = req("ARUBA_CENTRAL_BASE_URL")
    client_id = req("ARUBA_CENTRAL_CLIENT_ID")
    client_secret = req("ARUBA_CENTRAL_CLIENT_SECRET")
    kw = {}

    def opt(key, fn):
        try:
            kw[key] = fn()
        except ConfigError as e:
            errors.append(str(e))

    if base_url:
        try:
            base_url = _https_url("ARUBA_CENTRAL_BASE_URL", base_url)
        except ConfigError as e:
            errors.append(str(e))
    opt("token_url", lambda: _https_url("ARUBA_CENTRAL_TOKEN_URL",
                                        _raw(env, "ARUBA_CENTRAL_TOKEN_URL") or DEFAULT_TOKEN_URL))
    opt("customer_id", lambda: _raw(env, "ARUBA_CENTRAL_CUSTOMER_ID"))
    opt("scope", lambda: _raw(env, "ARUBA_CENTRAL_SCOPE"))
    opt("http_timeout", lambda: _float(env, "ARUBA_CENTRAL_HTTP_TIMEOUT", 30.0, 1, 300))
    opt("max_retries", lambda: int(_float(env, "ARUBA_CENTRAL_MAX_RETRIES", 4, 0, 10)))
    opt("max_concurrency", lambda: int(_float(env, "ARUBA_CENTRAL_MAX_CONCURRENCY", 8, 1, 100)))
    opt("token_refresh_margin", lambda: _float(env, "ARUBA_CENTRAL_TOKEN_REFRESH_MARGIN", 300.0, 0, 3600))
    opt("mcp_host", lambda: _raw(env, "MCP_HOST") or "127.0.0.1")
    opt("mcp_port", lambda: int(_float(env, "MCP_PORT", default_port, 1, 65535)))
    opt("mcp_auth_token", lambda: _raw(env, "MCP_AUTH_TOKEN"))
    opt("mcp_auth_disabled", lambda: _bool(env, "MCP_AUTH_DISABLED", False))
    opt("allowed_hosts", lambda: tuple(_list(env, "MCP_ALLOWED_HOSTS")))
    opt("allowed_origins", lambda: tuple(_list(env, "MCP_ALLOWED_ORIGINS")))
    opt("log_level", lambda: (_raw(env, "LOG_LEVEL") or "INFO").upper())

    if require_mcp_auth and not kw.get("mcp_auth_disabled"):
        tok = kw.get("mcp_auth_token", "")
        if not tok:
            errors.append("MCP_AUTH_TOKEN is required (or set MCP_AUTH_DISABLED=true "
                          "for a local-only test setup)")
        elif len(tok) < 32:
            errors.append("MCP_AUTH_TOKEN must be at least 32 characters "
                          "(generate one with: openssl rand -hex 32)")
    if kw.get("log_level") not in (None, "DEBUG", "INFO", "WARNING", "ERROR"):
        errors.append("LOG_LEVEL must be DEBUG, INFO, WARNING or ERROR")

    if errors:
        raise ConfigError("invalid configuration:\n  - " + "\n  - ".join(errors))
    return Settings(base_url=base_url, client_id=client_id, client_secret=client_secret, **kw)


def load_dotenv_if_present(path=None):
    """Load a local .env for non-Docker deployments (never overrides real
    environment variables)."""
    try:
        from dotenv import load_dotenv
    except ImportError:
        return
    path = path or os.environ.get("ENV_FILE") or os.path.join(os.getcwd(), ".env")
    if os.path.isfile(path):
        load_dotenv(path, override=False)

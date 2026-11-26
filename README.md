# MCP server – HPE Aruba Networking Central (monitoring)

[![ci](https://github.com/ed6869/aruba-central-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/ed6869/aruba-central-mcp/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

> **Independent community project.** It is not affiliated with, endorsed by or supported by Hewlett Packard Enterprise (HPE) or HPE Aruba Networking. "HPE", "Aruba" and "Aruba Central" are trademarks of their respective owners and are used here only to describe the API this software connects to. Provided "as is", without warranty: see [LICENSE](LICENSE).

A [Model Context Protocol](https://modelcontextprotocol.io) server that gives AI assistants (GitHub Copilot, Claude, custom agents…) **read-only** access to the monitoring data of **HPE Aruba Networking Central (New Central)**.

It exposes 94 tools:

- inventory and site health;
- clients and Wi-Fi;
- switches and gateways;
- events and audit trail;
- routing, trends and firmware;
- licenses, IDS/IPS and WIDS;
- non-disruptive diagnostics: ping, traceroute and `show` commands.

- **One installation = one customer = one Central tenant.** Each container has its own API URL, its own API credentials and its own token, which is kept in memory only.
- The image contains no configuration-changing tools.

---

## 1. Requirements

| Item | Details |
|---|---|
| Host | Linux x86_64 or ARM64 with Docker Engine 24+ and the `docker compose` plugin |
| Outbound network | HTTPS (443) to the Central API gateway of your cluster and to `sso.common.cloud.hpe.com` |
| Central | An **API client** (HPE GreenLake → *Manage Workspace* → *Personal API clients*) with access to the HPE Aruba Networking Central service. Read-only permissions are recommended. |

## 2. Installation (5 minutes)

```bash
mkdir aruba-central-mcp && cd aruba-central-mcp
curl -fsSLO https://raw.githubusercontent.com/ed6869/aruba-central-mcp/main/docker-compose.yml
curl -fsSL  https://raw.githubusercontent.com/ed6869/aruba-central-mcp/main/.env.example -o .env
chmod 600 .env
```

Edit `.env` and set at least:

| Variable | Required | Description |
|---|---|---|
| `ARUBA_CENTRAL_BASE_URL` | yes | API gateway URL of **your** cluster, e.g. `https://de1.api.central.arubanetworks.com` |
| `ARUBA_CENTRAL_CLIENT_ID` | yes | API client ID |
| `ARUBA_CENTRAL_CLIENT_SECRET` | yes | API client secret |
| `MCP_AUTH_TOKEN` | yes | Token that MCP clients must present. Generate it with `openssl rand -hex 32` |
| `ARUBA_CENTRAL_CUSTOMER_ID` | no | Only if your workspace requires the `X-Customer-ID` header |
| `MCP_ALLOWED_HOSTS` | recommended | Public host name(s) used by clients, e.g. `mcp.example.com,localhost:*,127.0.0.1:*` (enables DNS-rebinding protection) |

Start and check:

```bash
docker compose up -d
docker compose ps                       # STATUS must show (healthy)
curl http://127.0.0.1:8001/healthz      # {"status":"ok",...}
docker compose logs -f                  # "token obtained" on the first tool call
```

If the configuration is invalid, the container exits immediately and lists **every** setting to fix (`docker compose logs`).

### Option: Docker secrets instead of `.env`

```bash
mkdir -p secrets && chmod 700 secrets
printf '%s' 'YOUR_CLIENT_SECRET' > secrets/central_client_secret
openssl rand -hex 32 | tr -d '\n' > secrets/mcp_auth_token
# the container runs as uid 10001: give it (and only it) read access
sudo chown 10001:10001 secrets/* && sudo chmod 400 secrets/*
# remove ARUBA_CENTRAL_CLIENT_SECRET and MCP_AUTH_TOKEN from .env, then:
docker compose -f docker-compose.yml -f docker-compose.secrets.yml up -d
```

You can also supply any variable through a file with `<NAME>_FILE=/path`.

## 3. Network exposure and TLS

By default the port is published on `127.0.0.1:8001` only. For network access, put a TLS reverse proxy (nginx, Traefik, Caddy…) in front of the container and set `MCP_ALLOWED_HOSTS` to the public name. nginx example:

```nginx
location /mcp {
    proxy_pass http://127.0.0.1:8001/mcp;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header Connection "";
    proxy_buffering off;
    proxy_read_timeout 3600s;
}
```

Never expose port 8001 directly to the Internet.

## 4. Connecting an MCP client

- **Transport**: *Streamable HTTP*
- **URL**: `https://<your-host>/mcp` (or `http://127.0.0.1:8001/mcp` locally)
- **Header**: `Authorization: Bearer <MCP_AUTH_TOKEN>`

VS Code example (`.vscode/mcp.json`). The token is prompted once and then stored securely by VS Code:

```json
{
  "inputs": [{ "id": "aruba-mcp-token", "type": "promptString", "description": "Aruba Central MCP token", "password": true }],
  "servers": {
    "aruba-central-monitoring": {
      "type": "http",
      "url": "https://mcp.example.com/mcp",
      "headers": { "Authorization": "Bearer ${input:aruba-mcp-token}" }
    }
  }
}
```

## 5. Advanced settings

| Variable | Default | Purpose |
|---|---|---|
| `ARUBA_CENTRAL_TOKEN_URL` | `https://sso.common.cloud.hpe.com/as/token.oauth2` | OAuth2 token endpoint (client_credentials) |
| `ARUBA_CENTRAL_SCOPE` | *(empty)* | OAuth2 scope, if your environment requires one |
| `ARUBA_CENTRAL_HTTP_TIMEOUT` | `30` | HTTP timeout in seconds |
| `ARUBA_CENTRAL_MAX_RETRIES` | `4` | Retries on 429, 5xx and network errors (exponential backoff, honours `Retry-After`) |
| `ARUBA_CENTRAL_MAX_CONCURRENCY` | `8` | Maximum concurrent requests to Central |
| `ARUBA_CENTRAL_TOKEN_REFRESH_MARGIN` | `300` | Renew the token this many seconds before it expires |
| `MCP_ALLOWED_ORIGINS` | *(empty)* | Allowed browser origins |
| `LOG_LEVEL` | `INFO` | `DEBUG`, `INFO`, `WARNING` or `ERROR` |
| `MCP_AUTH_DISABLED` | `false` | **Local tests only**: disables the MCP token |

The legacy variable names `CENTRAL_BASE_URL`, `GLP_CLIENT_ID`, `GLP_CLIENT_SECRET` and `CENTRAL_CUSTOMER_ID` are still accepted.

## 6. Upgrade and rollback

```bash
# upgrade: set MCP_VERSION in .env (e.g. 1.1.0)
docker compose pull && docker compose up -d
# rollback: set MCP_VERSION back to the previous version
docker compose pull && docker compose up -d
```

The container stores no data, so upgrades and rollbacks are safe. Image tags:

- `X.Y.Z` (immutable);
- `X.Y` (latest patch);
- `latest`.

See [CHANGELOG.md](CHANGELOG.md).

## 7. Security summary

- Non-root user (uid 10001), read-only filesystem, `cap_drop: ALL` and `no-new-privileges`.
- The Central token lives in memory only. It never appears in logs, tool results or error messages.
- Every tool is read-only, except ping and traceroute, which are non-disruptive. `central_api_get` only accepts GET endpoints documented by HPE.
- Secrets found in configuration data are masked (`***`).

## 8. Troubleshooting

| Symptom | Likely cause |
|---|---|
| The container keeps restarting | Invalid configuration: `docker compose logs` lists the faulty settings |
| `cannot read ..._FILE (...): Permission denied` | Secret files not readable by uid 10001: `sudo chown 10001:10001 secrets/* && sudo chmod 400 secrets/*` |
| `authentication failed: the API client credentials were rejected` | Wrong client ID or secret, or the API client was expired or deleted |
| `authentication service unreachable` | No outbound HTTPS to `sso.common.cloud.hpe.com` (proxy, firewall) |
| HTTP 401 on the MCP client | `Authorization: Bearer` header missing or different from `MCP_AUTH_TOKEN` |
| HTTP 421 / "Invalid Host header" | The host name used by the client is not in `MCP_ALLOWED_HOSTS` |
| Recurring `API error 429` | Central API rate limit reached: lower `ARUBA_CENTRAL_MAX_CONCURRENCY` |

---

Developers: see [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) (tests, build, release).

## License

[MIT](LICENSE). Issues and pull requests are welcome.

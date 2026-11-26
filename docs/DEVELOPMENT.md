# Development, testing and release

## Layout

| Path | Purpose |
|---|---|
| `settings.py` | Configuration of one installation (`ARUBA_CENTRAL_*` variables, `*_FILE` secrets, validation) |
| `auth.py` | `TokenManager` (in-memory OAuth2, single-flight refresh, re-auth on 401) and `CentralAuth` (HTTP client, retry/backoff, bounded concurrency) |
| `mcp_app.py` | MCP runtime: bearer auth, `/healthz`, `isError` error contract, graceful shutdown |
| `server_monitoring.py` | Monitoring profile (the distributed Docker image) |
| `server_config.py` | Config profile (read + write); internal use, **not shipped in the image** |
| `tools/` | Tool implementations (`tools/config/` = write tools, excluded from the image) |
| `tests/` | Automated suite; needs no real Aruba Central |
| `qa/qa_live_monitoring.py` | **Optional** live integration battery against a real tenant (read-only) |

## Tests

```bash
python3.11 -m venv .venv && .venv/bin/pip install --no-deps --require-hashes -r requirements.lock
make test                 # = .venv/bin/python -m unittest discover -s tests
```

The suite covers:

- **Configuration:** required settings, legacy aliases, `*_FILE` secrets, https enforcement.
- **Token management:** concurrency, early refresh, 401 handling, rejected credentials, unreachable SSO.
- **Retries:** 429, 5xx, timeouts, invalid JSON.
- **Confidentiality:** no token or secret ever appears in logs.
- **MCP protocol, in memory:** initialisation, capabilities, discovery, parameter validation.
- **Robustness:** **every tool** is called against 10 simulated upstream behaviours.
- **Concurrency.**
- **HTTP authentication.**

**Optional** live tests against a real tenant. They are read-only and never run by default. `QA_SITE` selects the site; it defaults to the site with the most devices.

```bash
MCP_AUTH_TOKEN=... QA_SITE=MySite .venv/bin/python qa/qa_live_monitoring.py --url http://127.0.0.1:8001/mcp
```

You can also run the battery from the image itself:

```bash
docker run --rm -i --network container:<container> -e MCP_AUTH_TOKEN=... \
  --entrypoint python <image> - --url http://127.0.0.1:8001/mcp < qa/qa_live_monitoring.py
```

## Versioning

[SemVer](https://semver.org), defined in `version.py`:

- **MAJOR**: breaking change (tool removed or renamed, new required variable);
- **MINOR**: new tools or parameters;
- **PATCH**: fixes.

Each release is tagged `X.Y.Z`, `X.Y` and `latest`. Customers pin `X.Y.Z`, or `X.Y` to receive fixes automatically. Every change is recorded in `CHANGELOG.md`.

## Build and release

**Automated release (recommended).** `.github/workflows/ci.yml` runs the tests and pip-audit on every push, then publishes `ghcr.io/ed6869/aruba-central-mcp-monitoring` (amd64 + arm64, with SBOM and provenance):

- every push to `main` publishes a `sha-<commit>` tag;
- every `vX.Y.Z` tag publishes `X.Y.Z`, `X.Y` and `latest`.

The workflow uses the repository's `GITHUB_TOKEN`, so no personal token is needed.

Release steps:

1. Run `make test` and `make audit` (pip-audit on the lockfile).
2. Bump `version.py` and update `CHANGELOG.md`.
3. Run `git commit`, then `git tag vX.Y.Z` (CI checks that the tag matches `version.py`).
4. Run `git push && git push --tags`.

Manual alternative:

```bash
make image                            # local build (host architecture)
make test-image                       # checks the image refuses an empty configuration
make publish REGISTRY=ghcr.io/ed6869  # buildx multi-arch, pushes X.Y.Z, X.Y, latest
```

Rollback on the publisher side: never overwrite a published `X.Y.Z`; release `X.Y.Z+1` instead. If needed, point `X.Y` and `latest` back to the previous version with `docker buildx imagetools create`.

## Dependencies

`requirements.in` holds the allowed version ranges. `requirements.lock` holds the pinned versions **with hashes**, and it is the file the image installs. To regenerate it:

```bash
pip-compile --generate-hashes --strip-extras -o requirements.lock requirements.in && make audit
```

## API catalog

`tools/data/central_get_catalog.json` (used by `list_central_api_endpoints` / `central_api_get`) is rebuilt with `python tools/data/build_catalog.py`.

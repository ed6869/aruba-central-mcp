# Changelog

## 1.0.2 - 2026-12-04
### Fixed
- `fields` parameter (all 44 tools that have it): the same defect as `get_events` in 1.0.1 existed everywhere. A name that did not match exactly was dropped silently, so asking for `timestamp` lost `created_at` / `connected_at` / `last_seen_at`... Field names are now matched case / underscore insensitively, `timestamp` / `time` / `date` select the record's time fields, and unknown names are returned as `unknown_fields` with the list of `available_fields`.

## 1.0.1 - 2026-12-04
Field feedback fixes.

### Fixed
- `get_firmware_details`: `only_upgrade_recommended` now compares the installed version with the recommended version instead of trusting Central's classification (which can disagree with the real versions). New `version_status` field (`upgrade_available` / `up_to_date` / `ahead_of_recommended` / `no_recommendation` / `unknown`), `classification_mismatches` count in the summary; Central's label is kept as `central_classification`.
- `get_events`: the `fields` filter silently dropped the timestamp when an unexpected name was used (`timestamp` instead of `timeAt`). Common aliases are now accepted, `timeAt` is always returned, and unknown field names are reported.

### Added
- `get_events(exclude_clients=true)`: drops the (very verbose) client events server-side, for infrastructure questions such as "what happened on site X last night".

## 1.0.0 - 2026-11-26
First distributable release (monitoring profile, Docker).

### Security
- Bearer-token authentication on the MCP endpoint (`MCP_AUTH_TOKEN`), constant-time check; `/healthz` stays open.
- DNS-rebinding protection driven by `MCP_ALLOWED_HOSTS`.
- Monitoring profile no longer exposes `create_site` / `update_site` / `delete_site`.
- Dependencies upgraded and locked with hashes (mcp 1.30.0, starlette 1.10.0...): 0 known vulnerabilities (was 60).
- Container runs as non-root, read-only filesystem, no capabilities.
- WLAN creation response is secret-masked; PATCH→POST fallback limited to "object does not exist".

### Reliability
- New `settings` module: `ARUBA_CENTRAL_*` variables (legacy names still accepted), `*_FILE` secrets, fail-fast validation listing every problem.
- New `TokenManager`: URL-encoded token request, configurable refresh margin and token URL / scope, single refresh under concurrency, invalidate + retry once on 401, explicit authentication errors.
- Configurable timeout / retries / max concurrency; HTTP client closed on shutdown; graceful SIGTERM.
- Tool errors are returned as MCP errors (`isError: true`).
- Troubleshooting polling now honours its deadline.

### Tools
- 17 new monitoring tools (events, audit, routing, firmware, insights, WIDS, IDPS, licenses, app visibility, top APs, gateway/switch trends, config health, device groups, API catalog + guarded generic GET).
- `get_access_point_trend`: time range + radio metrics; rx/tx inversion fixed.

### Tests
- Offline suite: settings, token manager, retries, MCP end-to-end, every tool × 10 simulated upstream behaviours, concurrency, HTTP auth.

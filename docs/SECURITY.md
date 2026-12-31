# Security

Authorized use only. Do not point RedStrike at systems you are not permitted to test.
See the notice at the top of the [README](../README.md).

## Never Commit

These must stay off git (already gitignored where applicable):

| Item | Why |
|---|---|
| `scope.yaml` | Your real target IP/CIDRs and domains |
| Engagement seed JSON with real passwords | Credential material and NT hashes |
| `--api-key` values / `REDSTRIKE_API_KEY` | Access to the API and FastMCP server |
| SSH private keys (`REDSTRIKE_WINDOWS_SSH_KEY`, `REDSTRIKE_LINUX_SSH_KEY`) | Windows/Linux target host access |
| Mythic credentials (`MYTHIC_USERNAME` / `MYTHIC_PASSWORD` / `MYTHIC_API_KEY`), `MERIDIAN_API_KEY` | C2 teamserver access |
| `C2STACK_PORTAL_URL` with embedded credentials | Flight Control portal access |
| Ledger/rate-limit state under `~/.redstrike` | Earned credential material |
| `.env`, `.pypirc`, `dist/` | Secrets and build artifacts |
| Custom engagement graphs with real target names | Customer infrastructure data |

The tracked seed `redstrike/data/seed.example.json` uses the placeholder password `CHANGE_ME` on
purpose. Replace it only in a **local** copy.

## API Keys & Network Trust

- Generate a key locally (`secrets.token_urlsafe(32)`). See [SETUP.md](SETUP.md).
- Documentation uses `$REDSTRIKE_API_KEY`. That is an environment placeholder, not a committed secret.
- Bind the API to `127.0.0.1` unless you have a deliberate network exposure plan.
- Non-loopback callers must send `X-API-Key` when `--api-key` is configured.
- FastMCP refuses remote plain `http://` API URLs; use HTTPS off-box.
- Served C2 routes use operator-configured destinations (`C2STACK_PORTAL_URL`,
  `REDSTRIKE_C2_MYTHIC_ENDPOINT`, or `REDSTRIKE_C2_MERIDIAN_COMMAND`) and reject
  different endpoint values from request JSON. Do not place credentials in
  request-supplied URLs. Local CLI `--c2-endpoint` overrides remain available.
- API-side C2 staging paths and downloaded build outputs are disabled unless
  `REDSTRIKE_API_C2_FILE_ROOT` names an existing operator-managed directory;
  API file paths must resolve inside that root. This also covers local assembly
  files uploaded through Sliver and Mythic. Inline base64 staging remains available.
- `redstrike ui --api <non-loopback-url>` refuses to start without `--api-key` or
  `REDSTRIKE_API_KEY`, matching the API server's non-loopback key requirement.

## Centralized Auth, Rate Limiting & Jobs

- Every protected API route, including `GET /jobs/{job_id}`, uses centralized
  `_require_auth`: remote callers (non-loopback peer, or a loopback request with
  proxy headers unless `REDSTRIKE_TRUST_PROXY=1` opts into a trusted local proxy)
  must present `X-API-Key` when a key is configured and are rate-limited per
  caller + route path. Loopback callers without proxy headers are trusted and
  exempt from remote throttling.
- Rate limits use an in-memory sliding window by default; set
  `REDSTRIKE_RATE_LIMIT_DB` to use the shared SQLite window across workers and
  restarts (`redstrike-api` defaults to `<redstrike_home>/rate-limit.db`, i.e.
  `~/.redstrike/rate-limit.db` when `REDSTRIKE_HOME` is unset).
- Request bodies above `REDSTRIKE_MAX_BODY_BYTES` (default 5 MiB; `0` disables)
  are rejected with HTTP 413.
- `redstrike/core/config.py::RuntimeConfig.from_env()` is a frozen dataclass
  resolving startup settings once (`api_key`, `host`, `port`, `rate_limit_db`,
  `redstrike_home`, `audit_log`, `c2stack_portal_url`, `c2stack_api_key`,
  `ungated`, `require_hitl`). The API (`create_app()` / `main()`) and
  `redstrike ui` use it; explicit CLI flags take precedence over environment
  values.

## Structured Audit Logging

- `redstrike/core/audit.py` emits sanitized JSON audit records on the
  `redstrike.audit` logger and, when `REDSTRIKE_AUDIT_LOG` is set, appends JSONL
  lines to that file.
- Wired events include `auth_denied`, `rate_limited`, `scope_denied`,
  `hitl_approved`, `hitl_blocked`, `credential_revealed`, and `c2_dispatched`.
  API keys, passwords, tokens, NT hashes, and credential-like argv/string values
  are redacted before logging; audit sink failures never break requests.
- The activity journal (`runtime/activity.py`) uses the same recursive
  sanitization for every field before writing JSONL/log output or serving the
  SSE stream; sensitive field names are redacted and credential-like string/argv
  values are scrubbed. Credential reveals remain explicit audited actions in
  `state.reveals`.

## Public Release Invariants

- No internal lab IPs, domain names, or accounts as engine defaults.
- No hardcoded SSH key filenames or paths in code defaults.
- Subprocess runners automatically redact password and hash flags in logs and evidence argv.

If you find a real secret in git history, rotate it immediately and open an issue **without** pasting the secret.

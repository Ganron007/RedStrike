# RedStrike Architecture

RedStrike is a modular, policy-gated Active Directory, ADCS, and Hybrid Identity assessment framework. It provides two complementary execution models with native **[C2Stack](https://github.com/Ganron007/C2Stack)** in-memory post-exploitation support:

1. **Deterministic DAG Graph Engine** — Executes structured, repeatable YAML attack graphs with `depends_on` dependency gates (topological ordering, cycle validation), `when` conditions (`verified`/`unverified`/`cred`), fail-closed verification, and dual-mode dispatch (Direct vs C2-Enabled).
2. **Agent-Directed LLM Mode (FastMCP / REST API)** — An external AI model (Claude, GPT, Cursor, Cline) chooses and chains campaign, typed-intent, and C2 tools over multiple steps. RedStrike supplies the tool interface and policy enforcement; it does not bundle the model. RedStrike does not ship a BloodHound/Neo4j connector; `/bloodhound/query` returns HTTP 501.

---

## High-Level Architecture Diagram

<p align="center">
  <img src="../assets/redstrike-architecture.svg" alt="RedStrike Architecture" width="100%">
</p>

---

## 1. Dual Execution Interface

### 1A. Deterministic DAG Graph Engine
- **CLI Commands:** `redstrike graph run` / `redstrike campaign run`
- **Execution Mechanism:** Reads declarative YAML graphs defining attack nodes, required credentials, execution beachheads, and success markers.
- **Use Cases:**
  - Automated Breach and Attack Simulation (BAS).
  - Continuous compliance validation and Active Directory hardening audits.
  - Repeatable, scripted red team scenarios.
- **Starter Templates (`redstrike/data/`):**
  - `generic-ad-recon.yaml`: LDAP user/group enumeration, AS-REP roasting, Kerberoasting, and ADCS discovery.
  - `generic-adcs-audit.yaml`: ESC1–ESC15 template auditing, vulnerable certificate request, and PKINIT NT hash recovery.
  - `generic-privilege-escalation.yaml`: Multi-hop attack chain from initial discovery to Shadow Credentials, ESC4 template ACL takeover, and DRS DCSync.
  - `generic-rbcd-coercion.yaml`: Modern lateral movement chaining MS-RPRN coercion, LDAPS NTLM relaying, Rubeus S4U RBCD ticket impersonation, and SMB execution.
  - `generic-entra-recon.yaml`: Entra ID / hybrid identity recon (AzureHound/Roadrecon collection, Graph queries, gated cloud-takeover flow).

### 1B. Agent-Directed LLM Mode (FastMCP / REST API)
- **Interface:** FastMCP protocol (`redstrike-mcp`) and REST API (`redstrike-api`).
- **Capabilities Exposed to AI Models (37 MCP tools; 95 registered intents):**
  - **AD enumeration (10):** `enumerate_domain_users`, `enumerate_domain_groups`, `enumerate_domain_computers`, `enumerate_password_policy`, `enumerate_shares`, `find_asrep_roastable_accounts`, `find_kerberoastable_accounts`, `find_delegation_paths`, `find_admin_count_accounts`, `enumerate_adcs`.
  - **Campaign lifecycle & state (10):** `campaign_start`, `campaign_approve`, `campaign_run_phase`, `campaign_status`, `campaign_stream`, `campaign_teardown`, `campaign_graph`, `campaign_graphs`, `campaign_credential_reveal`, `recommend_next_steps`.
  - **Typed intents & compatibility (3):** `build_intent`, `execute_intent`, and `bloodhound_query` (HTTP 501 compatibility stub; no BloodHound/Neo4j connector ships).
  - **Direct C2 adapters (4):** `c2_list_sessions`, `c2_execute_assembly`, `c2_shell`, `c2_psexec`.
  - **C2Stack Flight Control (8):** `c2_stack_status`, `c2_stack_sessions`, `c2_stack_task`, `c2_stack_capabilities`, `c2_stack_catalogues`, `c2_build_payload`, `c2_stage_file`, `c2_probe_redirector`.
  - **Async jobs (2):** `job_create`, `job_status`.
  - **Intent registry:** `DEFAULT_REGISTRY` registers 95 typed intents (including 23 `entra.*` intents) built via `IntentRegistry` and typed command builders.
- **Safety Boundary:** AI agents cannot pass arbitrary shell commands. Every request is parsed as a typed Pydantic intent validated by the policy engine.

---

## 2. 2-Tier Policy Engine & Safety Guardrails

Every operation—whether invoked via CLI graph or MCP agent—must pass through `ScopePolicy.assert_allowed()`:

### Profile 1: `GATED` (Default / Safe)
- Read-only discovery and non-intrusive enumeration run freely (`observe` and `assess` modes).
- High-risk operations pause execution and require human operator approval:
  - **`dcsync`**: Domain Controller directory replication dumps.
  - **`ticket`**: Kerberos Golden/Silver/S4U ticket generation and PKINIT forgery.
  - **`acl_write`**: Object DACL and certificate template permission modifications.
  - **`forest`**: Cross-forest Kerberos hop and trust abuse.
  - **`persistence`**: Persistence-establishing operations.
  - **`site_takeover`**: Site-level takeover operations.
  - **`cloud_takeover`**: Entra/cloud identity takeover.
- Approval command: `redstrike graph approve --gate <name> --engage <id>`.

### Profile 2: `AUTONOMOUS` (AI Agency under Scope)
- Enables all engagement modes (`observe`, `assess`, `validate`, `report`).
- Standalone execution keeps graph HITL gates active. CADRE integration (`CADRE_ROOT` set) can omit approval prompts; high-risk graph nodes still require `allow_high_risk: true` in the scope policy, and `REDSTRIKE_REQUIRE_HITL=1` forces approval prompts in either mode.
- **Strict Scope Boundary:** Enforces `scope.yaml` IP/CIDRs and allowed domain suffixes. Any request outside the defined scope is immediately rejected with a fail-closed policy exception.
- Target-level concurrency limits and cooldown rate-limits prevent Domain Controller lockouts and operational disruption.

### Assessment Goal vs Scope
The goal defines the result that ends an assessment; the scope defines the assets the operator authorizes. “Run until compromise” describes an objective, not a scope boundary. Deterministic graphs and external LLM/API clients must remain inside the same explicit policy boundary and stopping condition.

The current cloud policy checks Entra tenant identifiers and cloud-domain strings. It has no allowlist for Azure subscription IDs, resource groups, or individual resources. `entra.graph_query` accepts a URL that may address Microsoft Graph or Azure Resource Manager, so a tenant string does not constrain management-plane resources. The current guard does not safely scope Azure resource-plane operations; do not use them until the request target and authenticated tenant/subscription/resource are bound and checked by policy.

---

## 3. Typed Intent Builders (`shell=False`)

RedStrike eliminates shell injection vulnerabilities by constructing argument vectors (`list[str]`) directly for Python's `subprocess.Popen`:

| Builder | Target Surface | Supported Operations |
|---|---|---|
| `NetExecBuilder` | SMB / LDAP / WinRM / WMI | User/computer enumeration, share audit, password policy, RID brute-force, LAPS/GPP dumping, and remote command execution (`smb_exec`, `winrm_exec`) |
| `CertipyBuilder` | ADCS Certificate Services | ESC1–ESC15 discovery (`find`), certificate request (`req`), PKINIT auth (`auth`), template takeover (`template`), shadow credentials (`shadow`) |
| `CoerceBuilder` | Authentication Coercion (RPC/SMB) | MS-RPRN (`spoolsample`/`printerbug`), MS-EFSR (`petitpotam`), DFIRCoerce (`dfircoerce`), and MS-FSRVP (`shadowcoerce`) |
| `RubeusBuilder` | Windows Kerberos | AS-REP roasting, Kerberoasting, TGT request (`asktgt`), S4U RBCD (`s4u`), Golden/Silver/Diamond ticket generation |
| `KerbruteBuilder` | Kerberos Pre-Auth Spraying | Pre-auth user enumeration (`userenum`), rate-limited password spraying (`passwordspray`), account brute-force (`bruteuser`) |
| `MimikatzBuilder` | LSASS & Credential Dumping | Interactive logon passwords (`logonpasswords`), DCSync (`dcsync`), SAM extraction (`sam`) |
| `ImpacketBuilder` | Replication & Relay Suite | DCSync replication dumps (`secretsdump`), Kerberoasting (`getuserspns`), WMI/SMB/Task execution, and NTLM relaying (`ntlmrelayx`) |
| `BloodyADBuilder` | LDAP & Active Directory Objects | Object query (`get_object`), password reset (`set_password`), DACL grant (`add_generic_all`) |
| `ShadowCredentialsBuilder` | Key Credential Links | Certipy and KeyCredentialLink shadow credential injection |
| `SharpSCCMBuilder` | Configuration Manager (SCCM/MECM) | NAA credential recovery, PXE boot media extraction, CMPivot queries, Application deployment |
| `SharpHoundBuilder` | BloodHound Telemetry | Windows `SharpHound.exe` and Linux `bloodhound-python` relationship collectors |
| `AdcsModernBuilder` | 2024–2026 Modern ADCS Vectors | ESC16 weak mapping audits and ESC17 (`pyesc17`) cross-realm certificate abuse |
| `SqlBuilder` | MSSQL Database Instances | Linked database queries, `xp_cmdshell` execution |
| `WinRSBuilder` | Windows Remote Management | WinRM / WinRS command execution |
| `C2Adapters` | C2 Implants (Sliver, Meridian, Mythic, Havoc, Adaptix) | Per-backend tasking: Sliver (`shell`, `execute_assembly`, `list_sessions`; `psexec` rejected `rc=2` — interactive console required); Meridian (`task`, `shell` — async queue+poll; `execute_assembly`/`psexec` rejected: no such modules); Mythic/Apollo (`shell`, `execute_assembly`, `list_sessions`; `psexec` rejected `rc=2` — Apollo has no psexec module); Havoc (`shell`, `execute_assembly`, `list_sessions`; no `psexec`); Adaptix (`shell`, `list_sessions`; `execute_assembly`/`psexec` rejected). Covert DNS TXT tunneling is Meridian-only. |
| `EntraBuilder` | Entra ID / Hybrid Identity | `az rest` Graph queries, AzureHound/Roadrecon collection, Seamless-SSO ticket forging (`cloud_takeover` gate), PRT workflows, ADFS spray shim |

**Secret Redaction Invariant:** Builders mask plaintext passwords, NT hashes, and Kerberos keys in argv (logging + the activity journal); derived outputs (API/MCP responses, `--json` summaries, reports) are scrubbed of captured credential material (`REDSTRIKE_RAW_OUTPUT=1` opts out locally), and reports mask secrets unless `--include-secrets` is passed.

---

## 4. Multi-Platform Execution Transport

RedStrike seamlessly dispatches commands across heterogeneous infrastructure:

1. **Linux / Kali Local:** Native subprocess execution for Linux-native tooling (`netexec`, `certipy`, `bloodyAD`, `impacket`).
2. **Windows Beachhead:** Transparent OpenSSH wrapper or native PowerShell execution for Windows binaries (`Rubeus.exe`, `SharpSCCM.exe`, `Mimikatz.exe`). Configured via `REDSTRIKE_WINDOWS_HOST`, `REDSTRIKE_WINDOWS_USER`, and `REDSTRIKE_WINDOWS_SSH_KEY`.
3. **C2 Implant Execution (via C2Stack):** Dispatches in-memory .NET tools and lateral movement directly through active C2 sessions via `CallSpec` primitives:
   - **Sliver** (v1.7.7): In-memory assembly execution and remote commands through the `sliver-client` CLI (`127.0.0.1:31337`).
   - **Meridian**: in-house Go implant driven through the `c2stack-meridian-1` container CLI (`sessions --json`, `exec --json <sid> -- <cmd>`, `results --json`); tasks are asynchronous (beacon-interval poll, base64 stdout/stderr); built-in modules are `exec/download/upload/sleep/exit` (no `execute-assembly`/`psexec`); supports HTTP and DNS TXT egress (see C2Stack docs for transport detail).
   - **Mythic** (Apollo): REST webhooks behind JWT auth on the published UI port (`127.0.0.1:7443`); assembly tasking stages files via the upload webhook and reads results from the `response` table.
   - **Havoc & Adaptix**: Havoc has no direct operator REST API and Adaptix's official REST endpoint is self-signed/lab-local; both are dispatched through C2Stack's Flight Control portal HTTP API (`http://127.0.0.1:8000`): unified session table (`/api/ops/sessions`), per-framework tasking (`/api/ops/task`), and results polling. The portal client accepts all five frameworks, with strict async task-ID correlation and backend-aware assembly execution.
   - **Full-stack lifecycle (`redstrike c2`)**: the same Flight Control API is also used to build implants server-side for every framework (Sliver/Havoc/Adaptix/Mythic), stage files into Mythic (`agent_file_id` for COFF/assembly tasking), and verify redirector routing — so a campaign can generate its own access instead of assuming sessions exist. `--c2-backend auto` selects the first framework with a live session and a missing `--c2-session` is resolved from the fleet.
4. **Cloud & Azure (Entra ID):** Extensible runner interface for Microsoft Graph API queries, Az CLI cmdlets, Azure AD Connect sync abuse, and hybrid identity token replay.

---

## 5. Fail-Closed Verification & Teardown Queue

### Verification Pipeline
1. **Return Code Inspection:** Process exit code must be `0` (or expected return code).
2. **Pattern Verification:** Analyzes process output against known tool failure strings (`KDC_ERR_C_PRINCIPAL_UNKNOWN`, `Access Denied`, `STATUS_LOGON_FAILURE`).
3. **Deterministic Success Markers:** Steps declare success markers (`RECON_01_USERS_OK`) written to stdout on confirmed execution; verification also fails on known error patterns (regex-based, with per-node `expected_errors` waivers).

### Teardown Queue
Tracks all post-exploitation state modifications:
- Generated certificates and `.pfx` files.
- Injected `msDS-KeyCredentialLink` shadow credentials.
- Modified Active Directory DACLs and template permissions.
- Staged persistence artifacts.

Verified nodes that declare `teardown:` register their cleanup command with the queue (persisted to `teardown.json`); `redstrike campaign teardown --execute` runs pending actions in reverse registration order (operator-gated — listing is the default).

---

## 6. Credential Ledger (Single Source of Truth)

The `CredentialLedger` indexes and tracks all discovered credentials during an engagement:
- User accounts and plaintext passwords.
- NT and LM password hashes.
- Kerberos TGT and TGS tickets (base64 or `.kirbi` file paths).
- Active Directory Certificate Services `.pfx` certificates.
- Discovered Service Principal Names (SPNs) and delegation relationships.

Subsequent attack nodes in a graph (or follow-up LLM agent steps) dynamically pull credentials from the ledger by name (`requires_cred: "domain_admin_tgt"`).

---

## 7. Replay & Evaluation Harness

`redstrike replay --engage <id> --graph <file> [--phase <spec>] [--json] [--allow-drift]` re-runs a recorded graph through the normal planning, dependency/condition, resume, and verification pipeline without executing live commands (`redstrike/cli/replay.py`). Recordings are written by `redstrike graph run ... --record-replay` to `<engagement>/replay/<node_id>.json` with the argv hash and recorded `CommandResult`. If a node's argv changed since recording, replay fails with `replay drift` unless `--allow-drift` downgrades the node to skipped. Replay mode is evaluation-only and does not write `state.json`, `creds.json`, or `teardown.json` in the engagement directory.

The deterministic offline agent example (`examples/agent/redstrike_agent.py --offline`) pairs with replay as a repeatable eval target; it stops at HITL gates and never bypasses operator approval.

---

## 8. Web Cockpit (`/ui/`)

The pre-built static SPA (`redstrike/ui/dist/`, no Node.js runtime required) is mounted by the API at `/ui/` when `index.html` is present. Tabs cover Attack Graph (Cytoscape DAG with live per-node states and node inspector), Campaign Deck (phase controls, HITL approval modal, recommendations, C2 execution-route controls with backend/session picker while the endpoint remains server-configured, and approval/reveal audit history rendered with safe DOM text), Credential Vault (masked ledger with audited reveal), C2 Fleet, Live Journal (SSE stream over `GET /campaign/events/{engagement_id}` using `fetch()` + `ReadableStream` so `X-API-Key` is sent on authenticated remote APIs; all journal fields are recursively sanitized before persistence/streaming), Environment/topology, and Teardown. The API applies a strict CSP (`script-src 'self'`), escapes target-derived metadata, and still enforces auth, rate limiting, scope policy, and HITL gates for every UI-backed request.

---

## 9. Security Controls, Audit Logging & Runtime Configuration

- **API surface & auth:** `create_app()` exposes 40 OpenAPI route paths/operations. Every protected route calls centralized `_require_auth`; non-loopback callers (or loopback requests carrying proxy headers unless `REDSTRIKE_TRUST_PROXY=1`) must present `X-API-Key` when an API key is configured and are rate-limited per caller + route path. This includes `GET /jobs/{job_id}` as well as AD, campaign, builders, C2, topology, and stack routes.
- **Centralized rate limiting & body cap:** Rate limits use an in-memory sliding window by default and a shared SQLite-backed window (`api/ratelimit.py`) when `REDSTRIKE_RATE_LIMIT_DB` is configured (or when `redstrike-api` passes its default path under `<redstrike home>`). Streaming request bodies above `REDSTRIKE_MAX_BODY_BYTES` (default 5 MiB; `0` disables) return HTTP 413.
- **Structured audit logging:** `redstrike/core/audit.py` emits sanitized JSON records on the `redstrike.audit` logger and, when `REDSTRIKE_AUDIT_LOG` is set, appends JSONL to that path. Wired events include `auth_denied`, `rate_limited`, `scope_denied`, `hitl_approved`, `hitl_blocked`, `credential_revealed`, and `c2_dispatched`; secrets, tokens, hashes, API keys, and credential-like argv values are redacted before emission.
- **Immutable runtime configuration:** `redstrike/core/config.py::RuntimeConfig.from_env()` is a frozen dataclass resolving `api_key`, `host`, `port`, `rate_limit_db`, `redstrike_home`, `audit_log`, `c2stack_portal_url`, `c2stack_api_key`, `ungated`, and `require_hitl`. `api/server.py` (`create_app()` / `main()`) and `cli/ui.py` resolve it once at startup; explicit CLI flags take precedence over environment values, and the resolved object is attached to `app.state.config`.

---

## 10. Reporting, Diff & Detection Handoff

- **Engagement bundle:** `reporting/engagement.py::load_engagement_bundle()` is the single source for reports: state, approvals, journaled steps, masked credentials (raw values only with explicit `--include-secrets`), teardown, findings, and evidence. Markdown/JSON renderers remain unchanged; `--ledger-root` overrides storage root.
- **Self-contained HTML:** `reporting/html_report.py` renders escaped, CSS-only HTML with a restrictive CSP meta tag (no JavaScript, no external assets, no raw tool output). All untrusted values are escaped; masked credentials stay masked unless explicitly requested.
- **Deterministic diff:** `--diff <prev_engage_or_report.json>` uses `normalize_engagement_bundle()` + `diff_engagement_bundles()` to compare stable state/summary/finding/step/credential-presence/teardown/evidence fields while ignoring timestamps, paths, raw output, and secret values. Diff output never exposes raw credentials and rejects `--include-secrets`.
- **Detection exports:** `--format detections` emits deterministic JSON (`sigma`, `kql`, `spl`, `unmapped`, `unmapped_intents`) using `reporting/detections.py` and the curated `core/opsec.py` catalog of `OpsecProfile` metadata (MITRE technique, expected Windows event IDs, OPSEC tier/noise, vectors). Mappings are intentionally bounded; unknown techniques/intents are reported as unmapped rather than fabricated. Rules are baseline templates, not live-tuned detections.

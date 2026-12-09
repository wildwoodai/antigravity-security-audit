---
name: security-audit
description: Strictly defensive, non-exploitative 360° web application security audit combining a zero-dependency static and passive HTTP/TLS/DNS engine with deep OWASP Top 10:2025, ASVS 5.0, API Top 10, and LLM Top 10:2025 access-point and business-logic review, baseline diffing, and phased P0–P3 defense-in-depth hardening.
---

# Security Audit (`/security-audit`)

Perform a strictly defensive, non-exploitative **360° Web Application Security Audit** that combines deterministic static codebase + passive HTTP/TLS/DNS scanning with deep agentic access-point, authorization, and business-logic verification, producing exact `file:line`-verified findings, baseline diffs, and a phased **P0–P3** defense-in-depth hardening roadmap.

---

## Non-Negotiable Safety, Scope & Non-Exploitation Rules

Follow these six guardrails without exception:

1. **Web Apps Only:** Strictly scoped to **websites, SPAs, SSR/full-stack web apps, PWAs, and web-facing APIs**. Do not run live passive web checks against non-web targets; if a repository is a native mobile/desktop binary or non-web library, inform the user clearly of the scope boundary before proceeding.
2. **Strictly Defensive & Non-Exploitative (Zero Active Attacks):**
   - **NEVER** attack, exploit, fuzz, brute-force, enumerate hidden directories/files, run active DAST/SQLi/XSS payload probes, or issue state-changing HTTP methods (`POST`, `PUT`, `PATCH`, `DELETE`).
   - Live inspection is strictly passive: read-only `GET`/`HEAD` requests (capped at 15 requests and max 3 validated redirect hops), standard TLS handshakes, and passive DNS queries (`CAA`, `SPF`, `DMARC`, `DNSSEC`, `MTA-STS`, `CNAME`).
3. **User-Owned Scope Confirmation First:**
   - Before inspecting any live URL, confirm the repository and domain belong to the user or that the user holds explicit written authorization to audit them.
   - The passive engine mechanically rejects SSRF, loopback, RFC 1918 private networks, link-local, CGNAT, ULA, NAT64, obfuscated IPv4, DNS rebinding, and cloud metadata endpoints (`169.254.169.254`, `metadata.google.internal`).
   - Pass `--allow-local-dev` **ONLY** when the user explicitly requests passive checks against their own canonical `localhost` or `127.0.0.1` local development preview server (cross-port loopback redirects remain mechanically blocked).
4. **Never Leak Raw Secrets:**
   - Always redact live API keys, tokens, JWTs, Bearer headers, PEM private keys, and database URIs with credentials in every report, summary, and chat response. Never echo raw secrets back to the user or write them unredacted to disk.
5. **Defensive Remediation Focus Only:**
   - Present every vulnerability strictly defensively (**Entry Point → Weakness → Conceptual Attack Vector → Blast Radius → How to Close It**). Never generate weaponized exploit payloads, proof-of-concept attack scripts, or bypass recipes.
6. **Strict Model Lock & Zero Autonomous `git commit`:**
   - Preserve the user's exact selected model and effort level across all delegated agents: always pass `Model: "inherit"` (or omit `Model`) on `invoke_subagent`, and omit `model` on `swarm(action="add", ...)`. Never switch models automatically.
   - **NEVER** run `git commit`, `git tag`, or `git push` autonomously. Leave verified defensive patches in the working tree for the user to inspect and sign/commit.

---

## 6-Phase Headless Audit Workflow

### Phase 1 · Confirm Web Platform, Scope & Targets

1. Confirm the target is a web application / website / web-facing API and confirm user ownership or authorization.
2. Determine the audit mode and target parameters:
   - **`repo-only`** (`--repo <path>`): Full static code, access-point inventory, secret hygiene, configuration, Docker/BaaS rules, CI/CD supply chain, and AI/LLM endpoint audit.
   - **`repo-and-url`** (`--repo <path> --url <https://...>`): Complete 360° audit correlating codebase controls with live passive perimeter posture.
   - **`url-only`** (`--url <https://...>`): Strictly passive live perimeter inspection (TLS, HTTP→HTTPS redirects, headers, CSP, cookies, passive CORS, HTML/SRI, `security.txt`/`robots.txt`, DNS).
3. Confirm optional flags as appropriate for the user's environment:
   - `--extra-urls <url1> ...`: Up to 5 additional same-origin URLs (exact scheme, host, and normalized port) for secondary passive header/cookie checks.
   - `--run-external-tools`: Run read-only local dependency audit (`npm audit --omit=dev`) when `package-lock.json` is present.
   - `--skip-tls` / `--skip-dns`: Skip TLS or DNS checks when auditing local/staging environments without public DNS or TLS.
   - `--allow-local-dev`: Opt-in strictly for explicit `localhost` / `127.0.0.1` local preview servers.
   - `--baseline <path>` / `--save-baseline <path>`: Compare against or save a JSON posture baseline for drift tracking.
   - `--fail-on CRITICAL|HIGH|MEDIUM|LOW`: Optional CI threshold returning exit code `2` when findings meet or exceed the chosen severity.
4. Set the report output directory:
   - In `repo-only` or `repo-and-url` mode: `<repo>/.security-audit/` (ensure `.security-audit/` is gitignored so reports never pollute commits).
   - In `url-only` mode: a dedicated non-repo output directory or conversation scratch folder.

---

### Phase 2 · Run Deterministic Static + Passive Engine (`scripts/audit_website.py`)

Run the bundled zero-dependency Python 3 stdlib engine located in this skill's `scripts/` directory (`<SKILL_DIR>/scripts/audit_website.py`):

```bash
# Example: Full 360° repo + live URL audit (with baseline diff if baseline.json exists)
python3 "<SKILL_DIR>/scripts/audit_website.py" \
  --repo "<REPO_PATH>" \
  --url "https://example.com" \
  --out-md "<REPO_PATH>/.security-audit/latest-report.md" \
  --out-json "<REPO_PATH>/.security-audit/latest-report.json" \
  --baseline "<REPO_PATH>/.security-audit/baseline.json"
```

- On the first audit of a project (when no baseline exists yet), pass `--save-baseline "<REPO_PATH>/.security-audit/baseline.json"` instead of `--baseline` to capture the initial posture snapshot.
- For CI-style threshold checks, append `--fail-on HIGH` (or `CRITICAL` / `MEDIUM` / `LOW`). Exit code `0` means no findings at or above threshold; exit code `2` signals a gate failure.
- Inspect `.security-audit/latest-report.json` and `.security-audit/latest-report.md` to capture:
  - `overall_score` (0–100), `overall_grade` (`A+` through `F` with severity caps), and 12 `domain_scores`
  - `detected_stack`, `files_scanned`, `passive_requests_made`, and `warnings`
  - Complete `access_points` inventory (routes, APIs, Server Actions, webhooks, uploads, GraphQL, WebSockets, admin/cron endpoints)
  - All automated `findings` (with `rule_id`, `severity`, `confidence`, `location`, `fingerprint`) and `posture_checks`
  - `baseline_diff` (`closed_count`, `persisting_count`, `new_count`, `score_delta`) when `--baseline` was supplied

---

### Phase 3 · Deep Agentic Access-Point & OWASP 2025 / ASVS 5.0 / API / LLM Logic Review

Static regexes and passive headers cannot prove semantic authorization, multi-tenant isolation, or business-logic soundness.

1. **Read all three bundled reference playbooks before deep review:**
   - `./references/attack-surface-and-access-points.md` (12 entry-point surfaces, hidden endpoints, trust-boundary mapping protocol)
   - `./references/owasp-2025-asvs5-audit-matrix.md` (OWASP Top 10:2025, ASVS 5.0, API Top 10:2023, and OWASP LLM Top 10:2025 manual audit matrix)
   - `./references/hardening-playbooks.md` (Production defense-in-depth patterns for headers/CSP, `Sec-Fetch-Site` CSRF, Next.js server-only DAL, webhook HMAC, SSRF-safe fetch, DNS, `security.txt`, CI/CD, and secret incident response)
2. **Audit every `unverified`, `middleware_only`, and `CRITICAL`/`HIGH`-risk access point** from Phase 2, covering:
   - **BOLA / IDOR & Multi-Tenant Isolation (`A01:2025` · `API1:2023` · ASVS V8.3):** Verify every route/action taking a resource ID scopes DB reads, updates, deletes, caches, search/RAG vector stores, and presigned URLs to the authenticated `userId` / `orgId` / `tenantId` (including nested child resources).
   - **BFLA & Data Access Layer (DAL) vs. Middleware-Only Auth (`A01:2025` · `API5:2023` · ASVS V8.2):** Verify admin, staff, billing, export, GraphQL resolvers, and `'use server'` Server Actions enforce authentication and role/permission checks inside the handler or server-only DAL (`import 'server-only'`) — never relying solely on UI visibility or `middleware.ts` (protecting against middleware-bypass failure modes such as `CVE-2025-29927`).
   - **Authentication, Sessions, JWT & OAuth/PKCE (`A07:2025` · ASVS V6–V10 · `API2:2023`):** Verify `HttpOnly`/`Secure`/`SameSite`/`__Host-` cookies, session rotation & server-side revocation, JWT explicit algorithm allowlist + `iss`/`aud`/`exp`/`nbf`, OAuth cryptographic `state` + `S256` PKCE + exact `redirect_uri`, and single-use hashed password-reset/magic-link tokens with uniform responses.
   - **Business Logic, Schema Validation & TOCTOU Races (`A06:2025` · ASVS V2, V4, V5 · `API3`, `API4`, `API6`):** Audit strict allowlist validation (Zod `.strict()` / Pydantic), anti-mass-assignment, server-derived prices/entitlements, atomic transactions / row locks (`SELECT ... FOR UPDATE`) on balances/coupons/seats/invites, raw-body HMAC + replay protection on webhooks (`A08:2025`), file upload sandbox isolation, and `Sec-Fetch-Site` + cookie CSRF protection.
   - **Fail-Closed Exception Handling (`A10:2025` · ASVS V16.5):** Inspect every `catch`, timeout, and fallback branch in auth, RBAC, rate-limiting, payment, and webhook verification paths to ensure exceptions always fail closed cleanly without leaking stack traces or secrets.
   - **Cloud, BaaS & Origin Perimeter (`A02:2025` · `A03:2025`):** Audit Firebase `firestore.rules` / `storage.rules` (deny-by-default, `hasOnly()`, App Check), Supabase RLS on EVERY public table (and server-only `service_role`), origin-bypass exposure behind CDN/WAF, public storage buckets, preview deployments, and CI/CD SHA pinning + OIDC.
   - **OWASP LLM Top 10:2025 *(when AI/LLM SDKs or endpoints exist)*:** Verify system/user/RAG prompt isolation (`LLM01`), tenant-scoped RAG & PII scrubbing (`LLM02`), safe output rendering & non-execution (`LLM05`), least-privilege tool authz & confirmation (`LLM06`), and per-user rate limits + `max_tokens` + billing caps (`LLM10`).
3. **Parallel Read-Only Multi-Agent Audit (Recommended for Multi-File Web Apps):**
   - Partition Phase 3 into three focused, read-only parallel tracks using the exact same model (`workspace: "inherit"` and omit `model` when running inside an active `/swarm` session; otherwise use read-only `invoke_subagent` with `TypeName: "research"` and `Model: "inherit"`):
     - **`sec-auth-access`:** Access-point inventory (`unverified` / `middleware_only` / `CRITICAL` / `HIGH`), BOLA/IDOR, BFLA, DAL vs. middleware-only auth, sessions, JWT, OAuth/PKCE, CSRF, and CORS.
     - **`sec-logic-data`:** Injection/XSS/SSRF/path traversal verification, schema validation & mass assignment, webhook HMAC & replay checks, TOCTOU concurrency races, file uploads, fail-closed `A10:2025` error handlers, and `A09:2025` logging hygiene.
     - **`sec-infra-ai`:** Secret & env isolation, dependency/CI/CD supply chain (`A03:2025`), Docker/IaC/BaaS RLS & origin lockdown, passive live TLS/headers/cookies/DNS correlation, and OWASP LLM Top 10:2025 review when AI endpoints are present.

---

### Phase 4 · Threat Synthesis, Exact `file:line` Verification & Deduplication

Before presenting results to the user, verify and synthesize all Phase 2 and Phase 3 evidence:

1. **Exact `file:line` Verification:** Inspect the real code surrounding EVERY automated Phase 2 finding (or live response header/DNS record):
   - **Confirm** real vulnerabilities with verified context and redacted evidence.
   - **Dismiss** false positives cleanly in a brief *Dismissed Automated Signals* table with a 1-line technical justification (never silently hide or inflate findings).
2. **Merge & Deduplicate:** Combine confirmed Phase 2 findings with newly discovered Phase 3 architectural/logic findings, removing duplicates and correlating static findings with live perimeter observations (e.g., repo missing security headers + live URL missing CSP/HSTS).
3. **Rank Strictly by Real-World Exploitability & Blast Radius:** Order findings `CRITICAL` → `HIGH` → `MEDIUM` → `LOW` → `INFO`.
4. **Standard Defensive Finding Format:** Document every verified finding cleanly:
   - **Severity · ID · Title** + Standards (`OWASP 2025` · `ASVS 5.0` · `CWE` · optional `API Top 10` / `LLM Top 10`)
   - **Entry Point:** Route / Server Action / URL and exact `file:line`
   - **Weakness:** Root cause with redacted evidence snippet
   - **Conceptual Attack Vector:** How the weakness could be abused defensively described (zero exploit payloads)
   - **Blast Radius:** Concrete impact on user/tenant data, privileges, billing, or availability
   - **How to Close It:** Minimal, idiomatic defensive fix and verification check

---

### Phase 5 · Phased P0–P3 Remediation & Defense-in-Depth Hardening Plan

Present a clear, actionable 4-phase roadmap tailored to the project's detected stack (drawing concrete templates from `./references/hardening-playbooks.md`):

- **P0 — Immediate Closure (24–48 Hours):** Active exposures — exposed secrets (revoke & rotate immediately), unauthenticated admin/Server Actions, forged webhooks, SQL/command injection, open BaaS rules, fail-open auth, SSRF, dangling CNAMEs.
- **P1 — Short-Term Hardening (Week 1):** Strict CSP rollout (Report-Only → Enforced with per-request nonces), HSTS/XCTO/COOP/CORP/Permissions-Policy, hardened session cookies, CORS allowlists, tiered rate limiting, Zod/Pydantic schema validation, server-only DAL authorization, DNS `CAA`/`SPF`/`DMARC`, AI token & spend caps.
- **P2 — Medium-Term Architecture (Month 1):** `Sec-Fetch-Site` + cookie CSRF defense, CI/CD 40-char SHA pinning + OIDC, lockfile CVE & secret-scanning CI gates, upload sandbox isolation, DMARC `p=reject`, CDN/WAF origin lockdown.
- **P3 — Ongoing Governance & Continuous Verification:** `/.well-known/security.txt` (RFC 9116), registrar transfer lock + hardware MFA, regression security tests in CI, and recurring `--baseline` drift audits.

Stop after delivering the verified report and P0–P3 plan, and ask the user which findings or priority tier (e.g., P0 only, P0 + P1, or specific items) they want remediated.

---

### Phase 6 · Mechanical Zero-Breakage Remediation Verification, Baseline Diff & Lock & Learn

When the user instructs you to fix findings:

1. **Work Defensively on a Clean Working Branch (Zero Autonomous Commits):**
   - Apply minimal, idiomatic fixes directly guided by `./references/hardening-playbooks.md`.
   - Never run `git commit`, `git tag`, or `git push` on your own — present the verified diff for the user to review and commit.
2. **Run Mechanical Zero-Breakage Verification (`verify_remediation.py` + `browser_smoke.mjs`):**
   - Do **NOT** claim a security fix is complete based on static code reading or a security re-scan alone — security hardening (strict CSP, CORS, `__Host-`/`SameSite` cookies, `COOP`/`CORP`, CSRF, auth/RLS, schema tightening) frequently breaks real web pages, assets, logins, or API calls in ways unit tests miss.
   - Execute the bundled mechanical verifier (`shell=False`, zero-orphan headless Chrome CDP, tamper-evident SHA-256 receipt bound to the exact repo fingerprint):
     ```bash
     python3 "<SKILL_DIR>/scripts/verify_remediation.py" \
       --repo "<REPO_PATH>" \
       --receipt "<REPO_PATH>/.security-audit/remediation-receipt.json" \
       --build-cmd "<BUILD_CMD>" \
       --test-cmd "<TEST_CMD>" \
       --url "http://127.0.0.1:<PORT>" --routes "/,/login,/dashboard" --allow-local-dev \
       --baseline "<REPO_PATH>/.security-audit/baseline.json"
     ```
     *(Pass `--allow-statuses "/api/admin:401"` for endpoints intentionally returning `401`/`403` to unauthenticated checks. If any further edit is made afterward, re-run `verify_remediation.py` because any code change invalidates the receipt with `REMEDIATION_RECEIPT_STALE`.)*
   - Verify **all** of the following pass cleanly (exit code `0`):
     - Project build, typecheck, and automated unit/integration test suites pass.
     - Live headless browser sweep reports **0 CSP violations**, **0 uncaught page errors**, **0 console errors**, **0 broken images/assets**, **0 unexpected `4xx`/`5xx` requests**, and **non-blank rendered UI**.
     - Legitimate user flows affected by the fix (login/sign-out/cookies, valid forms/APIs, allowed CORS origins) still work end-to-end.
     - Security rescan confirms **0 new security findings** (`new_findings_count == 0`).
3. **Re-Audit & Prove Baseline Improvement:**
   - Re-run `audit_website.py` comparing against the saved baseline:
     ```bash
     python3 "<SKILL_DIR>/scripts/audit_website.py" \
       --repo "<REPO_PATH>" \
       --baseline "<REPO_PATH>/.security-audit/baseline.json" \
       --out-md "<REPO_PATH>/.security-audit/latest-report.md" \
       --out-json "<REPO_PATH>/.security-audit/latest-report.json" \
       --fail-on HIGH
     ```
   - Confirm in `baseline_diff`:
     - Targeted findings moved to **Closed** (`closed_count` matches fixed items).
     - **0 New findings** (`new_count == 0`) were introduced.
     - Overall score and grade improved.
4. **Lock Updated Baseline:**
   - Once `verify_remediation.py --check-receipt` exits `0` and the user approves the remediated state, refresh the baseline snapshot with `--save-baseline "<REPO_PATH>/.security-audit/baseline.json"`.
5. **Lock & Learn:**
   - Add targeted automated regression tests locking **both** the security control (cross-tenant BOLA denial, unauthenticated Server Action/admin `401`, strict schema rejection, webhook HMAC failure) **and** the legitimate happy-path user flow (valid authenticated action, valid CSP asset loading).
   - If the repository maintains an `AGENTS.md` (or the user requests one), append concise, project-specific security guardrails documenting the verified DAL auth pattern, header policy, and validation boundary so future agent runs never reintroduce the closed vulnerabilities.

---

## Optional: Recurring Read-Only Perimeter & Baseline Drift Watch (`/schedule`)

Users who want continuous, strictly read-only drift detection on a deployed web app can set up a recurring Antigravity `/schedule` automation (for example, weekly on Mondays):

> **Schedule Prompt Recipe:**
> *"Run a strictly read-only passive perimeter and baseline drift check on `<REPO_PATH>` and `https://<YOUR_DOMAIN>` using `<SKILL_DIR>/scripts/audit_website.py --repo <REPO_PATH> --url https://<YOUR_DOMAIN> --baseline <REPO_PATH>/.security-audit/baseline.json --out-md <REPO_PATH>/.security-audit/latest-report.md --out-json <REPO_PATH>/.security-audit/latest-report.json`. Do NOT modify files or run git commands. Report ONLY if `baseline_diff.new_count > 0`, any `CRITICAL`/`HIGH` finding is present, TLS certificates expire within 14 days, or DNS/header posture regressed."*

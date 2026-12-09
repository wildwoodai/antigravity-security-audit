# Antigravity Security Audit (`/security-audit`)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/Engine-Python%203%20stdlib%20(Zero%20Deps)-3776AB.svg)](#what-the-deterministic-engine-inspects)
[![Posture](https://img.shields.io/badge/Posture-Strictly%20Defensive%20%26%20Non--Exploitative-2ea44f.svg)](#strictly-defensive--non-exploitative-safety-architecture)
[![Antigravity Skill](https://img.shields.io/badge/Google%20Antigravity-%2Fsecurity--audit-4285F4.svg)](#installation--usage)
[![Companion GUI](https://img.shields.io/badge/Companion%20GUI-Builder%20Suite-8A2BE2.svg)](https://github.com/wildwoodai/Builder-Suite-for-Google-Antigravity)

A standalone, headless **360° Web Application Security Audit** skill for **Google Antigravity** (`/security-audit`).

It pairs a **zero-dependency deterministic Python 3 stdlib static + passive perimeter engine** (99 rules across OWASP Top 10:2025, ASVS 5.0, API Top 10, LLM Top 10:2025, TLS, HTTP headers, cookies, CORS, HTML hygiene, and DNS) with a structured **6-phase agentic review** that verifies every finding at its exact `file:line`, maps access points and trust boundaries, catches semantic authorization and business-logic flaws, tracks posture drift with JSON baselines, and produces a phased **P0–P3** defense-in-depth hardening roadmap.

> **Scope:** Strictly for **web applications** — websites, SPAs, SSR/full-stack web apps, PWAs, and web-facing APIs. Strictly **defensive and non-exploitative**: zero fuzzing, zero brute-forcing, zero directory enumeration, zero exploit payloads, and zero state-changing HTTP requests.
>
> **Prefer a visual dashboard?** This standalone skill powers the headless workflow; if you want an interactive GUI plugin uniting all 4 tools — **1. Feature Builder**, **2. Optimizer**, **3. Error Checker**, and **4. Security Audit** — see the companion **[Builder Suite for Google Antigravity](https://github.com/wildwoodai/Builder-Suite-for-Google-Antigravity)**.

---

## How It Works

Every `/security-audit` invocation executes a deterministic-first, evidence-verified 6-phase pipeline:

```mermaid
flowchart TD
    P1["Phase 1: Confirm Web Scope & Authorization (repo-only | repo-and-url | url-only)"]
    P2["Phase 2: Deterministic Static + Passive Engine (scripts/audit_website.py)"]
    RS["repo_scanner.py: 59 Static Rules, Secrets, CI/CD, Docker, BaaS & Access-Point Mapper"]
    PS["passive_web_scanner.py: 40 Passive Rules (TLS, Headers, CSP, Cookies, CORS, HTML/SRI, DNS)"]
    RB["report_builder.py: 12-Domain OWASP 2025 Score, SHA-256 Fingerprints & Baseline Diff"]
    P3["Phase 3: Parallel Read-Only /swarm Deep Logic Audit"]
    W1["sec-auth-access: BOLA/IDOR, BFLA, Server-Only DAL vs. Middleware, Sessions, JWT & OAuth/PKCE"]
    W2["sec-logic-data: Injection/SSRF, Strict Schemas, Webhooks, TOCTOU Races & A10 Fail-Closed Paths"]
    W3["sec-infra-ai: Secrets, Supply Chain, BaaS RLS, Origin Lockdown, Perimeter & OWASP LLM Top 10"]
    P4["Phase 4: Threat Synthesis, Exact file:line Verification & Deduplication"]
    P5["Phase 5: Phased P0-P3 Remediation & Defense-in-Depth Hardening Plan"]
    P6["Phase 6: Verified Fixes + Zero-Breakage Gate (verify_remediation.py + browser_smoke.mjs) -> Baseline Lock & Regression Tests"]

    P1 --> P2
    P2 --> RS
    P2 --> PS
    RS --> RB
    PS --> RB
    RB --> P3
    P3 --> W1
    P3 --> W2
    P3 --> W3
    W1 --> P4
    W2 --> P4
    W3 --> P4
    P4 --> P5
    P5 --> P6
```

---

## What the Deterministic Engine Inspects

The bundled Python 3 stdlib engine (`scripts/audit_website.py`) requires **zero external packages** and runs **99 deterministic rules** (59 static + 40 passive) plus multi-framework access-point discovery:

| Audit Surface | Rules & Checks Performed | Key Standards |
| :--- | :--- | :--- |
| **Static Code & Access-Point Mapping** | Maps entry points across Next.js App/Pages Router & `'use server'` Server Actions, SvelteKit, Nuxt, Astro, Cloudflare Pages Functions, Express/Fastify/Hono/Koa, FastAPI/Flask/Starlette/Django, and Go HTTP. Classifies risk (`CRITICAL`–`LOW`) and auth hints (`detected`, `public_expected`, `unverified`), flagging unguarded Server Actions, admin routes, unverified webhooks, file uploads, parameterized BOLA/IDOR candidates, SQL/NoSQL/command injection, XSS sinks (suppressing nearby `DOMPurify.sanitize`), SSRF, path traversal, open redirects, `postMessage('*')`, unsafe deserialization, and `A10` fail-open auth `catch` blocks. | OWASP A01, A05, A06, A08, A10:2025 · ASVS V1, V2, V5, V8, V16.5 · API1, API5, API7 |
| **Secrets & Credential Hygiene** | Detects AWS (`AKIA`/`ASIA`), Stripe (`sk_live_`/`rk_live_`), GitHub PATs (`ghp_`/`github_pat_`), SendGrid (`SG.`), Google API, Slack, OpenAI/Anthropic keys, JWTs, PEM private keys, embedded DB URI credentials, Dockerfile `ENV`/`ARG` secrets, client-exposed env vars (`NEXT_PUBLIC_*`, `VITE_*`, `REACT_APP_*`), tracked secret files, missing `.env` in `.gitignore`, and Shannon high-entropy assignments. **100% automatically redacted** before writing to evidence, JSON, or Markdown. | OWASP A04:2025 · ASVS V11, V14 · CWE-798 |
| **Dependencies, Containers & CI/CD Supply Chain** | Checks missing lockfiles, unpinned `*`/`latest` dependencies, risky `postinstall` lifecycle scripts, optional read-only `--run-external-tools` (`npm audit --omit=dev`), GitHub Actions `pull_request_target` + PR head checkout ("pwn request"), `${{ github.event.* }}` shell injection, actions not pinned to 40-char commit SHAs, missing top-level workflow `permissions`, Docker root users and `:latest` base images, open Firebase `firestore.rules`, client-exposed Supabase `service_role`, and Next.js wildcard `remotePatterns`. | OWASP A02, A03:2025 · ASVS V13, V15.2 · NIST SSDF |
| **Passive TLS/HTTPS & Redirect Posture** | Standard TLS handshake verification of protocol version (TLS 1.3/1.2 vs. deprecated TLS 1.0/1.1), certificate chain validity and expiration window, cleartext `http://` access detection, and clean `HTTP → HTTPS` `301`/`308` redirect enforcement (blocking `HTTPS → HTTP` downgrades). | OWASP A04:2025 · ASVS V12.1 · RFC 8446 · RFC 6797 |
| **HTTP Security Headers, CSP, CORS & Cookies** | Parses enforced vs. `Report-Only` `Content-Security-Policy` (`unsafe-inline`, `unsafe-eval`, broad `script-src`, missing `object-src`, `frame-ancestors`), `Strict-Transport-Security`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `COOP`/`CORP`, deprecated `X-XSS-Protection`, and version banners (`Server`/`X-Powered-By`). Audits cookie `HttpOnly`, `Secure`, `SameSite`, and `__Host-` hygiene plus passive CORS reflection (`Origin`, `null`, wildcard+credentials). | OWASP A01, A02, A07:2025 · ASVS V3.4, V7 · W3C CSP3 · RFC 6265bis |
| **HTML Hygiene & Subresource Integrity** | Non-executing static `HTMLParser` audit for external `<script>`/`<link rel="stylesheet">` missing SRI `integrity`, mixed `http://` resources on HTTPS pages, `target="_blank"` without `rel="noopener"`, insecure `http://` forms, inline event handlers, source-map references, live PEM private keys or tokens leaked in rendered HTML, `/.well-known/security.txt`, and sensitive `robots.txt` path disclosures. | OWASP A02, A04, A08:2025 · W3C SRI · RFC 9116 |
| **DNS & Domain Perimeter Posture** | Read-only `dig` posture queries with strict RFC 1123 host validation and explicit `-q`/`-t` flags: `CAA` certificate authority restrictions, `SPF` (flagging missing records and permissive `+all`), `DMARC` (flagging missing records and `p=none`), `DNSSEC` (`DS`), `MTA-STS`, and dangling cloud `CNAME` subdomain takeover detection across 20 cloud provider suffixes. | OWASP A02:2025 · ASVS V12, V13 · RFC 8659, 7208, 7489, 8461 |
| **AI / LLM Endpoint Guardrails** | When AI/LLM SDKs are detected, flags system-prompt user interpolation (`LLM01`), unsanitized model output rendering into HTML sinks (`LLM05`), and unbounded generation calls missing `max_tokens`/`maxOutputTokens` caps (`LLM10`). | OWASP LLM Top 10:2025 · Google SAIF |
| **SSRF-Safe Validation, Scoring & Baseline Diffing** | Weighted 12-domain 0–100 score with diminishing repeat penalties and severity-capped letter grade (`A+`–`F`), deterministic 16-char SHA-256 finding fingerprints, `--baseline` Closed / Persisting / New diffing, and deterministic CI `--fail-on` exit codes. | OWASP 2025 · ASVS 5.0 |

---

## Strictly Defensive & Non-Exploitative Safety Architecture

Safety is enforced mechanically in `scripts/passive_web_scanner.py` and `scripts/models.py` — not merely by prompt instructions — and continuously verified by the hardening regression suite in `scripts/test_security_hardening.py`:

- **Default-Deny SSRF & DNS Rebinding Protection:**
  - Dual-stage raw authority parsing (`_extract_raw_authority_host`) and DNS resolution (`_resolve_and_validate_host`) validate **every** returned IPv4/IPv6 address before any socket is opened.
  - Rejects loopback (`127.0.0.0/8`, `::1`), RFC 1918 private networks (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), cloud metadata endpoints (`169.254.169.254`, `169.254.170.2`, `100.100.100.200`, `metadata.google.internal`, `metadata.azure.internal`), CGNAT (`100.64.0.0/10`), IPv6 ULA (`fc00::/7`), NAT64 (`64:ff9b::/96`), IPv4-mapped IPv6 (`::ffff:127.0.0.1`), obfuscated IPv4 literals (hex, octal, integer, short forms), trailing-dot aliases (`localhost.`, `127.0.0.1.`), non-ASCII digits, embedded URL credentials, and `.local`/`.internal` suffixes.
  - Connections use IP-pinned HTTP/HTTPS handlers (`_PinnedHTTPConnection` / `_PinnedHTTPSConnection`) while preserving the `Host` header and TLS SNI, preventing TOCTOU DNS rebinding between validation and connect.
- **Hop-by-Hop Redirect Validation & Scoped Local-Dev Opt-In:**
  - Disables implicit `urllib` redirects and validates each hop manually (max 3 hops), blocking `HTTPS → HTTP` downgrades and redirects to private/metadata IPs.
  - `--extra-urls` enforces exact `(scheme, host, normalized_port)` parity with the primary target.
  - `--allow-local-dev` permits passive checks **only** against canonical `localhost` or `127.0.0.1` on the exact initial `host:port` — cross-port loopback redirects remain blocked.
- **Strictly Passive `GET`-Only Budget & `dig` Hardening:**
  - Caps passive HTTP requests at **15** per audit, issues **only `GET`** requests (never `POST`/`PUT`/`PATCH`/`DELETE`), reads a bounded HTML buffer (`1.5 MB`), and never sends injection, fuzzing, or traversal payloads.
  - Validates DNS labels against strict RFC 1123 (plus `_dmarc.`/`_mta-sts.`) and passes explicit `-q <name> -t <type>` flags to `dig`, eliminating argument injection.
- **Automatic Secret Redaction:**
  - `redact_secret()` masks PEM private key blocks/headers, `Bearer` tokens, provider-prefixed API keys, JWTs, quoted/unquoted secret assignments, JSON secret keys, Dockerfile `ENV`/`ARG` secrets, and embedded URI passwords before they ever reach a finding or report.
- **Safe CI Exit Codes (`--fail-on` & Incomplete Scans):**
  - Exits `0` when all requested primary targets scan cleanly and no finding meets or exceeds `--fail-on` (`NONE` default); exits `1` when a requested primary target fails to scan (`INCOMPLETE`); exits `2` when any finding meets or exceeds `CRITICAL` | `HIGH` | `MEDIUM` | `LOW`.
- **Mechanical Zero-Breakage Remediation Verifier (`scripts/verify_remediation.py` + `scripts/browser_smoke.mjs`):**
  - Security fixes (strict CSP, CORS, `__Host-`/`SameSite` cookies, CSRF, auth/RLS, schema validation) are mechanically verified against the live app before closure: runs build/test/smoke commands strictly with `shell=False` (rejecting shell metacharacters), executes a zero-orphan headless browser sweep asserting **0 CSP violations, 0 uncaught page/console errors, 0 broken images/assets, 0 unexpected `4xx`/`5xx` requests, and non-blank UI**, re-runs `audit_website.py` to confirm `0` new security findings, and writes a tamper-evident SHA-256 receipt (`0600`) bound to the current repository state (`--check-receipt` fails closed on tampering or subsequent code edits).

---

## Installation & Usage

### Prerequisites
- **Python 3.9+** (standard library only — zero `pip` installs needed)
- **Node.js 22+** *(or Node.js 18+ with WebSocket — used by `scripts/install.mjs` and optional live headless browser CSP/console/asset smoke checks via `scripts/browser_smoke.mjs`)*
- Optional: local Chrome/Chromium (or Playwright `chrome-headless-shell`) for live browser smoke verification, `dig` on `PATH` for passive DNS checks, and `npm` if passing `--run-external-tools`

### Option A — Global Install (Recommended for All Antigravity Workspaces)

Clone directly into your global Antigravity skills folder:

```bash
git clone https://github.com/wildwoodai/antigravity-security-audit.git \
  ~/.gemini/config/skills/security-audit
```

Or clone anywhere and run the zero-dependency installer:

```bash
git clone https://github.com/wildwoodai/antigravity-security-audit.git
cd antigravity-security-audit
node scripts/install.mjs
```

### Option B — Project / Team Install (Version-Controlled in a Specific Web App)

Install into `<your-web-app>/.agents/skills/security-audit`:

```bash
node scripts/install.mjs --project /path/to/your-web-app
```

### Activate & Run in Google Antigravity

1. Reload skills in Antigravity:
   ```text
   /skills reload
   ```
2. Invoke the skill on your web repository and/or owned staging/production URL:
   ```text
   /security-audit
   ```
   You can also combine with `/swarm` for parallel read-only Phase 3 audit tracks (`sec-auth-access`, `sec-logic-data`, `sec-infra-ai`).

---

### Standalone CLI Reference (`scripts/audit_website.py`)

You can also run the deterministic engine directly from your terminal or CI/CD pipeline:

```bash
# 1. Static repo audit + save initial baseline
python3 scripts/audit_website.py \
  --repo /path/to/web-app \
  --out-md /path/to/web-app/.security-audit/latest-report.md \
  --out-json /path/to/web-app/.security-audit/latest-report.json \
  --save-baseline /path/to/web-app/.security-audit/baseline.json

# 2. Full 360° repo + live passive URL audit with baseline diff & CI gate
python3 scripts/audit_website.py \
  --repo /path/to/web-app \
  --url https://example.com \
  --extra-urls https://example.com/login https://example.com/api/health \
  --baseline /path/to/web-app/.security-audit/baseline.json \
  --out-md /path/to/web-app/.security-audit/latest-report.md \
  --out-json /path/to/web-app/.security-audit/latest-report.json \
  --fail-on HIGH

# 3. Passive check against your own local dev preview server
python3 scripts/audit_website.py \
  --url http://localhost:3000 \
  --allow-local-dev \
  --skip-dns \
  --print-report
```

| Flag | Description |
| :--- | :--- |
| `--repo <path>` | Local web application repository for static code, config, secret, CI/CD & access-point scanning. |
| `--url <https://...>` | Owned live URL for strictly passive HTTP/TLS/headers/cookies/CORS/HTML/DNS posture checks. |
| `--extra-urls <u1 ...>` | Up to 5 additional same-origin URLs (exact scheme, host, normalized port) for secondary header/cookie checks. |
| `--out-md <path>` | Write the full Markdown audit & phased hardening report. |
| `--out-json <path>` | Write the structured JSON report (scores, access points, findings, fingerprints, posture checks, baseline diff). |
| `--baseline <path>` | Previous JSON report to compute `closed_count`, `persisting_count`, `new_count`, and `score_delta`. |
| `--save-baseline <path>` | Save the current JSON report as a locked baseline snapshot for future audits. |
| `--run-external-tools` | Optionally run read-only local `npm audit --omit=dev` when `package-lock.json` is present. |
| `--skip-tls` | Skip TLS handshake & HTTP→HTTPS redirect checks. |
| `--skip-dns` | Skip DNS `CAA`/`SPF`/`DMARC`/`DNSSEC`/`MTA-STS`/`CNAME` checks. |
| `--allow-local-dev` | Explicitly opt in to passive checks on canonical `localhost` or `127.0.0.1` local dev servers. |
| `--timeout <sec>` | HTTP/TLS socket timeout in seconds (default: `10`). |
| `--fail-on <sev>` | CI gate: `NONE` (default), `CRITICAL`, `HIGH`, `MEDIUM`, or `LOW` (exits `2` on threshold violation). |
| `--print-report` | Print the full Markdown report to `stdout`. |

### Zero-Breakage Remediation Verifier (`scripts/verify_remediation.py` + `scripts/browser_smoke.mjs`)

After applying security hardening edits (CSP headers, CORS allowlists, `__Host-`/`SameSite` cookies, CSRF protection, auth/DAL guards, or schema validation), prove mechanically that the fixes broke **zero** features, builds, tests, or rendered browser routes before closing findings:

```bash
# 1. Run mechanical build + test + live browser CSP/console/asset smoke + security re-scan and write SHA-256 receipt
python3 scripts/verify_remediation.py \
  --repo /path/to/web-app \
  --receipt /path/to/web-app/.security-audit/remediation-receipt.json \
  --build-cmd "npm run build" \
  --test-cmd "npm test" \
  --url http://localhost:3000 \
  --routes / /login /dashboard \
  --allow-local-dev \
  --baseline /path/to/web-app/.security-audit/baseline.json

# 2. Verify an existing receipt matches the current repo snapshot cleanly (fails closed on drift/tampering)
python3 scripts/verify_remediation.py \
  --repo /path/to/web-app \
  --receipt /path/to/web-app/.security-audit/remediation-receipt.json \
  --check-receipt
```

| Flag | Description |
| :--- | :--- |
| `--repo <path>` | Target web repository whose snapshot hash is bound into the SHA-256 receipt. |
| `--receipt <path>` | Output receipt JSON path (`0600` permissions) or existing receipt to validate with `--check-receipt`. |
| `--build-cmd <cmd>` | Build command executed strictly via `shell=False` (rejects shell metacharacters). |
| `--test-cmd <cmd>` | Test command executed strictly via `shell=False`. |
| `--smoke-cmd <cmd>` | Optional additional smoke-test command executed strictly via `shell=False`. |
| `--url <url>` | Live staging or local dev URL swept by zero-orphan `scripts/browser_smoke.mjs` (`0` CSP violations, `0` console/page errors, `0` broken images, `0` unexpected `4xx`/`5xx`, non-blank UI). |
| `--routes <r1 ...>` | Same-origin route paths to sweep under `--url` (default: `/`). |
| `--allow-local-dev` | Explicitly opt in to sweeping `http://localhost` / `http://127.0.0.1` dev servers. |
| `--allow-statuses <codes>` | Comma-separated expected HTTP status codes (e.g., `401,403` on protected routes) not treated as regressions. |
| `--baseline <path>` | Previous `audit_website.py` JSON baseline used to assert `0` newly introduced security regressions. |
| `--require-browser` | Fail closed if a local headless browser binary is unavailable instead of skipping the browser stage. |
| `--check-receipt` | Verify receipt SHA-256 digest and repo snapshot hash without re-running checks (exits `0` if valid, `2` if stale/invalid). |

### Run the Built-In Unit, Hardening & Remediation Test Suite

Verify all 22 unit, SSRF/redaction hardening, and live-browser zero-breakage remediation tests (zero external dependencies):

```bash
python3 -m unittest discover -s scripts -p 'test_*.py' -v
```

---

## The Research & Security Standards Behind Security Audit

Traditional automated application security breaks along two opposite blind spots:

- **SAST-only and passive-only scanners miss semantic and architectural flaws.** Pattern matchers cannot reliably tell whether `prisma.project.findUnique({ where: { id: params.id } })` is intentionally public or a multi-tenant BOLA breach, whether a coupon redemption endpoint has a TOCTOU race condition, whether a RAG vector query leaks another tenant's documents, or whether an error `catch` handler silently fails open.
- **LLM-only code review suffers from coverage gaps and non-reproducibility.** Purely conversational reviews routinely overlook subtle HTTP header syntax, CSP directive precedence, cookie attribute gaps, DNS `CAA`/`SPF`/`DMARC` misconfigurations, dangling cloud `CNAME`s, Shannon high-entropy secrets buried in deep files, or exact regression tracking across commits.

**Antigravity Security Audit closes both blind spots by architecture:** deterministic Python scanning establishes a fast, reproducible, fingerprinted ground truth across static code and live passive perimeter posture, and then hands the exact access-point inventory and unverified trust boundaries to structured, parallel agentic verification anchored in six authoritative security standards and research bodies:

### 1. OWASP Top 10:2025
Maps every static rule, passive check, and manual audit control directly to the **OWASP Top 10:2025** taxonomy — explicitly incorporating its major structural updates:
- **Software Supply Chain Failures (`A03:2025`):** Elevated to reflect real-world CI/CD compromises — enforced via lockfile presence, unpinned dependency checks, risky `postinstall` script detection, GitHub Actions 40-char SHA pinning, `pull_request_target` pwn-request detection, workflow script-injection scanning, and third-party Subresource Integrity (SRI).
- **Insecure Design (`A06:2025`):** Targets architectural control absences before code is even exploited — missing rate limiting, absent runtime schema validation, unrestricted uploads, mass assignment, and TOCTOU concurrency races.
- **Mishandling of Exceptional Conditions (`A10:2025`):** Dedicated checks and manual review for **fail-open** error handling in authentication, RBAC, rate limiters, payment flows, and webhook verifiers, alongside safe error boundaries that never leak stack traces or internal SQL details.

### 2. OWASP Application Security Verification Standard (ASVS) 5.0
Uses **ASVS 5.0** as the engineering verification backbone across both automated rules and Phase 3 manual verification (`references/owasp-2025-asvs5-audit-matrix.md`):
- **`V2` (Validation & Business Logic):** Strict runtime schema allowlists, anti-mass-assignment, rate limiting, and atomic concurrency controls.
- **`V3` (Web Frontend Security):** Strict enforced CSP, CORS hygiene, clickjacking protection, COOP/CORP, and DOM XSS / `postMessage` boundaries.
- **`V5` (File Handling):** Upload size caps, MIME + magic-byte validation, path traversal prevention, and isolated sandboxed file serving.
- **`V6–V10` (Authentication, Sessions, Authorization, Self-Contained Tokens & OAuth/OIDC):** Argon2id/bcrypt password hashing, `__Host-` `HttpOnly` `Secure` `SameSite` cookies, session rotation and server-side revocation, explicit JWT algorithm allowlists + `iss`/`aud`/`exp`/`nbf`, and OAuth `state` + `S256` PKCE + exact `redirect_uri` verification.
- **`V13` (Configuration), `V15` (Secure Coding & Architecture) & `V16` (Security Logging & Error Handling):** Least-privilege containers/BaaS rules, secure supply chain governance, structured tamper-safe security audit trails without credential leakage, and fail-closed exception handling.

### 3. OWASP API Security Top 10 (2023)
Modern SPAs, Next.js App Router backends, GraphQL servers, and Server Actions expose fine-grained API surfaces where classic signature scanners fail:
- **Broken Object Level Authorization — BOLA / IDOR (`API1:2023`):** Regexes can spot an ID parameter hitting a database (`A01-POTENTIAL-IDOR-BOLA`), but only semantic data-flow review can prove that every read/write/delete, nested child lookup (`/orgs/:orgId/docs/:docId`), cache key, and presigned storage URL enforces ownership or database Row Level Security.
- **Broken Function Level Authorization — BFLA (`API5:2023`):** Distinguishing public routes from privileged staff, billing, impersonation, export, and Server Action mutations requires understanding application role models and verifying server-side role checks inside the handler rather than UI conditionals.
- **Server-Side Request Forgery — SSRF (`API7:2023`):** Audits outbound fetches (link previews, webhooks, PDF/image renderers, Next.js Image Optimizer) for allowlisting, DNS-resolution IP filtering, and redirect restriction — mirroring the same defense-in-depth guarantees enforced inside our own passive scanner.

### 4. OWASP Top 10 for LLM Applications (2025)
When a web repository integrates AI/LLM SDKs or agent endpoints, the skill activates dedicated static rules and Phase 3 AI threat review:
- **Prompt Injection (`LLM01:2025`):** Flags direct interpolation of untrusted user input into system instructions and audits structural isolation of system prompts vs. user messages and retrieved RAG context.
- **Sensitive Information Disclosure (`LLM02:2025`):** Audits multi-tenant RAG vector filters and PII scrubbing before prompt logging or external model calls.
- **Improper Output Handling (`LLM05:2025`):** Flags unsanitized model outputs flowing into HTML/DOM sinks (`dangerouslySetInnerHTML`, `innerHTML`, `v-html`) and verifies model outputs are never passed to SQL, shell commands, or `eval()`.
- **Excessive Agency (`LLM06:2025`):** Verifies least-privilege tool declarations, server-side authorization inside every tool handler, and explicit user confirmation for destructive or external actions.
- **Unbounded Consumption (`LLM10:2025`):** Flags unbounded LLM calls lacking `max_tokens`/`maxOutputTokens` and enforces per-user rate limits, input caps, and billing alerts against Denial-of-Wallet abuse.

### 5. Defense-in-Depth & Middleware-Only Authorization Failure Modes
Real-world framework authorization bypasses — most notably Next.js middleware bypass **`CVE-2025-29927`** (where crafted internal headers could skip `middleware.ts` execution) — demonstrated why perimeter-only or route-middleware-only authentication is a single point of failure.

Our Access-Point Mapper and Phase 3 review encode this architectural lesson directly:
- Every discovered route and `'use server'` Server Action is evaluated for **in-handler / Data Access Layer (DAL)** authorization; endpoints relying solely on UI hiding or edge middleware (`unverified` / `middleware_only`) are explicitly prioritized for audit.
- `references/hardening-playbooks.md` provides the concrete server-only DAL pattern (`import "server-only"` + verified session check + strict Zod `.strict()` validation + owner/tenant-scoped DB query) so authorization survives even if upstream routing or middleware changes.

### 6. IETF RFCs, W3C Web Security Specifications & NIST / Google Frameworks
Every passive posture check and remediation playbook is anchored in published internet and platform standards:
- **Transport & Cookies:** IETF **RFC 8446** (TLS 1.3), **RFC 6797** (HTTP Strict Transport Security), **RFC 6265bis** (HTTP State Management, `SameSite`, and `__Host-` cookie prefixes).
- **DNS, Email & Vulnerability Disclosure:** IETF **RFC 8659** (DNS CAA), **RFC 7208** (SPF), **RFC 7489** (DMARC), **RFC 8461** (MTA-STS), and **RFC 9116** (`/.well-known/security.txt`).
- **Browser Defense-in-Depth:** W3C **Content Security Policy Level 3** (nonce + `'strict-dynamic'`, `object-src 'none'`, `frame-ancestors`), **Subresource Integrity (SRI)**, **Fetch Metadata Request Headers** (`Sec-Fetch-Site` lightweight CSRF defense alongside `SameSite` cookies), **Trusted Types**, **Permissions Policy**, and Cross-Origin Isolation (**COOP**/**CORP**).
- **Taxonomy, Identity & AI Governance:** **MITRE CWE** weakness mappings on every finding, **NIST SP 800-63B** (Digital Identity Guidelines), **NIST SP 800-218** (Secure Software Development Framework — SSDF), and **Google's Secure AI Framework (SAIF)**.

---

## Repository Structure

```text
antigravity-security-audit/
├── SKILL.md                                     # Standalone Antigravity /security-audit workflow
├── README.md                                    # Documentation, architecture & research foundations
├── NOTICE                                       # Standards, specifications & upstream attributions
├── LICENSE                                      # MIT License
├── references/
│   ├── attack-surface-and-access-points.md      # 12 entry-point surfaces & trust-boundary protocol
│   ├── owasp-2025-asvs5-audit-matrix.md         # OWASP 2025 + ASVS 5.0 + API + LLM deep audit matrix
│   └── hardening-playbooks.md                   # Production defense-in-depth remediation templates
└── scripts/
    ├── install.mjs                              # Zero-dependency Node ESM global/project skill installer
    ├── audit_website.py                         # Main defensive audit CLI entrypoint
    ├── models.py                                # Taxonomy, scoring, grading & secret redaction
    ├── repo_scanner.py                          # 59-rule static code/config/CI/CD + access-point engine
    ├── passive_web_scanner.py                   # 40-rule SSRF-hardened passive HTTP/TLS/HTML/DNS engine
    ├── report_builder.py                        # Markdown/JSON renderer, baseline diff & P0-P3 planner
    ├── verify_remediation.py                    # Mechanical zero-breakage verifier & SHA-256 receipt gate
    ├── browser_smoke.mjs                        # Zero-orphan headless browser CSP/console/network/asset smoke check
    ├── test_audit_website.py                    # End-to-end static, passive & CLI baseline unit tests
    ├── test_security_hardening.py               # SSRF, redirect, DNS injection & redaction hardening tests
    └── test_verify_remediation.py               # Zero-breakage receipt, shell=False & live-browser smoke tests
```

---

## Credits & Sources

This project builds on publicly documented defensive standards and guidance from the security community (see [`NOTICE`](NOTICE) for full citations and non-affiliation notice):

- **OWASP Foundation** — Top 10:2025, ASVS 5.0, API Security Top 10:2023, Top 10 for LLM Applications 2025, and OWASP Secure Headers Project
- **IETF & W3C WebAppSec** — TLS 1.3, HSTS, RFC 6265bis Cookies, DNS CAA/SPF/DMARC/MTA-STS, RFC 9116 `security.txt`, CSP Level 3, SRI, Fetch Metadata, and Trusted Types
- **MITRE, NIST & Google** — CWE taxonomy, NIST SP 800-63B, NIST SP 800-218 (SSDF), and Google Secure AI Framework (SAIF)
- **Mozilla** — MDN HTTP Observatory and Mozilla SSL Configuration Guidelines

### Companion GUI Plugin

Want interactive project dashboards, visual finding triage, and unified **1. Feature Builder** + **2. Optimizer** + **3. Error Checker** + **4. Security Audit** workflows inside Google Antigravity? Check out **[Builder Suite for Google Antigravity](https://github.com/wildwoodai/Builder-Suite-for-Google-Antigravity)**.

---

## License

Released under the [MIT License](LICENSE). Copyright © 2026 Wildwood AI.

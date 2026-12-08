# OWASP Top 10:2025 + ASVS 5.0 + API & LLM Deep Audit Matrix

Use this matrix during **Phase 3 (Deep Agentic Review)** to catch architectural, authorization, and business-logic vulnerabilities that static regex scanners cannot prove alone.

---

## A01:2025 — Broken Access Control (incl. SSRF) · ASVS V8, V13.2 · API1, API5, API7
- [ ] **Deny-by-default authorization:** Every non-public route, Server Action, GraphQL resolver, and RPC handler explicitly checks auth + authorization (never rely solely on frontend UI hiding or `middleware.ts`).
- [ ] **Object-Level Authorization (BOLA / IDOR — API1):** Every query using a client-supplied ID (`params.id`, `body.projectId`) scopes by authenticated `userId` / `orgId` / `tenantId` (or enforces DB Row Level Security). Check nested resources (`/orgs/:orgId/docs/:docId` — verify `docId` actually belongs to `orgId`!).
- [ ] **Function-Level Authorization (BFLA — API5):** Admin, billing, export, moderation, and impersonation endpoints explicitly check server-side role/claims from the verified session/DB (never from a client-supplied header/body/unsigned cookie).
- [ ] **Multi-Tenant Isolation:** Confirm caches, background jobs, search indexes, vector stores (RAG), and presigned storage URLs cannot leak data across tenants.
- [ ] **SSRF Prevention (API7):** Any server-side URL fetch (webhooks, link previews, avatars, PDF/HTML renderers, Next.js Image Optimizer) validates scheme (`https:` only), pins allowlisted domains or resolves DNS + rejects loopback (`127.0.0.0/8`, `::1`), RFC1918 private networks, and cloud metadata IPs (`169.254.169.254`, `metadata.google.internal`), and blocks untrusted redirects.
- [ ] **CORS Hygiene:** Never reflect arbitrary `Origin` or allow `null` with `Access-Control-Allow-Credentials: true`. Always send `Vary: Origin` for dynamic allowlists.

## A02:2025 — Security Misconfiguration · ASVS V3, V13 · API8
- [ ] **HTTP Security Headers:** Strict enforced `Content-Security-Policy` (no `'unsafe-inline'`/`'unsafe-eval'` in `script-src`, includes `object-src 'none'; base-uri 'self'; frame-ancestors 'none'`), `Strict-Transport-Security` (`max-age>=31536000; includeSubDomains; preload`), `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy`, `Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy`.
- [ ] **No Debug / Docs / Source Maps in Prod:** Debug modes off, Swagger/OpenAPI/GraphiQL gated behind auth or disabled in prod, browser `.map` source maps hidden/private, `X-Powered-By` / version headers stripped.
- [ ] **Least-Privilege Infrastructure:** Non-root container users, read-only root FS where possible, cloud IAM least privilege, database ports firewalled from public internet, origin IP protected behind CDN/WAF.
- [ ] **DNS & Domain Perimeter:** CAA records restricting CA issuance, SPF (`-all`), DKIM, DMARC (`p=quarantine`/`p=reject`), DNSSEC, registrar transfer lock, zero dangling CNAMEs.

## A03:2025 — Software Supply Chain Failures · ASVS V15.2
- [ ] **Deterministic Lockfiles & Audits:** Committed lockfile installed via `npm ci` / `--frozen-lockfile`; zero unpatched Critical/High CVEs in production dependencies; framework versions patched (e.g., Next.js/React RSC & middleware advisories).
- [ ] **CI/CD Hardening:** GitHub Actions pinned to immutable 40-char commit SHAs, top-level `permissions: { contents: read }`, no `pull_request_target` + PR head checkout, no `${{ github.event.* }}` shell injection, cloud auth via OIDC rather than static keys.
- [ ] **Frontend Subresource Integrity (SRI):** Third-party scripts/styles self-hosted or protected with `integrity="sha384-..." crossorigin="anonymous"`.

## A04:2025 — Cryptographic Failures · ASVS V11, V12, V14
- [ ] **Secrets Hygiene:** Zero hardcoded keys/tokens/DB URIs in code, git history, Docker layers, or client-exposed env vars (`NEXT_PUBLIC_*`, `VITE_*`, `REACT_APP_*`).
- [ ] **Transport Security:** TLS 1.3 preferred (TLS 1.2 minimum), valid auto-renewed certificates, clean HTTP→HTTPS 301/308 redirect, zero mixed content, TLS verification never disabled.
- [ ] **Strong Primitives:** Passwords hashed with Argon2id (or bcrypt/scrypt); CSPRNG (`crypto.randomBytes` / `secrets.token_urlsafe`) for all tokens/IDs/nonces; authenticated encryption (AES-256-GCM / ChaCha20-Poly1305) for sensitive data at rest; constant-time comparisons (`timingSafeEqual` / `compare_digest`) for HMACs/secrets.
- [ ] **Data Minimization & Client Storage:** Sensitive PII/tokens never stored in `localStorage`/`sessionStorage`, unencrypted browser caches, or URL query strings.

## A05:2025 — Injection · ASVS V1
- [ ] **SQL / NoSQL / ORM Injection:** 100% parameterized queries; no string interpolation in `.query()`/`$queryRawUnsafe`; strict primitive validation for MongoDB/NoSQL filter objects (no `$where` or raw `req.body` filters).
- [ ] **Command, Template & LDAP Injection:** Zero shell execution (`shell: false`, argument arrays only); safe auto-escaping templates; no `eval()`/`new Function()`.
- [ ] **XSS & DOM Safety:** No unsanitized `dangerouslySetInnerHTML`/`innerHTML`/`v-html`/`{@html}`/`document.write`; validate URLs against `javascript:`/`data:` schemes before rendering `<a href>` or redirects; enforce `event.origin` checks in `window.addEventListener('message', ...)`; consider CSP Trusted Types.

## A06:2025 — Insecure Design & Business Logic · ASVS V2, V4, V5 · API3, API4, API6
- [ ] **Strict Schema Validation & Anti-Mass-Assignment (API3):** Strict allowlist schemas (Zod `.strict()` / Pydantic) on every request body/query/param; never spread raw `req.body` into DB writes; server controls prices, roles, quotas, and status fields.
- [ ] **Anti-Automation & Rate Limiting (API4 / API6):** Tiered IP + account rate limits on login, signup, password reset, OTP, email sending, checkout, search, and AI calls; CAPTCHA/Turnstile on public abuse-prone forms.
- [ ] **Concurrency & Race Conditions (TOCTOU):** Atomic DB transactions / unique constraints / row locks (`SELECT ... FOR UPDATE`) on wallet debits, coupon redemptions, seat reservations, and one-time tokens.
- [ ] **File Upload Safety (ASVS V5):** Size caps, extension + magic-byte validation, randomized filenames, malware/SVG sanitization, served from an isolated sandbox domain with `Content-Disposition: attachment` and `X-Content-Type-Options: nosniff`.
- [ ] **CSRF Defense:** `SameSite=Lax`/`Strict` cookies PLUS `Sec-Fetch-Site` cross-site blocking (or synchronizer/double-submit CSRF tokens) on all cookie-authenticated state-changing endpoints.

## A07:2025 — Authentication & Session Management · ASVS V6, V7, V9, V10 · API2
- [ ] **Session Cookie Hardening:** `HttpOnly`, `Secure`, `SameSite=Lax` (or `Strict`), `__Host-` prefix where possible, bounded idle + absolute timeouts, session ID regenerated on login/privilege change, server-side revocation on logout/password reset.
- [ ] **JWT Hygiene (ASVS V9):** Verified with explicit algorithm allowlist (never `alg: none` or `jwt.decode`), validated `iss`, `aud`, `exp`, `nbf`, short access token TTL, refresh token rotation with reuse detection.
- [ ] **OAuth 2.0 / OIDC (ASVS V10):** Cryptographic `state` bound to HttpOnly cookie, PKCE (`S256`) enforced on all clients, exact `redirect_uri` match (no wildcards/open redirects), `nonce` verified on ID tokens, email verification checked before auto-linking accounts.
- [ ] **Account Recovery & Enumeration:** Password reset & magic links are high-entropy (>=128-bit), hashed in DB, single-use, short-lived (15–30 min), and return uniform generic responses to prevent account enumeration.

## A08:2025 — Software & Data Integrity Failures · ASVS V1.5, V4.1
- [ ] **Webhook Verification:** Cryptographic HMAC verified against the **raw unparsed body**, constant-time comparison, timestamp window check (e.g., <= 5 min) + event-ID deduplication against replays.
- [ ] **Safe Deserialization:** Never deserialize untrusted `pickle`, unsafe `yaml.load`, or arbitrary object graphs.
- [ ] **Signed Client State:** Hidden form fields, pricing quotes, pagination cursors, or state blobs carrying trust decisions are either server-stored or HMAC-signed and verified.

## A09:2025 — Security Logging & Alerting Failures · ASVS V16
- [ ] **Security Audit Trail:** Structured logs (with timestamp, actor ID, IP, correlation ID, action, outcome) for logins, failed logins, MFA changes, password resets, role changes, admin actions, webhook failures, and authorization denials.
- [ ] **Log Hygiene & Injection:** Never log passwords, session cookies, Authorization headers, API keys, or raw credit card data; sanitize newlines/control chars to prevent log forging.
- [ ] **Active Alerting:** Alerts wired for brute-force spikes, 5xx surges, sudden auth-failure rates, abnormal egress/AI spend, and TLS certificate expiration.

## A10:2025 — Mishandling of Exceptional Conditions · ASVS V16.5
- [ ] **Fail-Closed Everywhere:** Any exception inside auth, RBAC, rate-limiter, webhook verification, or payment checks MUST deny the request cleanly — never fall through to `next()` or `return true`.
- [ ] **Safe Error Boundaries:** Global error handler catches unhandled rejections/exceptions, logs details internally with a request ID, and returns minimal safe error responses without stack traces or SQL messages.
- [ ] **Resource & Timeout Bounds:** Explicit timeouts and body-size limits on inbound requests, DB queries, and outbound HTTP calls to prevent resource exhaustion.

---

## OWASP LLM Top 10:2025 *(Applicable if Website Uses AI/LLM Endpoints)*
- [ ] **LLM01 Prompt Injection:** System instructions strictly isolated from user input and retrieved RAG documents; never interpolate untrusted text into system role.
- [ ] **LLM02 Sensitive Info Disclosure:** Tenant-scoped RAG filtering; PII scrubbing before prompt logging or third-party model calls.
- [ ] **LLM05 Improper Output Handling:** Model outputs escaped/sanitized before DOM rendering; never executed as SQL, shell commands, or `eval()`.
- [ ] **LLM06 Excessive Agency:** Least-privilege tool declarations; server-side authz check inside every tool handler; explicit user confirmation for destructive/external actions.
- [ ] **LLM10 Unbounded Consumption:** Per-user & IP rate limits, input character limits, `max_tokens` caps, request timeouts, and provider billing caps/alerts.

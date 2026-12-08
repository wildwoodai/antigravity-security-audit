# Defense-in-Depth Hardening Playbooks

Production-ready defensive templates to close discovered attack vectors and harden websites across application, browser, edge/CDN, DNS, and CI/CD layers.

---

## 1. HTTP Security Headers & Strict CSP Rollout

### Recommended Baseline Headers (OWASP Secure Headers + MDN Observatory A+)
```http
Strict-Transport-Security: max-age=63072000; includeSubDomains; preload
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
Referrer-Policy: strict-origin-when-cross-origin
Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()
Cross-Origin-Opener-Policy: same-origin
Cross-Origin-Resource-Policy: same-origin
Content-Security-Policy: default-src 'self'; script-src 'self' 'nonce-{RANDOM}' 'strict-dynamic'; style-src 'self' 'nonce-{RANDOM}'; img-src 'self' data: https:; font-src 'self'; connect-src 'self' https://api.yourdomain.com; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'; upgrade-insecure-requests;
```
- **Staged CSP Rollout:** Start with `Content-Security-Policy-Report-Only` + `Reporting-Endpoints: csp-endpoint="https://your-collector/csp"` for 7–14 days, fix unexpected violations, then switch to enforced `Content-Security-Policy`.
- **Omit `X-XSS-Protection`** (or set `0`): OWASP marks legacy XSS auditors obsolete.
- **Strip version banners:** `poweredByHeader: false` (Next.js), `app.disable('x-powered-by')` (Express), `server_tokens off;` (Nginx).

### Cloudflare Pages / Workers (`_headers` or Worker response wrapper)
```text
/*
  Strict-Transport-Security: max-age=63072000; includeSubDomains; preload
  X-Content-Type-Options: nosniff
  X-Frame-Options: DENY
  Referrer-Policy: strict-origin-when-cross-origin
  Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=()
  Cross-Origin-Opener-Policy: same-origin
  Cross-Origin-Resource-Policy: same-origin
```

### Nginx TLS 1.3 & Headers Snippet
```nginx
server_tokens off;
ssl_protocols TLSv1.2 TLSv1.3;
ssl_prefer_server_ciphers off;
add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;
add_header X-Content-Type-Options "nosniff" always;
add_header X-Frame-Options "DENY" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;
add_header Cross-Origin-Opener-Policy "same-origin" always;
```

---

## 2. CSRF Defense Using Modern `Sec-Fetch-Site` + Cookies

For cookie-authenticated state-changing endpoints (`POST`, `PUT`, `PATCH`, `DELETE`):
1. Set session cookies with `__Host-session=...; HttpOnly; Secure; SameSite=Lax; Path=/`.
2. Add lightweight server middleware rejecting cross-site state changes:
```ts
export function enforceSameSiteRequest(req: Request): boolean {
  const method = req.method.toUpperCase();
  if (method === "GET" || method === "HEAD" || method === "OPTIONS") return true;
  const site = req.headers.get("sec-fetch-site");
  // Allow same-origin, same-site (if intended), or non-browser API clients using Bearer tokens
  if (site && site !== "same-origin") return false;
  return true;
}
```
*(If supporting older browsers lacking `Sec-Fetch-Site`, also verify `Origin` matches your exact canonical origin.)*

---

## 3. Next.js / Full-Stack Data Access Layer (DAL) & Server Actions

Never rely solely on `middleware.ts` for authorization. Enforce auth & ownership in a server-only DAL:
```ts
import "server-only";
import { z } from "zod";
import { getVerifiedSession } from "./auth";

const UpdateProjectSchema = z.object({
  projectId: z.string().uuid(),
  name: z.string().min(1).max(120),
}).strict();

export async function updateProjectAction(rawInput: unknown) {
  "use server";
  const session = await getVerifiedSession();
  if (!session) throw new Error("Unauthorized");

  const input = UpdateProjectSchema.parse(rawInput);
  // Scope query by BOTH id and authenticated owner/tenant (prevents BOLA/IDOR)
  return db.project.update({
    where: { id: input.projectId, ownerId: session.user.id },
    data: { name: input.name },
  });
}
```

---

## 4. Cryptographic Webhook Verification Pattern

Always verify against the **raw unparsed body**, use **constant-time comparison**, and enforce a **timestamp replay window**:
```ts
import crypto from "node:crypto";

export function verifyHmacWebhook(rawBody: Buffer, sigHeader: string, timestamp: string, secret: string): boolean {
  const ageSec = Math.abs(Math.floor(Date.now() / 1000) - Number(timestamp));
  if (!Number.isFinite(ageSec) || ageSec > 300) return false; // 5-minute replay window

  const expected = crypto.createHmac("sha256", secret).update(`${timestamp}.${rawBody.toString("utf8")}`).digest();
  const received = Buffer.from(sigHeader, "hex");
  if (expected.length !== received.length) return false;
  return crypto.timingSafeEqual(expected, received);
}
```

---

## 5. Safe Outbound Fetch (SSRF Prevention)

Before fetching any user-influenced URL on the server:
1. Parse with `new URL(input)` and require `protocol === "https:"`.
2. Match `hostname` against a strict domain allowlist whenever possible.
3. If arbitrary public URLs are required, resolve DNS explicitly, reject all private/loopback/link-local/metadata IP ranges (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `::1`, `fc00::/7`, `fe80::/10`), disable automatic redirects (`redirect: "error"`), and enforce short timeouts + max response byte limits.

---

## 6. DNS, Email & Domain Perimeter Hardening

Publish these DNS records on your apex domain (`example.com`):
- **CAA (restrict certificate authorities):**
  - `example.com. CAA 0 issue "letsencrypt.org"` (or `"pki.goog"`, `"digicert.com"` matching your provider)
  - `example.com. CAA 0 iodef "mailto:security@example.com"`
- **SPF:**
  - Sending mail: `example.com. TXT "v=spf1 include:_spf.yourprovider.com -all"`
  - Non-sending domain: `example.com. TXT "v=spf1 -all"`
- **DKIM:** Enable 2048-bit DKIM signing keys at your email provider and rotate periodically.
- **DMARC:**
  - Phase 1 (monitor): `_dmarc.example.com. TXT "v=DMARC1; p=none; rua=mailto:dmarc@example.com; adkim=s; aspf=s;"`
  - Phase 2 (enforce): `_dmarc.example.com. TXT "v=DMARC1; p=reject; sp=reject; rua=mailto:dmarc@example.com; adkim=s; aspf=s; pct=100;"`
- **DNSSEC & Registrar:** Enable DNSSEC, registrar domain-transfer lock, and hardware-key MFA on registrar/DNS/CDN accounts.
- **Origin Protection:** If behind Cloudflare/Fastly/CloudFront, lock down your origin server (Cloudflare Tunnel, Authenticated Origin Pulls, or firewall rules allowing only CDN egress IPs) so attackers cannot bypass WAF by hitting the origin IP directly.

---

## 7. RFC 9116 `/.well-known/security.txt` Template

```text
Contact: mailto:security@example.com
Preferred-Languages: en
Canonical: https://example.com/.well-known/security.txt
Expires: 2027-12-31T23:59:59.000Z
Policy: https://example.com/security-policy
```
*(Update `Expires:` annually so researchers know the contact is actively maintained.)*

---

## 8. CI/CD Supply-Chain Security Guardrails

- Pin all GitHub Actions to immutable 40-char commit SHAs (`uses: actions/checkout@<40-hex-sha> # v4`).
- Set top-level `permissions: { contents: read }` in every workflow.
- Use cloud OIDC federation instead of static cloud keys in GitHub Secrets.
- Add automated CI jobs for:
  - Lockfile CVE scanning (`npm audit --omit=dev` / `osv-scanner`)
  - Secret scanning (`gitleaks` in pre-commit + CI)
  - Static analysis (`semgrep` or this skill's `audit_website.py --repo . --fail-on HIGH`)

---

## 9. Exposed Secret Incident Response Checklist

If any live credential or private key is discovered in source code, git history, or client bundles:
1. **Revoke & Rotate Immediately:** Assume compromise the moment a secret touches a repo or public HTML/JS bundle.
2. **Audit Provider Access Logs:** Check AWS CloudTrail, Stripe events, GCP Audit Logs, GitHub audit log, or DB logs for unauthorized usage during the exposure window.
3. **Remove from Code & History:** Move to runtime KMS/secret store, add to `.gitignore`, and rewrite git history (`git filter-repo`) if the repo is shared or ever pushed.
4. **Prevent Recurrence:** Enable GitHub Push Protection and pre-commit secret scanning.

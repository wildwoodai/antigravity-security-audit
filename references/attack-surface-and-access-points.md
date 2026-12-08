# Access-Point & Attack Surface Enumeration Guide

A website's security is bounded by its weakest **entry point**. Use this checklist alongside Section 4 of the automated audit report to make sure no access point or trust boundary is overlooked.

## 1. Complete Entry-Point Taxonomy

Map every single surface in the codebase and infrastructure into one of these 12 categories:

| # | Access Point Surface | Examples | Primary Threat Classes |
| :--- | :--- | :--- | :--- |
| 1 | **Public Web Pages & SSR/RSC Routes** | `app/**/page.tsx`, `pages/**`, templates | XSS, SSR data over-serialization (leaking server props into RSC/HTML payload), open redirects, clickjacking |
| 2 | **REST / JSON API Routes** | `app/api/**/route.ts`, `pages/api/**`, Express/Fastify/FastAPI/Django routes | BOLA/IDOR, BFLA, injection, mass assignment, rate-limit abuse, SSRF |
| 3 | **RPC & Server Actions** | Next.js `'use server'`, tRPC, Remix/React Router `action`, SvelteKit form actions | Missing auth inside action (middleware bypass), unvalidated args, CSRF, BOLA |
| 4 | **GraphQL Endpoints** | `/graphql`, resolvers, subscriptions | Introspection in prod, nested-query DoS, batching brute-force, resolver-level BOLA/BFLA |
| 5 | **WebSockets & Real-Time Channels** | `ws`, `socket.io`, Supabase Realtime, SSE streams | Cross-Site WebSocket Hijacking (missing `Origin` check), missing auth on reconnect/subscribe, channel spoofing |
| 6 | **Authentication & Identity Flows** | `/login`, `/signup`, `/oauth/callback`, `/magic-link`, `/reset-password`, `/mfa` | Account takeover, credential stuffing, user enumeration, OAuth redirect/state/PKCE flaws, session fixation |
| 7 | **Admin, Staff & Internal Endpoints** | `/admin`, `/internal`, `/debug`, `/metrics`, `/impersonate`, feature flags | BFLA, privilege escalation, missing MFA/IP restriction, audit log gaps |
| 8 | **Incoming Webhooks** | `/api/webhooks/stripe`, GitHub, Clerk, Twilio, Resend, Svix | Forged events (missing raw-body HMAC check), timing attacks, replay attacks, idempotency races |
| 9 | **File Upload & Download Handlers** | Avatars, PDFs, CSV imports, presigned S3/GCS/R2 URLs | Unrestricted file upload, SVG/HTML stored XSS, path traversal, zip bombs, SSRF via PDF/image renderers, bucket exposure |
| 10 | **Cron, Queues & Background Jobs** | Vercel Cron, Cloudflare Cron Triggers, Pub/Sub push endpoints, Celery/BullMQ | Unauthenticated HTTP cron triggers (missing secret bearer check), poisoned queue payloads, retry storms |
| 11 | **Client-Side Browser Boundaries** | `window.postMessage`, URL hash/query parsers, Service Workers, Web Storage, third-party embeds | DOM XSS, cross-origin message spoofing, token theft from `localStorage`, Supply-Chain/Magecart script compromise |
| 12 | **AI / LLM & Agent Endpoints** | `/api/chat`, RAG search, tool-calling assistants, MCP endpoints | Direct & indirect prompt injection, system prompt leakage, XSS/RCE via model output, excessive tool agency, Denial-of-Wallet |

## 2. Hidden / Overlooked Access Points Checklist

Always check specifically for surfaces developers frequently forget:
- **Framework automatic endpoints:** Next.js `/_next/image` (SSRF/SVG DoS via `remotePatterns`), `/_next/data`, Auth.js `/api/auth/*`, Django `/admin`, FastAPI `/docs` / `/openapi.json` / `/redoc`, Spring Actuator, GraphiQL.
- **Direct-to-Origin Bypass:** If behind Cloudflare/Fastly/CloudFront, can an attacker hit the origin server IP or default `*.vercel.app` / `*.run.app` / `*.azurewebsites.net` / `*.pages.dev` URL directly, bypassing WAF, rate limits, or Access policies?
- **Direct-to-Database / BaaS Access:** Firebase Firestore/Storage rules (`firestore.rules`, `storage.rules`), Supabase PostgREST tables & RPC functions (is RLS enabled on EVERY table?), public S3/GCS/R2 buckets.
- **Preview & Staging Deployments:** Unprotected PR preview URLs sharing production secrets, databases, or OAuth wildcard redirect URIs.
- **Shadow / Legacy API Versions:** Forgotten `/api/v1/*` routes lacking newer auth/validation middleware applied to `/api/v2/*`.
- **Cross-Subdomain Cookie Sharing:** Cookies set with `Domain=.example.com` are exposed to *every* subdomain (including marketing microsites or vulnerable third-party SaaS CNAMEs!).

## 3. Trust-Boundary Mapping Protocol

For each critical access point in the inventory, document:
1. **Caller Identity:** Anonymous internet? Authenticated user? Paid tenant? Admin? Third-party webhook provider?
2. **Entry Mechanism:** HTTP route, Server Action, WebSocket, Webhook, Cron, or BaaS direct client SDK?
3. **Authentication Check:** Exact file:line proving caller identity (cryptographically verified session/JWT/HMAC).
4. **Authorization Check:** Exact file:line proving caller may perform THIS action on THIS specific object/tenant.
5. **Input Boundary:** Exact schema validator (Zod/Valibot/Pydantic) + size/rate limits.
6. **Data Egress / Side Effects:** What data leaves (check for accidental over-fetching/PII leak) and what state changes (DB, email, billing, external HTTP)?

"""Report Builder, Baseline Diff Engine, and Phased Hardening Roadmap Generator."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from models import (
    AuditReport,
    DOMAIN_LABELS,
    Finding,
    SEVERITY_ORDER,
    count_by_severity,
)

CONFIDENCE_RANK = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
SEVERITY_RANK = {sev: i for i, sev in enumerate(SEVERITY_ORDER)}
RISK_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def deduplicate_and_sort_findings(findings: List[Finding]) -> List[Finding]:
    seen = set()
    unique: List[Finding] = []
    for f in findings:
        key = (f.rule_id, f.location, f.title)
        if key in seen:
            continue
        seen.add(key)
        unique.append(f)

    unique.sort(
        key=lambda f: (
            SEVERITY_RANK.get(f.severity, 99),
            CONFIDENCE_RANK.get(f.confidence, 99),
            f.rule_id,
            f.location,
        )
    )
    return unique


def compare_baseline(report: AuditReport, baseline: Dict[str, Any]) -> Dict[str, Any]:
    prev_findings = baseline.get("findings") or []
    prev_by_fp = {f.get("fingerprint"): f for f in prev_findings if f.get("fingerprint")}
    curr_by_fp = {f.fingerprint: f for f in report.findings}

    new_fps = [fp for fp in curr_by_fp if fp not in prev_by_fp]
    closed_fps = [fp for fp in prev_by_fp if fp not in curr_by_fp]
    persisting_fps = [fp for fp in curr_by_fp if fp in prev_by_fp]

    prev_score = baseline.get("overall_score")
    score_delta = (report.overall_score - prev_score) if isinstance(prev_score, int) else None

    return {
        "baseline_timestamp": baseline.get("timestamp_utc", "unknown"),
        "previous_score": prev_score,
        "previous_grade": baseline.get("overall_grade", "unknown"),
        "score_delta": score_delta,
        "new_count": len(new_fps),
        "closed_count": len(closed_fps),
        "persisting_count": len(persisting_fps),
        "new_findings": [
            {"rule_id": curr_by_fp[fp].rule_id, "severity": curr_by_fp[fp].severity, "title": curr_by_fp[fp].title, "location": curr_by_fp[fp].location}
            for fp in new_fps
        ],
        "closed_findings": [
            {"rule_id": prev_by_fp[fp].get("rule_id"), "severity": prev_by_fp[fp].get("severity"), "title": prev_by_fp[fp].get("title"), "location": prev_by_fp[fp].get("location")}
            for fp in closed_fps
        ],
    }


def _bar(score: int) -> str:
    filled = round(score / 10)
    return "█" * filled + "░" * (10 - filled)


def _esc_md(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ").strip()


def _proactive_hardening_items(stack: List[str]) -> List[Tuple[str, str]]:
    """Return stack-specific defense-in-depth hardening recommendations."""
    s = set(stack)
    items: List[Tuple[str, str]] = [
        ("P1", "Deploy a strict Content-Security-Policy (start in Report-Only, monitor violations, then enforce with per-request nonces and `object-src 'none'; base-uri 'self'; frame-ancestors 'none'`)."),
        ("P1", "Configure edge/WAF rate limiting and bot mitigation on authentication, password-reset, signup, contact, and expensive API/search routes."),
        ("P2", "Add `Sec-Fetch-Site` CSRF defense for state-changing browser requests alongside `SameSite=Lax/Strict` cookies."),
        ("P2", "Enable secret-scanning pre-commit hooks and CI dependency/SAST scanning (e.g., `gitleaks`, `osv-scanner`, `semgrep`, Dependabot) with GitHub Actions pinned to full commit SHAs."),
        ("P3", "Publish `/.well-known/security.txt` (RFC 9116), enable registrar domain-transfer lock + hardware MFA on DNS/cloud accounts, and re-run this auditor with `--baseline` on every major release."),
    ]
    if "Next.js" in s:
        items.insert(0, ("P1", "Next.js: Centralize authorization inside a server-only Data Access Layer (`import 'server-only'`) rather than relying solely on `middleware.ts`, validate every Server Action with Zod, and keep Next.js/React updated to latest security patches."))
    if "Firebase" in s:
        items.insert(0, ("P1", "Firebase: Audit `firestore.rules` & `storage.rules` with deny-by-default rules, App Check enforcement, `hasOnly()` write field allowlists, and automated Rules Emulator tests in CI."))
    if "Supabase" in s:
        items.insert(0, ("P1", "Supabase: Verify Row Level Security (RLS) is enabled and tested on EVERY public schema table, and ensure `service_role` keys exist exclusively in server runtime secrets."))
    if "Cloudflare Workers/Pages" in s:
        items.insert(0, ("P1", "Cloudflare: Lock down origin servers (Authenticated Origin Pulls / Tunnel / IP allowlist) so attackers cannot bypass Cloudflare WAF by hitting the origin IP directly, and use Turnstile on public forms."))
    if "Stripe" in s:
        items.insert(0, ("P0", "Stripe: Enforce `stripe.webhooks.constructEvent()` on raw request bodies, handle idempotency keys, and verify prices/entitlements strictly server-side (never trust client-submitted amounts)."))
    if "AI / LLM SDK" in s:
        items.insert(0, ("P1", "AI/LLM Endpoints: Enforce per-user rate limits, `max_tokens` caps, strict spending alerts (LLM10), sanitize/escape all model outputs (LLM05), isolate system prompts from user data (LLM01), and require explicit confirmation + allowlists for any tool actions (LLM06)."))
    return items


def render_markdown(report: AuditReport) -> str:
    counts = count_by_severity(report.findings)
    lines: List[str] = []

    if report.scan_incomplete:
        lines.append("# Website Security Audit & Hardening Report — [INCOMPLETE]")
        lines.append("")
        lines.append(
            "> **WARNING — INCOMPLETE SCAN:** One or more requested primary audit targets could not be scanned "
            "(blocked by SSRF/host policy, unreachable, or missing/unreadable repository path). "
            "Overall score is set to **0 / 100 (`INCOMPLETE`)** — do not treat zero findings as a clean security posture."
        )
        if report.scan_errors:
            lines.append(">")
            for err in report.scan_errors:
                lines.append(f"> - **Scan Error:** {err}")
        lines.append("")
    else:
        lines.append("# Website Security Audit & Hardening Report")
        lines.append("")
    lines.append("> **Defensive & Non-Exploitative Attestation:** This audit was performed exclusively via read-only static source/configuration analysis and strictly passive HTTP/TLS/DNS posture inspection. Zero exploitation attempts, fuzzing, brute-forcing, or state-changing requests were executed.")
    lines.append("")

    # 1. Executive Summary
    lines.append("## 1. Executive Security Posture Summary")
    lines.append("")
    lines.append(f"- **Audit Timestamp (UTC):** `{report.timestamp_utc}`")
    if report.target_repo:
        repo_status = f"`{report.files_scanned}` files scanned" if report.repo_scanned else "**INCOMPLETE (scan failed)**"
        lines.append(f"- **Repository Audited:** `{report.target_repo}` ({repo_status})")
    if report.target_url:
        url_status = f"`{report.passive_requests_made}` read-only requests" if report.url_scanned else "**INCOMPLETE (blocked or unreachable)**"
        lines.append(f"- **Live URL Audited (Passive):** `{report.target_url}` ({url_status})")
    if report.detected_stack:
        lines.append(f"- **Detected Stack:** {', '.join(sorted(report.detected_stack))}")
    lines.append(f"- **Overall Posture Score:** **{report.overall_score} / 100** (Grade: **{report.overall_grade}**)")
    lines.append(f"- **Access Points Mapped:** `{len(report.access_points)}`")
    lines.append("")

    lines.append("| Severity | Count | Priority Target |")
    lines.append("| :--- | :---: | :--- |")
    lines.append(f"| **CRITICAL** | {counts['CRITICAL']} | Immediate fix (24–48 hours) |")
    lines.append(f"| **HIGH** | {counts['HIGH']} | Urgent fix (24–72 hours) |")
    lines.append(f"| **MEDIUM** | {counts['MEDIUM']} | Short-term hardening (Week 1) |")
    lines.append(f"| **LOW** | {counts['LOW']} | Defense-in-depth (Month 1) |")
    lines.append(f"| **INFO** | {counts['INFO']} | Advisory / hygiene |")
    lines.append("")

    if report.baseline_diff:
        bd = report.baseline_diff
        delta = bd.get("score_delta")
        delta_str = f"{delta:+d}" if isinstance(delta, int) else "n/a"
        lines.append("### Baseline Comparison")
        lines.append(
            f"- Compared against baseline `{bd['baseline_timestamp']}` (Score `{bd['previous_score']}` / `{bd['previous_grade']}` -> `{report.overall_score}` / `{report.overall_grade}`, Delta: **{delta_str}**)"
        )
        lines.append(
            f"- **Closed:** {bd['closed_count']} | **Persisting:** {bd['persisting_count']} | **New:** {bd['new_count']}"
        )
        if bd["closed_findings"]:
            lines.append("- **Recently Closed Findings:** " + ", ".join(f"`{x['rule_id']}` ({x['location']})" for x in bd["closed_findings"][:10]))
        if bd["new_findings"]:
            lines.append("- **Newly Introduced Findings:** " + ", ".join(f"`{x['rule_id']}` [{x['severity']}] ({x['location']})" for x in bd["new_findings"][:10]))
        lines.append("")

    if report.warnings:
        lines.append("### Audit Notes & Warnings")
        for w in report.warnings:
            lines.append(f"- {w}")
        lines.append("")

    # 2. Domain Scorecard
    lines.append("## 2. Security Domain Scorecard (OWASP Top 10:2025 + Transport/DNS)")
    lines.append("")
    lines.append("| Security Domain | Score | Visual |")
    lines.append("| :--- | :---: | :--- |")
    for dom_key, label in DOMAIN_LABELS.items():
        if dom_key == "ai_endpoints" and "AI / LLM SDK" not in report.detected_stack and not any(f.domain == "ai_endpoints" for f in report.findings):
            continue
        if report.scan_incomplete and not report.repo_scanned and not report.url_scanned:
            lines.append(f"| {label} | **INCOMPLETE** | `{_bar(0)}` |")
        else:
            sc = report.domain_scores.get(dom_key, 100)
            lines.append(f"| {label} | **{sc}/100** | `{_bar(sc)}` |")
    lines.append("")

    # 3. Passive Perimeter & Hygiene Matrix
    if report.posture_checks:
        lines.append("## 3. Passive Perimeter, Transport, DNS & Repo Hygiene Checks")
        lines.append("")
        lines.append("| Category | Check | Status | Details |")
        lines.append("| :--- | :--- | :---: | :--- |")
        for pc in report.posture_checks:
            lines.append(f"| `{pc.category}` | {_esc_md(pc.name)} | **{pc.status}** | {_esc_md(pc.detail)} |")
        lines.append("")

    # 4. Access-Point & Attack Surface Inventory
    if report.access_points:
        lines.append("## 4. Discovered Access Points & Attack Surface Inventory")
        lines.append("")
        unverified_hi = [
            ap for ap in report.access_points
            if ap.auth_detected == "unverified" and ap.risk_tier in {"CRITICAL", "HIGH"}
        ]
        lines.append(
            f"Mapped **{len(report.access_points)}** entry point(s). "
            f"**{len(unverified_hi)}** high/critical-risk entry point(s) had no locally detected auth guard and MUST be reviewed for BOLA/IDOR & BFLA."
        )
        lines.append("")
        lines.append("| Risk | Kind | Method | Route / Symbol | Auth Guard Heuristic | Location |")
        lines.append("| :---: | :--- | :--- | :--- | :---: | :--- |")
        sorted_aps = sorted(
            report.access_points,
            key=lambda a: (RISK_RANK.get(a.risk_tier, 9), 0 if a.auth_detected == "unverified" else 1, a.path_or_symbol),
        )
        for ap in sorted_aps[:80]:
            lines.append(
                f"| **{ap.risk_tier}** | `{ap.kind}` | `{_esc_md(ap.method)}` | `{_esc_md(ap.path_or_symbol)}` | `{ap.auth_detected}` | `{ap.file_path}:{ap.line}` |"
            )
        if len(sorted_aps) > 80:
            lines.append(f"\n*...and {len(sorted_aps) - 80} more access points (see JSON output for complete inventory).*")
        lines.append("")

    # 5. Detailed Findings & Potential Attack Vectors
    lines.append("## 5. Detailed Findings & Potential Attack Vectors")
    lines.append("")
    if not report.findings:
        lines.append("No automated static or passive findings were triggered. Proceed to Section 7 for deep architectural/business-logic verification.")
        lines.append("")
    else:
        for sev in SEVERITY_ORDER:
            group = [f for f in report.findings if f.severity == sev]
            if not group:
                continue
            lines.append(f"### {sev} Severity ({len(group)})")
            lines.append("")
            for i, f in enumerate(group, 1):
                tags = [f.owasp_2025, f"ASVS {f.asvs_5}", f.cwe]
                if f.api_top10:
                    tags.append(f.api_top10)
                if f.llm_top10:
                    tags.append(f.llm_top10)
                lines.append(f"#### {sev[0]}{i}. [{f.rule_id}] {f.title}")
                lines.append(f"- **Location:** `{f.location}` | **Confidence:** `{f.confidence}` | **Phase:** `{f.hardening_phase}`")
                lines.append(f"- **Standards:** `{'` · `'.join(tags)}`")
                lines.append(f"- **Evidence:** `{_esc_md(f.evidence)}`")
                lines.append(f"- **Potential Attack Vector:** {f.attack_vector}")
                lines.append(f"- **How to Close It:** {f.remediation}")
                lines.append("")

    # 6. Phased Remediation & Hardening Plan
    lines.append("## 6. Phased Remediation & Defense-in-Depth Hardening Plan")
    lines.append("")
    phase_defs = [
        ("P0", "Phase 0 — Immediate Closure (24–48 Hours): Stop Active Exposure"),
        ("P1", "Phase 1 — Short-Term Hardening (Week 1): Perimeter, Headers, Validation & DNS"),
        ("P2", "Phase 2 — Medium-Term Architecture (Month 1): Supply Chain, CI/CD & Isolation"),
        ("P3", "Phase 3 — Ongoing Governance & Continuous Verification"),
    ]
    proactive = _proactive_hardening_items(report.detected_stack)

    for pcode, ptitle in phase_defs:
        lines.append(f"### {ptitle}")
        p_findings = [f for f in report.findings if f.hardening_phase == pcode]
        seen_rules = set()
        for f in p_findings:
            if f.rule_id in seen_rules:
                continue
            seen_rules.add(f.rule_id)
            occ = sum(1 for x in p_findings if x.rule_id == f.rule_id)
            occ_note = f" ({occ} occurrences)" if occ > 1 else f" (`{f.location}`)"
            lines.append(f"- [ ] **[{f.severity}] `{f.rule_id}`**{occ_note}: {f.remediation}")
        for pc, text in proactive:
            if pc == pcode:
                lines.append(f"- [ ] **[Hardening]** {text}")
        lines.append("")

    # 7. Deep Manual / Agentic Verification Checklist (What Static Scanners Cannot Prove)
    lines.append("## 7. Mandatory Architectural & Business-Logic Verification")
    lines.append("")
    lines.append("Automated static and passive scanning cannot prove runtime authorization or business-logic correctness alone. Complete a manual/agentic code walk of the following:")
    lines.append("")
    lines.append("1. **Object-Level & Multi-Tenant Authorization (BOLA/IDOR — A01/API1):** Verify every route taking an ID scopes DB queries to `session.user.id` / `tenantId` (or enforces database RLS).")
    lines.append("2. **Function-Level Authorization (BFLA — A01/API5):** Confirm every admin, staff, billing, export, and Server Action endpoint verifies roles server-side (not merely in UI or route middleware).")
    lines.append("3. **Authentication, Session & OAuth Flows (A07 / ASVS V6–V10):** Audit password-reset token single-use & expiry, session rotation on login/privilege change, MFA enrollment/bypass paths, OAuth `state` + PKCE + exact `redirect_uri` matching, and JWT `iss`/`aud`/`exp` verification.")
    lines.append("4. **Business Logic & Concurrency (A06 / ASVS V2 & V15):** Inspect checkout/pricing, coupons, credit balances, quota counters, and invite redemptions for TOCTOU race conditions and client-trusted totals.")
    lines.append("5. **Exception & Fail-Closed Paths (A10:2025):** Check every auth/payment/webhook error handler to confirm failures always deny access cleanly without leaking secrets or stack traces.")
    lines.append("6. **Cloud, Origin & Database Perimeter:** Verify origin servers cannot be reached bypassing CDN/WAF, storage buckets disallow public listing/writes, and DB ports are never exposed to `0.0.0.0/0`.")
    lines.append("")

    return "\n".join(lines)

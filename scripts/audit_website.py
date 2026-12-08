#!/usr/bin/env python3
"""Website Security Auditor — Strictly Defensive, Non-Exploitative Audit CLI.

Combines:
  1. Static codebase, access-point, secret, CI/CD, and config auditing (--repo)
  2. Strictly passive live HTTP/TLS/Headers/Cookies/CORS/HTML/DNS posture checks (--url)
  3. OWASP Top 10:2025 + ASVS 5.0 + API Top 10 + LLM Top 10 scoring, baseline diffing,
     and a phased remediation & defense-in-depth hardening plan.

Zero exploitation, zero fuzzing, zero brute-forcing, zero state-changing requests.
"""

from __future__ import annotations

import argparse
import datetime
import json
import sys
from pathlib import Path
from typing import Optional

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from models import AuditReport, SEVERITY_ORDER, compute_scores, count_by_severity
from passive_web_scanner import PassiveWebScanner
from repo_scanner import RepoScanner
from report_builder import compare_baseline, deduplicate_and_sort_findings, render_markdown

TOOL_VERSION = "1.0.0"


def run_audit(
    repo: Optional[str] = None,
    url: Optional[str] = None,
    extra_urls: Optional[list[str]] = None,
    skip_tls: bool = False,
    skip_dns: bool = False,
    timeout: int = 10,
    run_external_tools: bool = False,
    baseline_path: Optional[str] = None,
    allow_local_dev: bool = False,
) -> AuditReport:
    ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    report = AuditReport(
        tool_version=TOOL_VERSION,
        timestamp_utc=ts,
        target_repo=str(Path(repo).resolve()) if repo else None,
        target_url=url,
        extra_urls=extra_urls or [],
    )

    if repo:
        rs = RepoScanner(repo, run_external_tools=run_external_tools)
        rs.scan()
        report.detected_stack = sorted(rs.stack)
        report.files_scanned = rs.files_scanned
        report.access_points.extend(rs.access_points)
        report.findings.extend(rs.findings)
        report.posture_checks.extend(rs.posture_checks)
        report.external_tools_used.extend(rs.external_tools_used)
        report.warnings.extend(rs.warnings)

    if url:
        ps = PassiveWebScanner(
            url=url,
            extra_urls=extra_urls or [],
            skip_tls=skip_tls,
            skip_dns=skip_dns,
            timeout=timeout,
            allow_local_dev=allow_local_dev,
        )
        ps.scan()
        report.passive_requests_made = ps.requests_made
        report.findings.extend(ps.findings)
        report.posture_checks.extend(ps.posture_checks)
        report.warnings.extend(ps.warnings)

    report.findings = deduplicate_and_sort_findings(report.findings)
    compute_scores(report)

    if baseline_path:
        bp = Path(baseline_path)
        if bp.exists():
            try:
                base_data = json.loads(bp.read_text(encoding="utf-8"))
                report.baseline_diff = compare_baseline(report, base_data)
            except (OSError, json.JSONDecodeError) as exc:
                report.warnings.append(f"Failed to read baseline file {baseline_path}: {exc}")
        else:
            report.warnings.append(f"Baseline file not found: {baseline_path}")

    return report


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="audit_website.py",
        description=(
            "Strictly defensive, non-exploitative website security auditor "
            "(OWASP Top 10:2025, ASVS 5.0, API Top 10, LLM Top 10:2025, TLS/Headers/DNS)."
        ),
    )
    parser.add_argument("--repo", help="Path to local website repository for static code, config & access-point audit.")
    parser.add_argument("--url", help="Live website URL (https://...) for strictly passive HTTP/TLS/DNS posture inspection.")
    parser.add_argument("--extra-urls", nargs="*", default=[], help="Up to 5 additional same-host URLs for passive header/cookie checks.")
    parser.add_argument("--out-md", help="Output path for the full Markdown security audit & hardening report.")
    parser.add_argument("--out-json", help="Output path for the structured JSON audit report.")
    parser.add_argument("--baseline", help="Path to a previous JSON audit report to compute closed/persisting/new finding diff.")
    parser.add_argument("--save-baseline", help="Save current JSON report as a baseline snapshot for future audits.")
    parser.add_argument("--run-external-tools", action="store_true", help="Optionally run read-only local dependency audit (e.g. npm audit --omit=dev).")
    parser.add_argument("--skip-tls", action="store_true", help="Skip TLS handshake inspection.")
    parser.add_argument("--skip-dns", action="store_true", help="Skip DNS CAA/SPF/DMARC/DNSSEC checks.")
    parser.add_argument(
        "--allow-local-dev",
        action="store_true",
        help="Explicitly allow passive HTTP/HTTPS checks against canonical localhost or 127.0.0.1 local dev servers.",
    )
    parser.add_argument("--timeout", type=int, default=10, help="HTTP/TLS timeout in seconds (default: 10).")
    parser.add_argument(
        "--fail-on",
        choices=["NONE", "CRITICAL", "HIGH", "MEDIUM", "LOW"],
        default="NONE",
        help="Optional CI gate: exit with code 2 if any finding meets or exceeds this severity (default: NONE).",
    )
    parser.add_argument("--print-report", action="store_true", help="Print the full Markdown report to stdout.")

    args = parser.parse_args(argv)
    if not args.repo and not args.url:
        parser.error("Provide at least one of --repo <path> or --url <https://...>.")

    report = run_audit(
        repo=args.repo,
        url=args.url,
        extra_urls=args.extra_urls,
        skip_tls=args.skip_tls,
        skip_dns=args.skip_dns,
        timeout=args.timeout,
        run_external_tools=args.run_external_tools,
        baseline_path=args.baseline,
        allow_local_dev=args.allow_local_dev,
    )

    md_text = render_markdown(report)
    json_text = json.dumps(report.to_dict(), indent=2)

    if args.out_md:
        out_md = Path(args.out_md)
        out_md.parent.mkdir(parents=True, exist_ok=True)
        out_md.write_text(md_text, encoding="utf-8")

    if args.out_json:
        out_json = Path(args.out_json)
        out_json.parent.mkdir(parents=True, exist_ok=True)
        out_json.write_text(json_text, encoding="utf-8")

    if args.save_baseline:
        sb = Path(args.save_baseline)
        sb.parent.mkdir(parents=True, exist_ok=True)
        sb.write_text(json_text, encoding="utf-8")

    if args.print_report or (not args.out_md and not args.out_json):
        print(md_text)
    else:
        counts = count_by_severity(report.findings)
        print(
            f"[Website Security Auditor v{TOOL_VERSION}] "
            f"Score: {report.overall_score}/100 ({report.overall_grade}) | "
            f"CRITICAL:{counts['CRITICAL']} HIGH:{counts['HIGH']} MEDIUM:{counts['MEDIUM']} "
            f"LOW:{counts['LOW']} INFO:{counts['INFO']} | "
            f"Access Points:{len(report.access_points)}"
        )
        if args.out_md:
            print(f"Markdown report written to: {args.out_md}")
        if args.out_json:
            print(f"JSON report written to: {args.out_json}")

    if args.fail_on != "NONE":
        threshold = SEVERITY_ORDER.index(args.fail_on)
        for f in report.findings:
            if SEVERITY_ORDER.index(f.severity) <= threshold:
                return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

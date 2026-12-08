#!/usr/bin/env python3
"""Security hardening regression tests for Website Security Auditor.

Verifies:
  1. Default-deny SSRF policy (loopback, IMDS, RFC1918, CGNAT, ULA, IPv4-mapped IPv6,
     NAT64, obfuscated/non-canonical IPv4, trailing-dot aliases, non-ASCII digits,
     DNS rebinding mixed-IP records) and explicit --allow-local-dev opt-in.
  2. Hop-by-hop validated redirect loop blocking redirect-SSRF and HTTPS->HTTP downgrades,
     plus exact scheme + host + normalized-port parity for extra_urls.
  3. Strict RFC 1123 hostname validation and explicit `-q`/`-t` flags preventing `dig`
     argument injection (including CNAME targets).
  4. Complete redaction across all 5 secret classes (Dockerfile ENV, AWS ASIA, GitHub
     fine-grained PAT, SendGrid SG., high-entropy signing_key/encryption_key, Bearer, PEM).
  5. PEM private key detection and redaction inside rendered HTML responses.
"""

from __future__ import annotations

import http.server
import json
import os
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from email.message import Message
from pathlib import Path
from typing import List
from unittest import mock

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from audit_website import _write_text_atomic_secure, run_audit
from models import AuditReport, Finding, compute_scores, redact_secret, redact_url
from passive_web_scanner import (
    PassiveWebScanner,
    _resolve_and_validate_host,
)
from report_builder import render_markdown


def _write(base: Path, rel: str, content: str) -> None:
    p = base / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")


class TestSecurityHardening(unittest.TestCase):
    def test_default_blocks_loopback_imds_and_obfuscated_hosts_and_cli_allow_local_dev(self) -> None:
        hits: List[str] = []

        class LocalHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_GET(self):
                hits.append(self.path)
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(b"<!doctype html><html><body>ok</body></html>")

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), LocalHandler)
        port = srv.server_address[1]
        url = f"http://127.0.0.1:{port}/"
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        try:
            # Default run_audit(allow_local_dev=False) MUST block 127.0.0.1 with 0 hits and mark INCOMPLETE
            report_blocked = run_audit(url=url, skip_dns=True)
            self.assertEqual(len(hits), 0, "Default run_audit must not connect to 127.0.0.1")
            self.assertEqual(report_blocked.passive_requests_made, 0)
            self.assertTrue(report_blocked.warnings)
            self.assertTrue(report_blocked.scan_incomplete)
            self.assertEqual(report_blocked.overall_grade, "INCOMPLETE")
            self.assertEqual(report_blocked.overall_score, 0)

            # Default PassiveWebScanner MUST also block 127.0.0.1 with 0 hits
            ps_local = PassiveWebScanner(url=url, skip_dns=True)
            ps_local.scan()
            self.assertEqual(len(hits), 0)
            self.assertEqual(ps_local.requests_made, 0)
            self.assertFalse(ps_local.url_scanned)
            self.assertTrue(ps_local.scan_errors)

            # CLI without --allow-local-dev blocks loopback with 0 hits and exits 1 (INCOMPLETE)
            cli = str(SCRIPT_DIR / "audit_website.py")
            with tempfile.TemporaryDirectory() as td:
                out_default = Path(td) / "default.json"
                p_def = subprocess.run(
                    [sys.executable, cli, "--url", url, "--skip-dns", "--out-json", str(out_default)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(p_def.returncode, 1, f"Expected exit code 1 on blocked primary URL: {p_def.stdout} {p_def.stderr}")
                self.assertIn("[INCOMPLETE]", p_def.stdout)
                self.assertEqual(len(hits), 0, "CLI without --allow-local-dev must not hit 127.0.0.1")

                # CLI WITH --allow-local-dev connects cleanly
                out_allowed = Path(td) / "allowed.json"
                p_allow = subprocess.run(
                    [
                        sys.executable,
                        cli,
                        "--url",
                        url,
                        "--skip-dns",
                        "--allow-local-dev",
                        "--out-json",
                        str(out_allowed),
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(p_allow.returncode, 0, p_allow.stderr)
                self.assertGreater(len(hits), 0, "CLI with --allow-local-dev should reach canonical 127.0.0.1")
        finally:
            srv.shutdown()
            srv.server_close()

        # Cloud IMDS must be blocked with 0 requests
        ps_imds = PassiveWebScanner(url="http://169.254.169.254/latest/meta-data/", skip_dns=True)
        ps_imds.scan()
        self.assertEqual(ps_imds.requests_made, 0)
        self.assertTrue(ps_imds.warnings)

        # Verify _resolve_and_validate_host blocks all SSRF / obfuscated / non-ASCII / non-RFC1123 hosts
        always_blocked = [
            "169.254.169.254",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "100.100.100.200",
            "0.0.0.0",
            "127.0.0.2",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "64:ff9b::127.0.0.1",
            "fc00::1",
            "fd00:ec2::254",
            "fe80::1",
            "2130706433",
            "0x7f000001",
            "0x7f.0.0.1",
            "0x7f.0x.0x.1",
            "127.0x.0x.1",
            "0177.0.0.1",
            "127.1",
            "127.0.1",
            "127.0.0.1.",
            "localhost.",
            "\u0661\u0662\u0667.0.0.1",
            "-f.env",
            "+help.example.com",
            "@1.1.1.1",
            "metadata.google.internal",
        ]
        for bad_host in always_blocked:
            with self.subTest(host=bad_host):
                with self.assertRaises(ValueError):
                    _resolve_and_validate_host(bad_host, allow_local_dev=False)
                with self.assertRaises(ValueError):
                    _resolve_and_validate_host(bad_host, allow_local_dev=True)

        # Default rejects localhost & 127.0.0.1; allow_local_dev=True permits canonical 127.0.0.1
        with self.assertRaises(ValueError):
            _resolve_and_validate_host("127.0.0.1", allow_local_dev=False)
        with self.assertRaises(ValueError):
            _resolve_and_validate_host("localhost", allow_local_dev=False)
        self.assertEqual(_resolve_and_validate_host("127.0.0.1", allow_local_dev=True), "127.0.0.1")

        # DNS returning ANY private/loopback IP among multiple records must be rejected
        mixed_dns = [
            (2, 1, 6, "", ("93.184.216.34", 0)),
            (2, 1, 6, "", ("127.0.0.1", 0)),
        ]
        with mock.patch("passive_web_scanner.socket.getaddrinfo", return_value=mixed_dns):
            with self.assertRaises(ValueError):
                _resolve_and_validate_host("rebind.example.com", allow_local_dev=False)

    def test_blocks_redirect_ssrf_and_enforces_extra_urls_normalized_origin_parity(self) -> None:
        internal_hits: List[str] = []
        redirector_hits: List[str] = []

        class InternalHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_GET(self):
                internal_hits.append(self.path)
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.end_headers()
                self.wfile.write(b"TOP-SECRET-IMDS-TOKEN")

        internal_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), InternalHandler)
        internal_port = internal_srv.server_address[1]
        internal_thread = threading.Thread(target=internal_srv.serve_forever, daemon=True)
        internal_thread.start()

        class RedirectHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_GET(self):
                redirector_hits.append(self.path)
                self.send_response(302)
                self.send_header("Location", f"http://127.0.0.1:{internal_port}/latest/meta-data/")
                self.end_headers()

        redirect_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), RedirectHandler)
        redirect_port = redirect_srv.server_address[1]
        redirect_thread = threading.Thread(target=redirect_srv.serve_forever, daemon=True)
        redirect_thread.start()

        try:
            real_resolve = _resolve_and_validate_host

            def fake_public_hop0(host: str, allow_local_dev: bool = False) -> str:
                if host == "public-redirector.example":
                    return "127.0.0.1"
                return real_resolve(host, allow_local_dev=allow_local_dev)

            with mock.patch("passive_web_scanner._resolve_and_validate_host", side_effect=fake_public_hop0):
                ps = PassiveWebScanner(
                    url=f"http://public-redirector.example:{redirect_port}/start",
                    skip_dns=True,
                    allow_local_dev=False,
                )
                ps.scan()

            self.assertEqual(len(redirector_hits), 1, "Expected hop 0 to reach the public redirector")
            self.assertEqual(
                len(internal_hits),
                0,
                f"Redirect-SSRF bypassed protection and hit internal target: {internal_hits}",
            )
            self.assertTrue(
                any("Blocked passive GET" in w or "non-public" in w for w in ps.warnings),
                f"Expected SSRF block warning, got: {ps.warnings}",
            )

            # Verify extra_urls normalizes default port (:443 == implicit https) while rejecting mismatched ports/schemes
            fetched_urls: List[str] = []

            def fake_get(self_scanner, target_url, extra_headers=None, follow_redirects=True):
                fetched_urls.append(target_url)
                hdrs = Message()
                hdrs["Content-Type"] = "text/html"
                return 200, hdrs, "<!doctype html><html><body>ok</body></html>", target_url

            with mock.patch("passive_web_scanner._resolve_and_validate_host", return_value="93.184.216.34"):
                with mock.patch.object(PassiveWebScanner, "_passive_get", fake_get):
                    ps_norm = PassiveWebScanner(
                        url="https://example.com/",
                        extra_urls=[
                            "https://example.com:443/same-default-port",
                            "https://example.com:8443/different-port",
                            "http://example.com/different-scheme",
                        ],
                        skip_tls=True,
                        skip_dns=True,
                    )
                    ps_norm.scan()

            self.assertIn("https://example.com:443/same-default-port", fetched_urls)
            self.assertNotIn("https://example.com:8443/different-port", fetched_urls)
            self.assertNotIn("http://example.com/different-scheme", fetched_urls)
            self.assertEqual(
                sum(1 for w in ps_norm.warnings if "Skipped extra URL" in w),
                2,
            )
        finally:
            redirect_srv.shutdown()
            redirect_srv.server_close()
            internal_srv.shutdown()
            internal_srv.server_close()

    def test_dig_query_rejects_argument_injection_and_uses_explicit_flags(self) -> None:
        ps = PassiveWebScanner(url="https://example.com/", skip_tls=True, skip_dns=True)
        fake_proc = mock.Mock(returncode=0, stdout='0 issue "letsencrypt.org"\n')

        with mock.patch("passive_web_scanner.shutil.which", return_value="/usr/bin/dig"):
            with mock.patch("passive_web_scanner.subprocess.run", return_value=fake_proc) as run_mock:
                # Argument injection payloads MUST be rejected without invoking dig
                for evil_name in ("-f.env", "+help.example.com", "@1.1.1.1", "bad host.com", "-x"):
                    self.assertEqual(ps._dig_query(evil_name, "CAA"), [])
                run_mock.assert_not_called()

                # Valid RFC 1123 host MUST invoke dig with explicit -q and -t flags
                out = ps._dig_query("example.com", "CAA")
                self.assertEqual(out, ['0 issue "letsencrypt.org"'])
                run_mock.assert_called_once()
                cmd = run_mock.call_args[0][0]
                self.assertEqual(
                    cmd,
                    ["dig", "+short", "+time=3", "+tries=1", "-q", "example.com", "-t", "CAA"],
                )

                # Standard _dmarc / _mta-sts underscore labels remain supported
                run_mock.reset_mock()
                ps._dig_query("_dmarc.example.com", "TXT")
                self.assertEqual(
                    run_mock.call_args[0][0],
                    ["dig", "+short", "+time=3", "+tries=1", "-q", "_dmarc.example.com", "-t", "TXT"],
                )

    def test_all_five_secret_classes_redacted_in_findings(self) -> None:
        docker_val = "ProdDockerApiKeyVal987654321"
        asia_val = "ASIA" + "47XYZ9876543210B"
        gh_pat_val = "github_pat_" + "11ABCDEFG0123456789_xyzABCDEFGHIJKLMNOP"
        sg_val = "SG." + "abcdefghijklmnopQRST" + "." + "1234567890ABCDEFGHIJKLmnop"
        signing_val = "sK9mP2vL8nQ4xR7wT5yZ1bN6cD3fG0hJ"
        bearer_val = "bEaReR_tOkEn_9876543210_ABCDEF=="

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write(
                root,
                "Dockerfile",
                f"FROM node:22-alpine\nUSER node\nENV PROD_API_KEY={docker_val}\n",
            )
            _write(
                root,
                "src/secrets.ts",
                (
                    f"const awsTemp = '{asia_val}';\n"
                    f"const ghToken = '{gh_pat_val}';\n"
                    f"const sendgrid = '{sg_val}';\n"
                    f"const signing_key = '{signing_val}';\n"
                ),
            )

            report = run_audit(repo=str(root))
            rule_ids = {f.rule_id for f in report.findings}
            for expected_rule in (
                "A04-DOCKER-SECRET-ENV",
                "A04-SECRET-AWS-KEY",
                "A04-SECRET-PROVIDER-TOKEN",
                "A04-HIGH-ENTROPY-SECRET",
            ):
                self.assertIn(expected_rule, rule_ids, f"Expected finding {expected_rule} missing")

            md = render_markdown(report)
            js = json.dumps(report.to_dict())
            all_evidence = "\n".join(f.evidence for f in report.findings)

            for raw_secret in (docker_val, asia_val, gh_pat_val, sg_val, signing_val):
                self.assertNotIn(raw_secret, all_evidence, f"Raw secret leaked in Finding.evidence: {raw_secret}")
                self.assertNotIn(raw_secret, js, f"Raw secret leaked in JSON report: {raw_secret}")
                self.assertNotIn(raw_secret, md, f"Raw secret leaked in Markdown report: {raw_secret}")

        # Direct redact_secret checks for Bearer, PEM, unquoted KEY=VALUE, and extra secret key names
        rsa_pem_hdr = "-----BEGIN " + "RSA PRIVATE KEY-----"
        pkcs8_pem_hdr = "-----BEGIN " + "PRIVATE KEY-----"
        self.assertNotIn(bearer_val, redact_secret(f"Authorization: Bearer {bearer_val}"))
        self.assertIn("[REDACTED_PRIVATE_KEY]", redact_secret(rsa_pem_hdr))
        self.assertIn("[REDACTED_PRIVATE_KEY]", redact_secret(pkcs8_pem_hdr))
        self.assertNotIn("SuperSecretEncVal987", redact_secret("encryption_key = SuperSecretEncVal987"))
        self.assertNotIn("WhSecLiveVal987654", redact_secret("webhook_secret: WhSecLiveVal987654"))
        self.assertNotIn("ClientSecVal123456", redact_secret('client_secret="ClientSecVal123456"'))
        self.assertNotIn("AuthTokVal12345678", redact_secret("auth_token=AuthTokVal12345678"))
        self.assertNotIn("AccTokVal123456789", redact_secret("access_token=AccTokVal123456789"))

    def test_passive_html_detects_pem_private_key_and_redacts(self) -> None:
        pem_header = "-----BEGIN " + "RSA PRIVATE KEY-----"
        pem_footer = "-----END " + "RSA PRIVATE KEY-----"

        class PemHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                body = (
                    f"<!doctype html><html><body><pre>\n{pem_header}\n"
                    "MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7M\n"
                    f"{pem_footer}\n</pre></body></html>"
                )
                self.wfile.write(body.encode("utf-8"))

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), PemHandler)
        port = srv.server_address[1]
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        try:
            ps = PassiveWebScanner(url=f"http://127.0.0.1:{port}/", skip_dns=True, allow_local_dev=True)
            ps.scan()
            pem_findings = [f for f in ps.findings if f.rule_id == "HTML-LIVE-SECRET-EXPOSED"]
            self.assertEqual(len(pem_findings), 1, f"Expected HTML-LIVE-SECRET-EXPOSED, got: {ps.findings}")
            self.assertNotIn(pem_header, pem_findings[0].evidence)
            self.assertIn("[REDACTED_PRIVATE_KEY]", pem_findings[0].evidence)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_redacts_space_quoted_docker_env_and_json_quoted_keys(self) -> None:
        space_quoted = "ProdDockerSpaceQuoted987654"
        json_secret = "RawJsonSecretValue987654321"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(
                root,
                "Dockerfile",
                f'FROM node:24-alpine\nENV PROD_API_KEY "{space_quoted}"\n',
            )
            _write(
                root,
                "config.json",
                json.dumps({"NEXT_PUBLIC_STRIPE_SECRET": json_secret}),
            )
            report = run_audit(repo=str(root))
            md = render_markdown(report)
            js = json.dumps(report.to_dict())
            all_evidence = "\n".join(f.evidence for f in report.findings)
            for raw in (space_quoted, json_secret):
                self.assertNotIn(raw, all_evidence, f"Raw secret leaked in evidence: {raw}")
                self.assertNotIn(raw, js, f"Raw secret leaked in JSON: {raw}")
                self.assertNotIn(raw, md, f"Raw secret leaked in Markdown: {raw}")

        self.assertNotIn(space_quoted, redact_secret(f'ENV PROD_API_KEY "{space_quoted}"'))
        self.assertNotIn(json_secret, redact_secret(f'{{"NEXT_PUBLIC_STRIPE_SECRET": "{json_secret}"}}'))

    def test_allow_local_dev_blocks_cross_port_loopback_redirect(self) -> None:
        secret_hits: list[str] = []

        class AdminHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_GET(self):
                secret_hits.append(self.path)
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"internal-admin")

        admin_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), AdminHandler)
        admin_port = admin_srv.server_address[1]
        admin_thread = threading.Thread(target=admin_srv.serve_forever, daemon=True)
        admin_thread.start()

        class RedirectHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_GET(self):
                self.send_response(302)
                self.send_header("Location", f"http://127.0.0.1:{admin_port}/admin")
                self.end_headers()

        redir_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), RedirectHandler)
        redir_port = redir_srv.server_address[1]
        redir_thread = threading.Thread(target=redir_srv.serve_forever, daemon=True)
        redir_thread.start()

        try:
            ps = PassiveWebScanner(
                url=f"http://127.0.0.1:{redir_port}/",
                skip_dns=True,
                allow_local_dev=True,
            )
            ps.scan()
            self.assertEqual(secret_hits, [], f"Cross-port loopback redirect was followed: {secret_hits}")
        finally:
            redir_srv.shutdown()
            redir_srv.server_close()
            admin_srv.shutdown()
            admin_srv.server_close()

    def test_ssrf_blocked_primary_url_reports_incomplete_and_exits_nonzero(self) -> None:
        imds_url = "http://169.254.169.254/latest/meta-data/"
        report = run_audit(url=imds_url, skip_dns=True)
        self.assertTrue(report.scan_incomplete)
        self.assertFalse(report.url_scanned)
        self.assertEqual(report.overall_grade, "INCOMPLETE")
        self.assertEqual(report.overall_score, 0)
        self.assertTrue(report.scan_errors)

        md = render_markdown(report)
        self.assertIn("INCOMPLETE", md)
        self.assertNotIn("(Grade: **A+**)", md)

        cli = str(SCRIPT_DIR / "audit_website.py")
        with tempfile.TemporaryDirectory() as td:
            out_json = Path(td) / "imds.json"
            proc = subprocess.run(
                [sys.executable, cli, "--url", imds_url, "--skip-dns", "--out-json", str(out_json)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 1, f"Expected exit 1 on SSRF-blocked primary URL, got {proc.returncode}")
            self.assertIn("[INCOMPLETE]", proc.stdout)
            data = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertTrue(data["scan_incomplete"])
            self.assertEqual(data["overall_grade"], "INCOMPLETE")
            self.assertEqual(data["overall_score"], 0)

    def test_missing_repo_reports_incomplete_and_exits_nonzero(self) -> None:
        missing_repo = "/nonexistent/xyz/does-not-exist-audit-repo"
        report = run_audit(repo=missing_repo)
        self.assertTrue(report.scan_incomplete)
        self.assertFalse(report.repo_scanned)
        self.assertEqual(report.overall_grade, "INCOMPLETE")
        self.assertEqual(report.overall_score, 0)
        self.assertTrue(report.scan_errors)

        cli = str(SCRIPT_DIR / "audit_website.py")
        with tempfile.TemporaryDirectory() as td:
            out_json = Path(td) / "missing.json"
            proc = subprocess.run(
                [sys.executable, cli, "--repo", missing_repo, "--out-json", str(out_json)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 1, f"Expected exit 1 on missing --repo, got {proc.returncode}")
            self.assertIn("[INCOMPLETE]", proc.stdout)
            data = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertTrue(data["scan_incomplete"])
            self.assertEqual(data["overall_grade"], "INCOMPLETE")
            self.assertEqual(data["overall_score"], 0)

    def test_numeric_overall_score_aligns_with_severity_capped_grade(self) -> None:
        # Single CRITICAL finding must cap BOTH overall_score <= 54 AND overall_grade in (D, F)
        crit_report = AuditReport(
            tool_version="1.0.0",
            timestamp_utc="2026-01-01T00:00:00Z",
            target_repo="/tmp/demo",
            target_url=None,
            repo_scanned=True,
            findings=[
                Finding(
                    rule_id="A02-TLS-VERIFY-DISABLED",
                    title="TLS verification disabled",
                    severity="CRITICAL",
                    confidence="HIGH",
                    domain="misconfiguration",
                    source="static_repo",
                    owasp_2025="A02:2025",
                    asvs_5="V12.2",
                    cwe="CWE-295",
                    location="app.ts:1",
                    evidence="NODE_TLS_REJECT_UNAUTHORIZED=0",
                    attack_vector="MitM",
                    remediation="Enable TLS verification",
                )
            ],
        )
        compute_scores(crit_report)
        self.assertFalse(crit_report.scan_incomplete)
        self.assertLessEqual(crit_report.overall_score, 54)
        self.assertIn(crit_report.overall_grade, ("D", "F"))

        # Three HIGH findings must cap overall_score <= 69 (Grade C/D/F)
        hi3_report = AuditReport(
            tool_version="1.0.0",
            timestamp_utc="2026-01-01T00:00:00Z",
            target_repo="/tmp/demo",
            target_url=None,
            repo_scanned=True,
            findings=[
                Finding(
                    rule_id=f"HIGH-RULE-{i}",
                    title=f"High issue {i}",
                    severity="HIGH",
                    confidence="LOW",
                    domain="misconfiguration",
                    source="static_repo",
                    owasp_2025="A02:2025",
                    asvs_5="V3.4",
                    cwe="CWE-16",
                    location=f"app.ts:{i}",
                    evidence="ev",
                    attack_vector="vec",
                    remediation="fix",
                )
                for i in range(1, 4)
            ],
        )
        compute_scores(hi3_report)
        self.assertLessEqual(hi3_report.overall_score, 69)
        self.assertIn(hi3_report.overall_grade, ("C", "D", "F"))

        # Single HIGH finding must cap overall_score <= 79
        hi1_report = AuditReport(
            tool_version="1.0.0",
            timestamp_utc="2026-01-01T00:00:00Z",
            target_repo="/tmp/demo",
            target_url=None,
            repo_scanned=True,
            findings=[hi3_report.findings[0]],
        )
        compute_scores(hi1_report)
        self.assertLessEqual(hi1_report.overall_score, 79)

    def test_embedded_url_credentials_and_query_secrets_fully_redacted(self) -> None:
        raw_url = "https://admin:SuperSecretPass123!@example.com/?api_key=abc123xyz&token=def456uvw&page=2"
        secrets_to_hide = ("SuperSecretPass123!", "abc123xyz", "def456uvw")

        # 1. Direct redact_url() & redact_secret() checks
        cleaned_url = redact_url(raw_url)
        self.assertIn("[REDACTED]@example.com", cleaned_url)
        self.assertIn("page=2", cleaned_url)
        self.assertNotIn("admin:", cleaned_url)
        for sec in secrets_to_hide:
            self.assertNotIn(sec, cleaned_url)

        for key in (
            "api_key", "apikey", "token", "access_token", "secret", "password",
            "passwd", "key", "auth", "sig", "signature", "client_secret",
            "private_key", "session", "jwt",
        ):
            val = f"Val_{key}_999888"
            out = redact_url(f"https://example.com/cb?{key}={val}&safe=ok")
            self.assertNotIn(val, out, f"redact_url failed to redact query key `{key}`")
            self.assertIn("safe=ok", out)

        cleaned_secret = redact_secret(raw_url)
        self.assertNotIn("admin:", cleaned_secret)
        for sec in secrets_to_hide:
            self.assertNotIn(sec, cleaned_secret)

        # 1b. Location header redaction in _check_http_to_https_redirect
        ps_loc = PassiveWebScanner(url="https://example.com/", skip_tls=True, skip_dns=True)
        loc_hdrs = Message()
        loc_hdrs["Location"] = "http://user:LocPass999!@example.com/next?token=locTok888&sig=locSig777"
        with mock.patch("passive_web_scanner._resolve_and_validate_host", return_value="93.184.216.34"):
            with mock.patch.object(
                PassiveWebScanner,
                "_passive_get",
                return_value=(302, loc_hdrs, "", "http://example.com/"),
            ):
                ps_loc._check_http_to_https_redirect("example.com")
        loc_blob = "\n".join(
            [pc.detail for pc in ps_loc.posture_checks] + [f.evidence for f in ps_loc.findings]
        )
        for leaked_loc in ("LocPass999!", "locTok888", "locSig777"):
            self.assertNotIn(leaked_loc, loc_blob)

        # 2. End-to-end run_audit() check on report.target_url, warnings, scan_errors, JSON, and Markdown
        report = run_audit(url=raw_url, skip_dns=True)
        self.assertIsNotNone(report.target_url)
        self.assertNotIn("admin:", report.target_url or "")
        all_warnings = "\n".join(report.warnings + report.scan_errors)
        md = render_markdown(report)
        js = json.dumps(report.to_dict())
        for sec in secrets_to_hide:
            self.assertNotIn(sec, report.target_url or "")
            self.assertNotIn(sec, all_warnings)
            self.assertNotIn(sec, md)
            self.assertNotIn(sec, js)

        # 3. HTML attribute URL evidence redaction on live passive scan
        class LeakyHtmlHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                html = (
                    "<!doctype html><html><head>"
                    '<script src="https://cdn.thirdparty.invalid/app.js?api_key=htmlScriptKey999"></script>'
                    "</head><body>"
                    '<a href="https://ext.invalid/go?token=htmlLinkTok888" target="_blank">Go</a>'
                    '<form action="http://admin:FormPass777!@insecure.invalid/submit?sig=formSig666"></form>'
                    "</body></html>"
                )
                self.wfile.write(html.encode("utf-8"))

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), LeakyHtmlHandler)
        port = srv.server_address[1]
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        try:
            rep_html = run_audit(
                url=f"http://127.0.0.1:{port}/?access_token=liveQueryTok555",
                skip_dns=True,
                allow_local_dev=True,
            )
            serialized = json.dumps(rep_html.to_dict()) + "\n" + render_markdown(rep_html)
            for leaked in ("htmlScriptKey999", "htmlLinkTok888", "FormPass777!", "formSig666", "liveQueryTok555"):
                self.assertNotIn(leaked, serialized, f"URL secret leaked in passive scan output: {leaked}")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_symlink_gitignore_skipped_and_output_files_have_0600_mode(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            outside_secret = td_path / "outside-secret.txt"
            outside_secret.write_text(".env\nTOP_SECRET_LINE\n", encoding="utf-8")

            repo_dir = td_path / "repo"
            repo_dir.mkdir()
            _write(repo_dir, "index.js", "console.log('ok');\n")
            os.symlink(outside_secret, repo_dir / ".gitignore")

            report = run_audit(repo=str(repo_dir))
            self.assertTrue(report.repo_scanned)
            self.assertFalse(report.scan_incomplete)
            self.assertTrue(
                any("symlinked .gitignore" in w for w in report.warnings),
                f"Expected symlinked .gitignore warning, got: {report.warnings}",
            )
            # Ensure .gitignore posture check was NOT evaluated from the symlink target
            gi_checks = [pc for pc in report.posture_checks if ".gitignore" in pc.name]
            self.assertEqual(gi_checks, [])

            # Verify CLI output files (--out-md, --out-json, --save-baseline) are created with 0o600 mode
            out_dir = td_path / "out"
            out_md = out_dir / "report.md"
            out_json = out_dir / "report.json"
            out_base = out_dir / "baseline.json"
            cli = str(SCRIPT_DIR / "audit_website.py")
            proc = subprocess.run(
                [
                    sys.executable,
                    cli,
                    "--repo",
                    str(repo_dir),
                    "--out-md",
                    str(out_md),
                    "--out-json",
                    str(out_json),
                    "--save-baseline",
                    str(out_base),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            for out_path in (out_md, out_json, out_base):
                mode = stat.S_IMODE(out_path.stat().st_mode)
                self.assertEqual(mode, 0o600, f"Expected 0o600 mode on {out_path}, got {oct(mode)}")

            # Verify _write_text_atomic_secure refuses symlink output targets
            victim = td_path / "victim.txt"
            victim.write_text("original", encoding="utf-8")
            link_out = out_dir / "symlink-report.json"
            os.symlink(victim, link_out)
            with self.assertRaises(ValueError):
                _write_text_atomic_secure(link_out, "overwritten")
            self.assertEqual(victim.read_text(encoding="utf-8"), "original")

    def test_incomplete_audit_refuses_save_baseline(self) -> None:
        imds_url = "http://169.254.169.254/latest/meta-data/"
        cli = str(SCRIPT_DIR / "audit_website.py")
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)

            # 1. Must NOT create a brand-new baseline file when the audit is INCOMPLETE
            new_base = td_path / "new-baseline.json"
            out_json = td_path / "imds-report.json"
            proc_create = subprocess.run(
                [
                    sys.executable,
                    cli,
                    "--url",
                    imds_url,
                    "--skip-dns",
                    "--out-json",
                    str(out_json),
                    "--save-baseline",
                    str(new_base),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                proc_create.returncode,
                1,
                f"Expected exit 1 when --save-baseline runs on INCOMPLETE scan, got {proc_create.returncode}",
            )
            self.assertFalse(new_base.exists(), "INCOMPLETE scan must NOT create a new baseline file")
            self.assertIn("INCOMPLETE", proc_create.stderr)
            report_data = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertTrue(report_data["scan_incomplete"])
            self.assertEqual(report_data["overall_grade"], "INCOMPLETE")
            self.assertTrue(
                any("Refusing to save baseline" in w for w in report_data.get("warnings", [])),
                f"Expected baseline refusal warning in report.warnings, got: {report_data.get('warnings')}",
            )

            # 2. Must NOT overwrite a valid pre-existing baseline file when the audit is INCOMPLETE
            existing_base = td_path / "existing-baseline.json"
            sentinel_payload = json.dumps(
                {
                    "tool_version": "1.0.0",
                    "timestamp_utc": "2026-01-01T00:00:00Z",
                    "overall_grade": "A",
                    "overall_score": 96,
                    "scan_incomplete": False,
                    "findings": [],
                    "sentinel": "keep-valid-baseline-intact",
                },
                indent=2,
            )
            existing_base.write_text(sentinel_payload, encoding="utf-8")

            proc_overwrite = subprocess.run(
                [
                    sys.executable,
                    cli,
                    "--url",
                    imds_url,
                    "--skip-dns",
                    "--save-baseline",
                    str(existing_base),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                proc_overwrite.returncode,
                1,
                f"Expected exit 1 when overwriting baseline on INCOMPLETE scan, got {proc_overwrite.returncode}",
            )
            self.assertEqual(
                existing_base.read_text(encoding="utf-8"),
                sentinel_payload,
                "INCOMPLETE scan must NOT overwrite an existing valid baseline file",
            )
            self.assertIn("INCOMPLETE", proc_overwrite.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)

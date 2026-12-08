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

from audit_website import run_audit
from models import redact_secret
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
            # Default run_audit(allow_local_dev=False) MUST block 127.0.0.1 with 0 hits
            report_blocked = run_audit(url=url, skip_dns=True)
            self.assertEqual(len(hits), 0, "Default run_audit must not connect to 127.0.0.1")
            self.assertEqual(report_blocked.passive_requests_made, 0)
            self.assertTrue(report_blocked.warnings)

            # Default PassiveWebScanner MUST also block 127.0.0.1 with 0 hits
            ps_local = PassiveWebScanner(url=url, skip_dns=True)
            ps_local.scan()
            self.assertEqual(len(hits), 0)
            self.assertEqual(ps_local.requests_made, 0)

            # CLI without --allow-local-dev blocks loopback with 0 hits
            cli = str(SCRIPT_DIR / "audit_website.py")
            with tempfile.TemporaryDirectory() as td:
                out_default = Path(td) / "default.json"
                p_def = subprocess.run(
                    [sys.executable, cli, "--url", url, "--skip-dns", "--out-json", str(out_default)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(p_def.returncode, 0, p_def.stderr)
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


if __name__ == "__main__":
    unittest.main(verbosity=2)

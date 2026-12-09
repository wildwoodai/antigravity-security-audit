#!/usr/bin/env python3
"""
Unit & live-browser integration tests for verify_remediation.py and browser_smoke.mjs.
Verifies zero-breakage mechanical gates, shell=False hardening, SHA-256 receipt tamper
detection, repo staleness invalidation, and real headless-browser CSP/console/network checks.
"""

from __future__ import annotations

import http.server
import json
import os
import shutil
import socketserver
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

ENGINE_DIR = Path(__file__).resolve().parent
VERIFY_SCRIPT = ENGINE_DIR / "verify_remediation.py"

# Minimal 1x1 transparent PNG
TINY_PNG = (
    b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
    b"\x08\x06\x00\x00\x00\x1f\x15\xc4\x89\x00\x00\x00\nIDATx\x9cc\x00\x01"
    b"\x00\x00\x05\x00\x01\r\n-\xb4\x00\x00\x00\x00IEND\xaeB`\x82"
)


class _ReusableTCPServer(socketserver.TCPServer):
    allow_reuse_address = True


class _DemoHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/ok":
            body = (
                b"<!doctype html><html><head><title>Hardened App</title></head>"
                b"<body><h1>Dashboard Ready</h1><img src='/logo.png' alt='logo'>"
                b"<button id='go'>Save</button>"
                b"<script src='/app.js'></script></body></html>"
            )
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'self'; img-src 'self'; style-src 'self'; object-src 'none'",
            )
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/app.js":
            body = b"fetch('/api/health').then(r => r.json());"
            self.send_response(200)
            self.send_header("Content-Type", "application/javascript")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/api/health":
            body = b'{"ok":true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/logo.png":
            self.send_response(200)
            self.send_header("Content-Type", "image/png")
            self.send_header("Content-Length", str(len(TINY_PNG)))
            self.end_headers()
            self.wfile.write(TINY_PNG)
        elif self.path == "/csp-broken":
            # Strict CSP without nonce/hash blocks inline script!
            body = (
                b"<!doctype html><html><head><title>Broken CSP</title></head>"
                b"<body><h1>Broken Page</h1><script>window.x = 1;</script></body></html>"
            )
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self'")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/api-broken":
            body = (
                b"<!doctype html><html><head><title>Broken API</title></head>"
                b"<body><h1>Broken API</h1><script src='/broken-fetch.js'></script></body></html>"
            )
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/broken-fetch.js":
            body = b"fetch('/api/fail');"
            self.send_response(200)
            self.send_header("Content-Type", "application/javascript")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/api/fail":
            body = b'{"error":"internal"}'
            self.send_response(500)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/auth-401-ok":
            body = (
                b"<!doctype html><html><head><title>Auth Guard</title></head>"
                b"<body><h1>Sign In</h1><script src='/auth-check.js'></script></body></html>"
            )
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/auth-check.js":
            body = b"fetch('/api/admin');"
            self.send_response(200)
            self.send_header("Content-Type", "application/javascript")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/api/admin":
            body = b'{"error":"unauthorized"}'
            self.send_response(401)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()


class TestVerifyRemediation(unittest.TestCase):
    def _run(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(VERIFY_SCRIPT), *args],
            capture_output=True,
            text=True,
            shell=False,
        )

    def test_requires_at_least_one_verification_stage_and_rejects_shell_operators(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "app"
            repo.mkdir()
            (repo / "index.html").write_text("<h1>ok</h1>\n", encoding="utf-8")
            rcpt = Path(td) / "receipt.json"

            # 1. Missing all functional stages fails closed
            r_empty = self._run("--repo", str(repo), "--receipt", str(rcpt))
            self.assertEqual(r_empty.returncode, 2)
            self.assertIn("NO_VERIFICATION_STAGE_SPECIFIED", r_empty.stderr)

            # 2. Shell injection metacharacters rejected fail-closed (shell=False)
            for bad_cmd in ("echo ok; touch pwned", "echo ok && whoami", "echo $(id)", "echo a | cat"):
                r_bad = self._run(
                    "--repo", str(repo), "--receipt", str(rcpt),
                    "--test-cmd", bad_cmd, "--skip-security-rescan",
                )
                self.assertEqual(r_bad.returncode, 2)
                doc = json.loads(r_bad.stdout)
                self.assertFalse(doc["overall_pass"])
                self.assertIn("SHELL_OPERATOR_REJECTED", doc["stages"]["tests"]["stderr_tail"])
            self.assertFalse((repo / "pwned").exists())

    def test_receipt_integrity_tamper_detection_and_repo_staleness(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "app"
            repo.mkdir()
            (repo / "server.js").write_text("export const ok = true;\n", encoding="utf-8")
            rcpt = Path(td) / "receipt.json"

            # 1. Missing receipt fails check-receipt
            c_missing = self._run("--repo", str(repo), "--receipt", str(rcpt), "--check-receipt")
            self.assertEqual(c_missing.returncode, 2)
            self.assertEqual(json.loads(c_missing.stdout)["code"], "REMEDIATION_VERIFICATION_REQUIRED")

            # 2. Passing build + test writes 0600 signed SHA-256 receipt
            py_ok = f'"{sys.executable}" -c "print(\'pass\')"'
            r_ok = self._run(
                "--repo", str(repo), "--receipt", str(rcpt),
                "--build-cmd", py_ok,
                "--test-cmd", py_ok,
                "--skip-security-rescan",
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stderr)
            doc = json.loads(r_ok.stdout)
            self.assertTrue(doc["overall_pass"])
            self.assertEqual(len(doc["receipt_sha256"]), 64)
            if os.name != "nt":
                self.assertEqual(os.stat(rcpt).st_mode & 0o777, 0o600)

            # 3. Valid fresh receipt passes --check-receipt
            c_ok = self._run("--repo", str(repo), "--receipt", str(rcpt), "--check-receipt")
            self.assertEqual(c_ok.returncode, 0, c_ok.stdout)
            self.assertTrue(json.loads(c_ok.stdout)["valid"])

            # 4. Tampering with receipt JSON is caught immediately
            tampered = json.loads(rcpt.read_text(encoding="utf-8"))
            tampered["stages"]["tests"]["stdout_tail"] = "forged"
            rcpt.write_text(json.dumps(tampered), encoding="utf-8")
            c_tamper = self._run("--repo", str(repo), "--receipt", str(rcpt), "--check-receipt")
            self.assertEqual(c_tamper.returncode, 2)
            self.assertEqual(json.loads(c_tamper.stdout)["code"], "REMEDIATION_RECEIPT_TAMPERED")

            # 5. Re-verify clean, then edit repo -> receipt becomes STALE!
            self.assertEqual(
                self._run("--repo", str(repo), "--receipt", str(rcpt), "--test-cmd", py_ok, "--skip-security-rescan").returncode,
                0,
            )
            (repo / "server.js").write_text("export const ok = false;\n", encoding="utf-8")
            c_stale = self._run("--repo", str(repo), "--receipt", str(rcpt), "--check-receipt")
            self.assertEqual(c_stale.returncode, 2)
            self.assertEqual(json.loads(c_stale.stdout)["code"], "REMEDIATION_RECEIPT_STALE")

    def test_failing_test_produces_failing_receipt_that_blocks_check(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "app"
            repo.mkdir()
            (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
            rcpt = Path(td) / "receipt.json"
            py_fail = f'"{sys.executable}" -c "import sys; sys.exit(1)"'
            r_fail = self._run("--repo", str(repo), "--receipt", str(rcpt), "--test-cmd", py_fail, "--skip-security-rescan")
            self.assertEqual(r_fail.returncode, 2)
            self.assertFalse(json.loads(r_fail.stdout)["overall_pass"])

            c_fail = self._run("--repo", str(repo), "--receipt", str(rcpt), "--check-receipt")
            self.assertEqual(c_fail.returncode, 2)
            self.assertEqual(json.loads(c_fail.stdout)["code"], "REMEDIATION_VERIFICATION_FAILED")

    def test_live_browser_catches_csp_and_api_breakages_and_passes_clean_app(self) -> None:
        if not shutil.which("node"):
            self.skipTest("Node.js unavailable")

        srv = _ReusableTCPServer(("127.0.0.1", 0), _DemoHandler)
        port = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            with tempfile.TemporaryDirectory() as td:
                repo = Path(td) / "webapp"
                repo.mkdir()
                (repo / "package.json").write_text('{"name":"demo-web"}\n', encoding="utf-8")
                rcpt = Path(td) / "receipt.json"
                base_url = f"http://127.0.0.1:{port}"

                # 1. Localhost blocked without --allow-local-dev (SSRF safety preserved)
                r_ssrf = self._run(
                    "--repo", str(repo), "--receipt", str(rcpt),
                    "--url", f"{base_url}/ok", "--skip-security-rescan",
                )
                self.assertEqual(r_ssrf.returncode, 2)
                self.assertFalse(json.loads(r_ssrf.stdout)["stages"]["browser_smoke"]["passed"])

                # 2. Clean hardened page PASSES with 0 CSP/console/network errors
                r_ok = self._run(
                    "--repo", str(repo), "--receipt", str(rcpt),
                    "--url", f"{base_url}/ok", "--routes", "/ok",
                    "--allow-local-dev", "--skip-security-rescan",
                )
                self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)
                ok_doc = json.loads(r_ok.stdout)
                self.assertTrue(ok_doc["overall_pass"])
                self.assertEqual(ok_doc["stages"]["browser_smoke"]["totals"]["csp_violations"], 0)
                self.assertEqual(ok_doc["stages"]["browser_smoke"]["totals"]["console_errors"], 0)
                self.assertEqual(ok_doc["stages"]["browser_smoke"]["totals"]["broken_images"], 0)

                # 3. Over-strict CSP blocking inline script FAILS mechanically!
                r_csp = self._run(
                    "--repo", str(repo), "--receipt", str(rcpt),
                    "--url", f"{base_url}/csp-broken", "--routes", "/csp-broken",
                    "--allow-local-dev", "--skip-security-rescan",
                )
                self.assertEqual(r_csp.returncode, 2)
                csp_doc = json.loads(r_csp.stdout)
                self.assertFalse(csp_doc["overall_pass"])
                self.assertGreaterEqual(csp_doc["stages"]["browser_smoke"]["totals"]["csp_violations"], 1)

                # 4. Broken 500 API call FAILS mechanically!
                r_api = self._run(
                    "--repo", str(repo), "--receipt", str(rcpt),
                    "--url", f"{base_url}/api-broken", "--routes", "/api-broken",
                    "--allow-local-dev", "--skip-security-rescan",
                )
                self.assertEqual(r_api.returncode, 2)
                api_doc = json.loads(r_api.stdout)
                self.assertFalse(api_doc["overall_pass"])
                self.assertGreaterEqual(api_doc["stages"]["browser_smoke"]["totals"]["http_errors"], 1)

                # 5. Intentional auth guard (/api/admin:401) passes when explicitly allowlisted!
                r_auth = self._run(
                    "--repo", str(repo), "--receipt", str(rcpt),
                    "--url", f"{base_url}/auth-401-ok", "--routes", "/auth-401-ok",
                    "--allow-local-dev", "--allow-statuses", "/api/admin:401",
                    "--skip-security-rescan",
                )
                self.assertEqual(r_auth.returncode, 0, r_auth.stdout + r_auth.stderr)
                self.assertTrue(json.loads(r_auth.stdout)["overall_pass"])
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)

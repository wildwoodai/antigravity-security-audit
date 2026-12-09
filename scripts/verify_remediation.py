#!/usr/bin/env python3
"""
verify_remediation.py — Mechanical Zero-Breakage Remediation Verifier & SHA-256 Receipt Gate
for Builder Suite 4. Security Audit and Antigravity Security Audit (/security-audit).

Prevents security hardening fixes (CSP, CORS, cookies, CSRF, auth/RLS, schema validation)
from silently breaking builds, tests, APIs, assets, or live web UIs:
  1. Computes a deterministic repo_fingerprint bound to current tracked & working-tree state.
  2. Executes build, test, and smoke commands strictly with `shell=False` (`shlex.split`),
     rejecting unquoted shell metacharacters fail-closed.
  3. Optionally executes `browser_smoke.mjs` (zero-orphan headless Chromium/Chrome CDP) against
     a live or local dev/preview URL, asserting 0 CSP violations, 0 console/page errors,
     0 broken images/assets, 0 unexpected 4xx/5xx responses, and non-blank rendered UI.
  4. Optionally re-runs `audit_website.py` to confirm zero NEW security findings vs. baseline.
  5. Writes a tamper-evident SHA-256 verification receipt (`mode 0600`) that mechanically gates
     marking findings `"fixed"`.

Zero external Python dependencies (Python 3.9+ stdlib only).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

ENGINE_DIR = Path(__file__).resolve().parent
if str(ENGINE_DIR) not in sys.path:
    sys.path.insert(0, str(ENGINE_DIR))

from passive_web_scanner import (  # noqa: E402
    _extract_raw_authority_host,
    _resolve_and_validate_host,
)

SCHEMA_VERSION = "1.0.0"
MAX_STDOUT_TAIL = 2000
MAX_FILES_NON_GIT = 4000
SKIP_DIRS = {
    ".git",
    "node_modules",
    ".next",
    ".nuxt",
    "dist",
    "build",
    "out",
    ".qa",
    ".security-audit",
    ".duodiscover",
    ".optimizer",
    "__pycache__",
    ".venv",
    "venv",
    "coverage",
    ".turbo",
    ".cache",
}
SHELL_META_TOKENS = {";", "&&", "||", "|", "&", "`", ">", ">>", "<", "<<", "2>&1", "1>&2"}
SHELL_META_SUBSTRS = ("$(", "`", "\n", "\r", "\x00")


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_receipt_sha256(receipt: dict[str, Any]) -> str:
    body = {k: v for k, v in receipt.items() if k != "receipt_sha256"}
    return hashlib.sha256(canonical_json(body).encode("utf-8")).hexdigest()


def parse_safe_command(cmd_str: str) -> list[str]:
    """Parse a command string into argv for shell=False execution, failing closed on shell operators."""
    raw = (cmd_str or "").strip()
    if not raw:
        raise ValueError("Command cannot be empty.")
    for sub in SHELL_META_SUBSTRS:
        if sub in raw:
            raise ValueError(
                f"SHELL_OPERATOR_REJECTED: command contains forbidden shell metacharacter ({sub!r}). "
                "Pass a single direct command (or script path) executable without a shell."
            )
    lexer = shlex.shlex(raw, posix=(os.name != "nt"), punctuation_chars=True)
    lexer.whitespace_split = True
    try:
        tokens = list(lexer)
    except ValueError as exc:
        raise ValueError(f"Invalid command quoting: {exc}") from exc
    if not tokens:
        raise ValueError("Command parsed to empty argv.")
    for tok in tokens:
        if tok in SHELL_META_TOKENS or any(ch in tok for ch in (";", "|", "&", ">", "<")) and len(tok) <= 3:
            raise ValueError(
                f"SHELL_OPERATOR_REJECTED: shell control operator {tok!r} is not allowed. "
                "Use a single direct command or script executable with shell=False."
            )
    argv = shlex.split(raw, posix=(os.name != "nt"))
    if not argv:
        raise ValueError("Command parsed to empty argv.")
    return argv


def run_safe_command(cmd_str: str, cwd: Path, timeout_sec: int = 300) -> dict[str, Any]:
    """Execute a verification command strictly with shell=False."""
    t0 = time.monotonic()
    try:
        argv = parse_safe_command(cmd_str)
    except ValueError as exc:
        return {
            "command": cmd_str,
            "executed": False,
            "passed": False,
            "exit_code": 2,
            "duration_sec": round(time.monotonic() - t0, 3),
            "stdout_tail": "",
            "stderr_tail": str(exc),
        }

    try:
        proc = subprocess.run(
            argv,
            cwd=str(cwd),
            shell=False,
            capture_output=True,
            text=True,
            timeout=max(5, int(timeout_sec)),
        )
        return {
            "command": cmd_str,
            "executed": True,
            "passed": proc.returncode == 0,
            "exit_code": int(proc.returncode),
            "duration_sec": round(time.monotonic() - t0, 3),
            "stdout_tail": (proc.stdout or "")[-MAX_STDOUT_TAIL:],
            "stderr_tail": (proc.stderr or "")[-MAX_STDOUT_TAIL:],
        }
    except FileNotFoundError as exc:
        return {
            "command": cmd_str,
            "executed": False,
            "passed": False,
            "exit_code": 127,
            "duration_sec": round(time.monotonic() - t0, 3),
            "stdout_tail": "",
            "stderr_tail": f"Executable not found: {exc}",
        }
    except subprocess.TimeoutExpired as exc:
        return {
            "command": cmd_str,
            "executed": True,
            "passed": False,
            "exit_code": 124,
            "duration_sec": round(time.monotonic() - t0, 3),
            "stdout_tail": (exc.stdout or "")[-MAX_STDOUT_TAIL:] if isinstance(exc.stdout, str) else "",
            "stderr_tail": f"Command timed out after {timeout_sec}s.",
        }


def compute_repo_fingerprint(repo_path: Path) -> str:
    """
    Deterministic SHA-256 fingerprint of the repository's current code state.
    Any edit after verification immediately changes this fingerprint so stale receipts fail closed.
    """
    canon = repo_path.resolve()
    h = hashlib.sha256()

    git_check = subprocess.run(
        ["git", "-C", str(canon), "rev-parse", "--is-inside-work-tree"],
        capture_output=True,
        text=True,
        shell=False,
    )
    if git_check.returncode == 0 and git_check.stdout.strip() == "true":
        h.update(b"git-repo-v1\n")
        head = subprocess.run(
            ["git", "-C", str(canon), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            shell=False,
        )
        h.update(f"HEAD:{head.stdout.strip() if head.returncode == 0 else 'UNBORN'}\n".encode("utf-8"))

        status = subprocess.run(
            ["git", "-C", str(canon), "status", "--porcelain=v1", "-uall"],
            capture_output=True,
            text=True,
            shell=False,
        )
        # Filter out ephemeral audit/QA scratch dirs so saving audit reports does not invalidate code fingerprint
        clean_lines = []
        untracked_files: list[str] = []
        for raw_line in (status.stdout or "").splitlines():
            if len(raw_line) < 4:
                continue
            rel = raw_line[3:].strip().strip('"')
            top = rel.split("/", 1)[0]
            if top in {".qa", ".security-audit", ".duodiscover", ".optimizer"}:
                continue
            clean_lines.append(raw_line)
            if raw_line.startswith("?? "):
                untracked_files.append(rel)
        h.update(("STATUS:\n" + "\n".join(sorted(clean_lines)) + "\n").encode("utf-8"))

        for diff_args in (["diff", "--binary"], ["diff", "--cached", "--binary"]):
            diff_proc = subprocess.run(
                ["git", "-C", str(canon), *diff_args],
                capture_output=True,
                shell=False,
            )
            h.update(diff_proc.stdout or b"")
            h.update(b"\n--END-DIFF--\n")

        for rel in sorted(untracked_files)[:500]:
            fp = canon / rel
            if fp.is_symlink() or not fp.is_file():
                continue
            h.update(f"UNTRACKED:{rel}\n".encode("utf-8"))
            try:
                h.update(fp.read_bytes()[:2_000_000])
            except OSError:
                pass
        return h.hexdigest()

    # Non-git directory fallback: deterministic content hash of source/config tree
    h.update(b"fs-tree-v1\n")
    count = 0
    for root, dirs, files in os.walk(canon, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for fname in sorted(files):
            if count >= MAX_FILES_NON_GIT:
                break
            fpath = Path(root) / fname
            if fpath.is_symlink():
                continue
            rel = str(fpath.relative_to(canon)).replace("\\", "/")
            h.update(f"FILE:{rel}\n".encode("utf-8"))
            try:
                data = fpath.read_bytes()
                h.update(hashlib.sha256(data).hexdigest().encode("ascii"))
            except OSError:
                h.update(b"UNREADABLE")
            h.update(b"\n")
            count += 1
        if count >= MAX_FILES_NON_GIT:
            break
    return h.hexdigest()


def validate_smoke_url(raw_url: str, allow_local_dev: bool = False) -> tuple[str, str]:
    """Validate URL strictly using passive_web_scanner SSRF rules."""
    cleaned = (raw_url or "").strip()
    if not cleaned:
        return "", "URL is required."
    try:
        scheme, raw_host, has_userinfo = _extract_raw_authority_host(cleaned)
        if has_userinfo:
            return "", "URLs with embedded credentials are rejected."
        if scheme not in ("http", "https"):
            return "", f"Unsupported URL scheme: {scheme}"
        _resolve_and_validate_host(raw_host, allow_local_dev=allow_local_dev)
        if scheme == "http" and not allow_local_dev:
            return "", "Plain HTTP requires --allow-local-dev (use https:// for remote targets)."
        return cleaned, ""
    except ValueError as exc:
        return "", str(exc)


def run_browser_smoke(
    url: str,
    routes: list[str],
    allow_local_dev: bool,
    allow_statuses: list[str],
    timeout_sec: int = 30,
) -> dict[str, Any]:
    """Validate URL (SSRF-safe) and run zero-orphan headless browser_smoke.mjs."""
    t0 = time.monotonic()
    norm_url, url_err = validate_smoke_url(url, allow_local_dev=allow_local_dev)
    if url_err or not norm_url:
        return {
            "executed": False,
            "passed": False,
            "url": url,
            "routes_checked": 0,
            "error": url_err or "Invalid target URL.",
            "duration_sec": round(time.monotonic() - t0, 3),
        }

    node_bin = shutil.which("node")
    if not node_bin:
        return {
            "executed": False,
            "passed": False,
            "url": norm_url,
            "routes_checked": 0,
            "error": "Node.js binary not found on PATH (required for browser_smoke.mjs).",
            "duration_sec": round(time.monotonic() - t0, 3),
        }

    smoke_script = ENGINE_DIR / "browser_smoke.mjs"
    if not smoke_script.is_file():
        return {
            "executed": False,
            "passed": False,
            "url": norm_url,
            "routes_checked": 0,
            "error": f"browser_smoke.mjs not found at {smoke_script}.",
            "duration_sec": round(time.monotonic() - t0, 3),
        }

    argv = [
        node_bin,
        str(smoke_script),
        "--url",
        norm_url,
        "--routes",
        ",".join(routes or ["/"]),
        "--timeout-ms",
        str(max(5000, min(60000, int(timeout_sec) * 1000))),
    ]
    if allow_statuses:
        argv.extend(["--allow-statuses", ",".join(allow_statuses)])

    try:
        proc = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            shell=False,
            timeout=max(20, int(timeout_sec) * max(1, len(routes or ["/"])) + 20),
        )
    except subprocess.TimeoutExpired:
        return {
            "executed": True,
            "passed": False,
            "url": norm_url,
            "routes_checked": 0,
            "error": f"Live browser smoke check timed out.",
            "duration_sec": round(time.monotonic() - t0, 3),
        }

    try:
        parsed = json.loads(proc.stdout or "{}")
    except json.JSONDecodeError:
        return {
            "executed": True,
            "passed": False,
            "url": norm_url,
            "routes_checked": 0,
            "error": f"Invalid browser_smoke output (exit {proc.returncode}): {(proc.stderr or proc.stdout or '')[-600:]}",
            "duration_sec": round(time.monotonic() - t0, 3),
        }

    return {
        "executed": True,
        "passed": bool(parsed.get("ok")) and proc.returncode == 0,
        "url": norm_url,
        "browser_binary": parsed.get("browser_binary", ""),
        "routes_checked": int(parsed.get("routes_checked", 0)),
        "totals": parsed.get("totals", {}),
        "routes": parsed.get("routes", []),
        "error": parsed.get("error", ""),
        "duration_sec": round(time.monotonic() - t0, 3),
    }


def run_security_rescan(
    repo_path: Path,
    baseline_path: Optional[Path] = None,
    url: Optional[str] = None,
    allow_local_dev: bool = False,
) -> dict[str, Any]:
    """Run audit_website.py to prove zero NEW security findings were introduced."""
    t0 = time.monotonic()
    audit_script = ENGINE_DIR / "audit_website.py"
    if not audit_script.is_file():
        return {
            "executed": False,
            "passed": False,
            "error": f"audit_website.py not found at {audit_script}",
            "duration_sec": round(time.monotonic() - t0, 3),
        }

    with tempfile.TemporaryDirectory(prefix="sec-rescan-") as td:
        out_json = Path(td) / "rescan.json"
        argv = [
            sys.executable,
            str(audit_script),
            "--repo",
            str(repo_path.resolve()),
            "--out-json",
            str(out_json),
            "--skip-tls",
            "--skip-dns",
        ]
        if url:
            argv.extend(["--url", url])
            if allow_local_dev:
                argv.append("--allow-local-dev")
        if baseline_path and baseline_path.is_file():
            argv.extend(["--baseline", str(baseline_path.resolve())])

        proc = subprocess.run(argv, capture_output=True, text=True, shell=False, timeout=180)
        if not out_json.is_file():
            return {
                "executed": True,
                "passed": False,
                "error": f"Security rescan failed to emit JSON (exit {proc.returncode}): {(proc.stderr or '')[-500:]}",
                "duration_sec": round(time.monotonic() - t0, 3),
            }
        rep = json.loads(out_json.read_text(encoding="utf-8"))
        bdiff = rep.get("baseline_diff") or {}
        new_count = int(bdiff.get("new_count", 0)) if isinstance(bdiff, dict) else 0
        closed_count = int(bdiff.get("closed_count", 0)) if isinstance(bdiff, dict) else 0
        incomplete = bool(rep.get("scan_incomplete")) or str(rep.get("overall_grade", "")).upper() == "INCOMPLETE"
        passed = (not incomplete) and (new_count == 0)
        return {
            "executed": True,
            "passed": passed,
            "overall_score": rep.get("overall_score"),
            "overall_grade": rep.get("overall_grade"),
            "scan_incomplete": incomplete,
            "new_findings_count": new_count,
            "closed_findings_count": closed_count,
            "duration_sec": round(time.monotonic() - t0, 3),
        }


def write_receipt_atomic(receipt_path: Path, receipt: dict[str, Any]) -> None:
    receipt_path.parent.mkdir(parents=True, exist_ok=True)
    if receipt_path.is_symlink():
        raise ValueError(f"Refusing to write receipt through symlink: {receipt_path}")
    tmp_path = receipt_path.with_suffix(f".{os.getpid()}.tmp")
    fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(receipt, indent=2, ensure_ascii=False) + "\n")
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    os.replace(str(tmp_path), str(receipt_path))
    try:
        os.chmod(receipt_path, 0o600)
    except OSError:
        pass


def verify_receipt(
    receipt_path: Path,
    repo_path: Optional[Path] = None,
    require_browser: bool = False,
) -> dict[str, Any]:
    """Validate an existing remediation verification receipt (integrity, pass status, freshness)."""
    if not receipt_path.exists():
        return {
            "valid": False,
            "code": "REMEDIATION_VERIFICATION_REQUIRED",
            "reason": "No remediation verification receipt found. Run verify_remediation before marking findings fixed.",
        }
    if receipt_path.is_symlink():
        return {
            "valid": False,
            "code": "REMEDIATION_RECEIPT_TAMPERED",
            "reason": "Receipt path is a symbolic link.",
        }
    try:
        data = json.loads(receipt_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return {
            "valid": False,
            "code": "REMEDIATION_RECEIPT_TAMPERED",
            "reason": f"Could not parse receipt JSON: {exc}",
        }
    if not isinstance(data, dict):
        return {
            "valid": False,
            "code": "REMEDIATION_RECEIPT_TAMPERED",
            "reason": "Receipt payload is not a JSON object.",
        }

    expected_sha = compute_receipt_sha256(data)
    recorded_sha = str(data.get("receipt_sha256") or "")
    if not recorded_sha or recorded_sha != expected_sha:
        return {
            "valid": False,
            "code": "REMEDIATION_RECEIPT_TAMPERED",
            "reason": "Receipt SHA-256 digest mismatch — verification receipt was modified on disk.",
        }

    stages = data.get("stages") or {}
    executed_stages = [k for k, v in stages.items() if isinstance(v, dict) and v.get("executed")]
    if not executed_stages:
        return {
            "valid": False,
            "code": "REMEDIATION_VERIFICATION_EMPTY",
            "reason": "Receipt recorded zero executed verification stages.",
        }

    if not data.get("overall_pass"):
        failed_stages = [
            k for k, v in stages.items() if isinstance(v, dict) and (not v.get("passed"))
        ]
        return {
            "valid": False,
            "code": "REMEDIATION_VERIFICATION_FAILED",
            "reason": f"Remediation verification failed in stage(s): {', '.join(failed_stages) or 'unknown'}.",
            "failed_stages": failed_stages,
            "receipt": data,
        }

    if require_browser:
        bs = stages.get("browser_smoke")
        if not isinstance(bs, dict) or not bs.get("executed") or not bs.get("passed"):
            return {
                "valid": False,
                "code": "REMEDIATION_BROWSER_CHECK_REQUIRED",
                "reason": "Live browser CSP/console/network smoke check did not run and pass.",
                "receipt": data,
            }

    if repo_path is not None and repo_path.is_dir():
        live_fp = compute_repo_fingerprint(repo_path)
        rec_fp = str(data.get("repo_fingerprint") or "")
        if not rec_fp or rec_fp != live_fp:
            return {
                "valid": False,
                "code": "REMEDIATION_RECEIPT_STALE",
                "reason": "Repository files changed after the last remediation verification run. Re-run verify_remediation on the current code before marking findings fixed.",
                "receipt": data,
            }

    return {
        "valid": True,
        "code": "OK",
        "reason": f"Verified clean across {', '.join(executed_stages)}.",
        "executed_stages": executed_stages,
        "receipt": data,
    }


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Mechanical Zero-Breakage Remediation Verifier & SHA-256 Receipt Gate for Security Audit."
    )
    parser.add_argument("--repo", required=True, help="Path to the local web application repository.")
    parser.add_argument("--receipt", required=True, help="Path to read/write the SHA-256 remediation receipt JSON.")
    parser.add_argument("--check-receipt", action="store_true", help="Validate an existing receipt instead of running checks.")
    parser.add_argument("--require-browser", action="store_true", help="When checking a receipt, also require a passing browser_smoke stage.")
    parser.add_argument("--build-cmd", default="", help="Build or typecheck command (executed with shell=False).")
    parser.add_argument("--test-cmd", default="", help="Automated test suite command (executed with shell=False).")
    parser.add_argument("--smoke-cmd", default="", help="Optional functional/auth/API smoke check command (shell=False).")
    parser.add_argument("--url", default="", help="Live or local dev/preview URL for headless browser CSP/console/network/UI smoke check.")
    parser.add_argument("--routes", default="/", help="Comma-separated same-origin routes to sweep in browser smoke check (default: /).")
    parser.add_argument("--allow-local-dev", action="store_true", help="Allow localhost/127.0.0.1/::1 target URLs for local dev/preview verification.")
    parser.add_argument("--allow-statuses", default="", help="Comma-separated allowed 4xx/5xx statuses or path:status pairs (e.g. /api/admin:401).")
    parser.add_argument("--baseline", default="", help="Optional security baseline.json path for security rescan diffing.")
    parser.add_argument("--skip-security-rescan", action="store_true", help="Skip automatic audit_website.py zero-new-findings rescan.")
    parser.add_argument("--timeout", type=int, default=300, help="Per-command timeout in seconds (default: 300).")
    args = parser.parse_args(argv)

    repo_path = Path(args.repo).resolve()
    receipt_path = Path(args.receipt).resolve()

    if args.check_receipt:
        res = verify_receipt(receipt_path, repo_path=repo_path, require_browser=bool(args.require_browser))
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res["valid"] else 2

    if not repo_path.is_dir():
        print(json.dumps({"overall_pass": False, "error": f"Repository directory not found: {repo_path}"}), file=sys.stderr)
        return 2

    has_functional_stage = any([
        bool(args.build_cmd.strip()),
        bool(args.test_cmd.strip()),
        bool(args.smoke_cmd.strip()),
        bool(args.url.strip()),
    ])
    if not has_functional_stage:
        err = {
            "overall_pass": False,
            "code": "NO_VERIFICATION_STAGE_SPECIFIED",
            "error": (
                "At least one real zero-breakage check stage is required: supply --build-cmd, "
                "--test-cmd, --smoke-cmd, and/or --url for live browser CSP/console/network smoke testing."
            ),
        }
        print(json.dumps(err, indent=2), file=sys.stderr)
        return 2

    stages: dict[str, Any] = {}
    if args.build_cmd.strip():
        stages["build"] = run_safe_command(args.build_cmd.strip(), cwd=repo_path, timeout_sec=args.timeout)
    if args.test_cmd.strip():
        stages["tests"] = run_safe_command(args.test_cmd.strip(), cwd=repo_path, timeout_sec=args.timeout)
    if args.smoke_cmd.strip():
        stages["smoke"] = run_safe_command(args.smoke_cmd.strip(), cwd=repo_path, timeout_sec=args.timeout)
    if args.url.strip():
        routes = [r.strip() for r in args.routes.split(",") if r.strip()][:8] or ["/"]
        allow_statuses = [s.strip() for s in args.allow_statuses.split(",") if s.strip()]
        stages["browser_smoke"] = run_browser_smoke(
            url=args.url.strip(),
            routes=routes,
            allow_local_dev=bool(args.allow_local_dev),
            allow_statuses=allow_statuses,
            timeout_sec=min(60, args.timeout),
        )
    if not args.skip_security_rescan:
        bpath = Path(args.baseline).resolve() if args.baseline.strip() else None
        stages["security_rescan"] = run_security_rescan(
            repo_path=repo_path,
            baseline_path=bpath,
            url=args.url.strip() or None,
            allow_local_dev=bool(args.allow_local_dev),
        )

    overall_pass = bool(stages) and all(
        bool(v.get("executed")) and bool(v.get("passed")) for v in stages.values()
    )
    repo_fp = compute_repo_fingerprint(repo_path)

    receipt: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "verified_at_utc": utc_now(),
        "repo_root": str(repo_path),
        "repo_fingerprint": repo_fp,
        "overall_pass": overall_pass,
        "stages": stages,
    }
    receipt["receipt_sha256"] = compute_receipt_sha256(receipt)
    write_receipt_atomic(receipt_path, receipt)

    print(json.dumps(receipt, indent=2, ensure_ascii=False))
    return 0 if overall_pass else 2


if __name__ == "__main__":
    raise SystemExit(main())

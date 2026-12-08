"""Static Codebase, Access-Point & Configuration Security Scanner.

Strictly defensive and read-only: parses local repository files, maps every
web/API/server-action/webhook/upload access point, checks configuration,
supply-chain, secrets, CI/CD, and OWASP Top 10:2025 / ASVS 5.0 / LLM Top 10:2025
anti-patterns without executing untrusted application code or running exploits.
"""

from __future__ import annotations

import json
import math
import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Pattern, Set, Tuple

from models import AccessPoint, Finding, PostureCheck, redact_secret

SKIP_DIRS = {
    ".git",
    "node_modules",
    ".next",
    ".nuxt",
    ".svelte-kit",
    ".astro",
    ".output",
    ".vercel",
    ".wrangler",
    ".turbo",
    ".cache",
    "dist",
    "build",
    "out",
    "coverage",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".venv",
    "venv",
    "env",
    "vendor",
    "target",
    ".idea",
    ".vscode",
}

CODE_EXTS = {
    ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs",
    ".py", ".rb", ".php", ".go", ".java", ".cs", ".rs",
    ".vue", ".svelte", ".astro", ".html", ".htm", ".ejs", ".hbs", ".jinja", ".j2",
    ".sql", ".graphql", ".gql",
}

CONFIG_EXTS = {
    ".json", ".jsonc", ".yaml", ".yml", ".toml", ".ini", ".conf", ".cfg",
    ".env", ".rules", ".tf", ".hcl", ".xml", ".htaccess",
}

MAX_FILE_BYTES = 1_000_000  # 1 MB per file

PLACEHOLDER_TOKENS = (
    "example", "placeholder", "changeme", "change_me", "your_", "your-",
    "dummy", "fake", "sample", "test_", "mock", "xxxx",
    "todo", "replace_me", "insert_", "<your", "${", "process.env", "os.environ",
)


@dataclass
class StaticRule:
    rule_id: str
    title: str
    severity: str
    confidence: str
    domain: str
    owasp_2025: str
    asvs_5: str
    cwe: str
    pattern: Pattern[str]
    exts: Optional[Set[str]]  # None means all code/config text files
    attack_vector: str
    remediation: str
    hardening_phase: str = "P1"
    api_top10: Optional[str] = None
    llm_top10: Optional[str] = None
    require_ai_stack: bool = False
    skip_tests: bool = True
    negative_context: Optional[Pattern[str]] = None  # suppress if matched nearby


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq: Dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(s)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


def _is_test_or_example_path(rel_path: str) -> bool:
    low = rel_path.lower()
    parts = set(Path(low).parts)
    if parts & {"__tests__", "tests", "test", "fixtures", "__mocks__", "mocks", "e2e", "playwright", "cypress"}:
        return True
    name = Path(low).name
    if any(tok in name for tok in (".test.", ".spec.", "_test.", "test_", ".example", ".sample", ".template")):
        return True
    return False


def _is_comment_line(line: str) -> bool:
    s = line.strip()
    return (
        not s
        or s.startswith("//")
        or s.startswith("/*")
        or s.startswith("*")
        or s.startswith("<!--")
        or (s.startswith("#") and not s.startswith("#!"))
    )


def _is_placeholder(val: str) -> bool:
    low = val.lower()
    if any(p in low for p in PLACEHOLDER_TOKENS):
        return True
    if len(set(val)) <= 4:
        return True
    return False


def _build_static_rules() -> List[StaticRule]:
    """Comprehensive OWASP Top 10:2025 + ASVS 5.0 + API + LLM Top 10 static rules."""
    js_ts = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte", ".astro"}
    py_set = {".py"}
    web_code = js_ts | py_set | {".php", ".rb", ".go", ".java", ".cs"}
    html_web = js_ts | {".html", ".htm", ".ejs", ".hbs", ".jinja", ".j2", ".php"}

    return [
        # --- A01:2025 Broken Access Control & SSRF ---
        StaticRule(
            rule_id="A01-CORS-WILDCARD-CREDS",
            title="CORS allows wildcard or reflected origin with credentials enabled",
            severity="HIGH",
            confidence="HIGH",
            domain="access_control",
            owasp_2025="A01:2025",
            asvs_5="V3.4",
            cwe="CWE-942",
            pattern=re.compile(
                r"(origin\s*:\s*(?:true|['\"]\*['\"])[\s\S]{0,160}credentials\s*:\s*true|"
                r"credentials\s*:\s*true[\s\S]{0,160}origin\s*:\s*(?:true|['\"]\*['\"])|"
                r"allow_origins\s*=\s*\[\s*['\"]\*['\"]\s*\][\s\S]{0,160}allow_credentials\s*=\s*True|"
                r"Access-Control-Allow-Origin['\"]?\s*[:,]\s*req\.headers\.origin)",
                re.IGNORECASE,
            ),
            exts=web_code | {".json", ".yaml", ".yml", ".toml"},
            attack_vector=(
                "Any malicious website visited by a logged-in user can issue cross-origin "
                "credentialed requests to your API and read private responses or perform actions."
            ),
            remediation=(
                "Replace wildcard/reflected origin with an explicit allowlist of trusted origins "
                "(exact scheme + host + port) and only set Access-Control-Allow-Credentials: true for those."
            ),
            hardening_phase="P0",
            api_top10="API8:2023",
        ),
        StaticRule(
            rule_id="A01-SSRF-USER-URL",
            title="Potential SSRF: server-side HTTP fetch uses user-controlled URL input",
            severity="HIGH",
            confidence="MEDIUM",
            domain="access_control",
            owasp_2025="A01:2025",
            asvs_5="V13.2",
            cwe="CWE-918",
            pattern=re.compile(
                r"\b(?:fetch|axios(?:\.(?:get|post|request))?|got|superagent|requests\.(?:get|post|request)|"
                r"httpx\.(?:get|post|AsyncClient)|urllib\.request\.urlopen|http\.Get)\s*\(\s*"
                r"(?:req\.(?:query|body|params)|request\.(?:args|form|json|GET|POST|query_params)|"
                r"searchParams\.get|url\.searchParams\.get|formData\.get)",
                re.IGNORECASE,
            ),
            exts=web_code,
            attack_vector=(
                "An attacker supplying an internal IP, localhost, or cloud metadata address "
                "(e.g., 169.254.169.254) could coerce the server into reading internal services or credentials."
            ),
            remediation=(
                "Validate target URLs against an explicit host/scheme allowlist (https only), resolve DNS "
                "before connecting, block loopback/RFC1918/link-local/metadata IP ranges, and disable redirects."
            ),
            hardening_phase="P0",
            api_top10="API7:2023",
            negative_context=re.compile(r"allowlist|whitelist|allowedHosts|isPrivateIP|ssrf", re.IGNORECASE),
        ),
        StaticRule(
            rule_id="A01-OPEN-REDIRECT",
            title="Potential Open Redirect from unvalidated request parameter",
            severity="MEDIUM",
            confidence="MEDIUM",
            domain="access_control",
            owasp_2025="A01:2025",
            asvs_5="V2.2",
            cwe="CWE-601",
            pattern=re.compile(
                r"\b(?:res\.redirect|NextResponse\.redirect|Response\.redirect|redirect|HttpResponseRedirect)\s*\(\s*"
                r"(?:req\.(?:query|body|params)\.[a-zA-Z0-9_]+|request\.(?:args|GET|POST|query_params)\.[a-zA-Z0-9_(\"'.)]+|"
                r"searchParams\.get\([^)]+\))",
                re.IGNORECASE,
            ),
            exts=web_code,
            attack_vector=(
                "Attackers can craft trusted-domain links that redirect victims to phishing sites "
                "or steal OAuth authorization codes/tokens via redirect chaining."
            ),
            remediation=(
                "Only allow relative same-origin paths (starting with a single '/' and NOT '//'), or validate "
                "against an explicit allowlist of destination paths/origins."
            ),
            hardening_phase="P1",
            negative_context=re.compile(r"startsWith\(['\"]\/['\"]\)|allowedRedirects|safeRedirect|isValidRedirect", re.IGNORECASE),
        ),
        StaticRule(
            rule_id="A01-PATH-TRAVERSAL",
            title="Potential Path Traversal: filesystem access uses request input directly",
            severity="HIGH",
            confidence="MEDIUM",
            domain="access_control",
            owasp_2025="A01:2025",
            asvs_5="V5.3",
            cwe="CWE-22",
            pattern=re.compile(
                r"\b(?:fs\.(?:readFile|readFileSync|createReadStream|writeFile|unlink)|sendFile|open)\s*\([^)\n]*"
                r"(?:req\.(?:params|query|body)|request\.(?:args|form|GET|POST|path_params)|searchParams\.get)",
                re.IGNORECASE,
            ),
            exts=web_code,
            attack_vector=(
                "Directory traversal sequences (../) in user-supplied filenames could let attackers "
                "read sensitive server files (.env, keys, config) or overwrite application files."
            ),
            remediation=(
                "Map user inputs to opaque IDs or basename-sanitized filenames, resolve with path.resolve(), "
                "and assert the resolved path starts with the intended base directory + path.sep."
            ),
            hardening_phase="P0",
            negative_context=re.compile(r"path\.basename|startsWith\(|realpath|secure_filename", re.IGNORECASE),
        ),
        StaticRule(
            rule_id="A01-FIREBASE-OPEN-RULES",
            title="Firebase Firestore/Storage security rule allows unrestricted public access",
            severity="CRITICAL",
            confidence="HIGH",
            domain="access_control",
            owasp_2025="A01:2025",
            asvs_5="V8.1",
            cwe="CWE-284",
            pattern=re.compile(
                r"allow\s+(?:read\s*,\s*write|write|create|update|delete)\s*:\s*if\s+true\b",
                re.IGNORECASE,
            ),
            exts={".rules"},
            attack_vector=(
                "Any anonymous internet user can directly read, modify, or wipe Firestore documents or "
                "Cloud Storage buckets using the public Firebase project config."
            ),
            remediation=(
                "Enforce deny-by-default rules requiring request.auth != null, strict ownership/tenant checks, "
                "field-level schema validation, and request.resource.data.keys().hasOnly([...])."
            ),
            hardening_phase="P0",
        ),
        StaticRule(
            rule_id="A01-SUPABASE-SERVICE-KEY-CLIENT",
            title="Supabase service_role key referenced in client-exposed variable or frontend",
            severity="CRITICAL",
            confidence="HIGH",
            domain="access_control",
            owasp_2025="A01:2025",
            asvs_5="V8.2",
            cwe="CWE-798",
            pattern=re.compile(
                r"(?:NEXT_PUBLIC_|VITE_|REACT_APP_|PUBLIC_)[A-Z0-9_]*SERVICE_ROLE|"
                r"SUPABASE_SERVICE_ROLE_KEY",
                re.IGNORECASE,
            ),
            exts=js_ts | {".env"},
            attack_vector=(
                "The Supabase service_role key completely bypasses Row Level Security (RLS). "
                "If exposed in client bundles, any user gains full read/write database admin access."
            ),
            remediation=(
                "Keep SUPABASE_SERVICE_ROLE_KEY strictly on server-only runtime code without any public env "
                "prefix, and enforce RLS policies on every table accessed via the anon key."
            ),
            hardening_phase="P0",
            negative_context=re.compile(r"server-only|process\.env\.SUPABASE_SERVICE_ROLE_KEY(?!.*NEXT_PUBLIC|.*VITE_|.*REACT_APP_)", re.IGNORECASE),
        ),
        StaticRule(
            rule_id="A01-GRAPHQL-INTROSPECTION",
            title="GraphQL introspection or playground explicitly enabled without environment guard",
            severity="MEDIUM",
            confidence="MEDIUM",
            domain="access_control",
            owasp_2025="A01:2025",
            asvs_5="V4.3",
            cwe="CWE-200",
            pattern=re.compile(
                r"\b(?:introspection|playground|graphiql)\s*:\s*true\b",
                re.IGNORECASE,
            ),
            exts=web_code,
            attack_vector=(
                "Exposing full GraphQL schema introspection in production gives attackers a complete map "
                "of hidden admin mutations, internal types, and deprecated fields."
            ),
            remediation=(
                "Disable introspection and GraphiQL/Playground in production (e.g., introspection: process.env.NODE_ENV !== 'production') "
                "and enforce query depth/complexity limits."
            ),
            hardening_phase="P1",
            api_top10="API9:2023",
        ),

        # --- A02:2025 Security Misconfiguration ---
        StaticRule(
            rule_id="A02-TLS-VERIFY-DISABLED",
            title="TLS certificate verification disabled in code or runtime config",
            severity="CRITICAL",
            confidence="HIGH",
            domain="misconfiguration",
            owasp_2025="A02:2025",
            asvs_5="V12.2",
            cwe="CWE-295",
            pattern=re.compile(
                r"NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0['\"]?|"
                r"rejectUnauthorized\s*:\s*false|"
                r"\bverify\s*=\s*False\b|"
                r"InsecureSkipVerify\s*:\s*true|"
                r"CURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0)",
                re.IGNORECASE,
            ),
            exts=web_code | {".env", ".yaml", ".yml", ".json", ".toml", ".sh"},
            attack_vector=(
                "Disabling TLS verification allows Man-in-the-Middle (MitM) attackers to intercept or tamper "
                "with outbound API calls, webhooks, and database traffic using forged certificates."
            ),
            remediation=(
                "Remove all TLS verification bypass flags and configure trusted CA certificates properly "
                "via NODE_EXTRA_CA_CERTS or the system trust store."
            ),
            hardening_phase="P0",
        ),
        StaticRule(
            rule_id="A02-DEBUG-ENABLED",
            title="Debug mode enabled unconditionally",
            severity="HIGH",
            confidence="MEDIUM",
            domain="misconfiguration",
            owasp_2025="A02:2025",
            asvs_5="V13.1",
            cwe="CWE-489",
            pattern=re.compile(
                r"^\s*DEBUG\s*=\s*True\b|"
                r"app\.run\([^)\n]*debug\s*=\s*True|"
                r"APP_DEBUG\s*=\s*true",
                re.IGNORECASE,
            ),
            exts=web_code | {".env", ".ini", ".cfg", ".toml", ".yaml", ".yml"},
            attack_vector=(
                "Debug mode in production exposes interactive debuggers (e.g., Werkzeug PIN/console RCE), "
                "full stack traces, environment variables, and internal SQL queries."
            ),
            remediation=(
                "Default DEBUG to False and only enable via explicit local-only environment configuration "
                "never deployed to staging/production."
            ),
            hardening_phase="P0",
        ),
        StaticRule(
            rule_id="A02-PROD-SOURCEMAPS",
            title="Production browser source maps enabled",
            severity="LOW",
            confidence="HIGH",
            domain="misconfiguration",
            owasp_2025="A02:2025",
            asvs_5="V13.4",
            cwe="CWE-540",
            pattern=re.compile(
                r"productionBrowserSourceMaps\s*:\s*true|"
                r"sourcemap\s*:\s*true\b",
                re.IGNORECASE,
            ),
            exts={".js", ".mjs", ".cjs", ".ts", ".json"},
            attack_vector=(
                "Publicly served .map files expose full original TypeScript/React source code, comments, "
                "internal API routes, and client logic to anyone inspecting browser DevTools."
            ),
            remediation=(
                "Set productionBrowserSourceMaps: false (or sourcemap: 'hidden') and upload source maps "
                "privately to your error tracker (e.g., Sentry) instead of serving them publicly."
            ),
            hardening_phase="P2",
        ),
        StaticRule(
            rule_id="A02-NEXT-IMAGE-WILDCARD",
            title="Next.js Image Optimizer allows arbitrary remote hosts or unsafe SVG",
            severity="MEDIUM",
            confidence="HIGH",
            domain="misconfiguration",
            owasp_2025="A02:2025",
            asvs_5="V13.2",
            cwe="CWE-918",
            pattern=re.compile(
                r"hostname\s*:\s*['\"]\*\*['\"]|dangerouslyAllowSVG\s*:\s*true",
                re.IGNORECASE,
            ),
            exts={".js", ".mjs", ".cjs", ".ts"},
            attack_vector=(
                "Wildcard remote image patterns enable SSRF/bandwidth-abuse through /_next/image, and "
                "dangerouslyAllowSVG without a strict sandbox CSP can enable stored XSS via SVG scripts."
            ),
            remediation=(
                "Restrict images.remotePatterns to exact trusted CDN hostnames and, if SVG is needed, set "
                "contentDispositionType: 'attachment' and contentSecurityPolicy: \"default-src 'self'; script-src 'none'; sandbox;\"."
            ),
            hardening_phase="P1",
        ),
        StaticRule(
            rule_id="A02-VERBOSE-ERROR-RESPONSE",
            title="Raw error stack trace or internal error object returned to HTTP client",
            severity="MEDIUM",
            confidence="MEDIUM",
            domain="misconfiguration",
            owasp_2025="A02:2025",
            asvs_5="V16.5",
            cwe="CWE-209",
            pattern=re.compile(
                r"res\.(?:status\([^)]+\)\.)?(?:json|send)\([^)\n]*(?:err\.stack|error\.stack|traceback\.format_exc)|"
                r"NextResponse\.json\([^)\n]*(?:err\.stack|error\.stack)",
                re.IGNORECASE,
            ),
            exts=web_code,
            attack_vector=(
                "Returning stack traces leaks filesystem layout, library versions, SQL dialects, and "
                "internal architecture details that accelerate targeted attacks."
            ),
            remediation=(
                "Log full errors server-side with a correlation ID and return generic, safe error payloads "
                "(e.g., { error: 'Internal server error', requestId }) to clients."
            ),
            hardening_phase="P1",
        ),

        # --- A04:2025 Cryptographic Failures & Hardcoded Secrets ---
        StaticRule(
            rule_id="A04-SECRET-AWS-KEY",
            title="Hardcoded AWS Access Key ID detected",
            severity="CRITICAL",
            confidence="HIGH",
            domain="crypto_secrets",
            owasp_2025="A04:2025",
            asvs_5="V13.3",
            cwe="CWE-798",
            pattern=re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
            exts=None,
            attack_vector=(
                "Exposed AWS credentials grant attackers direct cloud API access, data exfiltration, "
                "or cryptojacking/account takeover."
            ),
            remediation=(
                "Immediately revoke/rotate this key in AWS IAM, scrub git history if committed, and use "
                "IAM roles / OIDC or a secrets manager instead of static keys."
            ),
            hardening_phase="P0",
            skip_tests=False,
        ),
        StaticRule(
            rule_id="A04-SECRET-STRIPE-LIVE",
            title="Hardcoded Stripe live/restricted secret key detected",
            severity="CRITICAL",
            confidence="HIGH",
            domain="crypto_secrets",
            owasp_2025="A04:2025",
            asvs_5="V13.3",
            cwe="CWE-798",
            pattern=re.compile(r"\b(?:sk_live|rk_live)_[0-9a-zA-Z]{16,}\b"),
            exts=None,
            attack_vector=(
                "A leaked Stripe live secret key lets an attacker issue refunds, read customer PII, "
                "create payouts, or manipulate billing data."
            ),
            remediation=(
                "Rotate the Stripe key immediately in the Stripe Dashboard, inject via server-only "
                "environment secrets, and audit Stripe logs for unauthorized calls."
            ),
            hardening_phase="P0",
            skip_tests=False,
        ),
        StaticRule(
            rule_id="A04-SECRET-PRIVATE-KEY",
            title="Private cryptographic key material committed in repository",
            severity="CRITICAL",
            confidence="HIGH",
            domain="crypto_secrets",
            owasp_2025="A04:2025",
            asvs_5="V13.3",
            cwe="CWE-321",
            pattern=re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
            exts=None,
            attack_vector=(
                "Exposed private keys allow attackers to impersonate your TLS server, forge signed JWTs "
                "or sessions, or access SSH/cloud infrastructure."
            ),
            remediation=(
                "Revoke and reissue the affected key pair/certificate immediately, remove the file from "
                "git history, and load keys from a dedicated KMS/secret store at runtime."
            ),
            hardening_phase="P0",
            skip_tests=False,
        ),
        StaticRule(
            rule_id="A04-SECRET-PROVIDER-TOKEN",
            title="Hardcoded third-party API token detected (GitHub/Slack/Google/AI)",
            severity="CRITICAL",
            confidence="HIGH",
            domain="crypto_secrets",
            owasp_2025="A04:2025",
            asvs_5="V13.3",
            cwe="CWE-798",
            pattern=re.compile(
                r"\b(?:gh[pousr]_[0-9A-Za-z]{24,}|github_pat_[0-9A-Za-z_]{30,}|"
                r"xox[baprs]-[0-9A-Za-z-]{20,}|"
                r"sk-(?:proj-|ant-api\d{2}-)[0-9A-Za-z_-]{20,}|"
                r"SG\.[0-9A-Za-z_-]{16,}\.[0-9A-Za-z_-]{20,})\b"
            ),
            exts=None,
            attack_vector=(
                "Hardcoded third-party tokens can be extracted from source or client bundles to hijack "
                "repositories, send phishing emails, drain AI billing quotas, or exfiltrate workspace data."
            ),
            remediation=(
                "Revoke and rotate the leaked token immediately, store it in server-side secret management, "
                "and add automated secret-scanning pre-commit / CI hooks."
            ),
            hardening_phase="P0",
            skip_tests=False,
        ),
        StaticRule(
            rule_id="A04-SECRET-DB-URI",
            title="Database connection URI with embedded password detected",
            severity="CRITICAL",
            confidence="HIGH",
            domain="crypto_secrets",
            owasp_2025="A04:2025",
            asvs_5="V13.3",
            cwe="CWE-798",
            pattern=re.compile(
                r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss)://[^/\s:@]+:[^@\s$'\"<>]{6,}@[^\s'\"]+",
                re.IGNORECASE,
            ),
            exts=None,
            attack_vector=(
                "Embedded database credentials in code or tracked config files allow direct unauthorized "
                "database access if the repository or build artifacts are exposed."
            ),
            remediation=(
                "Move DATABASE_URL to runtime secret storage, rotate database credentials immediately, "
                "and enforce network/VPC firewalling on the database."
            ),
            hardening_phase="P0",
        ),
        StaticRule(
            rule_id="A04-CLIENT-EXPOSED-SECRET-ENV",
            title="Potential secret exposed via public client-side environment variable prefix",
            severity="HIGH",
            confidence="HIGH",
            domain="crypto_secrets",
            owasp_2025="A04:2025",
            asvs_5="V14.3",
            cwe="CWE-200",
            pattern=re.compile(
                r"\b(?:NEXT_PUBLIC|VITE|REACT_APP|NUXT_PUBLIC|PUBLIC)_[A-Z0-9_]*"
                r"(?:SECRET|PRIVATE|PASSWORD|PASSWD|SERVICE_ROLE|ADMIN_KEY|DATABASE_URL|SIGNING_KEY|WEBHOOK_SECRET)\b"
            ),
            exts=js_ts | {".env", ".json", ".yaml", ".yml", ".toml"},
            attack_vector=(
                "Variables prefixed with NEXT_PUBLIC_/VITE_/REACT_APP_ are inlined into client JavaScript "
                "bundles and readable by every website visitor."
            ),
            remediation=(
                "Remove the public prefix, move usage strictly to server-side routes/Server Actions, "
                "and rotate any secret that was previously bundled into client JS."
            ),
            hardening_phase="P0",
        ),
        StaticRule(
            rule_id="A04-WEAK-PASSWORD-HASH",
            title="Weak or fast hash algorithm (MD5/SHA1) used for sensitive data/passwords",
            severity="HIGH",
            confidence="MEDIUM",
            domain="crypto_secrets",
            owasp_2025="A04:2025",
            asvs_5="V11.4",
            cwe="CWE-916",
            pattern=re.compile(
                r"(?:createHash\(['\"](?:md5|sha1)['\"]\)|hashlib\.(?:md5|sha1)\s*\()[^\n]{0,120}"
                r"(?:pass|pwd|secret|token|auth|salt)",
                re.IGNORECASE,
            ),
            exts=web_code,
            attack_vector=(
                "Fast unsalted hashes like MD5/SHA1 can be cracked at billions of guesses per second "
                "on commodity GPUs if database records are leaked."
            ),
            remediation=(
                "Use Argon2id (preferred) or bcrypt/scrypt with per-user cryptographic salts for passwords, "
                "and HMAC-SHA256+ for token digests."
            ),
            hardening_phase="P0",
        ),
        StaticRule(
            rule_id="A04-INSECURE-RANDOM-SECURITY",
            title="Non-cryptographic Math.random() / random.* used for security token or secret",
            severity="HIGH",
            confidence="MEDIUM",
            domain="crypto_secrets",
            owasp_2025="A04:2025",
            asvs_5="V11.5",
            cwe="CWE-338",
            pattern=re.compile(
                r"(?:token|secret|nonce|session|csrf|otp|reset|invite|apiKey|code)\s*[:=][^\n]{0,80}"
                r"(?:Math\.random\s*\(|random\.(?:random|randint|choice|choices)\s*\()",
                re.IGNORECASE,
            ),
            exts=web_code,
            attack_vector=(
                "Predictable PRNG outputs allow attackers to forecast password-reset links, CSRF nonces, "
                "session IDs, or API keys."
            ),
            remediation=(
                "Use crypto.randomBytes() / crypto.randomUUID() in Node.js, crypto.getRandomValues() in browsers, "
                "or secrets.token_urlsafe() in Python."
            ),
            hardening_phase="P1",
        ),
        StaticRule(
            rule_id="A04-JWT-UNVERIFIED-DECODE",
            title="JWT decoded without cryptographic signature verification or with weak alg",
            severity="CRITICAL",
            confidence="MEDIUM",
            domain="crypto_secrets",
            owasp_2025="A04:2025",
            asvs_5="V9.2",
            cwe="CWE-347",
            pattern=re.compile(
                r"\bjwt\.decode\s*\([^)\n]*(?:req\.|token|auth|header)|"
                r"verify_signature['\"]?\s*:\s*False|"
                r"algorithms?\s*[:=]\s*\[[^\]]*['\"]none['\"]",
                re.IGNORECASE,
            ),
            exts=web_code,
            attack_vector=(
                "Using jwt.decode() instead of jwt.verify() (or accepting alg: none) lets an attacker "
                "forge arbitrary user IDs and admin claims in a self-signed token."
            ),
            remediation=(
                "Always verify JWTs with jwt.verify() / jose.jwtVerify(), explicitly pin allowed algorithms "
                "(e.g., ['RS256'] or ['EdDSA']), and validate iss, aud, and exp claims."
            ),
            hardening_phase="P0",
            api_top10="API2:2023",
            negative_context=re.compile(r"jwt\.verify|jwtVerify|verify_jwt", re.IGNORECASE),
        ),
        StaticRule(
            rule_id="A04-TIMING-UNSAFE-COMPARE",
            title="Non-constant-time equality check used on cryptographic signature or secret",
            severity="MEDIUM",
            confidence="MEDIUM",
            domain="crypto_secrets",
            owasp_2025="A04:2025",
            asvs_5="V11.3",
            cwe="CWE-208",
            pattern=re.compile(
                r"\b(?:signature|expectedSig|computedSig|hmac|digest|webhookSecret|apiSecret)\s*===?\s*[a-zA-Z0-9_.\[\]\"']+|"
                r"[a-zA-Z0-9_.\[\]\"']+\s*===?\s*(?:expectedSig|computedSig|expectedSignature|computedHmac)\b",
                re.IGNORECASE,
            ),
            exts=web_code,
            attack_vector=(
                "Standard string comparison short-circuits on the first differing byte, potentially "
                "allowing statistical timing side-channel attacks against webhook HMACs or API secrets."
            ),
            remediation=(
                "Use constant-time comparison: crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b)) in Node.js "
                "(checking equal byte length first) or hmac.compare_digest(a, b) in Python."
            ),
            hardening_phase="P1",
        ),

        # --- A05:2025 Injection & Client-Side Security ---
        StaticRule(
            rule_id="A05-SQL-INJECTION",
            title="Potential SQL Injection via string interpolation/concatenation in query",
            severity="CRITICAL",
            confidence="HIGH",
            domain="injection_xss",
            owasp_2025="A05:2025",
            asvs_5="V1.2",
            cwe="CWE-89",
            pattern=re.compile(
                r"(?:\.(?:query|execute|raw)\s*\(\s*(?:`[^`]*\$\{|f['\"][^'\"]*\{|['\"][^'\"]*(?:SELECT|INSERT|UPDATE|DELETE)[^'\"]*['\"]\s*\+)|"
                r"\$queryRawUnsafe\s*\(|\$executeRawUnsafe\s*\()",
                re.IGNORECASE,
            ),
            exts=web_code,
            attack_vector=(
                "Interpolating untrusted input into SQL lets attackers alter query logic, dump the entire "
                "database, bypass authentication, or modify/delete records."
            ),
            remediation=(
                "Use parameterized queries / prepared statements (e.g., $1/? placeholders, Prisma tagged "
                "$queryRaw`...`, Drizzle eq(), SQLAlchemy bound params) — never string interpolation."
            ),
            hardening_phase="P0",
        ),
        StaticRule(
            rule_id="A05-NOSQL-INJECTION",
            title="Potential NoSQL Injection ($where or raw unvalidated request body in DB query)",
            severity="HIGH",
            confidence="MEDIUM",
            domain="injection_xss",
            owasp_2025="A05:2025",
            asvs_5="V1.2",
            cwe="CWE-943",
            pattern=re.compile(
                r"\$where\s*:|"
                r"\.(?:find|findOne|deleteOne|updateOne)\s*\(\s*req\.body\s*\)",
                re.IGNORECASE,
            ),
            exts=js_ts,
            attack_vector=(
                "Passing raw JSON objects like { \"$ne\": null } into MongoDB queries or using $where "
                "can bypass login checks or execute arbitrary server-side JavaScript in the DB."
            ),
            remediation=(
                "Validate and coerce all inputs with strict schemas (Zod/Valibot) ensuring primitive types "
                "before querying, explicitly pick fields, and forbid $where."
            ),
            hardening_phase="P0",
        ),
        StaticRule(
            rule_id="A05-CMD-INJECTION",
            title="Potential OS Command Injection via shell execution with dynamic input",
            severity="CRITICAL",
            confidence="HIGH",
            domain="injection_xss",
            owasp_2025="A05:2025",
            asvs_5="V1.2",
            cwe="CWE-78",
            pattern=re.compile(
                r"(?:child_process\.)?exec(?:Sync)?\s*\(\s*(?:`[^`]*\$\{|[^,)\n]*\+)|"
                r"os\.system\s*\(\s*(?:f['\"]|[^)\n]*\+)|"
                r"subprocess\.(?:run|Popen|call|check_output)\s*\([^)\n]*shell\s*=\s*True|"
                r"\bspawn(?:Sync)?\s*\([^)\n]*shell\s*:\s*true",
                re.IGNORECASE,
            ),
            exts=web_code,
            attack_vector=(
                "If any part of the command string derives from user input, shell metacharacters "
                "(;, |, &&, $()) enable arbitrary Remote Code Execution (RCE) on the server."
            ),
            remediation=(
                "Avoid shell invocation entirely: use execFile/spawn with an argument array and shell: false "
                "(or subprocess.run([...], shell=False) in Python) with strict input allowlists."
            ),
            hardening_phase="P0",
        ),
        StaticRule(
            rule_id="A05-XSS-DANGEROUS-SINK",
            title="Potential Cross-Site Scripting (XSS) via raw HTML injection sink",
            severity="HIGH",
            confidence="MEDIUM",
            domain="injection_xss",
            owasp_2025="A05:2025",
            asvs_5="V1.2",
            cwe="CWE-79",
            pattern=re.compile(
                r"\bdangerouslySetInnerHTML\b|\binnerHTML\s*=|\bouterHTML\s*=|"
                r"\bdocument\.write\s*\(|\bv-html\s*=|\{@html\b",
                re.IGNORECASE,
            ),
            exts=html_web,
            attack_vector=(
                "Inserting unsanitized or dynamic HTML into the DOM lets attackers run arbitrary JavaScript "
                "in victims' browsers to steal tokens, hijack sessions, or impersonate users."
            ),
            remediation=(
                "Render text via framework auto-escaping instead of raw HTML. If rich HTML is strictly required, "
                "sanitize with DOMPurify using a strict allowlist and enforce CSP + Trusted Types."
            ),
            hardening_phase="P0",
            negative_context=re.compile(r"DOMPurify\.sanitize|sanitizeHtml|xss\(|__NEXT_DATA__|application/ld\+json", re.IGNORECASE),
        ),
        StaticRule(
            rule_id="A05-DYNAMIC-CODE-EVAL",
            title="Dynamic code execution (eval / new Function) detected",
            severity="HIGH",
            confidence="MEDIUM",
            domain="injection_xss",
            owasp_2025="A05:2025",
            asvs_5="V1.2",
            cwe="CWE-95",
            pattern=re.compile(r"\b(?:eval|new\s+Function)\s*\("),
            exts=js_ts | py_set,
            attack_vector=(
                "Evaluating dynamic strings allows code injection (XSS on client or RCE on server) "
                "and forces weakening CSP with 'unsafe-eval'."
            ),
            remediation=(
                "Eliminate eval() and new Function(); replace with JSON.parse(), safe lookup maps, "
                "or a sandboxed expression parser."
            ),
            hardening_phase="P0",
        ),
        StaticRule(
            rule_id="A05-POSTMESSAGE-WILDCARD",
            title="Insecure window.postMessage wildcard targetOrigin or unverified message origin",
            severity="MEDIUM",
            confidence="MEDIUM",
            domain="injection_xss",
            owasp_2025="A05:2025",
            asvs_5="V3.5",
            cwe="CWE-345",
            pattern=re.compile(
                r"\.postMessage\s*\([^)\n]+,\s*['\"]\*['\"]\s*\)|"
                r"addEventListener\s*\(\s*['\"]message['\"]",
                re.IGNORECASE,
            ),
            exts=js_ts | {".html", ".htm"},
            attack_vector=(
                "Sending messages with targetOrigin '*' leaks sensitive data to any embedded/opener origin; "
                "listening to 'message' without verifying event.origin allows cross-origin command spoofing."
            ),
            remediation=(
                "Always pass the exact target origin to postMessage() and check `if (event.origin !== EXPECTED_ORIGIN) return;` "
                "as the first line of every message event listener."
            ),
            hardening_phase="P1",
            negative_context=re.compile(r"event\.origin|e\.origin|evt\.origin", re.IGNORECASE),
        ),

        # --- A06:2025 Insecure Design & Mass Assignment ---
        StaticRule(
            rule_id="A06-MASS-ASSIGNMENT",
            title="Potential Mass Assignment: raw request body passed directly to DB create/update",
            severity="HIGH",
            confidence="MEDIUM",
            domain="design_logic",
            owasp_2025="A06:2025",
            asvs_5="V2.2",
            cwe="CWE-915",
            pattern=re.compile(
                r"\.(?:create|update|updateOne|findByIdAndUpdate|upsert|insert)\s*\(\s*"
                r"(?:req\.body|\{\s*data\s*:\s*req\.body\s*\})\s*\)",
                re.IGNORECASE,
            ),
            exts=web_code,
            attack_vector=(
                "Attackers can inject unexpected fields (e.g., role: 'admin', isVerified: true, balance: 99999) "
                "into JSON payloads to escalate privileges or corrupt business state."
            ),
            remediation=(
                "Parse request bodies with a strict allowlist schema (Zod .strict(), Pydantic, Joi) and "
                "explicitly destructure only allowed fields when writing to the database."
            ),
            hardening_phase="P0",
            api_top10="API3:2023",
        ),

        # --- A07:2025 Authentication & Session Security ---
        StaticRule(
            rule_id="A07-TOKEN-LOCALSTORAGE",
            title="Authentication token stored in localStorage/sessionStorage (XSS-accessible)",
            severity="MEDIUM",
            confidence="MEDIUM",
            domain="auth_sessions",
            owasp_2025="A07:2025",
            asvs_5="V7.2",
            cwe="CWE-922",
            pattern=re.compile(
                r"(?:localStorage|sessionStorage)\.setItem\s*\(\s*['\"][^'\"]*"
                r"(?:token|jwt|auth|session|access_token|refresh_token|bearer)[^'\"]*['\"]",
                re.IGNORECASE,
            ),
            exts=js_ts,
            attack_vector=(
                "Any XSS flaw or compromised third-party script can immediately read and exfiltrate tokens "
                "from Web Storage to hijack user accounts."
            ),
            remediation=(
                "Store session/refresh tokens in HttpOnly, Secure, SameSite=Lax/Strict cookies set by the server "
                "(ideally with the __Host- cookie prefix) rather than Web Storage."
            ),
            hardening_phase="P1",
        ),
        StaticRule(
            rule_id="A07-INSECURE-COOKIE-FLAGS",
            title="Cookie configured with insecure httpOnly: false, secure: false, or SameSite=None",
            severity="HIGH",
            confidence="MEDIUM",
            domain="auth_sessions",
            owasp_2025="A07:2025",
            asvs_5="V3.3",
            cwe="CWE-614",
            pattern=re.compile(
                r"(?:httpOnly\s*:\s*false|httponly\s*=\s*False|secure\s*:\s*false(?!\s*[,}])|"
                r"sameSite\s*:\s*['\"]none['\"])",
                re.IGNORECASE,
            ),
            exts=web_code,
            attack_vector=(
                "Cookies without HttpOnly can be stolen via XSS; cookies without Secure can leak over "
                "plaintext HTTP; SameSite=None widens CSRF exposure."
            ),
            remediation=(
                "Set httpOnly: true, secure: process.env.NODE_ENV === 'production', and sameSite: 'lax' "
                "(or 'strict') on all session and authentication cookies."
            ),
            hardening_phase="P1",
            negative_context=re.compile(r"NODE_ENV\s*===?\s*['\"]production['\"]|isProd|!isDev", re.IGNORECASE),
        ),

        # --- A08:2025 Software & Data Integrity Failures ---
        StaticRule(
            rule_id="A08-UNSAFE-DESERIALIZATION",
            title="Unsafe deserialization function detected (pickle / yaml.load / unserialize)",
            severity="CRITICAL",
            confidence="HIGH",
            domain="integrity",
            owasp_2025="A08:2025",
            asvs_5="V1.5",
            cwe="CWE-502",
            pattern=re.compile(
                r"\bpickle\.loads?\s*\(|\byaml\.load\s*\((?![^)\n]*(?:SafeLoader|CSafeLoader))|"
                r"\bnode-serialize\b|\bserialize-javascript\b|\bunserialize\s*\(",
                re.IGNORECASE,
            ),
            exts=web_code,
            attack_vector=(
                "Deserializing untrusted input with pickle, unsafe YAML loaders, or PHP/Node unserializers "
                "can trigger arbitrary Remote Code Execution (RCE)."
            ),
            remediation=(
                "Use JSON or yaml.safe_load() / SafeLoader exclusively for untrusted data; never deserialize "
                "pickle or arbitrary object graphs from external inputs."
            ),
            hardening_phase="P0",
        ),
        StaticRule(
            rule_id="A08-CDN-SCRIPT-NO-SRI",
            title="External CDN script tag missing Subresource Integrity (integrity attribute)",
            severity="MEDIUM",
            confidence="HIGH",
            domain="integrity",
            owasp_2025="A08:2025",
            asvs_5="V3.6",
            cwe="CWE-353",
            pattern=re.compile(
                r"<script\b[^>]*\bsrc\s*=\s*['\"]https?://(?![^'\"]*(?:localhost|127\.0\.0\.1))[^'\"]+['\"][^>]*>",
                re.IGNORECASE,
            ),
            exts=html_web,
            attack_vector=(
                "If a third-party CDN or script host is compromised (supply-chain/Magecart attack), "
                "browsers will execute attacker-modified JavaScript with full access to your site's DOM."
            ),
            remediation=(
                "Self-host third-party JS dependencies via your build pipeline or add cryptographic "
                "integrity=\"sha384-...\" and crossorigin=\"anonymous\" attributes to every external script."
            ),
            hardening_phase="P1",
            negative_context=re.compile(r"\bintegrity\s*=", re.IGNORECASE),
        ),

        # --- A09:2025 Security Logging & Alerting Failures ---
        StaticRule(
            rule_id="A09-SENSITIVE-DATA-LOGGING",
            title="Sensitive secret, password, or auth header logged to console/logger",
            severity="MEDIUM",
            confidence="MEDIUM",
            domain="logging_monitoring",
            owasp_2025="A09:2025",
            asvs_5="V16.4",
            cwe="CWE-532",
            pattern=re.compile(
                r"\b(?:console\.(?:log|debug|info|warn|error)|logger\.(?:info|debug|warn|error)|logging\.(?:info|debug|warning|error)|print)\s*\([^)\n]*"
                r"(?:req\.headers\.authorization|req\.headers\.cookie|password|passwd|apiSecret|clientSecret|privateKey|accessToken|refreshToken)",
                re.IGNORECASE,
            ),
            exts=web_code,
            attack_vector=(
                "Logging credentials, session cookies, or bearer tokens exposes them in centralized log "
                "aggregators, CI outputs, and support tickets."
            ),
            remediation=(
                "Redact secrets, tokens, cookies, and passwords in logging middleware/serializers and log "
                "only opaque user IDs and correlation IDs."
            ),
            hardening_phase="P1",
            negative_context=re.compile(r"redact|mask|\[REDACTED\]|Boolean\(|!!|length", re.IGNORECASE),
        ),

        # --- A10:2025 Mishandling of Exceptional Conditions ---
        StaticRule(
            rule_id="A10-FAIL-OPEN-AUTH",
            title="Potential Fail-Open exception handling in authentication/authorization path",
            severity="HIGH",
            confidence="MEDIUM",
            domain="resilience_errors",
            owasp_2025="A10:2025",
            asvs_5="V16.5",
            cwe="CWE-636",
            pattern=re.compile(
                r"catch\s*(?:\([^)]*\))?\s*\{[^\}]{0,180}(?:return\s+true\b|next\s*\(\s*\))",
                re.IGNORECASE,
            ),
            exts=js_ts,
            attack_vector=(
                "If an exception during token verification, permission lookup, or rate-limit checking "
                "falls through to `return true` or `next()`, attackers can trigger errors to bypass security controls."
            ),
            remediation=(
                "Enforce fail-closed semantics on all security checks: catch blocks in auth/authz paths "
                "must deny access (401/403 or return false) and log the unexpected failure."
            ),
            hardening_phase="P0",
            negative_context=re.compile(r"401|403|Unauthorized|Forbidden|return\s+false|throw", re.IGNORECASE),
        ),

        # --- OWASP LLM Top 10:2025 (triggered when AI SDKs are present) ---
        StaticRule(
            rule_id="LLM05-UNSAFE-OUTPUT-RENDER",
            title="LLM / AI model output rendered as raw HTML or executed dynamically",
            severity="HIGH",
            confidence="MEDIUM",
            domain="ai_endpoints",
            owasp_2025="A05:2025",
            asvs_5="V1.2",
            cwe="CWE-79",
            llm_top10="LLM05:2025",
            require_ai_stack=True,
            pattern=re.compile(
                r"(?:dangerouslySetInnerHTML|innerHTML\s*=|eval\s*\(|exec\s*\()[^\n]{0,120}"
                r"(?:completion|assistant|aiResponse|llmOutput|modelOutput|generatedText|reply|markdown)",
                re.IGNORECASE,
            ),
            exts=web_code,
            attack_vector=(
                "Prompt injection or indirect prompt injection can coerce the LLM into outputting malicious "
                "HTML/JS or commands that execute in the user's browser (XSS) or backend (RCE)."
            ),
            remediation=(
                "Treat all LLM output as untrusted user input: render with safe Markdown/React escaping "
                "(no raw HTML), sanitize with DOMPurify if HTML is needed, and never pass model output to eval/SQL/shell."
            ),
            hardening_phase="P0",
        ),
        StaticRule(
            rule_id="LLM01-SYSTEM-PROMPT-INTERP",
            title="Untrusted user input interpolated directly into AI system prompt",
            severity="MEDIUM",
            confidence="MEDIUM",
            domain="ai_endpoints",
            owasp_2025="A05:2025",
            asvs_5="V1.2",
            cwe="CWE-77",
            llm_top10="LLM01:2025",
            require_ai_stack=True,
            pattern=re.compile(
                r"(?:role\s*:\s*['\"]system['\"]|systemInstruction|system_prompt)[^\n]{0,120}"
                r"(?:req\.body|req\.query|userInput|userMessage|prompt|\$\{)",
                re.IGNORECASE,
            ),
            exts=web_code,
            attack_vector=(
                "Interpolating user-controlled text into the system instruction role breaks privilege "
                "separation and makes prompt injection and system prompt leakage trivial."
            ),
            remediation=(
                "Keep system prompts strictly static/trusted, pass user data exclusively in the user role "
                "with clear structural delimiters, and enforce server-side authorization on any tool calls."
            ),
            hardening_phase="P1",
        ),
    ]


class RepoScanner:
    """Walks a repository read-only to detect stack, map access points, and find issues."""

    def __init__(self, repo_path: str, run_external_tools: bool = False) -> None:
        self.root = Path(repo_path).resolve()
        self.run_external_tools = run_external_tools
        self.stack: Set[str] = set()
        self.files_scanned: int = 0
        self.access_points: List[AccessPoint] = []
        self.findings: List[Finding] = []
        self.posture_checks: List[PostureCheck] = []
        self.external_tools_used: List[str] = []
        self.warnings: List[str] = []
        self.repo_scanned: bool = False
        self.scan_errors: List[str] = []
        self._has_ai_sdk: bool = False
        self._has_rate_limiter: bool = False
        self._has_helmet_or_headers: bool = False
        self._has_csrf_defense: bool = False
        self._has_auth_middleware: bool = False
        self._has_schema_validation: bool = False

    def scan(self) -> None:
        if not self.root.exists() or not self.root.is_dir():
            msg = f"Repository path not found or not a directory: {self.root}"
            self.warnings.append(msg)
            self.scan_errors.append(msg)
            self.repo_scanned = False
            return
        if not os.access(self.root, os.R_OK | os.X_OK):
            msg = f"Repository directory is not readable: {self.root}"
            self.warnings.append(msg)
            self.scan_errors.append(msg)
            self.repo_scanned = False
            return
        try:
            os.listdir(self.root)
        except OSError as exc:
            msg = f"Repository directory could not be read ({self.root}): {exc}"
            self.warnings.append(msg)
            self.scan_errors.append(msg)
            self.repo_scanned = False
            return

        self.repo_scanned = True

        all_files = self._collect_files()
        self._detect_stack(all_files)
        self._check_git_and_env_hygiene(all_files)
        self._check_dependencies_and_lockfiles(all_files)
        self._check_cicd_workflows(all_files)
        self._check_docker_and_infra(all_files)

        rules = _build_static_rules()
        for fpath in all_files:
            self._scan_file(fpath, rules)

        self._evaluate_architectural_gaps()
        if self.run_external_tools:
            self._run_optional_external_audits()

    def _collect_files(self) -> List[Path]:
        collected: List[Path] = []
        for dirpath, dirnames, filenames in os.walk(self.root):
            dirnames[:] = [
                d for d in dirnames
                if d not in SKIP_DIRS and not d.startswith(".next")
            ]
            for fn in filenames:
                fp = Path(dirpath) / fn
                if fp.is_symlink():
                    continue
                if fn.endswith((".min.js", ".min.css", ".bundle.js", ".map")):
                    continue
                try:
                    if fp.stat().st_size > MAX_FILE_BYTES:
                        continue
                except OSError:
                    continue
                collected.append(fp)
        return collected

    def _rel(self, path: Path) -> str:
        try:
            return str(path.relative_to(self.root))
        except ValueError:
            return str(path)

    def _read_text(self, path: Path) -> Optional[str]:
        try:
            data = path.read_bytes()
            if b"\x00" in data[:4096]:
                return None  # binary
            return data.decode("utf-8", errors="replace")
        except OSError:
            return None

    def _detect_stack(self, files: List[Path]) -> None:
        rel_names = {self._rel(f) for f in files}
        basenames = {f.name for f in files}

        # Package.json inspection
        for f in files:
            if f.name == "package.json":
                txt = self._read_text(f)
                if not txt:
                    continue
                try:
                    pkg = json.loads(txt)
                except json.JSONDecodeError:
                    continue
                deps: Dict[str, str] = {}
                deps.update(pkg.get("dependencies") or {})
                deps.update(pkg.get("devDependencies") or {})
                dep_names = set(deps.keys())

                mapping = {
                    "next": "Next.js",
                    "react": "React",
                    "vite": "Vite",
                    "vue": "Vue",
                    "nuxt": "Nuxt",
                    "@sveltejs/kit": "SvelteKit",
                    "astro": "Astro",
                    "express": "Express",
                    "fastify": "Fastify",
                    "hono": "Hono",
                    "koa": "Koa",
                    "@nestjs/core": "NestJS",
                    "firebase": "Firebase",
                    "firebase-admin": "Firebase Admin",
                    "@supabase/supabase-js": "Supabase",
                    "prisma": "Prisma",
                    "@prisma/client": "Prisma",
                    "drizzle-orm": "Drizzle ORM",
                    "mongoose": "Mongoose/MongoDB",
                    "stripe": "Stripe",
                    "graphql": "GraphQL",
                    "@apollo/server": "Apollo GraphQL",
                    "ws": "WebSockets",
                    "socket.io": "Socket.IO",
                    "wrangler": "Cloudflare Workers",
                    "next-auth": "NextAuth/Auth.js",
                    "@clerk/nextjs": "Clerk Auth",
                    "better-auth": "Better Auth",
                    "lucia": "Lucia Auth",
                }
                for k, label in mapping.items():
                    if k in dep_names:
                        self.stack.add(label)

                if dep_names & {"openai", "@google/genai", "@google/generative-ai", "@anthropic-ai/sdk", "ai", "langchain", "@langchain/core"}:
                    self.stack.add("AI / LLM SDK")
                    self._has_ai_sdk = True
                if dep_names & {"helmet"}:
                    self._has_helmet_or_headers = True
                if dep_names & {"express-rate-limit", "@upstash/ratelimit", "rate-limiter-flexible", "@fastify/rate-limit"}:
                    self._has_rate_limiter = True
                if dep_names & {"zod", "valibot", "joi", "yup", "ajv", "@sinclair/typebox"}:
                    self._has_schema_validation = True
                if dep_names & {"csurf", "csrf-csrf", "lusca", "@edge-csrf/nextjs"}:
                    self._has_csrf_defense = True

        # Python stack
        for f in files:
            if f.name in {"requirements.txt", "pyproject.toml", "Pipfile"}:
                txt = (self._read_text(f) or "").lower()
                for k, label in [
                    ("django", "Django"),
                    ("fastapi", "FastAPI"),
                    ("flask", "Flask"),
                    ("starlette", "Starlette"),
                    ("sqlalchemy", "SQLAlchemy"),
                    ("pydantic", "Pydantic"),
                    ("stripe", "Stripe"),
                    ("slowapi", "Rate Limiter"),
                    ("flask-limiter", "Rate Limiter"),
                ]:
                    if k in txt:
                        self.stack.add(label)
                        if k == "pydantic":
                            self._has_schema_validation = True
                        if k in {"slowapi", "flask-limiter"}:
                            self._has_rate_limiter = True
                if any(ai in txt for ai in ("openai", "google-genai", "anthropic", "langchain")):
                    self.stack.add("AI / LLM SDK")
                    self._has_ai_sdk = True

        # Platform / config indicators
        if "wrangler.toml" in basenames or "wrangler.jsonc" in basenames or "wrangler.json" in basenames:
            self.stack.add("Cloudflare Workers/Pages")
        if "firebase.json" in basenames or "firestore.rules" in basenames:
            self.stack.add("Firebase")
        if "vercel.json" in basenames:
            self.stack.add("Vercel")
        if "netlify.toml" in basenames:
            self.stack.add("Netlify")
        if any(n.startswith("Dockerfile") for n in basenames):
            self.stack.add("Docker")
        if any("nginx" in n.lower() for n in basenames):
            self.stack.add("Nginx")
        if any(r.startswith(".github/workflows/") for r in rel_names):
            self.stack.add("GitHub Actions")
        if "go.mod" in basenames:
            self.stack.add("Go")
        if "composer.json" in basenames:
            self.stack.add("PHP")
        if "Gemfile" in basenames:
            self.stack.add("Ruby")

    def _check_git_and_env_hygiene(self, files: List[Path]) -> None:
        # Check .gitignore for secret exclusions (never follow symlinked .gitignore)
        gitignore = self.root / ".gitignore"
        if gitignore.is_symlink():
            self.warnings.append("Skipped symlinked .gitignore file for safety.")
        elif gitignore.exists() and gitignore.is_file():
            gi_text = self._read_text(gitignore) or ""
            has_env_ignore = bool(re.search(r"^\s*\.env(?:\.\*|local|\b)", gi_text, re.MULTILINE))
            if has_env_ignore:
                self.posture_checks.append(
                    PostureCheck("repo_hygiene", ".gitignore excludes .env files", "PASS", ".env pattern found in .gitignore")
                )
            else:
                self.posture_checks.append(
                    PostureCheck("repo_hygiene", ".gitignore excludes .env files", "FAIL", ".env pattern missing from .gitignore", "Add .env and .env.* (except .env.example) to .gitignore")
                )
                self.findings.append(
                    Finding(
                        rule_id="A02-GITIGNORE-NO-ENV",
                        title=".gitignore does not exclude .env secret files",
                        severity="MEDIUM",
                        confidence="HIGH",
                        domain="misconfiguration",
                        source="static_repo",
                        owasp_2025="A02:2025",
                        asvs_5="V13.3",
                        cwe="CWE-312",
                        location=".gitignore",
                        evidence="No .env ignore pattern detected",
                        attack_vector="Developers may accidentally commit local .env files containing production API keys or database credentials.",
                        remediation="Add `.env`, `.env.local`, `.env.*.local`, `*.pem`, and `*.key` to `.gitignore` (keeping only `.env.example` tracked).",
                        hardening_phase="P1",
                    )
                )

        # Check if sensitive .env or private key files are tracked in git
        if (self.root / ".git").exists() and shutil.which("git"):
            try:
                proc = subprocess.run(
                    ["git", "ls-files"],
                    cwd=str(self.root),
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                if proc.returncode == 0:
                    tracked = proc.stdout.splitlines()
                    for item in tracked:
                        base = Path(item).name.lower()
                        if (
                            (base == ".env" or (base.startswith(".env.") and not any(s in base for s in ("example", "sample", "template", "schema"))))
                            or base.endswith((".pem", ".key", ".p12", ".pfx", ".jks"))
                            or base in {"id_rsa", "id_ed25519", "service-account.json", "credentials.json"}
                        ):
                            self.findings.append(
                                Finding(
                                    rule_id="A04-TRACKED-SECRET-FILE",
                                    title=f"Sensitive file tracked in Git: {item}",
                                    severity="CRITICAL",
                                    confidence="HIGH",
                                    domain="crypto_secrets",
                                    source="static_repo",
                                    owasp_2025="A04:2025",
                                    asvs_5="V13.3",
                                    cwe="CWE-312",
                                    location=item,
                                    evidence=f"File `{item}` is tracked by git ls-files",
                                    attack_vector="Anyone with repository access (or if the repo ever becomes public/leaked) receives live credentials or private keys.",
                                    remediation=f"Rotate all secrets inside `{item}`, untrack via `git rm --cached {item}`, add to `.gitignore`, and scrub git history.",
                                    hardening_phase="P0",
                                )
                            )
            except (OSError, subprocess.SubprocessError):
                pass

    def _check_dependencies_and_lockfiles(self, files: List[Path]) -> None:
        pkg_files = [f for f in files if f.name == "package.json"]
        lock_names = {"package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb"}
        existing_names = {f.name for f in files}

        if pkg_files:
            if not (existing_names & lock_names):
                self.findings.append(
                    Finding(
                        rule_id="A03-MISSING-LOCKFILE",
                        title="No JavaScript dependency lockfile found",
                        severity="MEDIUM",
                        confidence="HIGH",
                        domain="supply_chain",
                        source="static_repo",
                        owasp_2025="A03:2025",
                        asvs_5="V15.2",
                        cwe="CWE-829",
                        location=self._rel(pkg_files[0]),
                        evidence="package.json present without package-lock.json / pnpm-lock.yaml / yarn.lock / bun.lock",
                        attack_vector="Without a lockfile, CI/production installs pull latest minor/patch versions automatically, exposing builds to compromised upstream releases.",
                        remediation="Commit a lockfile and install in CI using deterministic commands (`npm ci`, `pnpm install --frozen-lockfile`, or `yarn --frozen-lockfile`).",
                        hardening_phase="P1",
                    )
                )
            else:
                self.posture_checks.append(
                    PostureCheck("repo_hygiene", "Dependency lockfile committed", "PASS", f"Found: {', '.join(sorted(existing_names & lock_names))}")
                )

            for pf in pkg_files:
                txt = self._read_text(pf)
                if not txt:
                    continue
                try:
                    pkg = json.loads(txt)
                except json.JSONDecodeError:
                    continue
                rel = self._rel(pf)
                for sec in ("dependencies", "devDependencies"):
                    for dep, ver in (pkg.get(sec) or {}).items():
                        if isinstance(ver, str) and ver.strip() in {"*", "latest", "next"}:
                            self.findings.append(
                                Finding(
                                    rule_id="A03-UNPINNED-DEPENDENCY",
                                    title=f"Unpinned dependency version ({dep}: {ver})",
                                    severity="MEDIUM",
                                    confidence="HIGH",
                                    domain="supply_chain",
                                    source="static_repo",
                                    owasp_2025="A03:2025",
                                    asvs_5="V15.2",
                                    cwe="CWE-1104",
                                    location=rel,
                                    evidence=f'"{dep}": "{ver}"',
                                    attack_vector="Wildcard or 'latest' version ranges pull breaking or malicious releases unpredictably.",
                                    remediation=f"Pin `{dep}` to an explicit version range and lock exact hashes in your lockfile.",
                                    hardening_phase="P1",
                                )
                            )
                scripts = pkg.get("scripts") or {}
                for hook in ("preinstall", "install", "postinstall"):
                    cmd = scripts.get(hook)
                    if isinstance(cmd, str) and re.search(r"curl\s|wget\s|\|\s*(?:sh|bash)|eval\s", cmd, re.IGNORECASE):
                        self.findings.append(
                            Finding(
                                rule_id="A03-RISKY-LIFECYCLE-SCRIPT",
                                title=f"Risky npm lifecycle script `{hook}` downloads/executes shell commands",
                                severity="HIGH",
                                confidence="HIGH",
                                domain="supply_chain",
                                source="static_repo",
                                owasp_2025="A03:2025",
                                asvs_5="V15.2",
                                cwe="CWE-829",
                                location=rel,
                                evidence=f'"{hook}": "{redact_secret(cmd)}"',
                                attack_vector="Install-time network fetches piped to shell run automatically on developer machines and CI runners, creating a major supply-chain RCE risk.",
                                remediation="Remove curl/wget-to-shell lifecycle hooks; vendor verified artifacts or use checksum-verified build steps.",
                                hardening_phase="P0",
                            )
                        )

    def _check_cicd_workflows(self, files: List[Path]) -> None:
        wf_files = [
            f for f in files
            if ".github/workflows/" in self._rel(f).replace("\\", "/") and f.suffix in {".yml", ".yaml"}
        ]
        for wf in wf_files:
            txt = self._read_text(wf)
            if not txt:
                continue
            rel = self._rel(wf)
            lines = txt.splitlines()

            # Check top-level permissions block
            if not re.search(r"^\s*permissions\s*:", txt, re.MULTILINE):
                self.findings.append(
                    Finding(
                        rule_id="A03-GHA-NO-PERMISSIONS",
                        title="GitHub Actions workflow does not declare least-privilege `permissions:`",
                        severity="MEDIUM",
                        confidence="HIGH",
                        domain="supply_chain",
                        source="static_repo",
                        owasp_2025="A03:2025",
                        asvs_5="V13.1",
                        cwe="CWE-250",
                        location=rel,
                        evidence="Missing top-level `permissions:` declaration",
                        attack_vector="Depending on org defaults, GITHUB_TOKEN may receive broad write permissions, letting a compromised step push code or releases.",
                        remediation="Add top-level `permissions: { contents: read }` and grant narrower write scopes only on the specific jobs that need them.",
                        hardening_phase="P2",
                    )
                )

            # Check pull_request_target + PR head checkout (pwn request)
            if "pull_request_target" in txt and re.search(r"github\.event\.pull_request\.head\.(?:sha|ref)", txt):
                self.findings.append(
                    Finding(
                        rule_id="A03-GHA-PWN-REQUEST",
                        title="GitHub Actions `pull_request_target` checks out untrusted PR head code",
                        severity="CRITICAL",
                        confidence="HIGH",
                        domain="supply_chain",
                        source="static_repo",
                        owasp_2025="A03:2025",
                        asvs_5="V13.1",
                        cwe="CWE-829",
                        location=rel,
                        evidence="pull_request_target combined with checkout of pull_request.head",
                        attack_vector="External fork pull requests execute untrusted code with access to repository secrets and write-enabled GITHUB_TOKEN.",
                        remediation="Switch to `pull_request` for untrusted PR code, or strictly avoid checking out/running PR head code inside `pull_request_target`.",
                        hardening_phase="P0",
                    )
                )

            for idx, line in enumerate(lines, 1):
                # Unpinned third-party actions (not local ./ and not 40-hex commit SHA)
                m = re.search(r"^\s*-?\s*uses\s*:\s*([A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+)@([^\s#]+)", line)
                if m:
                    action_name, ref = m.group(1), m.group(2)
                    if not re.fullmatch(r"[0-9a-fA-F]{40}", ref):
                        self.findings.append(
                            Finding(
                                rule_id="A03-GHA-UNPINNED-ACTION",
                                title=f"GitHub Action `{action_name}@{ref}` is not pinned to a full commit SHA",
                                severity="LOW",
                                confidence="HIGH",
                                domain="supply_chain",
                                source="static_repo",
                                owasp_2025="A03:2025",
                                asvs_5="V15.2",
                                cwe="CWE-829",
                                location=f"{rel}:{idx}",
                                evidence=redact_secret(line),
                                attack_vector="Mutable tags (@v4, @main) can be silently retargeted if an upstream action maintainer's account is compromised.",
                                remediation=f"Pin `{action_name}` to its immutable 40-character commit SHA (with a version comment like `# {ref}`).",
                                hardening_phase="P2",
                            )
                        )

                # Script injection via untrusted github.event fields inside run:
                if re.search(
                    r"\$\{\{\s*github\.event\.(?:issue\.title|issue\.body|pull_request\.title|pull_request\.body|comment\.body|head_commit\.message|pull_request\.head\.ref)",
                    line,
                ):
                    self.findings.append(
                        Finding(
                            rule_id="A05-GHA-SCRIPT-INJECTION",
                            title="GitHub Actions workflow interpolates untrusted event payload directly",
                            severity="HIGH",
                            confidence="HIGH",
                            domain="supply_chain",
                            source="static_repo",
                            owasp_2025="A05:2025",
                            asvs_5="V1.2",
                            cwe="CWE-78",
                            location=f"{rel}:{idx}",
                            evidence=redact_secret(line),
                            attack_vector="An attacker opening an issue, PR title, or branch name with shell metacharacters can execute arbitrary commands inside the CI runner.",
                            remediation="Pass untrusted `${{ github.event.* }}` fields via an intermediate `env:` variable and double-quote `$ENV_VAR` in shell commands.",
                            hardening_phase="P0",
                        )
                    )

    def _check_docker_and_infra(self, files: List[Path]) -> None:
        for f in files:
            name = f.name
            rel = self._rel(f)
            txt = self._read_text(f)
            if not txt:
                continue

            # Dockerfile checks
            if name == "Dockerfile" or name.startswith("Dockerfile."):
                if not re.search(r"^\s*USER\s+(?!root\b|0\b)\S+", txt, re.MULTILINE | re.IGNORECASE):
                    self.findings.append(
                        Finding(
                            rule_id="A02-DOCKER-ROOT-USER",
                            title="Dockerfile runs container as root (no non-root USER directive)",
                            severity="MEDIUM",
                            confidence="HIGH",
                            domain="misconfiguration",
                            source="static_repo",
                            owasp_2025="A02:2025",
                            asvs_5="V13.1",
                            cwe="CWE-250",
                            location=rel,
                            evidence="No non-root `USER` directive found",
                            attack_vector="If an application vulnerability grants code execution inside the container, running as root eases container escape and host compromise.",
                            remediation="Create and switch to a dedicated low-privilege user (e.g., `USER node` or `adduser -D appuser && USER appuser`).",
                            hardening_phase="P1",
                        )
                    )
                for idx, line in enumerate(txt.splitlines(), 1):
                    if re.match(r"^\s*FROM\s+\S+:latest\b", line, re.IGNORECASE):
                        self.findings.append(
                            Finding(
                                rule_id="A03-DOCKER-LATEST-TAG",
                                title="Dockerfile base image uses mutable `:latest` tag",
                                severity="LOW",
                                confidence="HIGH",
                                domain="supply_chain",
                                source="static_repo",
                                owasp_2025="A03:2025",
                                asvs_5="V15.2",
                                cwe="CWE-829",
                                location=f"{rel}:{idx}",
                                evidence=redact_secret(line),
                                attack_vector="Unpinned `:latest` tags introduce non-reproducible builds and unexpected security regressions.",
                                remediation="Pin base images to an explicit minor version and SHA256 digest (`FROM node:22-alpine@sha256:...`).",
                                hardening_phase="P2",
                            )
                        )
                    if re.match(
                        r"^\s*(?:ENV|ARG)\s+[A-Z0-9_]*(?:SECRET|PASSWORD|PASSWD|TOKEN|API_KEY|PRIVATE_KEY|SIGNING_KEY|ENCRYPTION_KEY)\s*(?:=\s*|\s+)(?!#)\S+",
                        line,
                        re.IGNORECASE,
                    ):
                        self.findings.append(
                            Finding(
                                rule_id="A04-DOCKER-SECRET-ENV",
                                title="Secret baked into Dockerfile ENV/ARG layer",
                                severity="HIGH",
                                confidence="HIGH",
                                domain="crypto_secrets",
                                source="static_repo",
                                owasp_2025="A04:2025",
                                asvs_5="V13.3",
                                cwe="CWE-798",
                                location=f"{rel}:{idx}",
                                evidence=redact_secret(line),
                                attack_vector="Secrets in ENV/ARG persist in image metadata (`docker history`) and layers even if deleted in later steps.",
                                remediation="Inject secrets at runtime via platform secret stores or use BuildKit `--mount=type=secret` for build-time credentials.",
                                hardening_phase="P0",
                            )
                        )

            # Check security header config presence in Next/Vercel/Netlify/Cloudflare/Nginx
            if name in {"next.config.js", "next.config.mjs", "next.config.ts", "vercel.json", "netlify.toml", "_headers"} or "nginx" in name.lower():
                if re.search(r"Content-Security-Policy|Strict-Transport-Security|X-Content-Type-Options", txt, re.IGNORECASE):
                    self._has_helmet_or_headers = True

    def _scan_file(self, fpath: Path, rules: List[StaticRule]) -> None:
        name = fpath.name
        ext = ".env" if (name == ".env" or name.startswith(".env.")) else fpath.suffix.lower()
        if ext not in CODE_EXTS and ext not in CONFIG_EXTS and name not in {"Dockerfile", "_headers", "Caddyfile"}:
            return

        txt = self._read_text(fpath)
        if txt is None:
            return

        self.files_scanned += 1
        rel = self._rel(fpath).replace("\\", "/")
        is_test = _is_test_or_example_path(rel)

        # Detect cross-cutting defensive controls in codebase
        if re.search(r"\bhelmet\s*\(|Content-Security-Policy|Strict-Transport-Security", txt):
            self._has_helmet_or_headers = True
        if re.search(r"rateLimit|Ratelimit|RateLimiter|SlowApi|Limiter\(|checkRateLimit", txt):
            self._has_rate_limiter = True
        if re.search(r"sec-fetch-site|csrfToken|verifyCsrf|doubleCsrf|CSRFProtect|CsrfViewMiddleware", txt, re.IGNORECASE):
            self._has_csrf_defense = True
        if re.search(r"z\.object|zod|valibot|Joi\.object|BaseModel|ajv\.compile", txt):
            self._has_schema_validation = True
        if re.search(r"getServerSession|getSession|verifyIdToken|auth\(\)|requireAuth|isAuthenticated|currentUser|jwt\.verify|jwtVerify|authenticate|@login_required|Depends\(get_current", txt):
            self._has_auth_middleware = True

        # Map Access Points (skip test files)
        if not is_test:
            self._extract_access_points(fpath, rel, txt)

        lines = txt.splitlines()

        # Run Static Rules
        for rule in rules:
            if rule.require_ai_stack and not self._has_ai_sdk:
                continue
            if rule.skip_tests and is_test:
                continue
            if rule.exts is not None and ext not in rule.exts:
                continue

            # For multiline patterns (like CORS with [\s\S]), scan whole file; otherwise scan line by line
            is_multiline = r"[\s\S]" in rule.pattern.pattern or r"[^\}]{0," in rule.pattern.pattern
            if is_multiline:
                for m in rule.pattern.finditer(txt):
                    line_no = txt.count("\n", 0, m.start()) + 1
                    ctx_start = max(0, m.start() - 250)
                    ctx_end = min(len(txt), m.end() + 250)
                    context = txt[ctx_start:ctx_end]
                    if rule.negative_context and rule.negative_context.search(context):
                        continue
                    snippet = lines[line_no - 1] if 0 < line_no <= len(lines) else m.group(0)
                    if _is_comment_line(snippet):
                        continue
                    self.findings.append(
                        Finding(
                            rule_id=rule.rule_id,
                            title=rule.title,
                            severity=rule.severity,
                            confidence=rule.confidence,
                            domain=rule.domain,
                            source="static_repo",
                            owasp_2025=rule.owasp_2025,
                            asvs_5=rule.asvs_5,
                            cwe=rule.cwe,
                            location=f"{rel}:{line_no}",
                            evidence=redact_secret(snippet),
                            attack_vector=rule.attack_vector,
                            remediation=rule.remediation,
                            hardening_phase=rule.hardening_phase,
                            api_top10=rule.api_top10,
                            llm_top10=rule.llm_top10,
                        )
                    )
            else:
                hits_in_file = 0
                for idx, line in enumerate(lines, 1):
                    if _is_comment_line(line):
                        continue
                    match = rule.pattern.search(line)
                    if not match:
                        continue
                    # Context window (+/- 4 lines) for negative_context suppression
                    if rule.negative_context:
                        lo = max(0, idx - 5)
                        hi = min(len(lines), idx + 5)
                        window = "\n".join(lines[lo:hi])
                        if rule.negative_context.search(window):
                            continue
                    # Placeholder filtering on matched secret token only (not variable names)
                    if rule.domain == "crypto_secrets" and _is_placeholder(match.group(0)):
                        continue
                    hits_in_file += 1
                    if hits_in_file > 5:
                        break  # avoid flooding report from one repetitive file
                    self.findings.append(
                        Finding(
                            rule_id=rule.rule_id,
                            title=rule.title,
                            severity=rule.severity,
                            confidence=rule.confidence,
                            domain=rule.domain,
                            source="static_repo",
                            owasp_2025=rule.owasp_2025,
                            asvs_5=rule.asvs_5,
                            cwe=rule.cwe,
                            location=f"{rel}:{idx}",
                            evidence=redact_secret(line),
                            attack_vector=rule.attack_vector,
                            remediation=rule.remediation,
                            hardening_phase=rule.hardening_phase,
                            api_top10=rule.api_top10,
                            llm_top10=rule.llm_top10,
                        )
                    )

        # Generic High-Entropy Hardcoded Secret Detector (skip tests/example files)
        if not is_test and ext in (CODE_EXTS | {".env", ".yaml", ".yml", ".toml", ".json", ".ini"}):
            self._scan_high_entropy_secrets(rel, lines, ext=ext)

        # AI endpoint unbounded token check
        if self._has_ai_sdk and not is_test and ext in CODE_EXTS:
            self._scan_ai_unbounded_calls(rel, txt, lines)

    def _scan_high_entropy_secrets(self, rel: str, lines: List[str], ext: str = "") -> None:
        key_names = (
            r"secret|api_?key|access_?token|auth_?token|private_?key|jwt_?secret|"
            r"signing_?key|encryption_?key|webhook_?secret|client_?secret|passwd|password"
        )
        quoted_assign_re = re.compile(
            rf"""\b([A-Za-z0-9_]*(?:{key_names})[A-Za-z0-9_]*)\s*[:=]\s*['"]([^'"\s]{{16,120}})['"]""",
            re.IGNORECASE,
        )
        unquoted_assign_re = re.compile(
            rf"""\b([A-Za-z0-9_]*(?:{key_names})[A-Za-z0-9_]*)\s*[:=]\s*([A-Za-z0-9_+/\-=.!]{{20,120}})(?=\s*(?:#|//|;|$))""",
            re.IGNORECASE,
        )
        for idx, line in enumerate(lines, 1):
            if _is_comment_line(line):
                continue
            m = quoted_assign_re.search(line)
            if not m:
                m_unq = unquoted_assign_re.search(line)
                if m_unq and (
                    ext in {".env", ".yaml", ".yml", ".ini", ".toml"}
                    or any(ch.isdigit() for ch in m_unq.group(2))
                ):
                    m = m_unq
            if not m:
                continue
            var_name, val = m.group(1), m.group(2)
            if _is_placeholder(val):
                continue
            if val.startswith(("http://", "https://", "/", "./", "../")):
                continue
            if _shannon_entropy(val) >= 3.6 and len(val) >= 20:
                # Directly mask matched secret value (m.group(2)) before redact_secret()
                masked_line = line[: m.start(2)] + "***REDACTED***" + line[m.end(2) :]
                self.findings.append(
                    Finding(
                        rule_id="A04-HIGH-ENTROPY-SECRET",
                        title=f"Potential hardcoded secret assigned to `{var_name}`",
                        severity="HIGH",
                        confidence="MEDIUM",
                        domain="crypto_secrets",
                        source="static_repo",
                        owasp_2025="A04:2025",
                        asvs_5="V13.3",
                        cwe="CWE-798",
                        location=f"{rel}:{idx}",
                        evidence=redact_secret(masked_line),
                        attack_vector=(
                            "Hardcoded high-entropy credentials can be leaked via source repositories, "
                            "client bundles, build artifacts, or developer laptops."
                        ),
                        remediation=(
                            f"Verify whether `{var_name}` is a live secret; if so, rotate it immediately "
                            "and load it from runtime environment secrets / KMS."
                        ),
                        hardening_phase="P0",
                    )
                )

    def _scan_ai_unbounded_calls(self, rel: str, txt: str, lines: List[str]) -> None:
        pat = re.compile(
            r"(?:chat\.completions\.create|responses\.create|generateContent|messages\.create|streamText|generateText)\s*\(",
            re.IGNORECASE,
        )
        for m in pat.finditer(txt):
            line_no = txt.count("\n", 0, m.start()) + 1
            window = txt[m.start() : min(len(txt), m.start() + 500)]
            if not re.search(r"max_tokens|maxTokens|maxOutputTokens|max_output_tokens", window):
                self.findings.append(
                    Finding(
                        rule_id="LLM10-UNBOUNDED-TOKENS",
                        title="AI/LLM invocation lacks explicit max output token cap",
                        severity="LOW",
                        confidence="MEDIUM",
                        domain="ai_endpoints",
                        source="static_repo",
                        owasp_2025="A06:2025",
                        asvs_5="V2.4",
                        cwe="CWE-770",
                        llm_top10="LLM10:2025",
                        location=f"{rel}:{line_no}",
                        evidence=redact_secret(lines[line_no - 1]),
                        attack_vector=(
                            "Unbounded LLM endpoints without token caps and per-user rate limits can be abused "
                            "for Denial-of-Wallet cost exhaustion or latency DoS."
                        ),
                        remediation=(
                            "Set explicit `max_tokens` / `maxOutputTokens` limits, cap input prompt length, "
                            "and enforce per-user/IP rate limits and spending budgets."
                        ),
                        hardening_phase="P1",
                    )
                )
                break

    def _detect_auth_hint(self, text: str, route_path: str) -> str:
        low_path = route_path.lower()
        public_markers = (
            "/health", "/ping", "/status", "/robots", "/sitemap", "/manifest",
            "/login", "/signin", "/signup", "/register", "/logout", "/auth/", "/oauth",
            "/api/auth", "/callback", "/verify", "/forgot", "/reset", "/public", "/og",
        )
        # Strip function definitions so defining `function checkAuth()` does not count as calling it
        cleaned = re.sub(
            r"\b(?:async\s+)?(?:function|def)\s+[A-Za-z0-9_]+\s*\(",
            "FUNC_DEF(",
            text,
        )
        has_auth = bool(
            re.search(
                r"\b(?:getServerSession|getSession|auth\(\)|requireAuth|verifyToken|verifyIdToken|"
                r"jwt\.verify|jwtVerify|currentUser|getUser|authenticate|passport\.authenticate|"
                r"isAuthenticated|login_required|permission_required|Depends\([^)]*auth|"
                r"Depends\([^)]*user|get_current_user|checkAuth|assertAuth|verifySession|"
                r"authorize|requireRole|requireAdmin|session\.user|req\.user|ctx\.user)\b",
                cleaned,
                re.IGNORECASE,
            )
        )
        if has_auth:
            return "detected"
        if any(pm in low_path for pm in public_markers):
            return "public_expected"
        return "unverified"

    def _classify_risk(self, kind: str, method: str, path_or_sym: str) -> str:
        low = path_or_sym.lower()
        if any(k in low for k in ("admin", "billing", "payment", "checkout", "stripe", "webhook", "upload", "impersonate", "role", "permission", "delete", "secret", "key", "export", "backup", "internal", "debug")):
            return "CRITICAL"
        if kind in {"webhook", "upload", "server_action", "admin", "graphql", "websocket"}:
            return "HIGH"
        if any(m in method.upper() for m in ("POST", "PUT", "PATCH", "DELETE", "ALL", "ACTION")):
            return "HIGH"
        if kind == "api_endpoint":
            return "MEDIUM"
        return "LOW"

    def _extract_access_points(self, fpath: Path, rel: str, txt: str) -> None:
        ext = fpath.suffix.lower()
        low_rel = rel.lower()

        # 1. File-based Next.js App Router API routes: app/**/route.{ts,js,tsx,mjs}
        if re.search(r"(?:^|/)app/.+/route\.(?:ts|tsx|js|jsx|mjs)$", low_rel):
            route_path = "/" + re.sub(r"^(?:src/)?app/", "", rel)
            route_path = re.sub(r"/route\.(?:ts|tsx|js|jsx|mjs)$", "", route_path)
            route_path = re.sub(r"/\([^/]+\)", "", route_path) or "/"
            methods = re.findall(r"export\s+(?:async\s+)?(?:function|const)\s+(GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD)\b", txt)
            method_str = ",".join(sorted(set(methods))) if methods else "HANDLER"
            kind = self._infer_endpoint_kind(route_path, txt)
            auth = self._detect_auth_hint(txt, route_path)
            risk = self._classify_risk(kind, method_str, route_path)
            self.access_points.append(
                AccessPoint(kind, method_str, route_path, rel, 1, "Next.js App Router", auth, risk)
            )
            self._audit_special_endpoint(kind, route_path, rel, txt, auth, method_str)

        # 2. Next.js Pages Router API: pages/api/**/*.{ts,js}
        elif re.search(r"(?:^|/)pages/api/.+\.(?:ts|tsx|js|jsx|mjs)$", low_rel):
            route_path = "/" + re.sub(r"^(?:src/)?pages/", "", rel)
            route_path = re.sub(r"\.(?:ts|tsx|js|jsx|mjs)$", "", route_path)
            route_path = re.sub(r"/index$", "", route_path)
            kind = self._infer_endpoint_kind(route_path, txt)
            auth = self._detect_auth_hint(txt, route_path)
            risk = self._classify_risk(kind, "ALL", route_path)
            self.access_points.append(
                AccessPoint(kind, "ALL", route_path, rel, 1, "Next.js Pages API", auth, risk)
            )
            self._audit_special_endpoint(kind, route_path, rel, txt, auth, "ALL")

        # 3. SvelteKit +server.*, Nuxt server/api/*, Astro pages/api/*, Cloudflare functions/*
        elif (
            re.search(r"\+server\.(?:ts|js)$", low_rel)
            or re.search(r"(?:^|/)server/api/.+\.(?:ts|js)$", low_rel)
            or re.search(r"(?:^|/)functions/.+\.(?:ts|js)$", low_rel)
        ):
            route_path = "/" + rel
            methods = re.findall(r"export\s+(?:async\s+)?(?:function|const)\s+(GET|POST|PUT|PATCH|DELETE|onRequest(?:Get|Post|Put|Delete)?)\b", txt)
            method_str = ",".join(sorted(set(methods))) if methods else "ALL"
            kind = self._infer_endpoint_kind(route_path, txt)
            auth = self._detect_auth_hint(txt, route_path)
            risk = self._classify_risk(kind, method_str, route_path)
            fw = "Cloudflare Pages Functions" if "/functions/" in f"/{low_rel}" else "File-based API"
            self.access_points.append(AccessPoint(kind, method_str, route_path, rel, 1, fw, auth, risk))
            self._audit_special_endpoint(kind, route_path, rel, txt, auth, method_str)

        # 4. Next.js Server Actions ('use server')
        if ext in {".ts", ".tsx", ".js", ".jsx"} and re.search(r"""['"]use server['"]""", txt):
            auth = self._detect_auth_hint(txt, rel)
            for m in re.finditer(r"export\s+(?:async\s+)?function\s+([A-Za-z0-9_]+)\s*\(", txt):
                fn_name = m.group(1)
                line_no = txt.count("\n", 0, m.start()) + 1
                risk = self._classify_risk("server_action", "ACTION", fn_name)
                self.access_points.append(
                    AccessPoint(
                        "server_action",
                        "POST (Server Action)",
                        fn_name,
                        rel,
                        line_no,
                        "Next.js Server Action",
                        auth,
                        risk,
                        notes="Server Actions are publicly HTTP-callable endpoints; must verify auth & validate args inside.",
                    )
                )
                if auth == "unverified":
                    self.findings.append(
                        Finding(
                            rule_id="A01-SERVER-ACTION-UNVERIFIED-AUTH",
                            title=f"Server Action `{fn_name}` has no detected auth/session check",
                            severity="HIGH",
                            confidence="MEDIUM",
                            domain="access_control",
                            source="static_repo",
                            owasp_2025="A01:2025",
                            asvs_5="V8.2",
                            cwe="CWE-306",
                            location=f"{rel}:{line_no}",
                            evidence=f"export async function {fn_name}(...) in 'use server' module",
                            attack_vector=(
                                "Next.js Server Actions compile to public POST endpoints. If authorization is only "
                                "enforced in UI visibility or middleware, unauthenticated callers can invoke them directly."
                            ),
                            remediation=(
                                "Authenticate the caller and verify object/role authorization at the top of every "
                                "Server Action, and validate all arguments with a strict Zod/Valibot schema."
                            ),
                            hardening_phase="P0",
                            api_top10="API5:2023",
                        )
                    )

        # 5. Express / Fastify / Hono / Koa route registrations
        if ext in {".js", ".ts", ".mjs", ".cjs"}:
            route_re = re.compile(
                r"\b(?:app|router|server|api|v1|v2)\.(get|post|put|patch|delete|all|ws)\s*\(\s*['\"`]([^'\"`]+)['\"`]",
                re.IGNORECASE,
            )
            for m in route_re.finditer(txt):
                method = m.group(1).upper()
                rpath = m.group(2)
                line_no = txt.count("\n", 0, m.start()) + 1
                tail = txt[m.end() : min(len(txt), m.end() + 700)]
                # Stop handler slice at next sibling route or top-level function declaration
                next_boundary = re.search(
                    r"\n(?=(?:export\s+|async\s+function\s+|function\s+|(?:app|router|server|api)\.(?:get|post|put|patch|delete|all|ws)\s*\())",
                    tail,
                )
                if next_boundary:
                    tail = tail[: next_boundary.start()]
                window = txt[m.start() : m.end()] + tail
                kind = "websocket" if method == "WS" else self._infer_endpoint_kind(rpath, window)
                auth = self._detect_auth_hint(window, rpath)
                risk = self._classify_risk(kind, method, rpath)
                self.access_points.append(
                    AccessPoint(kind, method, rpath, rel, line_no, "Node HTTP Router", auth, risk)
                )
                self._audit_special_endpoint(kind, rpath, f"{rel}:{line_no}", window, auth, method)

        # 6. Python FastAPI / Flask / Starlette / Django routes
        if ext == ".py":
            py_route_re = re.compile(
                r"@(?:app|router|bp|api)\.(get|post|put|patch|delete|route|websocket)\s*\(\s*['\"]([^'\"]+)['\"]",
                re.IGNORECASE,
            )
            for m in py_route_re.finditer(txt):
                method = m.group(1).upper()
                rpath = m.group(2)
                line_no = txt.count("\n", 0, m.start()) + 1
                window = txt[m.start() : min(len(txt), m.end() + 800)]
                kind = "websocket" if method == "WEBSOCKET" else self._infer_endpoint_kind(rpath, window)
                auth = self._detect_auth_hint(window, rpath)
                risk = self._classify_risk(kind, method, rpath)
                self.access_points.append(
                    AccessPoint(kind, method, rpath, rel, line_no, "Python Web Router", auth, risk)
                )
                self._audit_special_endpoint(kind, rpath, f"{rel}:{line_no}", window, auth, method)

            if fpath.name == "urls.py":
                for m in re.finditer(r"\b(?:path|re_path)\s*\(\s*['\"]([^'\"]*)['\"]", txt):
                    rpath = "/" + m.group(1).lstrip("/")
                    line_no = txt.count("\n", 0, m.start()) + 1
                    kind = self._infer_endpoint_kind(rpath, m.group(0))
                    risk = self._classify_risk(kind, "ROUTE", rpath)
                    self.access_points.append(
                        AccessPoint(kind, "ROUTE", rpath, rel, line_no, "Django URLConf", "unverified", risk)
                    )

        # 7. Go HTTP handlers
        if ext == ".go":
            for m in re.finditer(r"(?:HandleFunc|Handle|\.(?:GET|POST|PUT|PATCH|DELETE))\s*\(\s*\"([^\"]+)\"", txt):
                rpath = m.group(1)
                line_no = txt.count("\n", 0, m.start()) + 1
                window = txt[m.start() : min(len(txt), m.end() + 500)]
                kind = self._infer_endpoint_kind(rpath, window)
                auth = self._detect_auth_hint(window, rpath)
                risk = self._classify_risk(kind, "HTTP", rpath)
                self.access_points.append(AccessPoint(kind, "HTTP", rpath, rel, line_no, "Go HTTP", auth, risk))

    def _infer_endpoint_kind(self, route_path: str, code: str) -> str:
        low_p = route_path.lower()
        low_c = code.lower()
        if "webhook" in low_p or "stripe-signature" in low_c or "svix-signature" in low_c or "x-hub-signature" in low_c:
            return "webhook"
        if "upload" in low_p or any(u in low_c for u in ("multer", "formidable", "busboy", "uploadfile", "multipart/form-data")):
            return "upload"
        if "graphql" in low_p or "apolloserver" in low_c or "createyoga" in low_c:
            return "graphql"
        if "admin" in low_p or "/internal" in low_p:
            return "admin"
        if "cron" in low_p or "/jobs" in low_p or "/scheduled" in low_p:
            return "cron"
        if any(a in low_p for a in ("/auth", "/login", "/oauth", "/callback", "/token", "/reset")):
            return "auth"
        return "api_endpoint"

    def _audit_special_endpoint(
        self, kind: str, route_path: str, location: str, code: str, auth: str, method: str
    ) -> None:
        # Webhook signature verification check
        if kind == "webhook":
            has_sig = bool(
                re.search(
                    r"constructEvent|timingSafeEqual|compare_digest|createHmac|hmac\.new|verifyWebhook|svix|x-hub-signature|stripe-signature",
                    code,
                    re.IGNORECASE,
                )
            )
            if not has_sig:
                self.findings.append(
                    Finding(
                        rule_id="A06-WEBHOOK-NO-SIGNATURE",
                        title=f"Webhook endpoint `{route_path}` lacks detected cryptographic signature verification",
                        severity="CRITICAL",
                        confidence="MEDIUM",
                        domain="design_logic",
                        source="static_repo",
                        owasp_2025="A08:2025",
                        asvs_5="V4.1",
                        cwe="CWE-345",
                        location=location,
                        evidence=f"Webhook route `{route_path}` without HMAC/signature verification call",
                        attack_vector=(
                            "Because webhooks are public unauthenticated endpoints, anyone on the internet "
                            "can send forged payment-succeeded, subscription-upgraded, or account events."
                        ),
                        remediation=(
                            "Verify the provider's cryptographic HMAC signature against the RAW unparsed request body "
                            "using constant-time comparison and reject stale timestamps to prevent replay attacks."
                        ),
                        hardening_phase="P0",
                    )
                )

        # File upload validation check
        if kind == "upload":
            has_limits = bool(
                re.search(r"fileSize|maxSize|MAX_FILE|allowedTypes|mimetype|magic|content-type|ext", code, re.IGNORECASE)
            )
            if not has_limits:
                self.findings.append(
                    Finding(
                        rule_id="A06-UPLOAD-NO-VALIDATION",
                        title=f"File upload endpoint `{route_path}` lacks detected size/MIME/type validation",
                        severity="HIGH",
                        confidence="MEDIUM",
                        domain="design_logic",
                        source="static_repo",
                        owasp_2025="A06:2025",
                        asvs_5="V5.2",
                        cwe="CWE-434",
                        location=location,
                        evidence=f"Upload handler `{route_path}` without explicit size/MIME checks nearby",
                        attack_vector=(
                            "Unrestricted uploads enable stored XSS (via HTML/SVG), disk/memory exhaustion DoS, "
                            "or server-side code execution if stored in an executable web root."
                        ),
                        remediation=(
                            "Enforce strict file size caps, validate MIME + magic bytes against an explicit allowlist, "
                            "generate random storage filenames, and serve uploads from a separate sandbox domain with Content-Disposition: attachment."
                        ),
                        hardening_phase="P1",
                    )
                )

        # Admin / internal endpoint without detected auth
        if kind == "admin" and auth == "unverified":
            self.findings.append(
                Finding(
                    rule_id="A01-ADMIN-ENDPOINT-UNVERIFIED-AUTH",
                    title=f"Admin/internal endpoint `{route_path}` has no locally detected auth/role guard",
                    severity="HIGH",
                    confidence="MEDIUM",
                    domain="access_control",
                    source="static_repo",
                    owasp_2025="A01:2025",
                    asvs_5="V8.2",
                    cwe="CWE-862",
                    location=location,
                    evidence=f"{method} {route_path}",
                    attack_vector=(
                        "If role-based access control (BFLA) is not strictly enforced on admin routes, "
                        "regular or unauthenticated users can invoke privileged administrative actions directly."
                    ),
                    remediation=(
                        "Enforce explicit server-side authentication AND admin role verification inside the handler "
                        "or a guaranteed route-group guard (never rely solely on frontend UI hiding)."
                    ),
                    hardening_phase="P0",
                    api_top10="API5:2023",
                )
            )

        # Parameterized route BOLA/IDOR review marker
        if re.search(r"\[[^\]]+\]|:[a-zA-Z_]+|\{[a-zA-Z_]+\}", route_path) and kind in {"api_endpoint", "admin"}:
            has_db_lookup = bool(re.search(r"\b(?:findUnique|findById|findOne|findFirst|select\(|delete|update)\b", code))
            has_owner_scope = bool(re.search(r"userId|user_id|ownerId|owner_id|tenantId|orgId|accountId|session\.user", code, re.IGNORECASE))
            if has_db_lookup and not has_owner_scope:
                self.findings.append(
                    Finding(
                        rule_id="A01-POTENTIAL-IDOR-BOLA",
                        title=f"Parameterized endpoint `{route_path}` performs DB access without visible owner/tenant scoping",
                        severity="MEDIUM",
                        confidence="LOW",
                        domain="access_control",
                        source="static_repo",
                        owasp_2025="A01:2025",
                        asvs_5="V8.3",
                        cwe="CWE-639",
                        location=location,
                        evidence=f"{method} {route_path} queries data by route param without visible userId/tenantId filter",
                        attack_vector=(
                            "Broken Object Level Authorization (BOLA/IDOR) allows an authenticated user to access or "
                            "modify another user's or tenant's records simply by substituting the resource ID."
                        ),
                        remediation=(
                            "Scope every database read/update/delete query with the authenticated user's ID or tenant ID "
                            "(e.g., `where: { id, userId: session.user.id }`) or enforce database Row Level Security."
                        ),
                        hardening_phase="P0",
                        api_top10="API1:2023",
                    )
                )

    def _evaluate_architectural_gaps(self) -> None:
        has_backend = bool(
            self.access_points
            or (self.stack & {"Next.js", "Express", "Fastify", "Hono", "Koa", "NestJS", "Django", "FastAPI", "Flask", "Cloudflare Workers/Pages", "Go"})
        )
        if not has_backend:
            return

        if not self._has_rate_limiter:
            self.findings.append(
                Finding(
                    rule_id="A06-NO-RATE-LIMITING-DETECTED",
                    title="No application-level rate limiting detected in repository",
                    severity="MEDIUM",
                    confidence="MEDIUM",
                    domain="design_logic",
                    source="static_repo",
                    owasp_2025="A06:2025",
                    asvs_5="V2.4",
                    cwe="CWE-307",
                    location=str(self.root.name),
                    evidence="No rate-limiting library or helper detected across scanned source files",
                    attack_vector=(
                        "Without rate limiting (either in-app or at the edge/WAF), attackers can perform credential "
                        "stuffing, OTP brute-forcing, account enumeration, spam, or resource/AI-cost exhaustion."
                    ),
                    remediation=(
                        "Enforce tiered rate limits on auth, password-reset, API mutations, and AI endpoints "
                        "(e.g., Cloudflare Rate Limiting / Upstash Ratelimit / express-rate-limit / slowapi)."
                    ),
                    hardening_phase="P1",
                    api_top10="API4:2023",
                )
            )
        else:
            self.posture_checks.append(
                PostureCheck("repo_hygiene", "Rate limiting present in codebase", "PASS", "Rate-limiting middleware/helper detected")
            )

        if not self._has_helmet_or_headers:
            self.findings.append(
                Finding(
                    rule_id="A02-NO-SECURITY-HEADERS-CONFIG",
                    title="No HTTP security header configuration (CSP/HSTS/Helmet) detected in repository",
                    severity="MEDIUM",
                    confidence="MEDIUM",
                    domain="misconfiguration",
                    source="static_repo",
                    owasp_2025="A02:2025",
                    asvs_5="V3.4",
                    cwe="CWE-693",
                    location=str(self.root.name),
                    evidence="No Helmet, CSP, or HSTS configuration found in app/hosting config",
                    attack_vector=(
                        "Missing browser security headers leave users exposed to XSS escalation, clickjacking, "
                        "MIME sniffing, and protocol downgrade attacks (verify live URL headers as well)."
                    ),
                    remediation=(
                        "Configure CSP, HSTS, X-Content-Type-Options: nosniff, Referrer-Policy, Permissions-Policy, "
                        "and COOP/CORP in your app middleware, next.config, vercel.json, Cloudflare _headers, or Nginx."
                    ),
                    hardening_phase="P1",
                )
            )

        if not self._has_schema_validation and len(self.access_points) >= 3:
            self.findings.append(
                Finding(
                    rule_id="A05-NO-SCHEMA-VALIDATION",
                    title="No strict input schema validation library detected (Zod/Valibot/Pydantic/Joi)",
                    severity="LOW",
                    confidence="MEDIUM",
                    domain="design_logic",
                    source="static_repo",
                    owasp_2025="A06:2025",
                    asvs_5="V2.2",
                    cwe="CWE-20",
                    location=str(self.root.name),
                    evidence=f"{len(self.access_points)} access points detected without a schema validation library",
                    attack_vector=(
                        "Ad-hoc manual input checks often miss type confusion, unexpected nested objects, "
                        "mass-assignment fields, or oversized payloads."
                    ),
                    remediation=(
                        "Adopt strict runtime schema validation (Zod/Valibot in TypeScript, Pydantic in Python) "
                        "at every API, Server Action, and webhook boundary."
                    ),
                    hardening_phase="P1",
                )
            )

    def _run_optional_external_audits(self) -> None:
        """Optionally run read-only local dependency audit commands if available."""
        pkg_lock = self.root / "package-lock.json"
        if not pkg_lock.is_symlink() and pkg_lock.exists() and shutil.which("npm"):
            try:
                proc = subprocess.run(
                    ["npm", "audit", "--json", "--omit=dev"],
                    cwd=str(self.root),
                    capture_output=True,
                    text=True,
                    timeout=25,
                    check=False,
                )
                if proc.stdout.strip().startswith("{"):
                    data = json.loads(proc.stdout)
                    meta = (data.get("metadata") or {}).get("vulnerabilities") or {}
                    self.external_tools_used.append("npm audit --omit=dev")
                    for sev_key, mapped in [("critical", "CRITICAL"), ("high", "HIGH"), ("moderate", "MEDIUM")]:
                        cnt = int(meta.get(sev_key, 0) or 0)
                        if cnt > 0:
                            self.findings.append(
                                Finding(
                                    rule_id=f"A03-NPM-AUDIT-{mapped}",
                                    title=f"npm audit reported {cnt} {sev_key} production dependency vulnerability(ies)",
                                    severity=mapped,
                                    confidence="HIGH",
                                    domain="supply_chain",
                                    source="dependency",
                                    owasp_2025="A03:2025",
                                    asvs_5="V15.2",
                                    cwe="CWE-1395",
                                    location="package-lock.json",
                                    evidence=f"npm audit --omit=dev summary: {meta}",
                                    attack_vector="Known CVEs in production dependencies can expose RCE, SSRF, XSS, prototype pollution, or ReDoS.",
                                    remediation="Run `npm audit` to review advisories, upgrade affected packages, and verify lockfile integrity.",
                                    hardening_phase="P0" if mapped in {"CRITICAL", "HIGH"} else "P1",
                                )
                            )
            except (OSError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
                self.warnings.append(f"npm audit skipped/failed: {exc}")

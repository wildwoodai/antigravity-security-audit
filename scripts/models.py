"""Core data models, OWASP 2025 / ASVS 5.0 / CWE taxonomy, and scoring helpers
for the Website Security Auditor (strictly defensive, non-exploitative)."""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional
import hashlib


SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]

SEVERITY_PENALTIES = {
    "CRITICAL": 22,
    "HIGH": 12,
    "MEDIUM": 5,
    "LOW": 2,
    "INFO": 0,
}

DOMAIN_LABELS = {
    "access_control": "Access Control & SSRF (A01)",
    "misconfiguration": "Security Misconfiguration & Headers (A02)",
    "supply_chain": "Supply Chain & CI/CD (A03)",
    "crypto_secrets": "Cryptography & Secrets (A04)",
    "injection_xss": "Injection & Client-Side Security (A05)",
    "design_logic": "Secure Design, API & Webhooks (A06)",
    "auth_sessions": "Authentication & Session Security (A07)",
    "integrity": "Software & Data Integrity (A08)",
    "logging_monitoring": "Logging, Alerting & Privacy (A09)",
    "resilience_errors": "Exception Handling & Fail-Safe Design (A10)",
    "transport_dns": "Transport (TLS) & Domain/DNS Security",
    "ai_endpoints": "AI / LLM Endpoint Security",
}

OWASP_2025_NAMES = {
    "A01:2025": "Broken Access Control (incl. SSRF)",
    "A02:2025": "Security Misconfiguration",
    "A03:2025": "Software Supply Chain Failures",
    "A04:2025": "Cryptographic Failures",
    "A05:2025": "Injection",
    "A06:2025": "Insecure Design",
    "A07:2025": "Authentication Failures",
    "A08:2025": "Software or Data Integrity Failures",
    "A09:2025": "Security Logging and Alerting Failures",
    "A10:2025": "Mishandling of Exceptional Conditions",
}


@dataclass
class Finding:
    """Represents a single defensive security finding (never an exploit)."""

    rule_id: str
    title: str
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW, INFO
    confidence: str  # HIGH, MEDIUM, LOW
    domain: str  # key in DOMAIN_LABELS
    source: str  # "static_repo" | "passive_http" | "passive_tls" | "passive_dns" | "dependency"
    owasp_2025: str  # e.g. "A01:2025"
    asvs_5: str  # e.g. "V8.2"
    cwe: str  # e.g. "CWE-639"
    location: str  # file:line or URL/DNS record
    evidence: str  # redacted snippet or header/record value
    attack_vector: str  # clear explanation of how weakness could be abused
    remediation: str  # concrete defensive fix
    hardening_phase: str = "P1"  # P0, P1, P2, P3
    api_top10: Optional[str] = None  # e.g. "API1:2023"
    llm_top10: Optional[str] = None  # e.g. "LLM01:2025"
    references: List[str] = field(default_factory=list)
    fingerprint: str = ""

    def __post_init__(self) -> None:
        self.severity = self.severity.upper()
        self.confidence = self.confidence.upper()
        if not self.fingerprint:
            raw = f"{self.rule_id}|{self.location}|{self.title}"
            self.fingerprint = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class AccessPoint:
    """Represents a discovered website entry point / attack surface."""

    kind: str  # route, api_endpoint, server_action, webhook, upload, graphql, websocket, auth, admin, cron, static_page
    method: str  # GET, POST, ALL, ACTION, WS, GRAPHQL, etc.
    path_or_symbol: str
    file_path: str
    line: int
    framework: str
    auth_detected: str  # "detected" | "middleware_only" | "unverified" | "public_expected"
    risk_tier: str  # CRITICAL, HIGH, MEDIUM, LOW
    notes: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class PostureCheck:
    """Represents a single passive posture check result (pass/warn/fail/skip)."""

    category: str  # tls, headers, cookies, cors, html, dns, repo_hygiene
    name: str
    status: str  # PASS, WARN, FAIL, INFO, SKIP
    detail: str
    recommendation: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class AuditReport:
    """Complete structured output of a website security audit."""

    tool_version: str
    timestamp_utc: str
    target_repo: Optional[str]
    target_url: Optional[str]
    extra_urls: List[str] = field(default_factory=list)
    detected_stack: List[str] = field(default_factory=list)
    files_scanned: int = 0
    passive_requests_made: int = 0
    access_points: List[AccessPoint] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)
    posture_checks: List[PostureCheck] = field(default_factory=list)
    external_tools_used: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    overall_score: int = 100
    overall_grade: str = "A+"
    domain_scores: Dict[str, int] = field(default_factory=dict)
    baseline_diff: Optional[Dict[str, Any]] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tool_version": self.tool_version,
            "timestamp_utc": self.timestamp_utc,
            "target_repo": self.target_repo,
            "target_url": self.target_url,
            "extra_urls": self.extra_urls,
            "detected_stack": self.detected_stack,
            "files_scanned": self.files_scanned,
            "passive_requests_made": self.passive_requests_made,
            "overall_score": self.overall_score,
            "overall_grade": self.overall_grade,
            "domain_scores": self.domain_scores,
            "summary_counts": count_by_severity(self.findings),
            "access_points": [ap.to_dict() for ap in self.access_points],
            "findings": [f.to_dict() for f in self.findings],
            "posture_checks": [pc.to_dict() for pc in self.posture_checks],
            "external_tools_used": self.external_tools_used,
            "warnings": self.warnings,
            "baseline_diff": self.baseline_diff,
        }


def count_by_severity(findings: List[Finding]) -> Dict[str, int]:
    counts = {sev: 0 for sev in SEVERITY_ORDER}
    for f in findings:
        if f.severity in counts:
            counts[f.severity] += 1
    return counts


def score_to_grade(score: int, critical_count: int = 0, high_count: int = 0) -> str:
    """Convert 0-100 posture score into a letter grade with severity caps."""
    if critical_count > 0:
        score = min(score, 54)
    elif high_count >= 3:
        score = min(score, 69)
    elif high_count > 0:
        score = min(score, 79)

    if score >= 95 and critical_count == 0 and high_count == 0:
        return "A+"
    if score >= 90:
        return "A"
    if score >= 85:
        return "A-"
    if score >= 80:
        return "B+"
    if score >= 75:
        return "B"
    if score >= 70:
        return "B-"
    if score >= 60:
        return "C"
    if score >= 50:
        return "D"
    return "F"


def compute_scores(report: AuditReport) -> None:
    """Compute per-domain and overall posture scores (0-100) with diminishing
    penalty per repeated rule so one noisy pattern doesn't drown out everything."""
    by_domain: Dict[str, List[Finding]] = {k: [] for k in DOMAIN_LABELS}
    for f in report.findings:
        by_domain.setdefault(f.domain, []).append(f)

    domain_scores: Dict[str, int] = {}
    total_penalty = 0.0
    rule_occurrences: Dict[str, int] = {}

    for domain, items in by_domain.items():
        dom_pen = 0.0
        dom_rule_counts: Dict[str, int] = {}
        for f in items:
            base = SEVERITY_PENALTIES.get(f.severity, 0)
            conf_mult = 1.0 if f.confidence == "HIGH" else (0.75 if f.confidence == "MEDIUM" else 0.45)
            dom_rule_counts[f.rule_id] = dom_rule_counts.get(f.rule_id, 0) + 1
            occ = dom_rule_counts[f.rule_id]
            # First occurrence gets full weight; repeats diminish gently
            repeat_mult = 1.0 if occ == 1 else (0.45 if occ == 2 else 0.2)
            dom_pen += base * conf_mult * repeat_mult
        domain_scores[domain] = max(0, round(100 - min(100.0, dom_pen)))

    for f in report.findings:
        base = SEVERITY_PENALTIES.get(f.severity, 0)
        conf_mult = 1.0 if f.confidence == "HIGH" else (0.75 if f.confidence == "MEDIUM" else 0.45)
        rule_occurrences[f.rule_id] = rule_occurrences.get(f.rule_id, 0) + 1
        occ = rule_occurrences[f.rule_id]
        repeat_mult = 1.0 if occ == 1 else (0.4 if occ == 2 else 0.15)
        total_penalty += base * conf_mult * repeat_mult * 0.65

    counts = count_by_severity(report.findings)
    raw_score = max(0, min(100, round(100 - total_penalty)))
    report.domain_scores = domain_scores
    report.overall_score = raw_score
    report.overall_grade = score_to_grade(
        raw_score, critical_count=counts["CRITICAL"], high_count=counts["HIGH"]
    )


def redact_secret(text: str, max_len: int = 120) -> str:
    """Mask potential high-entropy secrets or tokens in evidence snippets so audit
    reports never accidentally leak live credentials."""
    import re

    redacted = text.strip()

    # PEM private key blocks and standalone headers
    redacted = re.sub(
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
        "[REDACTED_PRIVATE_KEY]",
        redacted,
        flags=re.IGNORECASE,
    )
    redacted = re.sub(
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----",
        "[REDACTED_PRIVATE_KEY]",
        redacted,
        flags=re.IGNORECASE,
    )

    # Bearer tokens (run before prefix-preserving token masks to avoid double-redaction)
    redacted = re.sub(
        r"\b(Bearer\s+)(?!(?:token|auth|header|string|value|prefix)\b)[A-Za-z0-9\-._~+/]{4,}=*",
        r"\1***REDACTED***",
        redacted,
        flags=re.IGNORECASE,
    )

    # Redact common secret prefixes / long token runs
    prefix_patterns = [
        r"((?:AKIA|ASIA)[0-9A-Z]{4})[0-9A-Z]{12}",
        r"(sk_(?:live|test)_[0-9a-zA-Z]{4})[0-9a-zA-Z]{8,}",
        r"(rk_(?:live|test)_[0-9a-zA-Z]{4})[0-9a-zA-Z]{8,}",
        r"(gh[pousr]_[0-9a-zA-Z]{4})[0-9a-zA-Z]{10,}",
        r"(github_pat_[A-Za-z0-9_]{4})[A-Za-z0-9_]{16,}",
        r"(SG\.[A-Za-z0-9_.\-]{4})[A-Za-z0-9_.\-]{12,}",
        r"(AIza[0-9A-Za-z_-]{4})[0-9A-Za-z_-]{20,}",
        r"(xox[baprs]-[0-9a-zA-Z]{4})[0-9a-zA-Z-]{8,}",
        r"(sk-[a-zA-Z0-9_-]{6})[a-zA-Z0-9_-]{14,}",
        r"(eyJ[a-zA-Z0-9_-]{6})[a-zA-Z0-9._-]{15,}",
    ]
    for pat in prefix_patterns:
        redacted = re.sub(pat, r"\1***REDACTED***", redacted)

    secret_key_names = (
        r"signing_?key|encryption_?key|webhook_?secret|client_?secret|auth_?token|"
        r"private_?key|access_?token|api_?key|jwt_?secret|admin_?key|service_?role|"
        r"password|passwd|secret|token"
    )

    # Quoted secret assignments (supports JS/TS/Python/YAML AND JSON quoted keys like {"NEXT_PUBLIC_STRIPE_SECRET": "..."})
    redacted = re.sub(
        rf"([A-Za-z0-9_]*(?:{secret_key_names})[A-Za-z0-9_]*['\"]?\s*[:=]\s*['\"])([^'\"]{{6,}})(['\"])",
        r"\1***REDACTED***\3",
        redacted,
        flags=re.IGNORECASE,
    )

    # Unquoted and quoted Dockerfile/shell ENV/ARG KEY=VALUE, ENV KEY VALUE, and ENV KEY "VALUE"
    redacted = re.sub(
        r"((?:^|[\n\r])\s*(?:ENV|ARG)\s+[A-Za-z_][A-Za-z0-9_]*\s*(?:=\s*|\s+))(?!['\"])(?!\*{3}REDACTED\*{3})([^\s'\"#]+)",
        r"\1***REDACTED***",
        redacted,
        flags=re.IGNORECASE,
    )
    redacted = re.sub(
        r"((?:^|[\n\r])\s*(?:ENV|ARG)\s+[A-Za-z_][A-Za-z0-9_]*\s*(?:=\s*|\s+)['\"])(?!\*{3}REDACTED\*{3})([^'\"]{4,})(['\"])",
        r"\1***REDACTED***\3",
        redacted,
        flags=re.IGNORECASE,
    )

    # Unquoted KEY=VALUE / KEY: VALUE assignments for secret-named identifiers
    redacted = re.sub(
        rf"((?:^|[\s;,{{(])(?:export\s+)?[A-Za-z0-9_]*(?:{secret_key_names}|_key)\s*[:=]\s*)(?!['\"])(?!\*{3}REDACTED\*{3})(?!(?:true|false|null|none|undefined|process\.env|os\.environ)\b)([^\s'\"`,;}}\])#]{{6,}})",
        r"\1***REDACTED***",
        redacted,
        flags=re.IGNORECASE,
    )

    # Embedded URI credentials (e.g. postgres://user:pass@host)
    redacted = re.sub(
        r"(://[^:/\s]+:)([^@\s]{4,})(@)",
        r"\1***REDACTED***\3",
        redacted,
        flags=re.IGNORECASE,
    )

    if len(redacted) > max_len:
        redacted = redacted[: max_len - 3] + "..."
    return redacted

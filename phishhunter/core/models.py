"""Plain data structures shared by analyzers, scoring, engine and reporters."""

from __future__ import annotations

import enum
from dataclasses import dataclass, field

from phishhunter.core.text import safe_text


class Severity(str, enum.Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Verdict(str, enum.Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"

    @property
    def label(self) -> str:
        return {"low": "SAFE / LOW", "medium": "SUSPICIOUS / MEDIUM", "high": "HIGH RISK / PHISHING"}[self.value]

    @property
    def rank(self) -> int:
        return {"low": 0, "medium": 1, "high": 2}[self.value]


def severity_for_weight(weight: int) -> Severity:
    """Map a finding weight (0-100) to a display severity."""
    if weight <= 0:
        return Severity.INFO
    if weight < 10:
        return Severity.LOW
    if weight < 25:
        return Severity.MEDIUM
    if weight < 45:
        return Severity.HIGH
    return Severity.CRITICAL


@dataclass(frozen=True, slots=True)
class Finding:
    """One piece of evidence produced by an analyzer."""

    rule_id: str
    title: str
    category: str
    weight: int
    severity: Severity
    evidence: str
    explanation: str
    analyzer: str


def make_finding(
    rule_id: str,
    title: str,
    category: str,
    weight: int,
    evidence: str,
    explanation: str,
    analyzer: str,
    severity: Severity | None = None,
) -> Finding:
    """Build a :class:`Finding`, clamping the weight and sanitizing evidence text."""
    weight = max(0, min(100, int(weight)))
    return Finding(
        rule_id=rule_id,
        title=safe_text(title, 160),
        category=category,
        weight=weight,
        severity=severity or severity_for_weight(weight),
        evidence=safe_text(evidence, 240),
        explanation=safe_text(explanation, 400),
        analyzer=analyzer,
    )


@dataclass(slots=True)
class Hop:
    """One step of the redirect chain."""

    index: int
    url: str
    status: int | None
    kind: str = "start"  # how this URL was reached: start | location | meta-refresh | refresh-header
    ip: str | None = None
    next_url: str | None = None
    elapsed_ms: int = 0
    note: str = ""


@dataclass(slots=True)
class FetchResult:
    """Outcome of safely following a URL (body is bounded and never executed)."""

    chain: list[Hop] = field(default_factory=list)
    final_url: str = ""
    final_status: int | None = None
    headers: dict[str, str] = field(default_factory=dict)
    content_type: str = ""
    body: bytes = b""
    bytes_read: int = 0
    body_truncated: bool = False
    redirect_limit_hit: bool = False
    loop_detected: bool = False
    downloadable: bool = False
    error: str | None = None
    blocked_reason: str | None = None


@dataclass(slots=True)
class DnsInfo:
    host: str
    a: list[str] = field(default_factory=list)
    aaaa: list[str] = field(default_factory=list)
    mx: list[str] = field(default_factory=list)
    ns: list[str] = field(default_factory=list)
    txt: list[str] = field(default_factory=list)
    cname: list[str] = field(default_factory=list)
    ttl: int | None = None
    errors: dict[str, str] = field(default_factory=dict)

    @property
    def addresses(self) -> list[str]:
        return [*self.a, *self.aaaa]


@dataclass(slots=True)
class TlsInfo:
    host: str
    port: int
    connected: bool = False
    verified: bool = False
    version: str | None = None
    cipher: str | None = None
    subject: str | None = None
    issuer: str | None = None
    not_before: str | None = None
    not_after: str | None = None
    age_days: float | None = None
    days_left: float | None = None
    san: list[str] = field(default_factory=list)
    fingerprint_sha256: str | None = None
    error_code: str | None = None
    error: str | None = None


@dataclass(slots=True)
class DomainAge:
    host: str
    registrable: str
    created: str | None = None
    age_days: int | None = None
    source: str = "rdap"
    error: str | None = None


@dataclass(slots=True)
class HostIntel:
    host: str
    dns: DnsInfo | None = None
    tls: TlsInfo | None = None
    age: DomainAge | None = None


@dataclass(slots=True)
class PageInfo:
    title: str = ""
    forms: int = 0
    password_fields: int = 0
    external_form_hosts: list[str] = field(default_factory=list)
    links: int = 0
    iframes: int = 0
    meta_refresh: str | None = None
    truncated: bool = False


@dataclass(slots=True)
class ProviderStatus:
    name: str
    status: str  # clean | listed | skipped | error
    detail: str = ""


@dataclass(slots=True)
class AnalyzerStatus:
    name: str
    status: str  # ok | skipped | error
    detail: str = ""
    elapsed_ms: int = 0


@dataclass(slots=True)
class ScanResult:
    """Everything known about one scanned URL."""

    input: str
    url: str = ""
    final_url: str = ""
    mode: str = "fast"
    status: str = "ok"  # ok | error
    error: str | None = None
    score: int = 0
    verdict: Verdict | None = None
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    fetch: FetchResult | None = None
    hosts: dict[str, HostIntel] = field(default_factory=dict)
    page: PageInfo | None = None
    intel: list[ProviderStatus] = field(default_factory=list)
    analyzers: list[AnalyzerStatus] = field(default_factory=list)
    trusted: bool = False
    official_brand: str | None = None
    impersonated_brands: list[str] = field(default_factory=list)
    recommendation: str = ""
    duration_ms: int = 0
    timestamp: str = ""

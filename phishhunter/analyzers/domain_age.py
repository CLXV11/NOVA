"""Domain age via RDAP (IANA bootstrap). Brand-new domains are a strong phishing signal."""

from __future__ import annotations

import threading
import time
from datetime import datetime, timezone

import httpx

from phishhunter.analyzers import AnalyzerSkipped
from phishhunter.core.context import AnalysisContext
from phishhunter.core.models import DomainAge, Finding, HostIntel, make_finding

BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
_BOOTSTRAP: dict[str, str] = {}
_BOOTSTRAP_AT = 0.0
_LOCK = threading.Lock()
_TTL = 6 * 3600


def clear_cache() -> None:
    """Forget the cached IANA bootstrap (used by tests)."""
    global _BOOTSTRAP_AT
    with _LOCK:
        _BOOTSTRAP.clear()
        _BOOTSTRAP_AT = 0.0


def _https_only(request: httpx.Request) -> None:
    if request.url.scheme != "https":
        raise httpx.UnsupportedProtocol("RDAP lookups must use HTTPS")


def _load_bootstrap(client: httpx.Client) -> dict[str, str]:
    global _BOOTSTRAP_AT
    with _LOCK:
        if _BOOTSTRAP and time.monotonic() - _BOOTSTRAP_AT < _TTL:
            return dict(_BOOTSTRAP)
    response = client.get(BOOTSTRAP_URL, headers={"Accept": "application/json"})
    response.raise_for_status()
    mapping: dict[str, str] = {}
    for tlds, urls in response.json().get("services", []):
        https = [u for u in urls if str(u).startswith("https://")]
        if https:
            for tld in tlds:
                mapping[str(tld).lower()] = https[0]
    with _LOCK:
        _BOOTSTRAP.clear()
        _BOOTSTRAP.update(mapping)
        _BOOTSTRAP_AT = time.monotonic()
    return mapping


def lookup_age(domain: str, client: httpx.Client) -> DomainAge:
    """Query RDAP for the registration date of ``domain`` (never raises)."""
    age = DomainAge(host=domain, registrable=domain)
    try:
        base = _load_bootstrap(client).get(domain.rsplit(".", 1)[-1])
        if not base:
            age.error = "no RDAP service for this TLD"
            return age
        response = client.get(f"{base.rstrip('/')}/domain/{domain}", headers={"Accept": "application/rdap+json"})
        if response.status_code == 404:
            age.error = "domain not found in RDAP"
            return age
        if response.status_code == 429:
            age.error = "RDAP rate limit reached"
            return age
        response.raise_for_status()
        for event in response.json().get("events", []):
            if str(event.get("eventAction", "")).lower() == "registration":
                created = datetime.fromisoformat(str(event["eventDate"]).replace("Z", "+00:00"))
                if created.tzinfo is None:
                    created = created.replace(tzinfo=timezone.utc)
                age.created = created.isoformat()
                age.age_days = max(0, (datetime.now(timezone.utc) - created).days)
                return age
        age.error = "no registration date published"
    except httpx.TimeoutException:
        age.error = "RDAP request timed out"
    except httpx.HTTPError as exc:
        age.error = f"RDAP unavailable ({type(exc).__name__})"
    except (ValueError, KeyError, TypeError, AttributeError):
        age.error = "unreadable RDAP response"
    return age


class DomainAgeAnalyzer:
    """Flags recently registered domains (deep mode, online)."""

    name = "domain_age"
    needs_network = True

    def analyze(self, ctx: AnalysisContext) -> list[Finding]:
        if not ctx.options.network_enabled or not ctx.options.rdap:
            raise AnalyzerSkipped("disabled (fast/offline mode or --no-rdap)")
        targets: dict[str, list[str]] = {}
        for parsed in (ctx.parsed, ctx.final_parsed):
            if parsed is None or parsed.is_ip or not parsed.registrable:
                continue
            if ctx.rules.official_brands(parsed.registrable) or ctx.rules.platform_for(parsed.host, parsed.path):
                continue
            targets.setdefault(parsed.registrable, []).append(parsed.host)
        if not targets:
            raise AnalyzerSkipped("no registrable domain to look up (IP, platform or official domain)")
        findings: list[Finding] = []
        client = httpx.Client(
            transport=ctx.services.intel_transport,
            timeout=httpx.Timeout(min(ctx.options.timeout, max(1.0, ctx.time_left))),
            follow_redirects=True, max_redirects=3, event_hooks={"request": [_https_only]},
        )
        try:
            for domain, hosts in targets.items():
                if ctx.time_left <= 0:
                    break
                age = lookup_age(domain, client)
                for host in hosts:
                    ctx.hosts.setdefault(host, HostIntel(host)).age = age
                findings.extend(self._findings(age))
        finally:
            client.close()
        return findings

    def _findings(self, age: DomainAge) -> list[Finding]:
        if age.age_days is None:
            return []
        days = age.age_days
        tiers = ((7, 30, "within the last week"), (30, 22, "within the last month"),
                 (90, 10, "within the last 3 months"), (180, 4, "within the last 6 months"))
        for limit, weight, label in tiers:
            if days < limit:
                return [make_finding(
                    "age.new_domain", f"Domain registered {label}", "age", weight,
                    f"{age.registrable} registered {days} day(s) ago ({(age.created or '')[:10]})",
                    "Most phishing domains are used within days of registration; established brands have years of history.",
                    self.name)]
        return []

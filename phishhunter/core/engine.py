"""Scan orchestration: runs analyzers in order, isolates failures, scores and recommends."""

from __future__ import annotations

import time
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path

from phishhunter.analyzers import Analyzer, AnalyzerSkipped
from phishhunter.analyzers.domain_age import DomainAgeAnalyzer
from phishhunter.analyzers.domain_spoofing import DomainSpoofingAnalyzer
from phishhunter.analyzers.html_content import HtmlContentAnalyzer
from phishhunter.analyzers.network_tls_dns import NetworkAnalyzer
from phishhunter.analyzers.threat_intel import ListFile, ThreatIntelAnalyzer, load_list
from phishhunter.analyzers.url_structure import UrlStructureAnalyzer
from phishhunter.core.context import AnalysisContext, Services
from phishhunter.core.models import AnalyzerStatus, ScanResult, make_finding
from phishhunter.core.netguard import DnsClient
from phishhunter.core.options import ScanOptions
from phishhunter.core.rules import Rules
from phishhunter.core.scoring import compute_score, recommend
from phishhunter.core.text import truncate
from phishhunter.core.urlutils import InvalidURLError, UnsupportedSchemeError, parse_url


def default_analyzers() -> list[Analyzer]:
    """Pipeline order matters: network feeds html/age/intel."""
    return [UrlStructureAnalyzer(), DomainSpoofingAnalyzer(), NetworkAnalyzer(), HtmlContentAnalyzer(),
            DomainAgeAnalyzer(), ThreatIntelAnalyzer()]


class Scanner:
    """Thread-safe facade: ``scan`` one URL or ``scan_many`` a batch."""

    def __init__(self, options: ScanOptions, rules: Rules, *, services: Services | None = None,
                 analyzers: Sequence[Analyzer] | None = None) -> None:
        self.options = options
        self.rules = rules
        self.services = services or Services()
        self.analyzers = list(analyzers) if analyzers is not None else default_analyzers()
        self._allowlists: list[ListFile] = [load_list(path) for path in options.allowlists]
        for path in options.blocklists:  # fail fast on unreadable files
            load_list(path)

    # ---- single URL -------------------------------------------------------------------------------------

    def scan(self, raw: str) -> ScanResult:  # noqa: C901 - one pipeline
        started = time.monotonic()
        result = ScanResult(input=raw, mode=self.options.mode,
                            timestamp=datetime.now(timezone.utc).isoformat(timespec="seconds"))
        try:
            parsed = parse_url(raw, assume_scheme=self.options.assume_scheme)
        except UnsupportedSchemeError as exc:
            return self._unsupported(result, raw, exc, started)
        except InvalidURLError as exc:
            result.status, result.error = "error", f"invalid URL: {exc}"
            result.duration_ms = int((time.monotonic() - started) * 1000)
            return result

        result.url = parsed.url
        ctx = AnalysisContext(parsed, self.rules, self.options, self.services, deadline=started + self.options.deadline)
        if parsed.assumed_scheme:
            ctx.notes.append(f"No scheme given; assumed {self.options.assume_scheme}://")
        if parsed.refanged:
            ctx.notes.append("Input was defanged (hxxp / [.]) and has been restored for analysis.")
        if self.options.network_enabled:
            factory = self.services.dns_factory
            ctx.dns = factory(self.options) if factory else DnsClient(self.options.dns_servers, self.options.timeout)
        for allow in self._allowlists:
            entry = allow.match(parsed.url)
            if entry:
                ctx.trusted = True
                ctx.notes.append(f"Allow-listed by {Path(allow.path).name} ({entry}); naming heuristics relaxed.")
                break

        for analyzer in self.analyzers:
            t0 = time.monotonic()
            status = AnalyzerStatus(analyzer.name, "ok")
            try:
                ctx.findings.extend(analyzer.analyze(ctx))
            except AnalyzerSkipped as exc:
                status.status, status.detail = "skipped", str(exc)
            except Exception as exc:  # noqa: BLE001 - an analyzer bug must never abort the scan
                status.status, status.detail = "error", f"{type(exc).__name__}: {truncate(str(exc), 120)}"
            status.elapsed_ms = int((time.monotonic() - t0) * 1000)
            result.analyzers.append(status)

        outcome = compute_score(ctx.findings, self.rules, trusted=ctx.trusted)
        result.findings = sorted(ctx.findings, key=lambda f: (-f.weight, f.rule_id))
        result.score, result.verdict = outcome.score, outcome.verdict
        result.notes = [*ctx.notes, *outcome.notes]
        result.fetch, result.hosts, result.page, result.intel = ctx.fetch, ctx.hosts, ctx.page, ctx.intel
        result.final_url = ctx.fetch.final_url if ctx.fetch and ctx.fetch.final_url else parsed.url
        result.trusted, result.official_brand = ctx.trusted, ctx.official_brand
        result.impersonated_brands = list(dict.fromkeys(ctx.impersonated_brands))
        result.recommendation = recommend(result, self.rules)
        result.duration_ms = int((time.monotonic() - started) * 1000)
        return result

    def _unsupported(self, result: ScanResult, raw: str, exc: UnsupportedSchemeError, started: float) -> ScanResult:
        if exc.dangerous:
            finding = make_finding(
                "url.scheme.dangerous", f"'{exc.scheme}:' link embeds or runs content directly", "structure", 70,
                truncate(raw, 120), "javascript:/data:/vbscript: links execute code or embed pages inside the browser "
                "instead of opening a website.", "url_structure")
            outcome = compute_score([finding], self.rules)
            result.findings = [finding]
            result.score, result.verdict = outcome.score, outcome.verdict
            result.url = result.final_url = truncate(raw, 200)
            result.notes = ["Not a web address: network analysis was skipped."]
            result.recommendation = recommend(result, self.rules)
        else:
            result.status = "error"
            result.error = f"{exc} - only http:// and https:// links can be analyzed"
        result.duration_ms = int((time.monotonic() - started) * 1000)
        return result

    # ---- batch ------------------------------------------------------------------------------------------------

    def scan_many(self, urls: Sequence[str], *, workers: int = 4,
                  on_result: Callable[[int, ScanResult], None] | None = None) -> list[ScanResult]:
        """Scan ``urls`` concurrently; results keep input order."""
        if workers <= 1 or len(urls) <= 1:
            out = []
            for index, url in enumerate(urls):
                res = self.scan(url)
                out.append(res)
                if on_result:
                    on_result(index, res)
            return out
        results: list[ScanResult | None] = [None] * len(urls)
        pool = ThreadPoolExecutor(max_workers=min(workers, len(urls)), thread_name_prefix="phishhunter")
        try:
            futures = {pool.submit(self.scan, url): i for i, url in enumerate(urls)}
            for future in as_completed(futures):
                index = futures[future]
                results[index] = future.result()
                if on_result:
                    on_result(index, results[index])  # type: ignore[arg-type]
        finally:
            pool.shutdown(wait=True, cancel_futures=True)
        return [r for r in results if r is not None]

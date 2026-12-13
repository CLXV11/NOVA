"""Mutable state passed through the analyzer pipeline for one URL."""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

import httpx

from phishhunter.core.models import FetchResult, Finding, HostIntel, PageInfo, ProviderStatus
from phishhunter.core.options import ScanOptions
from phishhunter.core.rules import Rules
from phishhunter.core.urlutils import ParsedURL

if TYPE_CHECKING:  # pragma: no cover
    from phishhunter.core.netguard import DnsClient


@dataclass
class Services:
    """Injectable dependencies (real ones by default; fakes in tests)."""

    dns_factory: Callable[[ScanOptions], DnsClient] | None = None
    transport: httpx.BaseTransport | None = None
    intel_transport: httpx.BaseTransport | None = None


@dataclass
class AnalysisContext:
    parsed: ParsedURL
    rules: Rules
    options: ScanOptions
    services: Services
    deadline: float = field(default_factory=lambda: time.monotonic() + 60.0)
    findings: list[Finding] = field(default_factory=list)
    fetch: FetchResult | None = None
    final_parsed: ParsedURL | None = None
    hosts: dict[str, HostIntel] = field(default_factory=dict)
    page: PageInfo | None = None
    dns: DnsClient | None = None
    trusted: bool = False
    official_brand: str | None = None
    impersonated_brands: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    intel: list[ProviderStatus] = field(default_factory=list)

    @property
    def time_left(self) -> float:
        return max(0.0, self.deadline - time.monotonic())

    @property
    def page_registrable(self) -> str | None:
        """Registrable domain of the page that was actually reached."""
        target = self.final_parsed or self.parsed
        return target.registrable or target.host

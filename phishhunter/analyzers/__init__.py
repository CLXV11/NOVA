"""Analyzer plug-in contract."""

from __future__ import annotations

from typing import TYPE_CHECKING, Protocol

if TYPE_CHECKING:  # pragma: no cover
    from phishhunter.core.context import AnalysisContext
    from phishhunter.core.models import Finding


class AnalyzerSkipped(Exception):
    """Raised by an analyzer that cannot run (e.g. network disabled); not an error."""


class Analyzer(Protocol):
    """Every analyzer exposes a name, whether it needs the network, and ``analyze``."""

    name: str
    needs_network: bool

    def analyze(self, ctx: AnalysisContext) -> list[Finding]: ...

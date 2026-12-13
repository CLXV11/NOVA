"""Run-time configuration for a scan."""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_USER_AGENT = "Mozilla/5.0 (compatible; PhishHunter/1.0; defensive-link-analysis)"


@dataclass(frozen=True, slots=True)
class ScanOptions:
    """Immutable knobs controlling what a scan does and how safely it does it."""

    mode: str = "fast"  # fast = offline heuristics only, deep = network + DNS + TLS + HTML
    timeout: float = 8.0
    max_redirects: int = 8
    max_content_bytes: int = 2 * 1024 * 1024
    deadline: float = 60.0
    offline: bool = False
    intel: bool = True
    rdap: bool = True
    allow_private: bool = False
    follow_meta_refresh: bool = True
    assume_scheme: str = "https"
    user_agent: str = DEFAULT_USER_AGENT
    dns_servers: tuple[str, ...] = ()
    ca_bundle: str | None = None
    blocklists: tuple[Path, ...] = ()
    allowlists: tuple[Path, ...] = ()
    env: Mapping[str, str] = field(default_factory=lambda: dict(os.environ))

    @property
    def network_enabled(self) -> bool:
        """True when this run may touch the network at all."""
        return self.mode == "deep" and not self.offline

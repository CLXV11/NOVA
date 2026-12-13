"""Machine-readable JSON export."""

from __future__ import annotations

import json
import os
import sys
import tempfile
from collections import Counter
from collections.abc import Sequence
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from phishhunter import __version__
from phishhunter.core.models import ScanResult
from phishhunter.core.text import defang_url

SCHEMA_VERSION = 1


def result_to_dict(result: ScanResult) -> dict[str, Any]:
    """Serialize one result (response bodies are never included)."""
    fetch = None
    if result.fetch is not None:
        fetch = asdict(result.fetch)
        fetch.pop("body", None)
        fetch["body_bytes_analyzed"] = result.fetch.bytes_read
    return {
        "input": result.input,
        "status": result.status,
        "error": result.error,
        "url": result.url,
        "url_defanged": defang_url(result.url) if result.url else "",
        "final_url": result.final_url,
        "final_url_defanged": defang_url(result.final_url) if result.final_url else "",
        "mode": result.mode,
        "score": result.score,
        "verdict": result.verdict.value if result.verdict else None,
        "verdict_label": result.verdict.label if result.verdict else None,
        "trusted_domain": result.trusted,
        "official_brand": result.official_brand,
        "impersonated_brands": result.impersonated_brands,
        "findings": [{**asdict(f), "severity": f.severity.value} for f in result.findings],
        "redirect_chain": fetch["chain"] if fetch else [],
        "fetch": fetch,
        "hosts": {host: asdict(info) for host, info in result.hosts.items()},
        "page": asdict(result.page) if result.page else None,
        "threat_intel": [asdict(s) for s in result.intel],
        "analyzers": [asdict(a) for a in result.analyzers],
        "notes": result.notes,
        "recommendation": result.recommendation,
        "duration_ms": result.duration_ms,
        "timestamp": result.timestamp,
    }


def build_report(results: Sequence[ScanResult]) -> dict[str, Any]:
    """Wrap results with a small summary and tool metadata."""
    counts = Counter(r.verdict.value if r.verdict else "error" for r in results)
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": "phishhunter",
        "version": __version__,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "summary": {"total": len(results), "high": counts["high"], "medium": counts["medium"],
                    "low": counts["low"], "errors": counts["error"]},
        "results": [result_to_dict(r) for r in results],
    }


def write_json(report: dict[str, Any], destination: str) -> None:
    """Write ``report`` to ``destination`` ('-' = stdout) atomically."""
    text = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if destination == "-":
        sys.stdout.write(text)
        sys.stdout.flush()
        return
    target = Path(destination)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(target.parent), prefix=f".{target.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.replace(tmp, target)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise

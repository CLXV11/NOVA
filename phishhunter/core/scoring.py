"""Risk scoring: combines findings into a 0-100 score and a verdict, with false-positive guards."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from phishhunter.core.models import Finding, ScanResult, Verdict
from phishhunter.core.rules import Rules


@dataclass(frozen=True, slots=True)
class ScoreOutcome:
    score: int
    verdict: Verdict
    notes: tuple[str, ...]


def compute_score(findings: Sequence[Finding], rules: Rules, *, trusted: bool = False) -> ScoreOutcome:
    """Combine ``findings`` with a noisy-OR model.

    * Each signal is an independent chance that the URL is malicious
      (``1 - prod(1 - w)``), so many weak hints add up but one weak hint never
      reaches HIGH by itself.
    * Repeated findings of the same category count with diminishing weight.
    * HIGH needs corroboration: two signal categories, or one critical signal.
    * On official/allow-listed domains, minor naming heuristics are ignored.
    """
    cfg = rules.scoring
    notes: list[str] = []
    considered = [f for f in findings if f.weight > 0]
    if trusted:
        kept = [f for f in considered if not (f.category in ("structure", "domain") and f.weight <= cfg.trusted_ignore_max_weight)]
        if len(kept) != len(considered):
            notes.append("Official or allow-listed domain: minor naming heuristics were ignored.")
        considered = kept
    by_category: dict[str, list[int]] = {}
    for finding in considered:
        by_category.setdefault(finding.category, []).append(finding.weight)
    survive = 1.0
    for weights in by_category.values():
        for index, weight in enumerate(sorted(weights, reverse=True)):
            factor = cfg.diminishing[min(index, len(cfg.diminishing) - 1)]
            survive *= 1.0 - min(weight * factor, 100.0) / 100.0
    score = round((1.0 - survive) * 100)
    categories = {f.category for f in considered if f.weight >= 10}
    critical = any(f.weight >= cfg.critical_bypass_weight for f in considered)
    if score >= rules.thresholds.high and not (critical or len(categories) >= cfg.high_requires_categories):
        score = rules.thresholds.high - 1
        notes.append("Score held below HIGH: signals come from a single category and are not corroborated.")
    if score >= rules.thresholds.high:
        verdict = Verdict.HIGH
    elif score >= rules.thresholds.medium:
        verdict = Verdict.MEDIUM
    else:
        verdict = Verdict.LOW
    return ScoreOutcome(score, verdict, tuple(notes))


def recommend(result: ScanResult, rules: Rules) -> str:
    """Plain-language next steps for the user, tailored to the verdict and evidence."""
    verdict = result.verdict
    ids = {f.rule_id for f in result.findings}
    parts: list[str] = []
    if verdict is Verdict.HIGH:
        parts.append("Do NOT open this link or enter any password, code or payment details.")
        parts.append("If you already did: change that account's password from a trusted device, turn on two-factor "
                     "authentication, and contact the real service through its official app or website.")
        parts.append("Report it to the impersonated company, your IT/security team, or Google Safe Browsing.")
    elif verdict is Verdict.MEDIUM:
        parts.append("Treat this link as untrusted. Do not enter credentials or payment details on it.")
        parts.append("Reach the service by typing its official address yourself, and verify the message with its "
                     "sender through another channel.")
    else:
        parts.append("No strong phishing indicators were found, but no scan can prove a link is safe.")
        parts.append("Check the domain before signing in and keep two-factor authentication enabled.")
        if result.mode == "fast" and result.status == "ok":
            parts.append("Run deep mode (-m deep) to inspect redirects, DNS, TLS and page content.")
    if any(i.startswith("net.content.download") for i in ids):
        parts.append("Do not run or open the file this link downloads.")
    for key in result.impersonated_brands[:2]:
        brand = rules.brand_map.get(key)
        if brand:
            official = brand.primary
            parts.append(f"The real {key} website is {official}; open it directly instead.")
    return " ".join(parts)

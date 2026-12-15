"""Loading and validation of the external rules file (config/rules.json)."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from functools import cached_property
from importlib import resources
from pathlib import Path
from typing import Any

MAX_RULES_BYTES = 4 * 1024 * 1024


class RulesError(ValueError):
    """The rules file is missing, malformed or contains invalid values."""


@dataclass(frozen=True)
class Brand:
    key: str
    tokens: tuple[str, ...]
    domains: frozenset[str]
    primary: str = ""

    def official_hint(self, count: int = 2) -> str:
        """Primary official domain first, then the shortest others (for evidence text)."""
        rest = sorted((d for d in self.domains if d != self.primary), key=lambda d: (len(d), d))
        return ", ".join([self.primary, *rest][:count])


@dataclass(frozen=True)
class Keyword:
    word: str
    weight: int
    category: str


@dataclass(frozen=True)
class HostingPlatform:
    domain: str
    weight: int
    label: str
    path_prefix: str = ""


@dataclass(frozen=True)
class PatternRule:
    regex: re.Pattern[str]
    weight: int
    label: str


@dataclass(frozen=True)
class Thresholds:
    medium: int
    high: int


@dataclass(frozen=True)
class ScoringConfig:
    diminishing: tuple[float, ...]
    high_requires_categories: int
    critical_bypass_weight: int
    trusted_ignore_max_weight: int
    strong_signal_weight: int = 25
    high_requires_strong_signals: int = 3
    not_corroborating_rules: frozenset[str] = frozenset({"html.form.sensitive_field", "html.form.password"})


@dataclass(frozen=True)
class Limits:
    timeout_seconds: float
    max_redirects: int
    max_content_bytes: int


@dataclass(frozen=True)
class Rules:
    """Immutable, validated detection rules."""

    version: str
    source: str
    thresholds: Thresholds
    scoring: ScoringConfig
    limits: Limits
    brands: tuple[Brand, ...]
    keywords: tuple[Keyword, ...]
    suspicious_tlds: dict[str, int]
    shorteners: frozenset[str]
    hosting_platforms: tuple[HostingPlatform, ...]
    executable_extensions: frozenset[str]
    macro_extensions: frozenset[str]
    archive_extensions: frozenset[str]
    redirect_params: frozenset[str]
    sensitive_fields: tuple[PatternRule, ...]
    exfil_patterns: tuple[PatternRule, ...]

    @cached_property
    def keyword_map(self) -> dict[str, Keyword]:
        return {k.word: k for k in self.keywords}

    @cached_property
    def domain_to_brands(self) -> dict[str, tuple[str, ...]]:
        mapping: dict[str, list[str]] = {}
        for brand in self.brands:
            for domain in brand.domains:
                mapping.setdefault(domain, []).append(brand.key)
        return {d: tuple(keys) for d, keys in mapping.items()}

    @cached_property
    def brand_map(self) -> dict[str, Brand]:
        return {b.key: b for b in self.brands}

    def official_brands(self, registrable: str | None) -> tuple[str, ...]:
        """Brand keys whose official domain list contains registrable."""
        return self.domain_to_brands.get(registrable or "", ())

    def same_family(self, first: str | None, second: str | None) -> bool:
        """True when both domains belong to the same brand (e.g. live.com / microsoft.com)."""
        if not first or not second:
            return False
        if first == second:
            return True
        return bool(set(self.official_brands(first)) & set(self.official_brands(second))) or any(
            first in b.domains and second in b.domains for b in self.brands
        )

    def platform_for(self, host: str, path: str) -> HostingPlatform | None:
        """Best matching free-hosting / user-content platform for host + path."""
        best: HostingPlatform | None = None
        for platform in self.hosting_platforms:
            if host == platform.domain or host.endswith("." + platform.domain):
                if platform.path_prefix and not path.lower().startswith(platform.path_prefix):
                    continue
                if best is None or platform.weight > best.weight:
                    best = platform
        return best


def _fail(message: str) -> RulesError:
    return RulesError(message)


def _get(data: dict[str, Any], key: str, kind: type | tuple[type, ...], where: str = "rules") -> Any:
    if key not in data:
        raise _fail(f"{where}: missing key '{key}'")
    value = data[key]
    if isinstance(value, bool) or not isinstance(value, kind):
        raise _fail(f"{where}.{key}: expected {kind}, got {type(value).__name__}")
    return value


def _weight(value: Any, where: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 100:
        raise _fail(f"{where}: weight must be an integer between 0 and 100")
    return value


def _str_list(data: dict[str, Any], key: str) -> list[str]:
    items = _get(data, key, list)
    if not all(isinstance(i, str) and i for i in items):
        raise _fail(f"rules.{key}: expected a list of non-empty strings")
    return [i.lower() for i in items]


def _patterns(items: Any, where: str) -> tuple[PatternRule, ...]:
    if not isinstance(items, list):
        raise _fail(f"{where}: expected a list")
    out: list[PatternRule] = []
    for index, item in enumerate(items):
        spot = f"{where}[{index}]"
        if not isinstance(item, dict):
            raise _fail(f"{spot}: expected an object")
        pattern = _get(item, "pattern", str, spot)
        try:
            regex = re.compile(pattern, re.IGNORECASE)
        except re.error as exc:
            raise _fail(f"{spot}.pattern: invalid regular expression ({exc})") from exc
        out.append(PatternRule(regex, _weight(item.get("weight"), spot), _get(item, "label", str, spot)))
    return tuple(out)


def parse_rules(data: Any, source: str = "<memory>") -> Rules:  # noqa: C901 - flat validation
    """Validate data (already decoded JSON) and build Rules."""
    if not isinstance(data, dict):
        raise _fail("rules file must contain a JSON object")

    thresholds_raw = _get(data, "thresholds", dict)
    medium = _weight(thresholds_raw.get("medium"), "thresholds.medium")
    high = _weight(thresholds_raw.get("high"), "thresholds.high")
    if not 0 < medium < high <= 100:
        raise _fail("thresholds: require 0 < medium < high <= 100")

    scoring_raw = _get(data, "scoring", dict)
    diminishing = _get(scoring_raw, "diminishing", list, "scoring")
    if not diminishing or not all(isinstance(x, (int, float)) and 0 < x <= 1 for x in diminishing):
        raise _fail("scoring.diminishing: expected a non-empty list of numbers in (0, 1]")
    scoring = ScoringConfig(
        tuple(float(x) for x in diminishing),
        int(_get(scoring_raw, "high_requires_categories", int, "scoring")),
        _weight(scoring_raw.get("critical_bypass_weight"), "scoring.critical_bypass_weight"),
        _weight(scoring_raw.get("trusted_ignore_max_weight"), "scoring.trusted_ignore_max_weight"),
        _weight(scoring_raw.get("strong_signal_weight", 25), "scoring.strong_signal_weight"),
        int(_get({"v": scoring_raw.get("high_requires_strong_signals", 3)}, "v", int, "scoring.high_requires_strong_signals")),
        frozenset(_str_list({"v": scoring_raw.get("not_corroborating_rules", ["html.form.sensitive_field", "html.form.password"])}, "v")),
    )

    limits_raw = _get(data, "limits", dict)
    limits = Limits(
        float(_get(limits_raw, "timeout_seconds", (int, float), "limits")),
        int(_get(limits_raw, "max_redirects", int, "limits")),
        int(_get(limits_raw, "max_content_bytes", int, "limits")),
    )
    if limits.timeout_seconds <= 0 or limits.max_redirects < 0 or limits.max_content_bytes <= 0:
        raise _fail("limits: timeout/max_content_bytes must be > 0 and max_redirects >= 0")

    keywords: list[Keyword] = []
    for category, words in _get(data, "keywords", dict).items():
        if not isinstance(words, dict):
            raise _fail(f"keywords.{category}: expected an object of word -> weight")
        for word, weight in words.items():
            keywords.append(Keyword(word.lower(), _weight(weight, f"keywords.{category}.{word}"), category))

    tlds_raw = _get(data, "suspicious_tlds", dict)
    tlds = {k.lower().lstrip("."): _weight(v, f"suspicious_tlds.{k}") for k, v in tlds_raw.items()}

    platforms: list[HostingPlatform] = []
    for index, item in enumerate(_get(data, "hosting_platforms", list)):
        spot = f"hosting_platforms[{index}]"
        if not isinstance(item, dict):
            raise _fail(f"{spot}: expected an object")
        platforms.append(HostingPlatform(
            _get(item, "domain", str, spot).lower(),
            _weight(item.get("weight"), spot),
            _get(item, "label", str, spot),
            str(item.get("path_prefix", "")).lower(),
        ))

    brands: list[Brand] = []
    for key, value in _get(data, "brands", dict).items():
        if not isinstance(value, dict):
            raise _fail(f"brands.{key}: expected an object")
        tokens = _str_list(value, "tokens")
        domains = _str_list(value, "domains")
        if not domains:
            raise _fail(f"brands.{key}: at least one official domain is required")
        brands.append(Brand(key.lower(), tuple(tokens), frozenset(domains), domains[0]))

    return Rules(
        version=str(_get(data, "version", str)),
        source=source,
        thresholds=Thresholds(medium, high),
        scoring=scoring,
        limits=limits,
        brands=tuple(brands),
        keywords=tuple(keywords),
        suspicious_tlds=tlds,
        shorteners=frozenset(_str_list(data, "url_shorteners")),
        hosting_platforms=tuple(platforms),
        executable_extensions=frozenset(_str_list(data, "executable_extensions")),
        macro_extensions=frozenset(_str_list(data, "macro_extensions")),
        archive_extensions=frozenset(_str_list(data, "archive_extensions")),
        redirect_params=frozenset(_str_list(data, "redirect_params")),
        sensitive_fields=_patterns(data.get("sensitive_fields"), "sensitive_fields"),
        exfil_patterns=_patterns(data.get("exfil_patterns"), "exfil_patterns"),
    )


def load_rules(path: str | Path | None = None) -> Rules:
    """Load rules from path or the bundled config/rules.json."""
    try:
        if path is None:
            text = (resources.files("phishhunter") / "config" / "rules.json").read_text(encoding="utf-8")
            source = "builtin"
        else:
            file = Path(path)
            if file.stat().st_size > MAX_RULES_BYTES:
                raise _fail(f"rules file larger than {MAX_RULES_BYTES} bytes")
            text = file.read_text(encoding="utf-8")
            source = str(file)
        return parse_rules(json.loads(text), source)
    except json.JSONDecodeError as exc:
        raise _fail(f"invalid JSON in rules file: {exc}") from exc
    except (OSError, UnicodeDecodeError) as exc:
        raise _fail(f"cannot read rules file: {exc}") from exc

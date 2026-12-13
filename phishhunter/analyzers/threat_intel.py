"""Threat-intelligence lookups (optional APIs) and offline block/allow lists.

API keys are read from the environment (``.env`` is loaded by the CLI) and are never
printed, logged or placed in error messages. Every provider degrades gracefully: a
missing key, rate limit or outage becomes a *skipped/error* status, never a crash.
"""

from __future__ import annotations

import base64
import re
import threading
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

import httpx

from phishhunter import __version__
from phishhunter.core.context import AnalysisContext
from phishhunter.core.models import Finding, ProviderStatus, make_finding
from phishhunter.core.urlutils import InvalidURLError, parse_url

MAX_LIST_BYTES = 32 * 1024 * 1024


class ListFileError(ValueError):
    """A block/allow list file cannot be read."""


@dataclass(frozen=True)
class ListFile:
    """Parsed block/allow list: bare domains, exact URLs and ``prefix*`` URLs."""

    path: str
    hosts: frozenset[str]
    urls: frozenset[str]
    prefixes: tuple[str, ...]

    def match(self, url: str) -> str | None:
        """Return the matching entry for ``url`` (or ``None``)."""
        try:
            parsed = parse_url(url)
        except InvalidURLError:
            return None
        host = parsed.host
        labels = host.split(".")
        for index in range(len(labels)):
            candidate = ".".join(labels[index:])
            if candidate in self.hosts:
                return candidate
        key = parsed.url.split("#", 1)[0]
        if key in self.urls:
            return key
        return next((p for p in self.prefixes if key.startswith(p)), None)


_LIST_CACHE: dict[tuple[str, int, int], ListFile] = {}
_LIST_LOCK = threading.Lock()


def load_list(path: str | Path) -> ListFile:
    """Load (and cache by mtime) a text list: ``example.com``, ``url:http://x/y`` or ``http://x/*``."""
    file = Path(path)
    try:
        stat = file.stat()
        if stat.st_size > MAX_LIST_BYTES:
            raise ListFileError(f"{file}: larger than {MAX_LIST_BYTES // (1024 * 1024)} MB")
        key = (str(file.resolve()), stat.st_mtime_ns, stat.st_size)
        with _LIST_LOCK:
            cached = _LIST_CACHE.get(key)
        if cached is not None:
            return cached
        text = file.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as exc:
        raise ListFileError(f"{file}: cannot read ({exc.__class__.__name__})") from exc
    hosts: set[str] = set()
    urls: set[str] = set()
    prefixes: list[str] = []
    for line in text.splitlines():
        entry = line.split("#", 1)[0].strip() if not line.lstrip().startswith(("http", "url:")) else line.strip()
        if not entry:
            continue
        if entry.lower().startswith("domain:"):
            hosts.add(entry[7:].strip().lower().lstrip("*.").lstrip("."))
        elif entry.lower().startswith("url:") or "://" in entry or "/" in entry:
            value = entry[4:].strip() if entry.lower().startswith("url:") else entry
            wildcard = value.endswith("*")
            try:
                normalized = parse_url(value.rstrip("*")).url.split("#", 1)[0]
            except InvalidURLError:
                continue
            (prefixes.append(normalized) if wildcard else urls.add(normalized))
        else:
            hosts.add(entry.lower().lstrip("*.").lstrip("."))
    loaded = ListFile(str(file), frozenset(hosts), frozenset(urls), tuple(prefixes))
    with _LIST_LOCK:
        _LIST_CACHE[key] = loaded
    return loaded


@dataclass
class ProviderOutcome:
    status: str  # clean | listed | skipped | error
    detail: str = ""
    findings: list[Finding] = field(default_factory=list)


def _first_key(env: Mapping[str, str], *names: str) -> str | None:
    for name in names:
        value = env.get(name, "").strip()
        if value:
            return value
    return None


def _finding(rule: str, title: str, weight: int, evidence: str, why: str) -> Finding:
    return make_finding(rule, title, "intel", weight, evidence, why, "threat_intel")


class VirusTotal:
    name = "VirusTotal"
    key_names = ("VT_API_KEY", "VIRUSTOTAL_API_KEY")

    def check(self, urls: Sequence[str], client: httpx.Client, key: str) -> ProviderOutcome:
        known = False
        for url in urls:
            uid = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
            response = client.get(f"https://www.virustotal.com/api/v3/urls/{uid}", headers={"x-apikey": key})
            if response.status_code == 404:
                continue
            if response.status_code == 429:
                return ProviderOutcome("error", "rate limit reached (free tier allows 4 requests/minute)")
            if response.status_code in (401, 403):
                return ProviderOutcome("error", "authentication failed (check VT_API_KEY)")
            if response.status_code != 200:
                return ProviderOutcome("error", f"unexpected HTTP {response.status_code}")
            try:
                stats = response.json()["data"]["attributes"]["last_analysis_stats"]
                malicious, suspicious = int(stats.get("malicious", 0)), int(stats.get("suspicious", 0))
                total = sum(int(v) for v in stats.values())
            except (ValueError, KeyError, TypeError, AttributeError):
                return ProviderOutcome("error", "unreadable response")
            known = True
            if malicious or suspicious >= 2:
                weight = 65 if malicious >= 3 else 35 if malicious else 20
                detail = f"{malicious} malicious / {suspicious} suspicious of {total} engines"
                return ProviderOutcome("listed", detail, [_finding(
                    "intel.virustotal", "Flagged by VirusTotal engines", weight, detail,
                    "Multiple independent security vendors classify this URL as malicious or suspicious.")])
        return ProviderOutcome("clean", "no detections" if known else "no record (never scanned)")


class URLhaus:
    name = "URLhaus"
    key_names = ("URLHAUS_AUTH_KEY", "ABUSECH_AUTH_KEY")

    def check(self, urls: Sequence[str], client: httpx.Client, key: str) -> ProviderOutcome:
        for url in urls:
            response = client.post("https://urlhaus-api.abuse.ch/v1/url/", data={"url": url}, headers={"Auth-Key": key})
            if response.status_code in (401, 403):
                return ProviderOutcome("error", "authentication failed (check URLHAUS_AUTH_KEY)")
            if response.status_code == 429:
                return ProviderOutcome("error", "rate limit reached")
            if response.status_code != 200:
                return ProviderOutcome("error", f"unexpected HTTP {response.status_code}")
            try:
                data = response.json()
                state = data.get("query_status")
            except (ValueError, AttributeError):
                return ProviderOutcome("error", "unreadable response")
            if state == "ok":
                online = data.get("url_status") == "online"
                raw_threat = str(data.get("threat") or "")
                threat = raw_threat if re.fullmatch(r"[a-z_ ]{1,40}", raw_threat) else "malware distribution"
                detail = f"{threat} ({'online' if online else 'offline'})"
                return ProviderOutcome("listed", detail, [_finding(
                    "intel.urlhaus", "Listed in the URLhaus malware-URL database", 70 if online else 55, detail,
                    "abuse.ch URLhaus tracks URLs that distribute malware; this URL is in its database.")])
            if state not in ("no_results", "invalid_url", "invalid_host"):
                return ProviderOutcome("error", "unexpected response from URLhaus")
        return ProviderOutcome("clean", "not listed")


class SafeBrowsing:
    name = "Google Safe Browsing"
    key_names = ("GSB_API_KEY", "GOOGLE_SAFE_BROWSING_API_KEY")
    _THREATS = ("MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION")

    def check(self, urls: Sequence[str], client: httpx.Client, key: str) -> ProviderOutcome:
        body = {
            "client": {"clientId": "phishhunter", "clientVersion": __version__},
            "threatInfo": {
                "threatTypes": list(self._THREATS), "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"], "threatEntries": [{"url": u} for u in urls],
            },
        }
        response = client.post("https://safebrowsing.googleapis.com/v4/threatMatches:find", params={"key": key}, json=body)
        if response.status_code in (400, 401, 403):
            return ProviderOutcome("error", "request rejected (check GSB_API_KEY and that the API is enabled)")
        if response.status_code == 429:
            return ProviderOutcome("error", "quota exceeded")
        if response.status_code != 200:
            return ProviderOutcome("error", f"unexpected HTTP {response.status_code}")
        try:
            matches = response.json().get("matches") or []
            kinds = sorted({t if (t := str(m.get("threatType", ""))) in self._THREATS else "UNKNOWN" for m in matches})
        except (ValueError, AttributeError):
            return ProviderOutcome("error", "unreadable response")
        if not matches:
            return ProviderOutcome("clean", "no match")
        weight = 80 if {"SOCIAL_ENGINEERING", "MALWARE"} & set(kinds) else 60
        detail = ", ".join(kinds)
        return ProviderOutcome("listed", detail, [_finding(
            "intel.safebrowsing", "Flagged by Google Safe Browsing", weight, detail,
            "Google's Safe Browsing list marks this URL as dangerous (phishing, malware or unwanted software).")])


PROVIDERS = (VirusTotal(), URLhaus(), SafeBrowsing())


class ThreatIntelAnalyzer:
    """Local block-lists (always) plus optional online reputation APIs (deep mode)."""

    name = "threat_intel"
    needs_network = False

    def analyze(self, ctx: AnalysisContext) -> list[Finding]:
        findings: list[Finding] = []
        urls = [ctx.parsed.url.split("#", 1)[0]]
        if ctx.fetch and ctx.fetch.final_url and ctx.fetch.final_url.split("#", 1)[0] not in urls:
            urls.append(ctx.fetch.final_url.split("#", 1)[0])

        for path in ctx.options.blocklists:
            listed = load_list(path)
            for url in urls:
                entry = listed.match(url)
                if entry:
                    findings.append(_finding("intel.blocklist", "Listed in your local blocklist", 70,
                                             f"{entry} ({Path(listed.path).name})",
                                             "This domain/URL is in a blocklist you supplied."))
                    break
        if ctx.options.blocklists:
            ctx.intel.append(ProviderStatus("Local blocklist", "listed" if findings else "clean",
                                            f"{len(ctx.options.blocklists)} file(s) checked"))

        online = ctx.options.network_enabled and ctx.options.intel
        client: httpx.Client | None = None
        try:
            for provider in PROVIDERS:
                key = _first_key(ctx.options.env, *provider.key_names)
                if not ctx.options.network_enabled:
                    ctx.intel.append(ProviderStatus(provider.name, "skipped", "offline / fast mode"))
                elif not ctx.options.intel:
                    ctx.intel.append(ProviderStatus(provider.name, "skipped", "disabled (--no-intel)"))
                elif key is None:
                    ctx.intel.append(ProviderStatus(provider.name, "skipped", f"no API key (set {provider.key_names[0]})"))
                elif ctx.time_left <= 0:
                    ctx.intel.append(ProviderStatus(provider.name, "skipped", "scan deadline reached"))
                else:
                    if client is None:
                        client = httpx.Client(transport=ctx.services.intel_transport,
                                              timeout=httpx.Timeout(min(ctx.options.timeout, max(1.0, ctx.time_left))),
                                              follow_redirects=False)
                    outcome = self._run(provider, urls, client, key)
                    ctx.intel.append(ProviderStatus(provider.name, outcome.status, outcome.detail))
                    findings.extend(outcome.findings)
        finally:
            if client is not None:
                client.close()
        del online
        return findings

    @staticmethod
    def _run(provider: VirusTotal | URLhaus | SafeBrowsing, urls: Sequence[str], client: httpx.Client, key: str) -> ProviderOutcome:
        try:
            return provider.check(urls, client, key)
        except httpx.TimeoutException:
            return ProviderOutcome("error", "request timed out")
        except httpx.HTTPError as exc:
            return ProviderOutcome("error", f"network error ({type(exc).__name__})")

from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from phishhunter.analyzers import AnalyzerSkipped
from phishhunter.analyzers.domain_age import DomainAgeAnalyzer, lookup_age
from phishhunter.analyzers.threat_intel import ListFileError, ThreatIntelAnalyzer, load_list
from phishhunter.core.context import AnalysisContext, Services
from phishhunter.core.models import FetchResult
from phishhunter.core.urlutils import parse_url

SECRET = "sk-SUPER-SECRET-KEY-123"


def make_ctx(rules, options, url, handler=None, final_url=None):
    services = Services(intel_transport=httpx.MockTransport(handler) if handler else None)
    ctx = AnalysisContext(parse_url(url), rules, options, services, deadline=time.monotonic() + 30)
    if final_url:
        ctx.fetch = FetchResult(final_url=final_url)
        ctx.final_parsed = parse_url(final_url)
    return ctx


def statuses(ctx):
    return {s.name: s for s in ctx.intel}


def everything_text(ctx, findings):
    return json.dumps([[s.name, s.status, s.detail] for s in ctx.intel] + [[f.evidence, f.title, f.explanation] for f in findings])


def run(rules, lab_options, handler, env=None, **kw):
    options = lab_options(intel=True, env=env if env is not None else {"VT_API_KEY": SECRET, "URLHAUS_AUTH_KEY": SECRET, "GSB_API_KEY": SECRET}, allow_private=False, **kw)
    ctx = make_ctx(rules, options, "https://evil.example.com/login", handler)
    findings = ThreatIntelAnalyzer().analyze(ctx)
    return ctx, findings


def router(vt=None, urlhaus=None, gsb=None):
    def handler(request: httpx.Request) -> httpx.Response:
        host = request.url.host
        if host == "www.virustotal.com":
            return vt(request) if vt else httpx.Response(404)
        if host == "urlhaus-api.abuse.ch":
            return urlhaus(request) if urlhaus else httpx.Response(200, json={"query_status": "no_results"})
        if host == "safebrowsing.googleapis.com":
            return gsb(request) if gsb else httpx.Response(200, json={})
        return httpx.Response(500)
    return handler


def test_all_clean(rules, lab_options):
    ctx, findings = run(rules, lab_options, router())
    assert not findings and {s.status for s in ctx.intel} == {"clean"}
    assert statuses(ctx)["VirusTotal"].detail.startswith("no record")


def test_virustotal_detection_and_request_shape(rules, lab_options):
    seen = {}

    def vt(request):
        seen["key"], seen["path"] = request.headers["x-apikey"], request.url.path
        return httpx.Response(200, json={"data": {"attributes": {"last_analysis_stats": {"malicious": 7, "suspicious": 1, "harmless": 60, "undetected": 20}}}})

    ctx, findings = run(rules, lab_options, router(vt=vt))
    assert seen["key"] == SECRET and seen["path"].startswith("/api/v3/urls/") and "=" not in seen["path"]
    f = next(f for f in findings if f.rule_id == "intel.virustotal")
    assert f.weight == 65 and "7 malicious" in f.evidence and statuses(ctx)["VirusTotal"].status == "listed"


@pytest.mark.parametrize(("stats", "weight"), [({"malicious": 1}, 35), ({"suspicious": 3}, 20)])
def test_virustotal_weights(rules, lab_options, stats, weight):
    handler = router(vt=lambda r: httpx.Response(200, json={"data": {"attributes": {"last_analysis_stats": stats}}}))
    _, findings = run(rules, lab_options, handler)
    assert [f.weight for f in findings] == [weight]


def test_virustotal_single_suspicious_is_ignored(rules, lab_options):
    handler = router(vt=lambda r: httpx.Response(200, json={"data": {"attributes": {"last_analysis_stats": {"suspicious": 1, "harmless": 70}}}}))
    ctx, findings = run(rules, lab_options, handler)
    assert not findings and statuses(ctx)["VirusTotal"].status == "clean"


def test_urlhaus_listed(rules, lab_options):
    seen = {}

    def urlhaus(request):
        seen["auth"], seen["body"] = request.headers["auth-key"], request.content.decode()
        return httpx.Response(200, json={"query_status": "ok", "url_status": "online", "threat": "malware_download"})

    ctx, findings = run(rules, lab_options, router(urlhaus=urlhaus))
    assert seen["auth"] == SECRET and "url=https%3A%2F%2Fevil.example.com%2Flogin" in seen["body"]
    f = next(f for f in findings if f.rule_id == "intel.urlhaus")
    assert f.weight == 70 and "malware_download" in f.evidence


def test_urlhaus_offline_entry_scores_lower(rules, lab_options):
    _, findings = run(rules, lab_options, router(urlhaus=lambda r: httpx.Response(200, json={"query_status": "ok", "url_status": "offline", "threat": "malware_download"})))
    assert findings[0].weight == 55


def test_safe_browsing_match_and_body(rules, lab_options):
    seen = {}

    def gsb(request):
        seen["body"], seen["key"] = json.loads(request.content), request.url.params["key"]
        return httpx.Response(200, json={"matches": [{"threatType": "SOCIAL_ENGINEERING"}]})

    ctx, findings = run(rules, lab_options, router(gsb=gsb))
    assert seen["key"] == SECRET and seen["body"]["threatInfo"]["threatEntries"] == [{"url": "https://evil.example.com/login"}]
    assert "SOCIAL_ENGINEERING" in seen["body"]["threatInfo"]["threatTypes"]
    f = next(f for f in findings if f.rule_id == "intel.safebrowsing")
    assert f.weight == 80 and statuses(ctx)["Google Safe Browsing"].status == "listed"


@pytest.mark.parametrize("response", [
    httpx.Response(401), httpx.Response(403), httpx.Response(429), httpx.Response(500), httpx.Response(200, content=b"<html>"), httpx.Response(200, json=[1, 2]),
])
def test_provider_failures_degrade_to_error_status(rules, lab_options, response):
    ctx, findings = run(rules, lab_options, router(vt=lambda r: response, urlhaus=lambda r: response, gsb=lambda r: response))
    assert not findings and {s.status for s in ctx.intel} == {"error"} and all(s.detail for s in ctx.intel)


def test_network_exceptions_are_contained(rules, lab_options):
    def boom(request):
        raise httpx.ConnectError("no route to host https://x?key=" + SECRET)

    def slow(request):
        raise httpx.ReadTimeout("slow")

    ctx, findings = run(rules, lab_options, router(vt=boom, urlhaus=slow, gsb=boom))
    assert not findings and {s.status for s in ctx.intel} == {"error"}
    assert SECRET not in everything_text(ctx, findings)


def test_api_keys_never_leak_into_results(rules, lab_options):
    ctx, findings = run(rules, lab_options, router(
        vt=lambda r: httpx.Response(403, text=SECRET),
        urlhaus=lambda r: httpx.Response(200, json={"query_status": SECRET}),
        gsb=lambda r: httpx.Response(400, text=SECRET)))
    assert SECRET not in everything_text(ctx, findings)


def test_missing_keys_and_disabled_modes(rules, lab_options):
    ctx, _ = run(rules, lab_options, router(), env={})
    assert {s.status for s in ctx.intel} == {"skipped"} and "VT_API_KEY" in statuses(ctx)["VirusTotal"].detail
    ctx2 = make_ctx(rules, lab_options(intel=False, env={"VT_API_KEY": "k"}), "https://e.example.com/")
    ThreatIntelAnalyzer().analyze(ctx2)
    assert "disabled" in statuses(ctx2)["VirusTotal"].detail
    ctx3 = make_ctx(rules, lab_options(mode="fast", env={"VT_API_KEY": "k"}), "https://e.example.com/")
    ThreatIntelAnalyzer().analyze(ctx3)
    assert "fast" in statuses(ctx3)["VirusTotal"].detail
    ctx4 = make_ctx(rules, lab_options(offline=True, env={"VT_API_KEY": "k"}), "https://e.example.com/")
    ThreatIntelAnalyzer().analyze(ctx4)
    assert {s.status for s in ctx4.intel} == {"skipped"}


def test_both_original_and_final_urls_are_checked(rules, lab_options):
    queried = []

    def vt(request):
        queried.append(request.url.path)
        return httpx.Response(404)

    options = lab_options(intel=True, env={"VT_API_KEY": "k"})
    ctx = make_ctx(rules, options, "https://short.example.com/a", router(vt=vt), final_url="https://dest.example.org/x#frag")
    ThreatIntelAnalyzer().analyze(ctx)
    assert len(queried) == 2 and len(set(queried)) == 2


# ---- local lists -----------------------------------------------------------------------------------------------


@pytest.fixture
def blocklist(tmp_path):
    path = tmp_path / "block.txt"
    path.write_text("# comment\nevil.example\n\ndomain:*.bad.test\nhttp://exact.example/path\nhttps://prefix.example/kit/*\nURL:https://x.example/p # trailing\n", encoding="utf-8")
    return path


@pytest.mark.parametrize(("url", "hit"), [
    ("https://evil.example/anything", True), ("https://sub.evil.example/", True), ("https://deep.sub.bad.test/", True),
    ("http://exact.example/path", True), ("http://exact.example/path#frag", True), ("http://exact.example/other", False),
    ("https://prefix.example/kit/login.php?x=1", True), ("https://prefix.example/other", False),
    ("https://notevil.example/", False), ("https://example.com/", False),
])
def test_blocklist_matching(blocklist, url, hit):
    assert (load_list(blocklist).match(url) is not None) is hit


def test_blocklist_hit_is_critical(rules, lab_options, blocklist):
    ctx = make_ctx(rules, lab_options(blocklists=(blocklist,), mode="fast"), "https://login.evil.example/x")
    findings = ThreatIntelAnalyzer().analyze(ctx)
    assert findings[0].rule_id == "intel.blocklist" and findings[0].weight == 70 and "block.txt" in findings[0].evidence
    assert statuses(ctx)["Local blocklist"].status == "listed"


def test_list_cache_reloads_on_change_and_errors_are_clear(tmp_path):
    path = tmp_path / "l.txt"
    path.write_text("a.example\n")
    assert load_list(path).match("https://a.example/") and not load_list(path).match("https://b.example/")
    time.sleep(0.01)
    path.write_text("b.example\n")
    assert load_list(path).match("https://b.example/")
    with pytest.raises(ListFileError):
        load_list(tmp_path / "missing.txt")
    path.write_bytes(b"\xff\xfe\x00bad")
    with pytest.raises(ListFileError):
        load_list(path)


# ---- RDAP / domain age -----------------------------------------------------------------------------------------


def rdap_handler(created: str | None, calls: list[str] | None = None, status: int = 200):
    def handler(request: httpx.Request) -> httpx.Response:
        if calls is not None:
            calls.append(str(request.url))
        if request.url.host == "data.iana.org":
            return httpx.Response(200, json={"services": [[["com", "net"], ["http://insecure.example/", "https://rdap.example/"]]]})
        if request.url.host == "rdap.example":
            if status != 200:
                return httpx.Response(status)
            events = [{"eventAction": "last changed", "eventDate": "2024-01-01T00:00:00Z"}]
            if created:
                events.append({"eventAction": "registration", "eventDate": created})
            return httpx.Response(200, json={"events": events})
        return httpx.Response(500)
    return handler


def iso(days_ago: float) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")


@pytest.mark.parametrize(("days", "weight"), [(2, 30), (20, 22), (60, 10), (120, 4), (400, None)])
def test_domain_age_tiers(rules, lab_options, days, weight):
    ctx = make_ctx(rules, lab_options(rdap=True), "https://fresh-example.com/", rdap_handler(iso(days)))
    findings = DomainAgeAnalyzer().analyze(ctx)
    assert [f.weight for f in findings] == ([weight] if weight else [])
    assert ctx.hosts["fresh-example.com"].age.age_days in (days, days - 1, days + 0)


def test_age_lookup_errors_are_contained():
    def client(handler):
        return httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=True)

    assert "not found" in lookup_age("x.com", client(rdap_handler(None, status=404))).error
    assert "rate limit" in lookup_age("x.com", client(rdap_handler(None, status=429))).error
    assert "no registration date" in lookup_age("x.com", client(rdap_handler(None))).error
    assert "no RDAP service" in lookup_age("x.zzz", client(rdap_handler(None))).error

    def timeout(request):
        raise httpx.ConnectTimeout("t")

    assert "timed out" in lookup_age("x.com", client(timeout)).error


def test_bootstrap_is_cached_and_https_preferred(rules, lab_options):
    calls: list[str] = []
    handler = rdap_handler(iso(500), calls)
    for host in ("one-example.com", "two-example.net"):
        DomainAgeAnalyzer().analyze(make_ctx(rules, lab_options(rdap=True), f"https://{host}/", handler))
    assert sum("dns.json" in c for c in calls) == 1
    assert all(c.startswith("https://") for c in calls) and "insecure.example" not in " ".join(calls)


def test_age_skips_official_ip_platform_and_disabled(rules, lab_options):
    for url in ("https://www.paypal.com/", "http://8.8.8.8/", "https://foo.web.app/"):
        with pytest.raises(AnalyzerSkipped):
            DomainAgeAnalyzer().analyze(make_ctx(rules, lab_options(rdap=True), url, rdap_handler(iso(1))))
    with pytest.raises(AnalyzerSkipped):
        DomainAgeAnalyzer().analyze(make_ctx(rules, lab_options(rdap=False), "https://x-example.com/", rdap_handler(iso(1))))
    with pytest.raises(AnalyzerSkipped):
        DomainAgeAnalyzer().analyze(make_ctx(rules, lab_options(offline=True), "https://x-example.com/", rdap_handler(iso(1))))

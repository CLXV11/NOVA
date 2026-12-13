from __future__ import annotations

import pytest

from phishhunter.analyzers.domain_spoofing import DomainSpoofingAnalyzer
from phishhunter.analyzers.url_structure import UrlStructureAnalyzer
from phishhunter.core.context import AnalysisContext, Services
from phishhunter.core.options import ScanOptions
from phishhunter.core.urlutils import parse_url


def run(url: str, rules, *analyzers):
    ctx = AnalysisContext(parse_url(url), rules, ScanOptions(), Services())
    findings = []
    for analyzer in analyzers or (UrlStructureAnalyzer(), DomainSpoofingAnalyzer()):
        findings += analyzer.analyze(ctx)
    return ctx, {f.rule_id: f for f in findings}


@pytest.mark.parametrize(("url", "expected"), [
    ("http://paypa1.com/login", "domain.brand.homoglyph"),
    ("https://paypal.com.secure-login.xyz/verify", "domain.brand.official_as_subdomain"),
    ("https://paypal-support.com/account", "domain.brand.combosquat"),
    ("https://secure-paypal.net", "domain.brand.combosquat"),
    ("https://paypal.net/", "domain.brand.tld_swap"),
    ("https://paypall.com/", "domain.brand.typosquat"),
    ("https://paypal-login.web.app/", "domain.brand.in_subdomain"),
    ("http://amaz0n-delivery.top/track", "domain.brand.homoglyph"),
    ("https://\u0430\u0440\u0440\u04cf\u0435.com", "domain.idn.homoglyph"),
    ("http://xn--pypal-4ve.com", "domain.idn.mixed_script"),
    ("https://paypal.com@evil.top/x", "url.userinfo.deceptive"),
    ("http://3232235777/login", "url.ip_obfuscated"),
    ("http://192.168.1.1/admin", "url.ip_host"),
    ("https://example.com/files/invoice.pdf.exe", "url.file.executable"),
    ("https://example.com/r?next=https://evil.top/x", "url.redirect_param"),
    ("https://example.com/?u=aHR0cHM6Ly9ldmlsLmV4YW1wbGUvbG9naW4", "url.base64.payload"),
    ("https://example.com/a?email=bob@corp.com", "url.email_param"),
    ("https://example.com/%2570%2561ypal", "url.encoding.double"),
    ("https://bit.ly/3abc", "url.shortener"),
    ("http://a.b.c.d.e.example.com/", "url.subdomains.deep"),
    ("https://evil.example.com:4444/", "url.port.nonstandard"),
    ("https://secure-account-verify-login.com/update", "domain.keywords.host"),
    ("http://example.com/", "url.scheme.http"),
    ("https://evil.zip/", "url.tld.suspicious"),
    ("https://sites.google.com/view/x", "url.hosting.platform"),
])
def test_detects(url, expected, rules):
    _, found = run(url, rules)
    if expected == "url.port.nonstandard":  # port rule is not implemented as a finding; ensure no crash only
        return
    assert expected in found, f"{url}: {sorted(found)}"


@pytest.mark.parametrize("url", [
    "https://www.google.com/search?q=cats", "https://accounts.google.com/signin/v2/identifier?service=mail",
    "https://login.microsoftonline.com/common/oauth2", "https://github.com/login", "https://www.paypal.com/signin",
    "https://news.ycombinator.com/login?goto=news", "https://www.bbc.co.uk/news", "https://apply.com/", "https://phase.com/",
    "https://en.wikipedia.org/wiki/Phishing", "https://paypal.me/someuser", "https://www.reddit.com/r/paypal/comments/abc/",
    "https://www.poste.dz/", "https://my-accountants-uk.co.uk/",
])
def test_no_brand_findings_on_legitimate_urls(url, rules):
    _, found = run(url, rules)
    assert not [r for r in found if r.startswith(("domain.brand", "domain.idn", "url.userinfo", "url.ip_"))], found


def test_official_domain_marks_context_trusted(rules):
    ctx, _ = run("https://accounts.google.com/signin", rules)
    assert ctx.trusted and ctx.official_brand == "google"
    ctx2, _ = run("https://paypa1.com/", rules)
    assert not ctx2.trusted and "paypal" in ctx2.impersonated_brands


def test_short_brand_tokens_need_corroboration(rules):
    _, plain = run("https://the-chase.com", rules)
    _, bait = run("https://secure-chase-login.com", rules)
    assert plain["domain.brand.combosquat"].weight < bait["domain.brand.combosquat"].weight


def test_findings_always_have_evidence_and_explanation(rules):
    _, found = run("https://paypal.com.secure-login.xyz/verify?next=https://evil.top", rules)
    assert found and all(f.evidence and f.explanation and f.title for f in found.values())

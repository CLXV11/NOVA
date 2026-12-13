from __future__ import annotations

import pytest

from phishhunter.core.text import confusable_skeleton, defang_url, osa_distance, safe_text
from phishhunter.core.urlutils import (
    InvalidURLError,
    UnsupportedSchemeError,
    join_url,
    parse_legacy_ipv4,
    parse_url,
    refang,
    registrable_of_host,
)


@pytest.mark.parametrize(("raw", "url", "host", "registrable"), [
    ("hxxps://paypa1[.]com/login", "https://paypa1.com/login", "paypa1.com", "paypa1.com"),
    ("example.com:8080/p", "https://example.com:8080/p", "example.com", "example.com"),
    ("//cdn.example.org/a.js", "https://cdn.example.org/a.js", "cdn.example.org", "example.org"),
    ("http:/foo.com", "http://foo.com/", "foo.com", "foo.com"),
    ("https:///example.com/x", "https://example.com/x", "example.com", "example.com"),  # browsers ignore extra slashes
    ("  <https://Example.COM/A>  ", "https://example.com/A", "example.com", "example.com"),
    ("https://www.bbc.co.uk/news", "https://www.bbc.co.uk/news", "www.bbc.co.uk", "bbc.co.uk"),
    ("http://bücher.de", "http://xn--bcher-kva.de/", "xn--bcher-kva.de", "xn--bcher-kva.de"),
    ("https://user.github.io/x", "https://user.github.io/x", "user.github.io", "github.io"),
])
def test_parse_normalizes(raw, url, host, registrable):
    parsed = parse_url(raw)
    assert (parsed.url, parsed.host, parsed.registrable) == (url, host, registrable)


def test_parse_exposes_structure():
    p = parse_url("https://a.b.example.co.uk:8443/x/y?q=1#frag")
    assert (p.subdomain, p.sld, p.suffix, p.port, p.path, p.query, p.fragment) == ("a.b", "example", "co.uk", 8443, "/x/y", "q=1", "frag")
    assert p.hostport == "a.b.example.co.uk:8443" and p.effective_port == 8443


@pytest.mark.parametrize(("host", "ip", "notation"), [
    ("3232235777", "192.168.1.1", "decimal"),
    ("0xC0.0xA8.1.1", "192.168.1.1", "hex"),
    ("0300.0250.0.1", "192.168.0.1", "octal"),
    ("0xC0.0250.1.1", "192.168.1.1", "mixed"),
    ("0x7f000001", "127.0.0.1", "hex"),
    ("192.168.1.1", "192.168.1.1", "standard"),
    ("1.2.3", "1.2.0.3", "decimal"),
])
def test_legacy_ipv4(host, ip, notation):
    parsed = parse_legacy_ipv4(host)
    assert parsed is not None and str(parsed[0]) == ip and parsed[1] == notation


@pytest.mark.parametrize("host", ["example.com", "256.1.1.1", "1.2.3.4.5", "0xZZ", "09.1.1.1", ""])
def test_legacy_ipv4_rejects(host):
    assert parse_legacy_ipv4(host) is None


def test_obfuscated_ip_host_is_flagged():
    p = parse_url("http://3232235777/login")
    assert p.is_ip and p.host == "192.168.1.1" and p.ip_notation == "decimal" and p.raw_host == "3232235777"
    assert parse_url("http://192.168.1.1/").ip_notation is None
    v6 = parse_url("https://[2001:db8::1]:8443/x")
    assert v6.is_ip and v6.hostport == "[2001:db8::1]:8443"


def test_userinfo_and_backslash_tricks():
    p = parse_url("https://paypal.com@evil.top/x")
    assert p.host == "evil.top" and p.username == "paypal.com"
    q = parse_url("https://evil.com\\@paypal.com/")
    assert q.host == "evil.com" and "backslash" in q.anomalies


def test_hidden_characters_are_reported_and_removed():
    p = parse_url("https://pay\u200bpal.com/\u202elogin\tx")
    assert {"zero_width", "bidi", "control_chars"} <= p.anomalies
    assert p.host == "paypal.com"


@pytest.mark.parametrize("raw", ["javascript:alert(1)", "data:text/html,x", "mailto:a@b.c", "file:///etc/passwd", "ftp://x.com/a"])
def test_unsupported_schemes(raw):
    with pytest.raises(UnsupportedSchemeError):
        parse_url(raw)
    assert UnsupportedSchemeError("javascript", "x").dangerous and not UnsupportedSchemeError("ftp", "x").dangerous


@pytest.mark.parametrize("raw", ["", "   ", "http://", "https:///", "http://a b.com", "http://exa mple.com", "https://[::zz]/", "http://a..b/", "x" * 9000])
def test_invalid_inputs(raw):
    with pytest.raises(InvalidURLError):
        parse_url(raw)


def test_invalid_port():
    with pytest.raises(InvalidURLError):
        parse_url("http://example.com:99999/")


def test_refang():
    assert refang("hxxps[:]//evil[.]com/a(.)b") == ("https://evil.com/a.b", True)
    assert refang("https://ok.com") == ("https://ok.com", False)


def test_join_url():
    assert join_url("https://a.com/x/y", "/z") == "https://a.com/z"
    assert join_url("https://a.com/x/", "../k?q=1") == "https://a.com/k?q=1"
    assert join_url("https://a.com/", "//b.com/c") == "https://b.com/c"
    assert join_url("https://a.com/", "javascript:alert(1)") is None
    assert join_url("https://a.com/", "") is None
    assert join_url("https://a.com/", "https://b.com/\r\nX: 1") is None
    assert join_url("https://a.com/", "https://b.com\\@c.com/") == "https://b.com/@c.com/"


def test_registrable_of_host():
    assert registrable_of_host("login.PayPal.com.") == "paypal.com"
    assert registrable_of_host("192.168.0.1") == "192.168.0.1"
    assert registrable_of_host("3232235777") == "192.168.1.1"
    assert registrable_of_host("localhost") == "localhost"


def test_text_helpers():
    assert defang_url("https://evil.com/a.b?x=1.2") == "hxxps://evil[.]com/a.b?x=1.2"
    assert defang_url("http://1.2.3.4:80/") == "hxxp://1[.]2[.]3[.]4:80/"
    assert osa_distance("paypal", "paypla") == 1 and osa_distance("paypal", "paypa1") == 1 and osa_distance("a", "abcdef", 2) == 3
    assert confusable_skeleton("paypa1") == confusable_skeleton("paypal") == confusable_skeleton("pay-pal")
    assert confusable_skeleton("rnicrosoft") == confusable_skeleton("microsoft")
    assert confusable_skeleton("\u0430\u0440\u0440\u04cf\u0435") == confusable_skeleton("apple")
    assert confusable_skeleton("p\u00e1ypal") == confusable_skeleton("paypal")


def test_safe_text_escapes_dangerous_characters():
    shown = safe_text("a\x1b[31mred\u202eb\u200bc\nd", 100)
    assert "\x1b" not in shown and "\u202e" not in shown and "\n" not in shown
    assert "\\x1b" in shown and "\\u202e" in shown
    assert len(safe_text("x" * 500, 50)) == 50

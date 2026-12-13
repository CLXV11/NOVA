"""Redirect tracing, size/time limits and SSRF protection - against real local servers and mocked transports."""

from __future__ import annotations

import time

import httpx
import pytest

from phishhunter.analyzers.network_tls_dns import SafeFetcher, find_meta_refresh, parse_refresh
from phishhunter.core.context import AnalysisContext, Services
from phishhunter.core.netguard import AddressResult, DnsAnswer, DnsError
from phishhunter.core.urlutils import parse_url
from tests.helpers import Site, page, redirect


class StaticDns:
    """DNS stand-in: host -> addresses."""

    def __init__(self, mapping: dict[str, list[str]]) -> None:
        self.mapping = mapping

    def addresses(self, host: str) -> AddressResult:
        ips = self.mapping.get(host, [])
        return AddressResult(list(ips), 60, {} if ips else {"A": "nxdomain"})

    def lookup(self, name: str, rdtype: str) -> DnsAnswer:
        ips = self.mapping.get(name)
        if ips is None:
            raise DnsError("nxdomain")
        wanted = [ip for ip in ips if (":" in ip) == (rdtype == "AAAA")] if rdtype in ("A", "AAAA") else []
        if not wanted:
            raise DnsError("noanswer")
        return DnsAnswer(wanted, 60)


def make_ctx(rules, options, url, *, transport=None):
    return AnalysisContext(parse_url(url), rules, options, Services(transport=transport), deadline=time.monotonic() + options.deadline)


def fetch(rules, options, url, dns, *, transport=None):
    ctx = make_ctx(rules, options, url, transport=transport)
    return SafeFetcher(ctx, dns).fetch(parse_url(url).url), ctx


class LocalDns(StaticDns):
    def __init__(self) -> None:
        super().__init__({"localhost": ["127.0.0.1"]})


@pytest.fixture
def site():
    routes = {
        "/": lambda h: page(h, "<html><title>Hi</title>hello</html>", headers={"X-Powered-By": "TestSrv"}),
        "/r1": lambda h: redirect(h, "/r2"),
        "/r2": lambda h: redirect(h, "/final", 301),
        "/final": lambda h: page(h, "<html>final</html>"),
        "/loop1": lambda h: redirect(h, "/loop2"),
        "/loop2": lambda h: redirect(h, "/loop1"),
        "/chain/*": lambda h: redirect(h, f"/chain/{int(h.path.rsplit('/', 1)[1]) + 1}"),
        "/meta": lambda h: page(h, '<meta http-equiv="refresh" content="0; url=/final">'),
        "/meta-slow": lambda h: page(h, '<meta http-equiv="refresh" content="999; url=/final">'),
        "/refresh-header": lambda h: page(h, "x", headers={"Refresh": "0; url=/final"}),
        "/big": lambda h: page(h, "A" * (5 * 1024 * 1024)),
        "/bin": lambda h: page(h, "MZ" * 1000, ctype="application/octet-stream", headers={"Content-Disposition": "attachment; filename=a.exe"}),
        "/image": lambda h: page(h, "GIF89a", ctype="image/gif"),
        "/slow": lambda h: (time.sleep(3), page(h, "late"))[1],
        "/missing": lambda h: page(h, "nope", 404),
        "/relative-bad": lambda h: redirect(h, "javascript:alert(1)"),
        "/gzip-bomb": lambda h: _gzip_bomb(h),
    }
    s = Site(routes)
    yield s
    s.stop()


def _gzip_bomb(handler):
    import gzip

    body = gzip.compress(b"A" * (50 * 1024 * 1024))
    handler.send_response(200)
    handler.send_header("Content-Type", "text/html")
    handler.send_header("Content-Encoding", "gzip")
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


def test_plain_page(rules, lab_options, site):
    result, _ = fetch(rules, lab_options(), site.url("/"), LocalDns())
    assert result.final_status == 200 and b"hello" in result.body and result.headers["x-powered-by"] == "TestSrv" and "server" in result.headers
    assert len(result.chain) == 1 and result.chain[0].ip == "127.0.0.1" and not result.error


def test_redirect_chain_is_recorded(rules, lab_options, site):
    result, _ = fetch(rules, lab_options(), site.url("/r1"), LocalDns())
    assert [h.status for h in result.chain] == [302, 301, 200]
    assert [h.kind for h in result.chain] == ["start", "location", "location"]
    assert result.final_url.endswith("/final") and b"final" in result.body
    assert result.chain[0].next_url.endswith("/r2")


def test_redirect_limit(rules, lab_options, site):
    result, _ = fetch(rules, lab_options(max_redirects=3), site.url("/chain/0"), LocalDns())
    assert result.redirect_limit_hit and len(result.chain) == 4 and result.body == b""
    assert len(site.hits) == 4  # never requested beyond the limit


def test_redirect_loop(rules, lab_options, site):
    result, _ = fetch(rules, lab_options(), site.url("/loop1"), LocalDns())
    assert result.loop_detected and len(result.chain) == 2


@pytest.mark.parametrize(("path", "kind"), [("/meta", "meta-refresh"), ("/refresh-header", "refresh-header")])
def test_client_side_redirects_are_followed(rules, lab_options, site, path, kind):
    result, _ = fetch(rules, lab_options(), site.url(path), LocalDns())
    assert [h.kind for h in result.chain] == ["start", kind] and result.final_url.endswith("/final")


def test_meta_refresh_can_be_disabled_and_long_delays_ignored(rules, lab_options, site):
    off, _ = fetch(rules, lab_options(follow_meta_refresh=False), site.url("/meta"), LocalDns())
    assert len(off.chain) == 1
    slow, _ = fetch(rules, lab_options(), site.url("/meta-slow"), LocalDns())
    assert len(slow.chain) == 1


def test_body_is_capped_not_downloaded_fully(rules, lab_options, site):
    result, _ = fetch(rules, lab_options(max_content_bytes=100_000), site.url("/big"), LocalDns())
    assert result.body_truncated and len(result.body) == 100_000


def test_decompression_bomb_is_bounded(rules, lab_options, site):
    result, _ = fetch(rules, lab_options(max_content_bytes=200_000), site.url("/gzip-bomb"), LocalDns())
    assert result.body_truncated and len(result.body) == 200_000


def test_binary_download_is_never_read(rules, lab_options, site):
    result, _ = fetch(rules, lab_options(), site.url("/bin"), LocalDns())
    assert result.downloadable and result.body == b"" and result.content_type == "application/octet-stream"
    image, _ = fetch(rules, lab_options(), site.url("/image"), LocalDns())
    assert image.body == b"" and image.content_type == "image/gif"


def test_timeout(rules, lab_options, site):
    started = time.monotonic()
    result, _ = fetch(rules, lab_options(timeout=0.5), site.url("/slow"), LocalDns())
    assert "timed out" in (result.error or "") and time.monotonic() - started < 3


def test_unusable_redirect_target_ends_chain_cleanly(rules, lab_options, site):
    result, _ = fetch(rules, lab_options(), site.url("/relative-bad"), LocalDns())
    assert len(result.chain) == 1 and result.final_status == 302 and not result.redirect_limit_hit


def test_http_error_status_is_reported(rules, lab_options, site):
    result, _ = fetch(rules, lab_options(), site.url("/missing"), LocalDns())
    assert result.final_status == 404 and b"nope" in result.body


def test_connection_refused_is_a_clean_error(rules, lab_options):
    result, _ = fetch(rules, lab_options(), "http://localhost:1/", LocalDns())
    assert result.error and "connection" in result.error and not result.chain[0].status


def test_deadline_stops_scan(rules, lab_options, site):
    options = lab_options(deadline=5.0)
    ctx = make_ctx(rules, options, site.url("/"))
    ctx.deadline = time.monotonic() - 1
    result = SafeFetcher(ctx, LocalDns()).fetch(site.url("/"))
    assert result.error == "scan deadline reached" and not site.hits


# ---- SSRF guard + IP pinning (mocked transport) -------------------------------------------------------------


def test_requests_are_pinned_to_validated_ip(rules, lab_options):
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((request.url.host, request.headers["host"], request.extensions.get("sni_hostname")))
        return httpx.Response(200, headers={"content-type": "text/html"}, content=b"<html>ok</html>")

    dns = StaticDns({"shop.example": ["93.184.216.34"]})
    result, _ = fetch(rules, lab_options(allow_private=False), "https://shop.example/a?b=1#frag", dns, transport=httpx.MockTransport(handler))
    assert seen == [("93.184.216.34", "shop.example", "shop.example")] and result.body == b"<html>ok</html>"


@pytest.mark.parametrize("address", ["127.0.0.1", "10.0.0.5", "169.254.169.254", "::1", "::ffff:127.0.0.1", "100.64.0.9"])
def test_private_destinations_are_refused(rules, lab_options, address):
    called = []
    transport = httpx.MockTransport(lambda r: called.append(r) or httpx.Response(200))
    result, _ = fetch(rules, lab_options(allow_private=False), "http://internal.example/", StaticDns({"internal.example": [address]}), transport=transport)
    assert result.blocked_reason and "non-public" in result.blocked_reason and not called and not result.body


def test_private_ips_are_skipped_when_a_public_one_exists(rules, lab_options):
    seen = []

    def handler(request):
        seen.append(request.url.host)
        return httpx.Response(200, headers={"content-type": "text/html"}, content=b"x")

    result, _ = fetch(rules, lab_options(allow_private=False), "http://mixed.example/", StaticDns({"mixed.example": ["10.0.0.1", "8.8.4.4"]}), transport=httpx.MockTransport(handler))
    assert seen == ["8.8.4.4"] and result.final_status == 200


def test_redirect_to_private_host_is_blocked_mid_chain(rules, lab_options):
    def handler(request):
        return httpx.Response(302, headers={"location": "http://metadata.internal/latest"})

    dns = StaticDns({"public.example": ["8.8.8.8"], "metadata.internal": ["169.254.169.254"]})
    result, _ = fetch(rules, lab_options(allow_private=False), "http://public.example/", dns, transport=httpx.MockTransport(handler))
    assert result.blocked_reason and len(result.chain) == 2 and result.chain[0].status == 302


def test_dns_rebinding_peer_check(rules, lab_options):
    class Stream:
        def get_extra_info(self, name):
            return ("127.0.0.1", 80) if name == "server_addr" else None

    def handler(request):
        return httpx.Response(200, content=b"secret", extensions={"network_stream": Stream()})

    result, _ = fetch(rules, lab_options(allow_private=False), "http://rebind.example/", StaticDns({"rebind.example": ["8.8.8.8"]}), transport=httpx.MockTransport(handler))
    assert result.blocked_reason and "non-public" in result.blocked_reason and result.body == b""


def test_https_to_http_downgrade_is_visible_in_chain(rules, lab_options):
    def handler(request):
        if request.headers["host"] == "secure.example":
            return httpx.Response(302, headers={"location": "http://plain.example/"})
        return httpx.Response(200, headers={"content-type": "text/html"}, content=b"<html></html>")

    dns = StaticDns({"secure.example": ["8.8.8.8"], "plain.example": ["8.8.4.4"]})
    result, _ = fetch(rules, lab_options(allow_private=False), "https://secure.example/", dns, transport=httpx.MockTransport(handler))
    assert [h.url for h in result.chain] == ["https://secure.example/", "http://plain.example/"]


def test_dns_failure_is_reported(rules, lab_options):
    result, _ = fetch(rules, lab_options(), "http://nonexistent.example/", StaticDns({}))
    assert result.error and "DNS resolution failed" in result.error


def test_userinfo_is_never_sent(rules, lab_options):
    seen = []
    transport = httpx.MockTransport(lambda r: seen.append((str(r.url), dict(r.headers))) or httpx.Response(200, content=b""))
    fetch(rules, lab_options(allow_private=False), "http://user:secret@host.example/x", StaticDns({"host.example": ["8.8.8.8"]}), transport=transport)
    assert "secret" not in str(seen) and "authorization" not in seen[0][1]


# ---- refresh parsing ----------------------------------------------------------------------------------------


@pytest.mark.parametrize(("value", "expected"), [
    ("0; url=/x", (0.0, "/x")), ("5;URL='http://a.b/c'", (5.0, "http://a.b/c")), ("3, http://a.b", (3.0, "http://a.b")), ("10", None), ("", None),
])
def test_parse_refresh(value, expected):
    assert parse_refresh(value) == expected


def test_find_meta_refresh_handles_attribute_order_and_quotes():
    assert find_meta_refresh("<META content='2;url=/a' HTTP-EQUIV=\"Refresh\">") == (2.0, "/a")
    assert find_meta_refresh('<meta name="x" content="0;url=/no"><meta http-equiv=refresh content="1; url=/yes">') == (1.0, "/yes")
    assert find_meta_refresh("<meta http-equiv='content-type' content='text/html'>") is None

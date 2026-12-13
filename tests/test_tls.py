"""TLS inspection against real local TLS servers using a throw-away CA."""

from __future__ import annotations

import pytest

from phishhunter.analyzers.network_tls_dns import NetworkAnalyzer, TlsInspector
from phishhunter.core.engine import Scanner
from phishhunter.core.models import TlsInfo
from tests.helpers import Site, page


@pytest.fixture
def https_site(pki):
    sites: list[Site] = []

    def start(**leaf_kwargs) -> Site:
        context = pki.leaf(leaf_kwargs.pop("name", "localhost"), **leaf_kwargs)
        site = Site({"/": lambda h: page(h, "<html><title>secure</title>hello over TLS</html>")}, ssl_context=context)
        sites.append(site)
        return site

    yield start
    for site in sites:
        site.stop()


def inspect(site: Site, pki, lab_options, host="localhost") -> TlsInfo:
    return TlsInspector(lab_options(ca_bundle=str(pki.ca_path))).inspect(host, site.port, ["127.0.0.1"], 5.0)


def test_valid_certificate_details(https_site, pki, lab_options):
    site = https_site(dns_names=["localhost"], ips=["127.0.0.1"], age_days=2.0, valid_days=90)
    info = inspect(site, pki, lab_options)
    assert info.verified and info.connected and info.error is None
    assert info.version in ("TLSv1.2", "TLSv1.3") and info.cipher
    assert "Test CA" in (info.issuer or "") and "localhost" in (info.subject or "")
    assert 1.5 < info.age_days < 2.5 and 85 < info.days_left < 90
    assert len(info.fingerprint_sha256 or "") == 64 and "localhost" in info.san


@pytest.mark.parametrize(("kwargs", "code"), [
    ({"age_days": 100, "valid_days": 90}, "expired"),
    ({"self_signed": True}, "self_signed"),
    ({"dns_names": ["other.example"]}, "hostname_mismatch"),
])
def test_invalid_certificates_are_classified(https_site, pki, lab_options, kwargs, code):
    base = {"dns_names": ["localhost"], "ips": ["127.0.0.1"]}
    site = https_site(**{**base, **kwargs})
    info = inspect(site, pki, lab_options)
    assert info.connected and not info.verified and info.error_code == code and info.error
    assert len(info.fingerprint_sha256 or "") == 64  # still fingerprinted for the report


def test_ip_literal_mismatch(https_site, pki, lab_options):
    site = https_site(dns_names=["localhost"])  # no IP SAN
    assert inspect(site, pki, lab_options, host="127.0.0.1").error_code == "hostname_mismatch"


def test_untrusted_issuer_without_custom_ca(https_site, lab_options):
    site = https_site(dns_names=["localhost"], ips=["127.0.0.1"])
    info = TlsInspector(lab_options()).inspect("localhost", site.port, ["127.0.0.1"], 5.0)  # default trust store
    assert info.error_code == "untrusted" and not info.verified


def test_unreachable_port(lab_options):
    info = TlsInspector(lab_options()).inspect("localhost", 1, ["127.0.0.1"], 2.0)
    assert info.error_code == "unreachable" and not info.connected


def test_plain_http_server_is_a_handshake_failure(lab_options):
    site = Site({"/": lambda h: page(h, "plain")})
    try:
        info = TlsInspector(lab_options()).inspect("localhost", site.port, ["127.0.0.1"], 3.0)
    finally:
        site.stop()
    assert info.error_code in ("handshake", "legacy_protocol", "unreachable") and not info.verified


@pytest.mark.parametrize(("age", "rule"), [(0.5, "tls.cert_new"), (4, "tls.cert_recent"), (15, "tls.cert_young")])
def test_young_certificates_raise_findings(age, rule):
    info = TlsInfo("x.example", 443, connected=True, verified=True, age_days=age, days_left=60, issuer="CN=R3")
    assert rule in {f.rule_id for f in NetworkAnalyzer()._tls_findings(info)}
    old = TlsInfo("x.example", 443, connected=True, verified=True, age_days=200, days_left=60)
    assert not NetworkAnalyzer()._tls_findings(old)


@pytest.mark.parametrize(("code", "rule", "weight"), [
    ("expired", "tls.expired", 30), ("self_signed", "tls.self_signed", 28), ("hostname_mismatch", "tls.hostname_mismatch", 32),
    ("untrusted", "tls.untrusted", 25), ("handshake", "tls.handshake_failed", 6), ("legacy_protocol", "tls.legacy_protocol", 8),
])
def test_tls_finding_weights(code, rule, weight):
    findings = {f.rule_id: f for f in NetworkAnalyzer()._tls_findings(TlsInfo("x", 443, connected=True, error_code=code, error="boom"))}
    assert findings[rule].weight == weight


def test_full_scan_over_valid_tls(https_site, pki, rules, lab_options):
    site = https_site(dns_names=["localhost"], ips=["127.0.0.1"])
    result = Scanner(lab_options(ca_bundle=str(pki.ca_path)), rules).scan(site.url("/"))
    tls = result.hosts["localhost"].tls
    assert tls.verified and result.fetch.final_status == 200 and b"hello over TLS" in result.fetch.body
    assert not [f for f in result.findings if f.rule_id.startswith("tls.") and f.weight >= 10] or tls.age_days < 30
    assert not result.notes or all("not verified" not in n for n in result.notes)


def test_full_scan_over_expired_tls_still_inspects_content(https_site, pki, rules, lab_options):
    site = https_site(dns_names=["localhost"], ips=["127.0.0.1"], age_days=100, valid_days=90)
    result = Scanner(lab_options(ca_bundle=str(pki.ca_path)), rules).scan(site.url("/"))
    ids = {f.rule_id for f in result.findings}
    assert "tls.expired" in ids and b"hello over TLS" in result.fetch.body
    assert any("without verification" in n for n in result.notes)

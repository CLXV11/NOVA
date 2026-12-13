from __future__ import annotations

import time

import pytest

from phishhunter.core.netguard import DnsClient, DnsError, is_public_ip
from tests.helpers import FakeDnsServer


@pytest.mark.parametrize("ip", ["8.8.8.8", "1.1.1.1", "93.184.216.34", "2606:4700:4700::1111", "::ffff:8.8.8.8"])
def test_public_addresses(ip):
    assert is_public_ip(ip)


@pytest.mark.parametrize("ip", [
    "127.0.0.1", "10.0.0.1", "172.16.5.4", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "255.255.255.255",
    "224.0.0.1", "::1", "fe80::1", "fc00::1", "::ffff:127.0.0.1", "::ffff:10.0.0.1", "64:ff9b::7f00:1", "2002:7f00:1::",
    "not-an-ip", "",
])
def test_non_public_addresses(ip):
    assert not is_public_ip(ip)


@pytest.fixture
def dns_server():
    server = FakeDnsServer(
        zone={("example.test", "A"): (["93.184.216.34", "93.184.216.35"], 300),
              ("example.test", "AAAA"): (["2606:2800:220:1::1"], 300),
              ("example.test", "MX"): (["10 mail.example.test."], 60),
              ("example.test", "TXT"): (["\"v=spf1 -all\""], 60),
              ("alias.test", "CNAME"): (["example.test."], 60)},
        nxdomain={"gone.test"}, silent={"slow.test"})
    yield server
    server.stop()


def client(server, timeout=2.0):
    return DnsClient(nameservers=["127.0.0.1"], port=server.port, timeout=timeout)


def test_lookup_parses_record_types(dns_server):
    dns = client(dns_server)
    a = dns.lookup("example.test", "A")
    assert sorted(a.records) == ["93.184.216.34", "93.184.216.35"] and a.ttl == 300
    assert dns.lookup("example.test", "AAAA").records == ["2606:2800:220:1::1"]
    assert dns.lookup("example.test", "MX").records == ["10 mail.example.test"]
    assert dns.lookup("example.test", "TXT").records == ["v=spf1 -all"]
    assert dns.lookup("alias.test", "CNAME").records == ["example.test"]


@pytest.mark.parametrize(("name", "kind"), [("gone.test", "nxdomain"), ("nodata.test", "noanswer")])
def test_error_kinds(dns_server, name, kind):
    with pytest.raises(DnsError) as info:
        client(dns_server).lookup(name, "A")
    assert info.value.kind == kind


def test_timeout_is_bounded(dns_server):
    started = time.monotonic()
    with pytest.raises(DnsError) as info:
        client(dns_server, timeout=1.0).lookup("slow.test", "A")
    assert info.value.kind == "timeout" and time.monotonic() - started < 3


def test_results_and_errors_are_cached(dns_server):
    dns = client(dns_server)
    for _ in range(3):
        dns.lookup("example.test", "A")
        with pytest.raises(DnsError):
            dns.lookup("gone.test", "A")
    assert dns_server.queries.count(("example.test", "A")) == 1 and dns_server.queries.count(("gone.test", "A")) == 1


def test_addresses_helper(dns_server):
    dns = client(dns_server)
    result = dns.addresses("example.test")
    assert sorted(result.ips) == sorted(["93.184.216.34", "93.184.216.35", "2606:2800:220:1::1"]) and result.ttl == 300
    gone = dns.addresses("gone.test")
    assert gone.ips == [] and gone.errors == {"A": "nxdomain"}  # AAAA is skipped after NXDOMAIN
    assert dns.addresses("1.2.3.4").ips == ["1.2.3.4"] and dns.addresses("[::1]").ips == ["::1"]
    assert dns.addresses("localhost").ips == ["127.0.0.1", "::1"] and dns.addresses("app.localhost").ips[0] == "127.0.0.1"


def test_falls_back_to_public_resolvers_without_system_config(monkeypatch):
    import dns.resolver

    def boom(*args, **kwargs):
        raise dns.resolver.NoResolverConfiguration("no resolv.conf")

    original = dns.resolver.Resolver.__init__

    def init(self, filename="/etc/resolv.conf", configure=True):
        if configure:
            boom()
        original(self, filename, configure)

    monkeypatch.setattr(dns.resolver.Resolver, "__init__", init)
    client_ = DnsClient()
    assert client_.nameserver_source == "fallback" and client_.resolver.nameservers == ["1.1.1.1", "9.9.9.9", "8.8.8.8"]

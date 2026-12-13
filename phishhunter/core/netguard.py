"""Network safety primitives: public-IP checks and a DNS client that works on Termux."""

from __future__ import annotations

import ipaddress
import threading
from collections.abc import Sequence
from dataclasses import dataclass, field

import dns.exception
import dns.resolver

FALLBACK_NAMESERVERS: tuple[str, ...] = ("1.1.1.1", "9.9.9.9", "8.8.8.8")
_NAT64 = ipaddress.IPv6Network("64:ff9b::/96")


def _embedded_ipv4(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> list[ipaddress.IPv4Address]:
    """IPv4 addresses hidden inside an IPv6 address (mapped, 6to4, Teredo, NAT64)."""
    if isinstance(ip, ipaddress.IPv4Address):
        return []
    found: list[ipaddress.IPv4Address] = []
    if ip.ipv4_mapped is not None:
        found.append(ip.ipv4_mapped)
    if ip.sixtofour is not None:
        found.append(ip.sixtofour)
    if ip.teredo is not None:
        found.extend(ip.teredo)
    if ip in _NAT64:
        found.append(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
    return found


def is_public_ip(value: str | ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """True only for globally routable unicast addresses.

    Rejects loopback, private, link-local, CGNAT, multicast, reserved, and IPv6
    forms that embed such IPv4 addresses (``::ffff:127.0.0.1`` etc.).
    """
    try:
        ip = ipaddress.ip_address(value) if isinstance(value, str) else value
    except ValueError:
        return False
    if any(not is_public_ip(inner) for inner in _embedded_ipv4(ip)):
        return False
    return bool(ip.is_global and not ip.is_multicast)


class DnsError(Exception):
    """A DNS lookup failed; ``kind`` is nxdomain, noanswer, timeout, servfail or error."""

    def __init__(self, kind: str, detail: str = "") -> None:
        super().__init__(f"{kind}: {detail}" if detail else kind)
        self.kind = kind


@dataclass(slots=True)
class DnsAnswer:
    records: list[str]
    ttl: int | None = None


@dataclass(slots=True)
class AddressResult:
    ips: list[str] = field(default_factory=list)
    ttl: int | None = None
    errors: dict[str, str] = field(default_factory=dict)


def _rdata_text(rdtype: str, rdata: object) -> str:
    if rdtype in ("A", "AAAA"):
        return str(rdata.address)  # type: ignore[attr-defined]
    if rdtype == "MX":
        return f"{rdata.preference} {str(rdata.exchange).rstrip('.')}"  # type: ignore[attr-defined]
    if rdtype in ("NS", "CNAME"):
        return str(rdata.target).rstrip(".")  # type: ignore[attr-defined]
    if rdtype == "TXT":
        return b"".join(rdata.strings).decode("utf-8", "replace")  # type: ignore[attr-defined]
    return rdata.to_text()  # type: ignore[attr-defined]


def _as_ip(value: str) -> str | None:
    try:
        return str(ipaddress.ip_address(value.strip("[]")))
    except ValueError:
        return None


class DnsClient:
    """Thread-safe, caching DNS client.

    Uses the system resolver configuration when present and falls back to public
    resolvers otherwise (Termux/Android has no ``/etc/resolv.conf``).
    """

    def __init__(
        self,
        nameservers: Sequence[str] = (),
        timeout: float = 4.0,
        port: int = 53,
        resolver: dns.resolver.Resolver | None = None,
    ) -> None:
        self.timeout = max(0.5, float(timeout))
        self.nameserver_source = "custom"
        self._cache: dict[tuple[str, str], DnsAnswer | DnsError] = {}
        self._lock = threading.Lock()
        self.resolver = resolver or self._build(nameservers, port)

    def _build(self, nameservers: Sequence[str], port: int) -> dns.resolver.Resolver:
        if nameservers:
            resolver = dns.resolver.Resolver(configure=False)
            resolver.nameservers = list(nameservers)
        else:
            try:
                resolver = dns.resolver.Resolver(configure=True)
                if not resolver.nameservers:
                    raise dns.resolver.NoResolverConfiguration("no nameservers configured")
                self.nameserver_source = "system"
            except (dns.resolver.NoResolverConfiguration, OSError):
                resolver = dns.resolver.Resolver(configure=False)
                resolver.nameservers = list(FALLBACK_NAMESERVERS)
                self.nameserver_source = "fallback"
        resolver.port = port
        resolver.lifetime = self.timeout
        resolver.timeout = min(self.timeout, 3.0)
        return resolver

    def lookup(self, name: str, rdtype: str) -> DnsAnswer:
        """Resolve ``name``/``rdtype``; raises :class:`DnsError`. Results are cached."""
        key = (name.lower().rstrip("."), rdtype)
        with self._lock:
            cached = self._cache.get(key)
        if cached is None:
            cached = self._query(*key)
            with self._lock:
                self._cache[key] = cached
        if isinstance(cached, DnsError):
            raise cached
        return cached

    def _query(self, name: str, rdtype: str) -> DnsAnswer | DnsError:
        try:
            answer = self.resolver.resolve(name, rdtype, raise_on_no_answer=True)
        except dns.resolver.NXDOMAIN:
            return DnsError("nxdomain")
        except dns.resolver.NoAnswer:
            return DnsError("noanswer")
        except dns.resolver.NoNameservers:
            return DnsError("servfail")
        except dns.exception.Timeout:
            return DnsError("timeout")
        except (dns.exception.DNSException, OSError, ValueError) as exc:
            return DnsError("error", type(exc).__name__)
        ttl = answer.rrset.ttl if answer.rrset is not None else None
        return DnsAnswer([_rdata_text(rdtype, rdata) for rdata in answer], ttl)

    def addresses(self, host: str) -> AddressResult:
        """A/AAAA addresses for ``host`` (literals and ``localhost`` need no query)."""
        literal = _as_ip(host)
        if literal:
            return AddressResult([literal])
        lowered = host.lower().rstrip(".")
        if lowered == "localhost" or lowered.endswith(".localhost"):
            return AddressResult(["127.0.0.1", "::1"])
        result = AddressResult()
        for rdtype in ("A", "AAAA"):
            try:
                answer = self.lookup(lowered, rdtype)
            except DnsError as exc:
                result.errors[rdtype] = exc.kind
                if exc.kind == "nxdomain":
                    break
                continue
            result.ips.extend(answer.records)
            if answer.ttl is not None:
                result.ttl = answer.ttl if result.ttl is None else min(result.ttl, answer.ttl)
        return result

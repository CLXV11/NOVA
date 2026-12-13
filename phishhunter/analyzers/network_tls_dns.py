"""Network analysis: safe redirect tracing, response headers, DNS records and TLS certificate.

Safety model
------------
* Only ``GET`` requests; JavaScript is never executed and no browser is involved.
* Every hop is resolved first; non-public addresses are refused (SSRF guard) and the
  connection is *pinned* to the validated IP (Host header + SNI keep the original name).
* After connecting, the peer address is verified again (DNS-rebinding guard).
* Hard limits on timeout, redirect count, wall-clock deadline and decoded body size;
  binary/attachment responses are never downloaded.
"""

from __future__ import annotations

import hashlib
import re
import socket
import ssl
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

import certifi
import httpx

from phishhunter.analyzers import AnalyzerSkipped
from phishhunter.core.context import AnalysisContext
from phishhunter.core.models import DnsInfo, FetchResult, Finding, Hop, HostIntel, Severity, TlsInfo, make_finding
from phishhunter.core.netguard import DnsClient, DnsError, is_public_ip
from phishhunter.core.options import ScanOptions
from phishhunter.core.urlutils import InvalidURLError, ParsedURL, join_url, parse_url

_KEEP_HEADERS = (
    "server", "content-type", "content-length", "content-disposition", "x-powered-by", "location", "refresh",
    "via", "strict-transport-security", "x-frame-options", "x-content-type-options", "referrer-policy",
    "permissions-policy",
)
_TEXTUAL_TYPES = frozenset({"text/html", "application/xhtml+xml", "text/plain"})
_DOWNLOAD_TYPES = frozenset({
    "application/octet-stream", "application/x-msdownload", "application/x-dosexec",
    "application/vnd.microsoft.portable-executable", "application/zip", "application/x-zip-compressed",
    "application/x-rar-compressed", "application/vnd.rar", "application/x-7z-compressed", "application/gzip",
    "application/vnd.android.package-archive", "application/x-msi", "application/java-archive",
    "application/x-sh", "application/x-iso9660-image", "application/x-apple-diskimage", "application/hta",
    "application/x-bat", "application/x-msdos-program",
})
_SECURITY_HEADERS = ("strict-transport-security", "content-security-policy", "x-frame-options",
                     "x-content-type-options", "referrer-policy")
_META_TAG_RE = re.compile(r"<meta\b[^>]*>", re.IGNORECASE)
_REFRESH_RE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*(?:[;,]\s*(?:url\s*=\s*)?['\"]?(.*?)['\"]?\s*)?$", re.IGNORECASE | re.DOTALL)
_CERT_CODES = {
    9: "not_yet_valid", 10: "expired", 18: "self_signed", 19: "self_signed",
    20: "untrusted", 21: "untrusted", 62: "hostname_mismatch", 64: "hostname_mismatch",
}


def parse_refresh(content: str) -> tuple[float, str] | None:
    """Parse a ``Refresh`` / ``<meta refresh>`` value into ``(delay_seconds, target)``."""
    match = _REFRESH_RE.match(content or "")
    if not match or not match.group(2):
        return None
    return float(match.group(1)), match.group(2).strip()


def find_meta_refresh(html: str) -> tuple[float, str] | None:
    """Locate a ``<meta http-equiv="refresh" content="N;url=...">`` redirect in raw HTML."""
    for tag in _META_TAG_RE.findall(html):
        if not re.search(r"http-equiv\s*=\s*[\"']?\s*refresh", tag, re.IGNORECASE):
            continue
        attr = re.search(r"content\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s>]+))", tag, re.IGNORECASE)
        if attr:
            parsed = parse_refresh(next(g for g in attr.groups() if g is not None))
            if parsed:
                return parsed
    return None


def build_ssl_context(ca_bundle: str | None = None, *, verify: bool = True) -> ssl.SSLContext:
    """TLS client context. ``verify=False`` is used only to *look at* broken sites, never to send data."""
    if not verify:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        return context
    context = ssl.create_default_context(cafile=ca_bundle or certifi.where())
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


def _is_cert_error(exc: BaseException | None) -> bool:
    seen = 0
    while exc is not None and seen < 8:
        if isinstance(exc, ssl.SSLCertVerificationError):
            return True
        exc = exc.__cause__ or exc.__context__
        seen += 1
    return False


class FetchError(Exception):
    """A request could not be completed (message is safe to show to the user)."""

    def __init__(self, message: str, *, cert_error: bool = False) -> None:
        super().__init__(message)
        self.cert_error = cert_error


class BlockedError(FetchError):
    """The SSRF guard refused to contact a non-public address."""


@dataclass(slots=True)
class _Response:
    status: int
    headers: dict[str, str]
    content_type: str
    body: bytes
    truncated: bool
    ip: str
    elapsed_ms: int
    downloadable: bool
    location: str | None
  refresh: str | None


def _pick_headers(headers: httpx.Headers) -> dict[str, str]:
    picked = {name: headers[name][:200] for name in _KEEP_HEADERS if name in headers}
    if "content-security-policy" in headers:
        picked["content-security-policy"] = "present"
    cookies = len(headers.get_list("set-cookie"))
    if cookies:
        picked["set-cookie"] = f"{cookies} cookie(s)"
    return picked


def _peer_ip(response: httpx.Response) -> str | None:
    stream = response.extensions.get("network_stream")
    if stream is None:
        return None
    try:
        addr = stream.get_extra_info("server_addr")
    except Exception:  # pragma: no cover - transport specific
        return None
    return str(addr[0]) if addr else None


def _describe(exc: httpx.HTTPError) -> str:
    if _is_cert_error(exc):
        return "TLS certificate verification failed"
    if isinstance(exc, httpx.ConnectError):
        return "connection failed"
    if isinstance(exc, httpx.RemoteProtocolError):
        return "invalid HTTP response from server"
    if isinstance(exc, httpx.DecodingError):
        return "undecodable content encoding"
    if isinstance(exc, httpx.ReadError):
        return "connection dropped while reading"
    return type(exc).__name__


class SafeFetcher:
    """Follows redirects manually so every hop can be validated and recorded."""

    def __init__(self, ctx: AnalysisContext, dns: DnsClient) -> None:
        self.ctx = ctx
        self.opts: ScanOptions = ctx.options
        self.dns = dns
        self._clients: dict[bool, httpx.Client] = {}
        self._head: _Response | None = None

    # ---- plumbing ---------------------------------------------------------------------------------

    def _client(self, verify: bool) -> httpx.Client:
        if verify not in self._clients:
            transport = self.ctx.services.transport or httpx.HTTPTransport(
                verify=build_ssl_context(self.opts.ca_bundle, verify=verify),
                retries=0,
                limits=httpx.Limits(max_connections=1, max_keepalive_connections=0),
            )
            self._clients[verify] = httpx.Client(
                transport=transport, timeout=httpx.Timeout(self.opts.timeout),
                follow_redirects=False, trust_env=False, event_hooks={"response": [self._capture]},
            )
        return self._clients[verify]

    def _capture(self, response: httpx.Response) -> None:
        """Keep the response head: httpx validates ``Location`` even when not following redirects,
        and a hostile server must not be able to hide a redirect behind an unparsable value."""
        self._head = _Response(
            status=response.status_code, headers=_pick_headers(response.headers),
            content_type=response.headers.get("content-type", "").split(";")[0].strip().lower(),
            body=b"", truncated=False, ip=_peer_ip(response) or "", elapsed_ms=0, downloadable=False,
            location=response.headers.get("location"), refresh=response.headers.get("refresh"),
        )

    def close(self) -> None:
        for client in self._clients.values():
            client.close()
        self._clients.clear()

    def _usable_ips(self, pu: ParsedURL) -> list[str]:
        addr = self.dns.addresses(pu.host)
        if not addr.ips:
            detail = ", ".join(f"{k}:{v}" for k, v in addr.errors.items()) or "no address records"
            raise FetchError(f"DNS resolution failed ({detail})")
        if self.opts.allow_private:
            return addr.ips
        public = [ip for ip in addr.ips if is_public_ip(ip)]
        if not public:
            raise BlockedError(f"{pu.host} resolves only to a non-public address ({addr.ips[0]}); request refused")
        return public

    def _request_args(self, pu: ParsedURL, ip: str) -> tuple[str, dict[str, str], dict[str, str]]:
        host_ip = f"[{ip}]" if ":" in ip else ip
        after = pu.url.split("://", 1)[1]
        rest = after[after.index("/"):].split("#", 1)[0]
        port = f":{pu.port}" if pu.port else ""
        headers = {
            "Host": pu.hostport,
            "User-Agent": self.opts.user_agent,
            "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.5",
            "Accept-Language": "en-US,en;q=0.8",
        }
        extensions = {"sni_hostname": pu.host} if pu.scheme == "https" and not pu.is_ip else {}
        return f"{pu.scheme}://{host_ip}{port}{rest}", headers, extensions

    def _read_body(self, response: httpx.Response) -> tuple[bytes, bool]:
        limit = self.opts.max_content_bytes
        buffer = bytearray()
        for chunk in response.iter_bytes():
            if len(buffer) >= limit or self.ctx.time_left <= 0:
                return bytes(buffer), True
            take = limit - len(buffer)
            if len(chunk) > take:
                buffer += chunk[:take]
                return bytes(buffer), True
            buffer += chunk
        return bytes(buffer), False

    def _singlee(self, client: httpx.Client, pu: ParsedURL, ip: str) -> _Response:
        started = time.monotonic()
        self._head = None
        target, headers, extensions = self._request_args(pu, ip)
        try:
            with client.stream("GET", target, headers=headers, extensions=extensions) as response:
                peer = _peer_ip(response)
                if peer and not self.opts.allow_private and not is_public_ip(peer):
                    raise BlockedError(f"connection reached non-public address {peer}; response discarded")
                status = response.status_code
                content_type = response.headers.get("content-type", "").split(";")[0].strip().lower()
                disposition = response.headers.get("content-disposition", "").lower()
                location = response.headers.get("location")
                download = content_type in _DOWNLOAD_TYPES or "attachment" in disposition
                is_redirect = 300 <= status < 400 and bool(location)
                body, truncated = b"", False
                if status not in (204, 304) and not is_redirect and not download and (not content_type or content_type in _TEXTUAL_TYPES):
                    body, truncated = self._read_body(response)
                return _Response(
                    status, _pick_headers(response.headers), content_type, body, truncated, peer or ip,
                    int((time.monotonic() - started) * 1000), download, location, response.headers.get("refresh"),
                )
        except FetchError:
            raise
        except httpx.TimeoutException as exc:
            raise FetchError(f"timed out after {self.opts.timeout:g}s") from exc
        except httpx.HTTPError as exc:
            raise FetchError(_describe(exc), cert_error=_is_cert_error(exc)) from exc
        except (httpx.InvalidURL, ValueError, UnicodeError) as exc:
            head = self._head
            if head is not None and 300 <= head.status < 400:  # redirect with an unusable Location value
                if head.ip and not self.opts.allow_private and not is_public_ip(head.ip):
                    raise BlockedError(f"connection reached non-public address {head.ip}; response discarded") from exc
                head.ip = head.ip or ip
                head.elapsed_ms = int((time.monotonic() - started) * 1000)
                return head
            raise FetchError("request could not be constructed") from exc

    def _attempt(self, client: httpx.Client, pu: ParsedURL, ips: list[str]) -> _Response:
        last: FetchError | None = None
        for ip in ips[:3]:
            try:
                return self._single(client, pu, ip)
            except BlockedError:
                raise
            except FetchError as exc:
                if exc.cert_error:
                    raise
                last = exc
        raise last or FetchError("no address could be contacted")

    def _get(self, pu: ParsedURL, ips: list[str]) -> _Response:
        try:
            return self._attempt(self._client(True), pu, ips)
        except FetchError as exc:
            if not exc.cert_error:
                raise
        note = f"TLS certificate of {pu.host} is invalid; page fetched without verification for analysis only."
        if note not in self.ctx.notes:
            self.ctx.notes.append(note)
        return self._attempt(self._client(False), pu, ips)

    # ---- redirect chain -----------------------------------------------------------------------------

    def fetch(self, url: str) -> FetchResult:  # noqa: C901 - single linear state machine
        result = FetchResult(final_url=url)
        visited: set[str] = set()
        current, arrived, redirects = url, "start", 0
        last_body = b""
        try:
            while True:
                if self.ctx.time_left <= 0:
                    result.error = "scan deadline reached"
                    break
                try:
                    pu = parse_url(current)
                except InvalidURLError as exc:
                    result.error = f"invalid redirect target: {exc}"
                    break
                key = pu.url.split("#", 1)[0]
                if key in visited:
                    result.loop_detected = True
                    result.body = last_body
                    break
                visited.add(key)
                hop = Hop(index=len(result.chain), url=pu.url, status=None, kind=arrived)
                try:
                    resp = self._get(pu, self._usable_ips(pu))
                except BlockedError as exc:
                    result.blocked_reason = str(exc)
                    result.chain.append(hop)
                    break
                except FetchError as exc:
                    result.error = str(exc)
                    result.chain.append(hop)
                    break
                hop.status, hop.ip, hop.elapsed_ms = resp.status, resp.ip, resp.elapsed_ms
                result.chain.append(hop)
                result.final_url, result.final_status = pu.url, resp.status
                result.headers, result.content_type = resp.headers, resp.content_type
                last_body = resp.body

                next_url, via = None, ""
                if 300 <= resp.status < 400 and resp.location:
                    next_url, via = join_url(pu.url, resp.location), "location"
                elif self.opts.follow_meta_refresh and resp.refresh:
                    parsed_refresh = parse_refresh(resp.refresh)
                    if parsed_refresh and parsed_refresh[0] <= 30:
                        next_url, via = join_url(pu.url, parsed_refresh[1]), "refresh-header"
                elif self.opts.follow_meta_refresh and resp.body:
                    meta = find_meta_refresh(resp.body[:131072].decode("utf-8", "replace"))
                    if meta and meta[0] <= 30:
                        next_url, via = join_url(pu.url, meta[1]), "meta-refresh"

                if next_url is None:
                    result.body, result.bytes_read, result.body_truncated = resp.body, len(resp.body), resp.truncated
                    ext = pu.path.rsplit(".", 1)[-1].lower() if "." in pu.path.rsplit("/", 1)[-1] else ""
                    result.downloadable = resp.downloadable or ext in self.ctx.rules.executable_extensions
                    break
                hop.next_url = next_url
                if redirects >= self.opts.max_redirects:
                    result.redirect_limit_hit = True
                    break
                redirects += 1
                current, arrived = next_url, via
        finally:
            self.close()
        return result


# ---- DNS / TLS inspection --------------------------------------------------------------------------


class DnsInspector:
    """Collects A/AAAA/CNAME for the host and MX/NS/TXT for its registrable domain."""

    def inspect(self, pu: ParsedURL, dns: DnsClient) -> DnsInfo:
        info = DnsInfo(host=pu.host)
        if pu.is_ip or pu.host == "localhost" or pu.host.endswith(".localhost"):
            info.a = [str(pu.ip)] if pu.ip and pu.ip.version == 4 else ["127.0.0.1"] if not pu.ip else []
            info.aaaa = [str(pu.ip)] if pu.ip and pu.ip.version == 6 else []
            return info
        apex = pu.registrable or pu.host
        plan = (("A", pu.host, info.a), ("AAAA", pu.host, info.aaaa), ("CNAME", pu.host, info.cname),
                ("MX", apex, info.mx), ("NS", apex, info.ns), ("TXT", apex, info.txt))
        for rdtype, name, bucket in plan:
            try:
                answer = dns.lookup(name, rdtype)
            except DnsError as exc:
                info.errors[rdtype] = exc.kind
                if rdtype == "A" and exc.kind == "nxdomain":
                    break
                continue
            bucket.extend(answer.records)
            if rdtype in ("A", "AAAA") and answer.ttl is not None:
                info.ttl = answer.ttl if info.ttl is None else min(info.ttl, answer.ttl)
        return info


class TlsInspector:
    """Handshakes with the (validated, pinned) IP and records certificate facts."""

    def __init__(self, options: ScanOptions) -> None:
        self.opts = options

    def inspect(self, host: str, port: int, ips: list[str], budget: float) -> TlsInfo:  # noqa: C901
        info = TlsInfo(host=host, port=port)
        context = build_ssl_context(self.opts.ca_bundle)
        timeout = max(1.0, min(self.opts.timeout, budget))
        for ip in ips[:3]:
            try:
                with socket.create_connection((ip, port), timeout=timeout) as sock, \
                        context.wrap_socket(sock, server_hostname=host) as tls:
                    info.connected = info.verified = True
                    self._fill(info, tls)
                    return info
            except ssl.SSLCertVerificationError as exc:
                info.connected = True
                info.error_code = _CERT_CODES.get(exc.verify_code, self._classify(exc.verify_message))
                info.error = (exc.verify_message or "certificate verification failed")[:160]
                self._peek(info, ip, port, host, timeout)
                return info
            except ssl.SSLError as exc:
                reason = (exc.reason or exc.__class__.__name__)[:80]
                info.error = f"TLS handshake failed: {reason}"
                info.error_code = "legacy_protocol" if "VERSION" in reason.upper() or "PROTOCOL" in reason.upper() else "handshake"
                return info
            except TimeoutError:
                info.error, info.error_code = f"connection to port {port} timed out", "unreachable"
            except OSError as exc:
                info.error, info.error_code = f"cannot connect to port {port} ({type(exc).__name__})", "unreachable"
        return info

    @staticmethod
    def _classify(message: str | None) -> str:
        text = (message or "").lower()
        for needle, code in (("hostname mismatch", "hostname_mismatch"), ("ip address mismatch", "hostname_mismatch"),
                             ("expired", "expired"), ("not yet valid", "not_yet_valid"),
                             ("self-signed", "self_signed"), ("self signed", "self_signed")):
            if needle in text:
                return code
        return "untrusted"

    @staticmethod
    def _name(rdns: object) -> str:
        parts: dict[str, str] = {}
        for rdn in rdns or ():  # type: ignore[attr-defined]
            for key, value in rdn:
                parts.setdefault(key, value)
        short = {"commonName": "CN", "organizationName": "O", "countryName": "C"}
        return ", ".join(f"{short[k]}={parts[k]}" for k in short if k in parts)[:160]

    def _fill(self, info: TlsInfo, tls: ssl.SSLSocket) -> None:
        cert: dict[str, Any] = tls.getpeercert() or {}
        info.version = tls.version()
        cipher = tls.cipher()
        info.cipher = cipher[0] if cipher else None
        info.subject, info.issuer = self._name(cert.get("subject")), self._name(cert.get("issuer"))
        info.san = [value for kind, value in cert.get("subjectAltName", ()) if kind in ("DNS", "IP Address")][:20]
        now = time.time()
        if "notBefore" in cert:
            start = ssl.cert_time_to_seconds(cert["notBefore"])
            info.not_before = datetime.fromtimestamp(start, timezone.utc).isoformat()
            info.age_days = round((now - start) / 86400, 2)
        if "notAfter" in cert:
            end = ssl.cert_time_to_seconds(cert["notAfter"])
            info.not_after = datetime.fromtimestamp(end, timezone.utc).isoformat()
            info.days_left = round((end - now) / 86400, 2)
        der = tls.getpeercert(binary_form=True)
        if der:
            info.fingerprint_sha256 = hashlib.sha256(der).hexdigest()

    @staticmethod
    def _peek(info: TlsInfo, ip: str, port: int, host: str, timeout: float) -> None:
        """Fingerprint a certificate that failed verification (analysis only; nothing is sent)."""
        try:
            with socket.create_connection((ip, port), timeout=timeout) as sock, \
                    build_ssl_context(verify=False).wrap_socket(sock, server_hostname=None if host.replace(".", "").isdigit() or ":" in host else host) as tls:
                info.version = tls.version()
                der = tls.getpeercert(binary_form=True)
                if der:
                    info.fingerprint_sha256 = hashlib.sha256(der).hexdigest()
        except (OSError, ssl.SSLError):
            return


# ---- the analyzer ----------------------------------------------------------------------------------


class NetworkAnalyzer:
    """Redirects, headers, DNS and TLS findings (deep mode only)."""

    name = "network_tls_dns"
    needs_network = True

    def analyze(self, ctx: AnalysisContext) -> list[Finding]:
        if not ctx.options.network_enabled:
            raise AnalyzerSkipped("fast mode or --offline: network checks disabled")
        dns = ctx.dns or DnsClient(ctx.options.dns_servers, ctx.options.timeout)
        ctx.dns = dns
        findings: list[Finding] = []
        start = ctx.parsed
        findings += self._safe_host_checks(ctx, start, dns)
        fetch = SafeFetcher(ctx, dns).fetch(start.url)
        ctx.fetch = fetch
        try:
            ctx.final_parsed = parse_url(fetch.final_url)
        except InvalidURLError:
            ctx.final_parsed = None
        if ctx.final_parsed is not None and ctx.final_parsed.host != start.host:
            findings += self._safe_host_checks(ctx, ctx.final_parsed, dns)
        findings += self._fetch_findings(ctx, fetch)
        return findings

    def _safe_host_checks(self, ctx: AnalysisContext, pu: ParsedURL, dns: DnsClient) -> list[Finding]:
        try:
            return self._host_checks(ctx, pu, dns)
        except Exception as exc:  # noqa: BLE001 - DNS/TLS trouble must not block redirect and content analysis
            ctx.notes.append(f"DNS/TLS inspection of {pu.host} failed unexpectedly ({type(exc).__name__}); continuing.")
            return []

    def _f(self, rule: str, title: str, category: str, weight: int, evidence: str, why: str,
           severity: Severity | None = None) -> Finding:
        return make_finding(rule, title, category, weight, evidence, why, self.name, severity)

    # ---- per-host ------------------------------------------------------------------------------------

    def _host_checks(self, ctx: AnalysisContext, pu: ParsedURL, dns: DnsClient) -> list[Finding]:
        intel = ctx.hosts.setdefault(pu.host, HostIntel(pu.host))
        intel.dns = DnsInspector().inspect(pu, dns)
        out = self._dns_findings(ctx, pu, intel.dns)
        if pu.scheme == "https":
            addr = dns.addresses(pu.host)
            usable = addr.ips if ctx.options.allow_private else [ip for ip in addr.ips if is_public_ip(ip)]
            if usable:
                intel.tls = TlsInspector(ctx.options).inspect(pu.host, pu.effective_port, usable, ctx.time_left)
                out += self._tls_findings(intel.tls)
        return out

    def _dns_findings(self, ctx: AnalysisContext, pu: ParsedURL, info: DnsInfo) -> list[Finding]:
        out: list[Finding] = []
        if pu.is_ip or pu.host == "localhost" or pu.host.endswith(".localhost"):
            return out
        if not info.addresses:
            if info.errors.get("A") == "nxdomain":
                out.append(self._f("dns.nxdomain", "Domain does not exist in DNS", "dns", 8, pu.host,
                                   "The name does not resolve; the site may have been taken down or never existed."))
            else:
                detail = ", ".join(f"{k}:{v}" for k, v in info.errors.items()) or "no records"
                out.append(self._f("dns.unresolved", "Host name could not be resolved", "dns", 0, detail,
                                   "No A/AAAA records were obtained (informational).", Severity.INFO))
            return out
        private = [ip for ip in info.addresses if not is_public_ip(ip)]
        if private and not ctx.options.allow_private:
            out.append(self._f("dns.private_address", "Public domain resolves to a private/loopback address", "dns", 15,
                               f"{pu.host} → {', '.join(private[:3])}",
                               "A public name pointing to internal address space is a DNS-rebinding / misconfiguration red flag."))
        if len(set(info.a)) >= 5 and info.ttl is not None and info.ttl <= 300:
            out.append(self._f("dns.fast_flux", "Many IP addresses with very short TTL (fast-flux pattern)", "dns", 10,
                               f"{len(set(info.a))} A records, TTL {info.ttl}s",
                               "Rapidly rotating addresses are used by criminal infrastructure to survive takedowns."))
        elif info.ttl is not None and info.ttl <= 60:
            out.append(self._f("dns.low_ttl", "Unusually low DNS TTL", "dns", 4, f"TTL {info.ttl}s",
                               "Very short TTLs let operators relocate a site quickly; weak indicator on its own."))
        return out

    def _tls_findings(self, tls: TlsInfo) -> list[Finding]:
        out: list[Finding] = []
        titles = {
            "expired": ("TLS certificate has expired", 30),
            "not_yet_valid": ("TLS certificate is not yet valid", 25),
            "self_signed": ("Self-signed TLS certificate", 28),
            "hostname_mismatch": ("TLS certificate does not match the domain", 32),
            "untrusted": ("TLS certificate is not trusted", 25),
        }
        if tls.error_code in titles:
            title, weight = titles[tls.error_code]
            out.append(self._f(f"tls.{tls.error_code}", title, "tls", weight, tls.error or tls.error_code,
                               "Browsers warn on invalid certificates; legitimate sites keep valid, matching certificates."))
        elif tls.error_code == "legacy_protocol":
            out.append(self._f("tls.legacy_protocol", "Server only supports obsolete TLS", "tls", 8, tls.error or "",
                               "Modern sites require TLS 1.2+; outdated servers are often unmaintained or throw-away."))
        elif tls.error_code == "handshake":
            out.append(self._f("tls.handshake_failed", "HTTPS handshake failed", "tls", 6, tls.error or "",
                               "The server could not complete a secure connection although HTTPS was requested."))
        elif tls.error_code == "unreachable":
            out.append(self._f("tls.unreachable", "HTTPS port not reachable", "tls", 0, tls.error or "",
                               "No TLS service answered (informational).", Severity.INFO))
        if tls.verified and tls.age_days is not None:
            if tls.age_days < 2:
                out.append(self._f("tls.cert_new", "TLS certificate issued within the last 2 days", "tls", 14,
                                   f"issued {tls.age_days:.1f} days ago by {tls.issuer or 'unknown'}",
                                   "Throw-away phishing sites typically obtain a certificate right before launch."))
            elif tls.age_days < 7:
                out.append(self._f("tls.cert_recent", "TLS certificate issued within the last week", "tls", 10,
                                   f"issued {tls.age_days:.1f} days ago by {tls.issuer or 'unknown'}",
                                   "Very recent certificates are common for short-lived phishing sites."))
            elif tls.age_days < 30:
                out.append(self._f("tls.cert_young", "TLS certificate issued within the last month", "tls", 5,
                                   f"issued {tls.age_days:.0f} days ago by {tls.issuer or 'unknown'}",
                                   "Weak indicator: many legitimate sites also renew certificates frequently."))
        if tls.verified and tls.days_left is not None and tls.days_left < 3:
            out.append(self._f("tls.cert_expiring", "TLS certificate expires within 3 days", "tls", 2,
                               f"{tls.days_left:.1f} days left", "Neglected certificates hint at an unmaintained site."))
        return out

    # ---- redirect / content ---------------------------------------------------------------------------

    def _fetch_findings(self, ctx: AnalysisContext, fetch: FetchResult) -> list[Finding]:  # noqa: C901
        out: list[Finding] = []
        chain = fetch.chain
        redirects = max(0, len(chain) - 1) + (1 if fetch.redirect_limit_hit else 0)
        start, final = ctx.parsed, ctx.final_parsed
        if fetch.blocked_reason:
            out.append(self._f("net.fetch.blocked", "Request refused by the network safety guard", "network", 0,
                               fetch.blocked_reason, "PhishHunter will not contact private/loopback/link-local addresses.",
                               Severity.INFO))
        elif fetch.error:
            out.append(self._f("net.fetch.error", "Page could not be fetched", "network", 0, fetch.error,
                               "Content analysis was not possible (informational).", Severity.INFO))
        if redirects >= 6:
            out.append(self._f("net.redirect.many", "Long redirect chain", "network", 12, f"{redirects} redirects",
                               "Chains of many hops are used to launder reputation and evade scanners."))
        elif redirects >= 4:
            out.append(self._f("net.redirect.several", "Several redirects", "network", 8, f"{redirects} redirects",
                               "Multiple redirects before the content is a mild evasion indicator."))
        if fetch.redirect_limit_hit:
            out.append(self._f("net.redirect.limit", "Redirect limit reached", "network", 15,
                               f"stopped after {ctx.options.max_redirects} redirects",
                               "The chain did not end within the safety limit; the real destination was not reached."))
        if fetch.loop_detected:
            out.append(self._f("net.redirect.loop", "Redirect loop", "network", 15, "a URL was visited twice",
                               "Redirect loops are used for cloaking or to break automated scanners."))
        for earlier, later in zip(chain, chain[1:]):
            if earlier.url.startswith("https://") and later.url.startswith("http://"):
                out.append(self._f("net.redirect.downgrade", "Redirect downgrades HTTPS to HTTP", "network", 20,
                                   f"{earlier.url[:60]} → {later.url[:60]}",
                                   "Legitimate sites never send users from an encrypted to a plain connection."))
                break
        if any(hop.kind in ("meta-refresh", "refresh-header") for hop in chain):
            out.append(self._f("net.redirect.refresh", "Page redirects via meta-refresh / Refresh header", "network", 10,
                               next(h.url for h in chain if h.kind in ("meta-refresh", "refresh-header")),
                               "Client-side refresh redirects are favoured by phishing kits because they bypass server-side filters."))
        domains = []
        for hop in chain:
            try:
                domain = parse_url(hop.url).registrable or hop.url
            except InvalidURLError:
                continue
            if domain not in domains:
                domains.append(domain)
        if final is not None and start.registrable != final.registrable and len(chain) > 1:
            shortener = start.registrable in ctx.rules.shorteners
            out.append(self._f("net.redirect.cross_domain", "Redirected to a different domain", "network",
                               4 if shortener else 10, f"{start.host} → {final.host}",
                               "The address you were given is not where the content lives; verify the final domain."))
        if len(domains) >= 3:
            out.append(self._f("net.redirect.hopping", "Redirect chain crosses 3+ domains", "network", 10,
                               " → ".join(domains[:5]), "Hopping across several domains is a hallmark of traffic-distribution and cloaking."))
        if fetch.downloadable:
            out.append(self._f("net.content.download", "Link delivers a file download", "network", 30,
                               f"{fetch.content_type or 'attachment'} from {fetch.final_url[:80]}",
                               "The server answers with a binary/attachment instead of a web page; the file was NOT downloaded."))
        if fetch.final_status and fetch.final_status >= 400:
            out.append(self._f("net.status.error", f"Final response is HTTP {fetch.final_status}", "network", 0,
                               fetch.final_url[:100], "Content unavailable (possibly taken down).", Severity.INFO))
        if fetch.final_status == 200 and fetch.content_type in ("text/html", "application/xhtml+xml"):
            missing = [h for h in _SECURITY_HEADERS if h not in fetch.headers]
            if len(missing) >= 4:
                out.append(self._f("net.headers.security_missing", "Almost no security headers", "network", 3,
                                   "missing: " + ", ".join(missing),
                                   "Hand-built phishing pages rarely set HSTS/CSP/frame protections (weak signal)."))
        return out

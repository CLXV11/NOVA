"""Test infrastructure: local HTTP/HTTPS sites, a tiny DNS server and throw-away certificates."""

from __future__ import annotations

import contextlib
import datetime as dt
import ipaddress
import socket
import ssl
import threading
import time
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import dns.flags
import dns.message
import dns.rcode
import dns.rdatatype
import dns.rrset
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

Route = Callable[[BaseHTTPRequestHandler], None]


def page(handler: BaseHTTPRequestHandler, html: str, status: int = 200, ctype: str = "text/html; charset=utf-8",
         headers: dict[str, str] | None = None) -> None:
    body = html.encode()
    handler.send_response(status)
    handler.send_header("Content-Type", ctype)
    handler.send_header("Content-Length", str(len(body)))
    for key, value in (headers or {}).items():
        handler.send_header(key, value)
    handler.end_headers()
    handler.wfile.write(body)


def redirect(handler: BaseHTTPRequestHandler, location: str, status: int = 302) -> None:
    handler.send_response(status)
    handler.send_header("Location", location)
    handler.send_header("Content-Length", "0")
    handler.end_headers()


class _QuietServer(ThreadingHTTPServer):
    """Expected client disconnects / TLS probes must not spam the test output."""

    def handle_error(self, request, client_address) -> None:  # noqa: ANN001
        return


class Site:
    """A throw-away HTTP(S) server on 127.0.0.1 driven by a route table."""

    def __init__(self, routes: dict[str, Route], *, ssl_context: ssl.SSLContext | None = None) -> None:
        self.hits: list[str] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                outer.hits.append(self.path)
                route = routes.get(self.path.split("?")[0])
                if route is None:
                    for prefix, candidate in routes.items():
                        if prefix.endswith("*") and self.path.startswith(prefix[:-1]):
                            route = candidate
                            break
                with contextlib.suppress(BrokenPipeError, ConnectionResetError):
                    (route or (lambda h: page(h, "not found", 404)))(self)

            def log_message(self, *args: object) -> None:  # silence
                return

        self.server = _QuietServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.scheme = "http"
        if ssl_context is not None:
            self.server.socket = ssl_context.wrap_socket(self.server.socket, server_side=True)
            self.scheme = "https"
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def url(self, path: str = "/", host: str = "localhost") -> str:
        return f"{self.scheme}://{host}:{self.port}{path}"

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()


class FakeDnsServer:
    """Minimal authoritative UDP DNS server built with dnspython (for testing the real DnsClient)."""

    def __init__(self, zone: dict[tuple[str, str], tuple[list[str], int]], nxdomain: set[str] | None = None,
                 silent: set[str] | None = None) -> None:
        self.zone, self.nxdomain, self.silent = zone, nxdomain or set(), silent or set()
        self.queries: list[tuple[str, str]] = []
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self._stop = threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                data, addr = self.sock.recvfrom(2048)
            except TimeoutError:
                continue
            except OSError:
                return
            query = dns.message.from_wire(data)
            question = query.question[0]
            name = question.name.to_text().rstrip(".").lower()
            rdtype = dns.rdatatype.to_text(question.rdtype)
            self.queries.append((name, rdtype))
            if name in self.silent:
                continue
            response = dns.message.make_response(query)
            response.flags |= dns.flags.AA
            if name in self.nxdomain:
                response.set_rcode(dns.rcode.NXDOMAIN)
            elif (name, rdtype) in self.zone:
                records, ttl = self.zone[(name, rdtype)]
                response.answer.append(dns.rrset.from_text_list(question.name, ttl, "IN", rdtype, records))
            self.sock.sendto(response.to_wire(), addr)

    def stop(self) -> None:
        self._stop.set()
        self.thread.join(timeout=2)
        self.sock.close()


# ---- certificates -------------------------------------------------------------------------------------------


def _name(common: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "PhishHunter Tests"),
                      x509.NameAttribute(NameOID.COMMON_NAME, common)])


class Pki:
    """A throw-away CA that can issue valid, expired, self-signed and mismatching leaf certificates."""

    def __init__(self, directory: Path) -> None:
        self.dir = directory
        self.ca_key = ec.generate_private_key(ec.SECP256R1())
        now = dt.datetime.now(dt.timezone.utc)
        self.ca_cert = (x509.CertificateBuilder().subject_name(_name("Test CA")).issuer_name(_name("Test CA"))
                        .public_key(self.ca_key.public_key()).serial_number(x509.random_serial_number())
                        .not_valid_before(now - dt.timedelta(days=30)).not_valid_after(now + dt.timedelta(days=3650))
                        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                        .add_extension(x509.KeyUsage(True, False, False, False, False, True, True, False, False), critical=True)
                        .sign(self.ca_key, hashes.SHA256()))
        self.ca_path = directory / "ca.pem"
        self.ca_path.write_bytes(self.ca_cert.public_bytes(serialization.Encoding.PEM))

    def leaf(self, name: str, *, dns_names: list[str], ips: list[str] | None = None,
             age_days: float = 1.0, valid_days: float = 90.0, self_signed: bool = False) -> ssl.SSLContext:
        key = ec.generate_private_key(ec.SECP256R1())
        now = dt.datetime.now(dt.timezone.utc)
        sans: list[x509.GeneralName] = [x509.DNSName(n) for n in dns_names]
        sans += [x509.IPAddress(ipaddress.ip_address(i)) for i in (ips or [])]
        issuer_key, issuer_name = (key, _name(name)) if self_signed else (self.ca_key, self.ca_cert.subject)
        cert = (x509.CertificateBuilder().subject_name(_name(name)).issuer_name(issuer_name).public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - dt.timedelta(days=age_days)).not_valid_after(now - dt.timedelta(days=age_days) + dt.timedelta(days=valid_days))
                .add_extension(x509.SubjectAlternativeName(sans), critical=False)
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .sign(issuer_key, hashes.SHA256()))
        cert_path = self.dir / f"{name}-{int(time.time() * 1e6)}.pem"
        cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM)
                              + key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                  serialization.NoEncryption()))
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert_path)
        return context

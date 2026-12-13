"""URL normalization, de-fanging and structured parsing (no network access)."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import unquote, urljoin, urlsplit

import idna
from publicsuffixlist import PublicSuffixList

from phishhunter.core.text import BIDI_RE, CONTROL_RE, ZERO_WIDTH_RE

MAX_URL_LENGTH = 8192
_PSL = PublicSuffixList(only_icann=True)
_DANGEROUS_SCHEMES = frozenset({"javascript", "data", "vbscript"})
_OTHER_SCHEMES = frozenset({
    "file", "ftp", "mailto", "tel", "sms", "blob", "about", "ws", "wss", "gopher",
    "ssh", "sftp", "smb", "chrome", "intent", "market",
})
_LABEL_RE = re.compile(r"^[a-z0-9_-]{1,63}$")
_NUMERIC_PART_RE = re.compile(r"^(?:0[xX][0-9a-fA-F]*|[0-9]+)$")
_BAD_HOST_CHARS_RE = re.compile(r"[\s<>\"'`{}|^\\]")


class InvalidURLError(ValueError):
    """The input cannot be interpreted as an http(s) URL."""


class UnsupportedSchemeError(InvalidURLError):
    """The input is a URL with a non-http(s) scheme (javascript:, data:, ftp: ...)."""

    def __init__(self, scheme: str, message: str) -> None:
        super().__init__(message)
        self.scheme = scheme

    @property
    def dangerous(self) -> bool:
        return self.scheme in _DANGEROUS_SCHEMES


IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


@dataclass(frozen=True, slots=True)
class ParsedURL:
    """A normalized, analysis-friendly view of a URL."""

    raw: str
    url: str
    scheme: str
    username: str | None
    password: str | None
    raw_host: str
    host: str
    host_unicode: str
    port: int | None
    path: str
    query: str
    fragment: str
    ip: IPAddress | None
    ip_notation: str | None
    registrable: str | None
    suffix: str | None
    subdomain: str
    sld: str
    anomalies: frozenset[str]
    assumed_scheme: bool
    refanged: bool

    @property
    def is_ip(self) -> bool:
        return self.ip is not None

    @property
    def effective_port(self) -> int:
        return self.port or (443 if self.scheme == "https" else 80)

    @property
    def hostport(self) -> str:
        host = f"[{self.host}]" if self.ip is not None and self.ip.version == 6 else self.host
        return f"{host}:{self.port}" if self.port else host

    @property
    def tld(self) -> str:
        return self.host.rsplit(".", 1)[-1] if not self.is_ip else ""


def refang(text: str) -> tuple[str, bool]:
    """Undo common URL \"defanging\" (hxxp://example[.]com) and report if anything changed."""
    out = re.sub(r"^(\s*)hxxp", r"\1http", text, flags=re.IGNORECASE)
    out = re.sub(r"\[\s*:\s*//\s*\]", "://", out)
    for token in ("[.]", "(.)", "{.}", "[dot]", "(dot)", "{dot}"):
        out = re.sub(re.escape(token), ".", out, flags=re.IGNORECASE)
    out = out.replace("[:]", ":").replace("[/]", "/").replace("[@]", "@").replace("[at]", "@")
    return out, out != text


def _strip_outer(raw: str) -> str:
    text = raw.strip()
    pairs = {"<": ">", '"': '"', "'": "'", "(": ")"}
    while len(text) >= 2 and pairs.get(text[0]) == text[-1]:
        text = text[1:-1].strip()
    return text


def parse_legacy_ipv4(host: str) -> tuple[ipaddress.IPv4Address, str] | None:
    """Parse numeric hosts written in any ``inet_aton`` notation.

    Browsers accept ``http://3232235777``, ``http://0xC0.0xA8.1.1`` or
    ``http://0300.0250.0.1``; attackers use them to hide the destination.
    Returns ``(address, notation)`` where notation is ``standard``, ``decimal``,
    ``hex``, ``octal`` or ``mixed``.
    """
    parts = host.split(".")
    if not 1 <= len(parts) <= 4 or any(not _NUMERIC_PART_RE.match(p) for p in parts):
        return None
    values: list[int] = []
    kinds: set[str] = set()
    for part in parts:
        if part[:2].lower() == "0x":
            values.append(int(part[2:] or "0", 16))
            kinds.add("hex")
        elif len(part) > 1 and part.startswith("0"):
            try:
                values.append(int(part, 8))
            except ValueError:
                return None
            kinds.add("octal")
        else:
            values.append(int(part))
            kinds.add("decimal")
    count = len(values)
    if any(v > 255 for v in values[:-1]) or values[-1] >= 256 ** (5 - count):
        return None
    number = values[-1]
    for index, value in enumerate(values[:-1]):
        number |= value << (8 * (3 - index))
    non_decimal = kinds - {"decimal"}
    if not non_decimal:
        notation = "standard" if count == 4 else "decimal"
    else:
        notation = next(iter(non_decimal)) if len(non_decimal) == 1 else "mixed"
    return ipaddress.IPv4Address(number), notation


def _fix_scheme(text: str, assume_scheme: str) -> tuple[str, bool]:
    """Return ``(text_with_http(s)_scheme, assumed)`` or raise for other schemes."""
    fixed = re.match(r"^(https?):/*(?=[^/])", text, flags=re.IGNORECASE)
    if fixed:
        return fixed.group(1).lower() + "://" + text[fixed.end():], False
    if text.startswith("//"):
        return f"{assume_scheme}:{text}", True
    scheme_match = re.match(r"^([A-Za-z][A-Za-z0-9+.\-]*):", text)
    if scheme_match:
        scheme = scheme_match.group(1).lower()
        rest = text[scheme_match.end():]
        if scheme in ("http", "https") and not rest.lstrip("/"):
            raise InvalidURLError("missing host")
        known_or_explicit = scheme in _DANGEROUS_SCHEMES or scheme in _OTHER_SCHEMES or rest.startswith("//")
        if known_or_explicit and scheme not in ("http", "https"):
            raise UnsupportedSchemeError(scheme, f"unsupported scheme '{scheme}:'")
    return f"{assume_scheme}://{text}", True


def parse_url(raw: str, *, assume_scheme: str = "https") -> ParsedURL:  # noqa: C901 - linear pipeline
    """Parse ``raw`` into a :class:`ParsedURL`, mirroring browser URL handling."""
    if not isinstance(raw, str) or not raw.strip():
        raise InvalidURLError("empty URL")
    if len(raw) > MAX_URL_LENGTH:
        raise InvalidURLError(f"URL longer than {MAX_URL_LENGTH} characters")

    text, refanged = refang(_strip_outer(raw))
    anomalies: set[str] = set()
    if CONTROL_RE.search(text):
        anomalies.add("control_chars")
    if BIDI_RE.search(text):
        anomalies.add("bidi")
    if ZERO_WIDTH_RE.search(text):
        anomalies.add("zero_width")
    text = ZERO_WIDTH_RE.sub("", BIDI_RE.sub("", CONTROL_RE.sub("", text)))
    if re.search(r"\s", text):
        anomalies.add("whitespace")

    text, assumed = _fix_scheme(text, assume_scheme)
    cut = re.search(r"[?#]", text)
    head, tail = (text[: cut.start()], text[cut.start():]) if cut else (text, "")
    if "\\" in head:
        anomalies.add("backslash")
        head = head.replace("\\", "/")
    text = head + tail

    try:
        parts = urlsplit(text)
        port = parts.port
    except ValueError as exc:
        raise InvalidURLError(f"malformed URL: {exc}") from exc
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise UnsupportedSchemeError(scheme, f"unsupported scheme '{scheme}:'")
    raw_host = parts.hostname
    if not raw_host:
        raise InvalidURLError("missing host")
    host = raw_host
    if "%" in host:
        anomalies.add("host_percent_encoded")
        host = unquote(host)
    if host.endswith("."):
        anomalies.add("trailing_dot")
        host = host.rstrip(".")
    if not host or _BAD_HOST_CHARS_RE.search(host):
        raise InvalidURLError("illegal characters in host")

    ip: IPAddress | None = None
    notation: str | None = None
    host_unicode = host
    if ":" in host:
        try:
            ip = ipaddress.IPv6Address(host.split("%", 1)[0])
        except ValueError as exc:
            raise InvalidURLError("invalid IPv6 address") from exc
        host = str(ip)
        host_unicode = host
    else:
        legacy = parse_legacy_ipv4(host)
        if legacy is not None:
            ip, kind = legacy
            notation = None if kind == "standard" else kind
            host = host_unicode = str(ip)
        else:
            if not host.isascii():
                try:
                    host = idna.encode(host, uts46=True).decode("ascii")
                except (idna.IDNAError, UnicodeError) as exc:
                    raise InvalidURLError(f"invalid internationalized host: {exc}") from exc
            host = host.lower()
            if len(host) > 253 or not all(_LABEL_RE.match(label) for label in host.split(".")):
                raise InvalidURLError("invalid host name")
            try:
                host_unicode = idna.decode(host) if "xn--" in host else host
            except (idna.IDNAError, UnicodeError):
                anomalies.add("invalid_punycode")
                host_unicode = host

    registrable = suffix = None
    subdomain = ""
    sld = host
    if ip is None:
        registrable = _PSL.privatesuffix(host)
        suffix = _PSL.publicsuffix(host)
        if registrable:
            subdomain = host[: -len(registrable)].rstrip(".")
            if suffix and registrable != suffix and registrable.endswith(suffix):
                sld = registrable[: -len(suffix)].rstrip(".")
            else:
                sld = registrable

    userinfo = parts.netloc.rpartition("@")[0] if "@" in parts.netloc else ""
    default_port = 443 if scheme == "https" else 80
    host_part = f"[{host}]" if ip is not None and ip.version == 6 else host
    port_part = f":{port}" if port and port != default_port else ""
    path = parts.path or "/"
    url = f"{scheme}://{userinfo + '@' if userinfo else ''}{host_part}{port_part}{path}"
    if parts.query or "?" in text.split("#", 1)[0]:
        url += f"?{parts.query}"
    if parts.fragment:
        url += f"#{parts.fragment}"

    return ParsedURL(
        raw=raw, url=url, scheme=scheme, username=parts.username, password=parts.password,
        raw_host=raw_host, host=host, host_unicode=host_unicode, port=port, path=path,
        query=parts.query, fragment=parts.fragment, ip=ip, ip_notation=notation,
        registrable=registrable, suffix=suffix, subdomain=subdomain, sld=sld,
        anomalies=frozenset(anomalies), assumed_scheme=assumed, refanged=refanged,
    )


def join_url(base: str, ref: str) -> str | None:
    """Resolve a redirect/link target against ``base``; ``None`` when unusable."""
    ref = ref.strip()
    if not ref or len(ref) > 4096 or CONTROL_RE.search(ref):
        return None
    cut = re.search(r"[?#]", ref)
    head, tail = (ref[: cut.start()], ref[cut.start():]) if cut else (ref, "")
    ref = head.replace("\\", "/") + tail
    try:
        joined = urljoin(base, ref)
    except ValueError:
        return None
    return joined if joined.lower().startswith(("http://", "https://")) else None


def registrable_of_host(host: str) -> str | None:
    """Registrable domain (eTLD+1) of ``host``; IP addresses compare as themselves."""
    host = host.strip().lower().strip("[]").rstrip(".")
    if not host:
        return None
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    legacy = parse_legacy_ipv4(host)
    if legacy is not None:
        return str(legacy[0])
    if not host.isascii():
        try:
            host = idna.encode(host, uts46=True).decode("ascii")
        except (idna.IDNAError, UnicodeError):
            return host
    return _PSL.privatesuffix(host) or host


def host_of(url: str) -> str | None:
    """Best-effort lowercase host of an absolute URL (``None`` if it has none)."""
    try:
        return urlsplit(url).hostname
    except ValueError:
        return None

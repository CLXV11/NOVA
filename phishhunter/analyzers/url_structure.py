"""Structural URL analysis: scheme, IP hosts, userinfo, encoding tricks, hosting and TLD reputation."""

from __future__ import annotations

import base64
import binascii
import re
from urllib.parse import parse_qsl, unquote, urlsplit

from phishhunter.core.context import AnalysisContext
from phishhunter.core.models import Finding, Severity, make_finding
from phishhunter.core.text import truncate
from phishhunter.core.urlutils import ParsedURL, registrable_of_host

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")
_B64_RE = re.compile(r"^[A-Za-z0-9+/_-]{20,}={0,2}$")
_URLISH_RE = re.compile(r"https?://|www\.|[\w.+-]+@[\w-]+\.\w{2,}", re.IGNORECASE)
_DOMAINISH_RE = re.compile(r"[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}", re.IGNORECASE)
_DOC_EXTENSIONS = frozenset({"pdf", "doc", "docx", "xls", "xlsx", "jpg", "jpeg", "png", "txt", "mp4", "mp3"})
_COMMON_ALT_PORTS = frozenset({8080, 8443, 8000, 8008})

_ANOMALY_RULES = {
    "control_chars": ("url.control_chars", "Control characters hidden in the URL", 25,
                      "Tabs, newlines or other control characters are stripped by browsers and are used to slip past filters."),
    "bidi": ("url.bidi_override", "Bidirectional-text override characters", 30,
             "Right-to-left override characters make a URL display in a different order than it is actually read."),
    "zero_width": ("url.zero_width", "Invisible zero-width characters", 20,
                   "Invisible characters can make a malicious address look identical to a trusted one."),
    "whitespace": ("url.whitespace", "Whitespace inside the URL", 8,
                   "Legitimate URLs encode spaces; raw whitespace suggests a hand-crafted or obfuscated link."),
    "backslash": ("url.backslash", "Backslash used as a path separator", 15,
                  "Browsers treat '\\' like '/', but many filters do not, so it can hide the real destination host."),
    "host_percent_encoded": ("url.encoded_host", "Percent-encoded characters in the host name", 25,
                             "Host names are never legitimately percent-encoded; this is used to disguise the domain."),
    "invalid_punycode": ("url.invalid_punycode", "Malformed Punycode (xn--) label", 20,
                         "The host contains an 'xn--' label that is not valid Punycode."),
    "trailing_dot": ("url.trailing_dot", "Fully-qualified host with a trailing dot", 4,
                     "A trailing dot is valid DNS but unusual in links and can evade simple domain matching."),
}


def _try_base64(value: str) -> str | None:
    padded = value.replace("-", "+").replace("_", "/")
    padded += "=" * (-len(padded) % 4)
    try:
        text = base64.b64decode(padded, validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None
    printable = sum(ch.isprintable() for ch in text)
    return text if text and printable / len(text) >= 0.9 else None


class UrlStructureAnalyzer:
    """Inspects the shape of the URL itself; works fully offline."""

    name = "url_structure"
    needs_network = False

    def analyze(self, ctx: AnalysisContext) -> list[Finding]:
        findings: list[Finding] = []
        for method in (self._scheme, self._anomalies, self._host_shape, self._userinfo,
                       self._reputation, self._path, self._query):
            findings.extend(method(ctx))
        return findings

    def _f(self, rule: str, title: str, weight: int, evidence: str, why: str,
           severity: Severity | None = None) -> Finding:
        return make_finding(rule, title, "structure", weight, evidence, why, self.name, severity)

    def _scheme(self, ctx: AnalysisContext) -> list[Finding]:
        p, out = ctx.parsed, []
        if p.scheme == "http":
            out.append(self._f("url.scheme.http", "Unencrypted HTTP connection", 6, f"{p.scheme}://{p.hostport}",
                               "Login and payment pages on legitimate sites use HTTPS; plain HTTP exposes anything typed."))
        if p.port is not None and p.port not in (80, 443):
            out.append(self._f("url.port.nonstandard", "Unusual port number", 3 if p.port in _COMMON_ALT_PORTS else 6, f"port {p.port}",
                               "Public web pages normally use ports 80/443; custom ports are common for throw-away servers."))
        return out

    def _anomalies(self, ctx: AnalysisContext) -> list[Finding]:
        out: list[Finding] = []
        for key, (rule, title, weight, why) in _ANOMALY_RULES.items():
            if key in ctx.parsed.anomalies:
                out.append(self._f(rule, title, weight, truncate(ctx.parsed.raw, 120), why))
        return out

    def _host_shape(self, ctx: AnalysisContext) -> list[Finding]:
        p, out = ctx.parsed, []
        if p.ip is not None:
            if p.ip_notation:
                out.append(self._f(
                    "url.ip_obfuscated", "IP address disguised with unusual notation", 35,
                    f"{p.raw_host} is really {p.host} ({p.ip_notation} notation)",
                    "Browsers still understand decimal/hex/octal IPs; attackers use them to hide where a link goes."))
            else:
                out.append(self._f("url.ip_host", "Link points to a raw IP address", 25, p.host,
                                   "Real services use domain names; a bare IP address is a common phishing/malware trait."))
            if not _public_ip(p):
                out.append(self._f("url.ip_private", "IP address is private or loopback", 0, p.host,
                                   "The address is not routable on the internet (informational).",
                                   Severity.INFO))
            return out
        labels = p.subdomain.split(".") if p.subdomain else []
        if len(labels) >= 6:
            out.append(self._f("url.subdomains.excessive", "Extremely deep sub-domain nesting", 14, p.host,
                               "Long chains of sub-domains push the real domain out of view on small screens."))
        elif len(labels) >= 4:
            out.append(self._f("url.subdomains.deep", "Many nested sub-domains", 8, p.host,
                               "Deep sub-domain nesting is used to bury the true registrable domain."))
        hyphens = p.host.replace("xn--", "").count("-")
        if hyphens >= 5:
            out.append(self._f("url.hyphens.many", "Host name stuffed with hyphens", 10, p.host,
                               "Phishing domains often chain words with hyphens (secure-login-update-...)."))
        elif hyphens >= 3:
            out.append(self._f("url.hyphens", "Several hyphens in the host name", 6, p.host,
                               "Multiple hyphens are a mild indicator of auto-generated or look-alike domains."))
        digits = sum(ch.isdigit() for ch in p.sld)
        if "xn--" not in p.sld and len(p.sld) >= 8 and digits / len(p.sld) > 0.3:
            out.append(self._f("url.digits_in_host", "Domain name contains many digits", 5, p.sld,
                               "Digit-heavy names are typical of throw-away or algorithmically generated domains."))
        return out

    def _userinfo(self, ctx: AnalysisContext) -> list[Finding]:
        p = ctx.parsed
        if p.username is None and p.password is None:
            return []
        info = f"{p.username or ''}{':' + p.password if p.password else ''}"
        if _DOMAINISH_RE.search(info) or re.search(r"https?", info, re.IGNORECASE):
            return [self._f("url.userinfo.deceptive", "Trusted-looking name placed before '@'", 60,
                            f"'{truncate(info, 60)}@' precedes the real host {p.host}",
                            "Everything before '@' is only a username; the browser actually opens the host after it.")]
        return [self._f("url.userinfo", "Credentials embedded in the URL", 25, f"'{truncate(info, 40)}@{p.host}'",
                        "User-info in web links is obsolete and is used to confuse where the link leads.")]

    def _reputation(self, ctx: AnalysisContext) -> list[Finding]:
        p, rules = ctx.parsed, ctx.rules
        out: list[Finding] = []
        if p.ip is not None:
            return out
        tld_weight = rules.suspicious_tlds.get(p.tld)
        if tld_weight:
            out.append(self._f("url.tld.suspicious", f"Frequently abused top-level domain .{p.tld}", tld_weight, p.host,
                               "Some TLDs are cheap or free and heavily over-represented in phishing campaigns."))
        if p.registrable in rules.shorteners or p.host in rules.shorteners:
            out.append(self._f("url.shortener", "URL shortener hides the final destination", 12, p.host,
                               "Shorteners conceal the real target. Use deep mode to expand the redirect chain safely."))
        platform = rules.platform_for(p.host, p.path)
        if platform is not None and platform.weight > 0:
            out.append(self._f("url.hosting.platform", f"Hosted on a free/user-content platform ({platform.label})",
                               platform.weight, p.host,
                               "Anyone can publish pages here, so attackers abuse it; the platform's reputation does not vouch for the page."))
        return out

    def _path(self, ctx: AnalysisContext) -> list[Finding]:
        p, rules, out = ctx.parsed, ctx.rules, []
        length = len(p.url)
        if length > 200:
            out.append(self._f("url.length.very_long", "Very long URL", 10, f"{length} characters",
                               "Extremely long URLs are used to hide the real host or carry tracking/obfuscated payloads."))
        elif length > 100:
            out.append(self._f("url.length.long", "Long URL", 5, f"{length} characters",
                               "Long URLs make it harder for users to spot suspicious parts."))
        name = unquote(p.path).rsplit("/", 1)[-1].lower()
        parts = name.split(".")
        ext = parts[-1] if len(parts) > 1 else ""
        if ext in rules.executable_extensions:
            double = len(parts) >= 3 and parts[-2] in _DOC_EXTENSIONS
            out.append(self._f("url.file.executable",
                               "Link ends in an executable/script file" + (" with a fake document extension" if double else ""),
                               35 if double else 25, name,
                               "Links that download programs or scripts are a primary malware delivery method."))
        elif ext in rules.macro_extensions:
            out.append(self._f("url.file.macro", "Link to a macro-enabled Office document", 15, name,
                               "Macro-enabled documents are a common malware vector."))
        elif ext in rules.archive_extensions:
            out.append(self._f("url.file.archive", "Link to an archive file", 10, name,
                               "Archives are frequently used to smuggle malware past mail filters."))
        full = p.path + ("?" + p.query if p.query else "")
        if re.search(r"%25[0-9a-fA-F]{2}", full):
            out.append(self._f("url.encoding.double", "Double percent-encoding", 12, truncate(full, 100),
                               "Encoding the '%' sign itself is a classic way to evade URL filters."))
        pct = len(re.findall(r"%[0-9a-fA-F]{2}", p.path))
        if len(p.path) >= 30 and pct * 3 / len(p.path) > 0.3:
            out.append(self._f("url.encoding.heavy", "Path is mostly percent-encoded", 6, truncate(p.path, 100),
                               "Heavy encoding of ordinary characters is a sign of obfuscation."))
        return out

    def _query(self, ctx: AnalysisContext) -> list[Finding]:
        p, rules, out = ctx.parsed, ctx.rules, []
        pairs = parse_qsl(p.query, keep_blank_values=True)
        if len(pairs) >= 8:
            out.append(self._f("url.params.many", "Unusually many query parameters", 3, f"{len(pairs)} parameters",
                               "Parameter-stuffed links often carry tracking or encoded victim data."))
        for key, value in pairs:
            if len(value) >= 20 and _B64_RE.match(value):
                decoded = _try_base64(value)
                if decoded and _URLISH_RE.search(decoded):
                    out.append(self._f("url.base64.payload", "Base64 value hides a URL or e-mail address", 10,
                                       f"{key} → {truncate(decoded, 80)}",
                                       "Encoding destinations or victim e-mails in Base64 is typical of phishing kits."))
                    break
        if _EMAIL_RE.search(unquote(p.query) + " " + unquote(p.fragment)):
            out.append(self._f("url.email_param", "E-mail address pre-filled in the link", 8, truncate(unquote(p.query or p.fragment), 100),
                               "Phishing kits often pre-fill the victim's address so the fake login looks personal."))
        for key, value in pairs:
            if key.lower() in rules.redirect_params and re.match(r"(?:https?:)?//", value, re.IGNORECASE):
                target = value if not value.startswith("//") else "https:" + value
                try:
                    target_host = urlsplit(target).hostname or ""
                except ValueError:
                    continue
                if registrable_of_host(target_host) != (p.registrable or p.host):
                    out.append(self._f("url.redirect_param", "Redirect parameter points to another site", 12,
                                       f"{key}={truncate(value, 80)}",
                                       "Open-redirect parameters let attackers borrow a trusted domain to forward victims elsewhere."))
                    break
        return out


def _public_ip(p: ParsedURL) -> bool:
    from phishhunter.core.netguard import is_public_ip

    return p.ip is not None and is_public_ip(p.ip)

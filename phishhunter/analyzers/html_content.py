"""Static HTML analysis of the page that was reached (nothing is ever executed or rendered)."""

from __future__ import annotations

import re

from bs4 import BeautifulSoup, Tag

from phishhunter.analyzers import AnalyzerSkipped
from phishhunter.core.context import AnalysisContext
from phishhunter.core.models import Finding, PageInfo, make_finding
from phishhunter.core.text import truncate
from phishhunter.core.urlutils import host_of, join_url, registrable_of_host

_TEXT_TYPES = ("", "text/html", "application/xhtml+xml", "text/plain")
_URLISH_TEXT_RE = re.compile(r"(?:https?://)?((?:[a-z0-9-]+\.)+[a-z]{2,})(?:[/?#]\S*)?", re.IGNORECASE)
_JS_REDIRECT_RE = re.compile(r"(?:window|document|top|self)\.location(?:\.href)?\s*=|location\.(?:replace|assign)\s*\(", re.IGNORECASE)
_OBFUSCATION_RES = (
    re.compile(r"\beval\s*\("), re.compile(r"\batob\s*\("), re.compile(r"\bunescape\s*\("),
    re.compile(r"String\.fromCharCode(?:.|\n){0,80}String\.fromCharCode", re.DOTALL),
    re.compile(r"(?:\\x[0-9a-fA-F]{2}){20,}"), re.compile(r"[A-Za-z0-9+/]{1500,}={0,2}"),
)
_PLACEHOLDER_HREFS = frozenset({"", "#", "javascript:void(0)", "javascript:;", "javascript:void(0);", "javascript:"})
_MAX_SCRIPT_CHARS = 400_000


def attr(tag: Tag, name: str, default: str = "") -> str:
    """Attribute value as a string (bs4 may return a list for multi-valued attributes)."""
    value = tag.get(name)
    if value is None:
        return default
    return " ".join(value) if isinstance(value, list) else str(value)


class HtmlContentAnalyzer:
    """Looks for credential harvesting forms, brand imitation and evasion tricks in static HTML."""

    name = "html_content"
    needs_network = True

    def analyze(self, ctx: AnalysisContext) -> list[Finding]:
        fetch = ctx.fetch
        if fetch is None:
            raise AnalyzerSkipped("network analysis did not run")
        if not fetch.body:
            raise AnalyzerSkipped("no HTML body available (redirect, download, error or non-text response)")
        if fetch.content_type not in _TEXT_TYPES:
            raise AnalyzerSkipped(f"content type {fetch.content_type} is not HTML")
        try:
            soup = BeautifulSoup(fetch.body, "html.parser", multi_valued_attributes=None)
        except Exception as exc:  # noqa: BLE001 - parser must never crash a scan
            raise AnalyzerSkipped(f"HTML could not be parsed safely ({type(exc).__name__})") from exc
        return _Inspector(ctx, soup, fetch.body.decode("utf-8", "replace")).run()


class _Inspector:
    def __init__(self, ctx: AnalysisContext, soup: BeautifulSoup, html: str) -> None:
        self.ctx, self.soup, self.html = ctx, soup, html
        self.rules = ctx.rules
        self.base = (ctx.fetch.final_url if ctx.fetch else ctx.parsed.url)
        self.page_reg = ctx.page_registrable
        self.out: list[Finding] = []
        self.page = PageInfo(truncated=bool(ctx.fetch and ctx.fetch.body_truncated))
        base_tag = soup.find("base", href=True)
        self.base_href = attr(base_tag, "href") if isinstance(base_tag, Tag) else None
        if self.base_href:
            resolved = join_url(self.base, self.base_href)
            if resolved:
                self.base = resolved

    def add(self, rule: str, title: str, weight: int, evidence: str, why: str) -> None:
        self.out.append(make_finding(rule, title, "content", weight, evidence, why, HtmlContentAnalyzer.name))

    def resolve(self, ref: str | None) -> str | None:
        return join_url(self.base, ref) if ref else None

    def foreign(self, url: str | None) -> bool:
        """True if ``url`` points to a registrable domain unrelated to the page's own."""
        reg = registrable_of_host(host_of(url) or "") if url else None
        return bool(reg and self.page_reg and reg != self.page_reg and not self.rules.same_family(reg, self.page_reg))

    def run(self) -> list[Finding]:
        title_tag = self.soup.title
        self.page.title = truncate((title_tag.get_text(" ", strip=True) if title_tag else ""), 120)
        has_secret = self._forms()
        self._brand(has_secret)
        self._links()
        self._iframes()
        self._scripts()
        self._misc()
        self.ctx.page = self.page
        return self.out

    # ---- forms ------------------------------------------------------------------------------------------

    def _forms(self) -> bool:
        trusted = self.ctx.trusted
        password_inputs = [i for i in self.soup.find_all("input") if attr(i, "type").lower() == "password"]
        self.page.password_fields = len(password_inputs)
        forms = self.soup.find_all("form")
        self.page.forms = len(forms)
        sensitive: dict[str, int] = {}
        for field in self.soup.find_all(["input", "textarea"]):
            if attr(field, "type").lower() in ("hidden", "submit", "button", "checkbox", "radio"):
                continue
            blob = " ".join(str(field.get(a, "")) for a in ("name", "id", "placeholder", "autocomplete", "aria-label"))
            for rule in self.rules.sensitive_fields:
                if rule.regex.search(blob):
                    sensitive.setdefault(rule.label, rule.weight)
        has_secret = bool(password_inputs or sensitive)
        if password_inputs and not trusted:
            self.add("html.form.password", "Page asks for a password", 8, f"{len(password_inputs)} password field(s)",
                     "Login forms are normal on real sites; they matter when combined with other warning signs.")
        if not trusted:
            for label, weight in sorted(sensitive.items(), key=lambda kv: -kv[1])[:3]:
                self.add("html.form.sensitive_field", f"Page asks for {label}", weight, label,
                         "Requesting highly sensitive data is the goal of most phishing pages.")
        hosts: list[str] = []
        for form in forms:
            has_pw = any(attr(i, "type").lower() == "password" for i in form.find_all("input"))
            secret = has_pw or has_secret and bool(form.find_all("input"))
            action = attr(form, "action").strip()
            method = (attr(form, "method") or "get").lower()
            lowered = action.lower()
            if lowered.startswith("mailto:"):
                self.add("html.form.mailto", "Form submits data by e-mail", 25 if secret else 8, truncate(action, 80),
                         "Forms that e-mail what users type are used by low-effort phishing kits.")
                continue
            if lowered.startswith("javascript:"):
                self.add("html.form.js_action", "Form action is JavaScript", 8, truncate(action, 80),
                         "The real destination of the typed data is hidden inside script code.")
                continue
            target = self.resolve(action) if action else None
            if has_pw and method == "get":
                self.add("html.form.get_password", "Password sent with the GET method", 15, truncate(action or "(same page)", 80),
                         "GET puts the password in the URL, where it is logged and visible.")
            if target and self.foreign(target):
                host = host_of(target) or ""
                hosts.append(host)
                weight = (45 if re.fullmatch(r"[\d.:]+", host) else 40) if secret and not trusted else 5
                self.add("html.form.cross_domain", "Form sends data to a different domain", weight,
                         f"page on {self.page_reg} posts to {host}",
                         "Credentials typed here would be delivered to another site than the one displayed.")
            if target and target.lower().startswith("http://") and secret:
                self.add("html.form.insecure_action", "Sensitive form posts over plain HTTP", 30, truncate(target, 80),
                         "Anything typed is sent unencrypted.")
        self.page.external_form_hosts = list(dict.fromkeys(hosts))
        return has_secret

    # ---- brand imitation ------------------------------------------------------------------------------------

    def _brand(self, has_secret: bool) -> None:
        if self.ctx.trusted:
            return
        prominent = [self.page.title]
        prominent += [h.get_text(" ", strip=True) for h in self.soup.find_all(["h1", "h2"])[:6]]
        prominent += [str(i.get("alt", "")) for i in self.soup.find_all("img")[:40]]
        prominent += [str(i.get("src", "")).rsplit("/", 1)[-1] for i in self.soup.find_all("img")[:40]]
        for meta in self.soup.find_all("meta"):
            if (attr(meta, "property") or attr(meta, "name")).lower() in ("og:site_name", "application-name", "og:title"):
                prominent.append(str(meta.get("content", "")))
        text = " ".join(prominent).lower()
        mentioned = []
        for brand in self.rules.brands:
            if self.page_reg in brand.domains:
                continue
            if any(len(t) >= 4 and re.search(rf"(?<![a-z0-9]){re.escape(t)}(?![a-z0-9])", text) for t in brand.tokens):
                mentioned.append(brand.key)
        if mentioned:
            names = ", ".join(mentioned[:3])
            if has_secret:
                self.add("html.brand.impersonation", "Page presents a known brand but is on another domain", 35,
                         f"mentions {names}; page domain is {self.page_reg}",
                         "A login/payment form branded as a known company on an unrelated domain is the classic phishing pattern.")
            elif self.page.forms and any(m in self.page.title.lower() for m in mentioned):
                self.add("html.brand.title", "Page title uses a known brand on another domain", 10,
                         f"title mentions {names}", "Brand names in the title of unrelated pages are a weak impersonation hint.")
            for key in mentioned[:3]:
                if key not in self.ctx.impersonated_brands:
                    self.ctx.impersonated_brands.append(key)
        hotlinks: dict[str, int] = {}
        for tag, attribute in (("img", "src"), ("link", "href"), ("script", "src")):
            for el in self.soup.find_all(tag):
                reg = registrable_of_host(host_of(self.resolve(attr(el, attribute)) or "") or "") if attr(el, attribute) else None
                if reg and reg != self.page_reg:
                    for key in self.rules.official_brands(reg):
                        hotlinks[key] = hotlinks.get(key, 0) + 1
        for key, count in hotlinks.items():
            if count >= 2 and key not in ("google",) and self.page_reg not in self.rules.brand_map[key].domains:
                self.add("html.brand.hotlink", f"Page loads {count} assets straight from {key}'s official domain",
                         25 if has_secret else 12, f"{count} resources from {key} servers",
                         "Cloned pages often hot-link the real brand's logos and styles to look authentic.")
                break

    # ---- links / frames / scripts --------------------------------------------------------------------------

    def _links(self) -> None:
        anchors = self.soup.find_all("a", href=True)[:800]
        self.page.links = len(anchors)
        mismatches = []
        placeholders = 0
        for a in anchors:
            href = str(a["href"]).strip().lower()
            if href in _PLACEHOLDER_HREFS:
                placeholders += 1
            text = a.get_text(" ", strip=True)
            shown = _URLISH_TEXT_RE.fullmatch(text) if text and len(text) <= 120 else None
            target = self.resolve(str(a["href"]))
            if shown and target:
                shown_reg = registrable_of_host(shown.group(1))
                real_reg = registrable_of_host(host_of(target) or "")
                if shown_reg and real_reg and shown_reg != real_reg and not self.rules.same_family(shown_reg, real_reg):
                    mismatches.append((shown.group(1), host_of(target)))
        if mismatches:
            shown_text, real = mismatches[0]
            self.add("html.links.mismatch", "Link text shows one domain but leads to another", 25,
                     f"'{shown_text}' actually goes to {real}" + (f" (+{len(mismatches) - 1} more)" if len(mismatches) > 1 else ""),
                     "Displaying a trusted address while linking elsewhere is a standard phishing deception.")
        if len(anchors) >= 5 and placeholders / len(anchors) >= 0.6:
            self.add("html.links.placeholders", "Most links are dead placeholders", 8, f"{placeholders} of {len(anchors)} links",
                     "Cloned login pages usually keep decorative links that go nowhere.")

    def _iframes(self) -> None:
        frames = self.soup.find_all("iframe")
        self.page.iframes = len(frames)
        for frame in frames:
            style = str(frame.get("style", "")).lower().replace(" ", "")
            width, height = str(frame.get("width", "")), str(frame.get("height", ""))
            hidden = (frame.has_attr("hidden") or "display:none" in style or "visibility:hidden" in style
                      or "width:0" in style or "height:0" in style or width in ("0", "1") or height in ("0", "1"))
            src = self.resolve(attr(frame, "src"))
            if hidden:
                self.add("html.iframe.hidden", "Hidden iframe", 25, truncate(src or "(inline)", 100),
                         "Invisible frames load content or run tracking/drive-by logic without the user noticing.")
                break
            if src and self.foreign(src) and ("100%" in (width, height) or "100%" in style):
                self.add("html.iframe.overlay", "Full-page iframe of another site", 15, truncate(src, 100),
                         "Wrapping another site in a full-size frame is used to mimic or proxy its content.")
                break

    def _scripts(self) -> None:
        inline = "\n".join((s.string or "") for s in self.soup.find_all("script") if not s.get("src"))[:_MAX_SCRIPT_CHARS]
        haystack = self.html[:_MAX_SCRIPT_CHARS * 2]
        for rule in self.rules.exfil_patterns:
            if rule.regex.search(haystack):
                self.add("html.exfil.endpoint", "Page code contains a data-collection endpoint", rule.weight, rule.label,
                         "Phishing kits send stolen data to chat bots, webhooks or mail relays referenced in their own code.")
        hits = sum(1 for rx in _OBFUSCATION_RES if rx.search(inline))
        if hits >= 2:
            self.add("html.js.obfuscation", "Obfuscated JavaScript", 12, f"{hits} obfuscation techniques (eval/atob/escapes)",
                     "Heavy script obfuscation hides what a page really does and is common in phishing kits.")
        if inline and len(inline) < 2500 and _JS_REDIRECT_RE.search(inline):
            self.add("html.js.redirect", "Tiny script that redirects the visitor", 12, truncate(inline.strip(), 100),
                     "Pages that only run a redirect script are cloaking/landing stubs (script was not executed).")

    def _misc(self) -> None:
        for meta in self.soup.find_all("meta"):
            if str(meta.get("http-equiv", "")).lower() == "refresh":
                content = str(meta.get("content", ""))
                self.page.meta_refresh = truncate(content, 120)
                self.add("html.meta_refresh", "Page contains a meta-refresh redirect", 10, truncate(content, 100),
                         "Meta-refresh redirects are favoured by phishing kits because they bypass server-side filters.")
                break
        if self.base_href and self.foreign(self.resolve(self.base_href)):
            self.add("html.base_href", "<base> tag points to another domain", 10, truncate(self.base_href, 100),
                     "A foreign base URL silently re-routes every relative link and form on the page.")
        if re.search(r"oncontextmenu\s*=\s*[\"']?\s*return\s+false", self.html, re.IGNORECASE):
            self.add("html.no_rightclick", "Right-click is disabled", 6, "oncontextmenu=return false",
                     "Phishing kits block right-click to hinder inspection of the page source.")

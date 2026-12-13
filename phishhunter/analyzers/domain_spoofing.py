"""Domain impersonation: homoglyphs/IDN, typosquatting, combosquatting and suspicious wording."""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import unquote

import idna

from phishhunter.core.context import AnalysisContext
from phishhunter.core.models import Finding, make_finding
from phishhunter.core.rules import Brand, Keyword
from phishhunter.core.text import (
    confusable_skeleton,
    homoglyph_chars,
    osa_distance,
    scripts_in,
    shannon_entropy,
    truncate,
)

_SPLIT_RE = re.compile(r"[^a-z0-9]+")
_VOWELS = frozenset("aeiou")


def _decode_label(label: str) -> str:
    if label.startswith("xn--"):
        try:
            return idna.decode(label)
        except (idna.IDNAError, UnicodeError):
            return label
    return label


@dataclass(frozen=True)
class _Candidate:
    weight: int
    rule: str
    title: str
    evidence: str
    why: str


class DomainSpoofingAnalyzer:
    """Detects look-alike domains and credential-bait wording without any network access."""

    name = "domain_spoofing"
    needs_network = False

    def analyze(self, ctx: AnalysisContext) -> list[Finding]:
        p, out = ctx.parsed, []
        official = ctx.rules.official_brands(p.registrable) if p.registrable else ()
        if official:
            ctx.trusted = True
            ctx.official_brand = official[0]
            ctx.notes.append(f"Domain {p.registrable} is an official {official[0]} domain; naming heuristics relaxed.")
        host_hits: dict[str, tuple[Keyword, bool]] = {}
        if p.ip is None and not ctx.trusted:
            out.extend(self._idn(ctx))
            host_hits = self._host_keyword_hits(ctx)
            out.extend(self._brands(ctx, bool(host_hits)))
            out.extend(self._host_keywords(host_hits))
            out.extend(self._entropy(ctx))
        out.extend(self._path_keywords(ctx))
        return out

    # ---- helpers ---------------------------------------------------------------------------

    def _f(self, rule: str, title: str, weight: int, evidence: str, why: str) -> Finding:
        return make_finding(rule, title, "domain", weight, evidence, why, self.name)

    # ---- IDN / homoglyphs --------------------------------------------------------------------

    def _idn(self, ctx: AnalysisContext) -> list[Finding]:
        p = ctx.parsed
        out: list[Finding] = []
        if "xn--" not in p.host:
            return out
        for ascii_label, label in zip(p.host.split("."), p.host_unicode.split(".")):
            if not ascii_label.startswith("xn--"):
                continue
            scripts = scripts_in(label)
            if len(scripts) > 1:
                out.append(self._f(
                    "domain.idn.mixed_script", "Domain label mixes writing systems", 35,
                    f"{label} combines {', '.join(sorted(scripts))}",
                    "Mixing e.g. Latin and Cyrillic letters is the standard recipe for look-alike domains."))
                break
            fakes = homoglyph_chars(label)
            if fakes and scripts != {"LATIN"}:
                out.append(self._f(
                    "domain.idn.homoglyph", "Non-Latin letters that imitate Latin ones", 25,
                    f"{label} uses look-alike characters: {' '.join(sorted(set(fakes)))}",
                    "Letters from other alphabets can be visually identical to Latin letters (homograph attack)."))
                break
        else:
            out.append(self._f("domain.idn.punycode", "Internationalized domain name (Punycode)", 0,
                               f"{p.host} displays as {p.host_unicode}",
                               "IDNs are legitimate, shown for awareness; they matter when they imitate a known brand.") )
        return out

    # ---- brand impersonation -------------------------------------------------------------------

    def _brands(self, ctx: AnalysisContext, host_kw: bool) -> list[Finding]:
        p, rules = ctx.parsed, ctx.rules
        sld = _decode_label(p.sld)
        sub_labels = [_decode_label(label) for label in p.subdomain.split(".") if label]
        path_text = unquote(f"{p.path} {p.query}").lower()
        path_kw = any(
            w in _SPLIT_RE.split(path_text) for w, k in rules.keyword_map.items() if k.category in ("auth", "account")
        )
        best: list[tuple[int, str, Finding]] = []
        for brand in rules.brands:
            cand = self._best_candidate(brand, p.registrable or p.host, sld, sub_labels, path_text, host_kw, path_kw, rules.official_brands)
            if cand is not None:
                best.append((cand.weight, brand.key, self._f(cand.rule, cand.title, cand.weight, cand.evidence, cand.why)))
        best.sort(key=lambda item: -item[0])
        findings = []
        for _, key, finding in best[:2]:
            ctx.impersonated_brands.append(key)
            findings.append(finding)
        return findings

    def _best_candidate(self, brand: Brand, registrable: str, sld: str, sub_labels: list[str],
                        path_text: str, host_kw: bool, path_kw: bool, official_lookup) -> _Candidate | None:
        cands: list[_Candidate] = []
        official_hint = brand.official_hint()
        sld_plain = sld.replace("-", "").replace("_", "")
        sld_parts = [part for part in re.split(r"[-_]", sld) if part]
        sld_skel = confusable_skeleton(sld)
        for token in brand.tokens:
            tok_skel = confusable_skeleton(token)
            short = len(token) < 6
            gate = (host_kw or path_kw) if short else True
            if sld == token:
                w = 35 if not short else (35 if gate else 12)
                cands.append(_Candidate(w, "domain.brand.tld_swap", f"'{token}' brand name on an unofficial domain",
                                        f"{registrable} (official: {official_hint})",
                                        "Attackers register the brand name under a different TLD hoping users do not notice."))
            elif sld_skel == tok_skel and len(token) >= 3:
                cands.append(_Candidate(60, "domain.brand.homoglyph", f"Look-alike spelling of '{token}'",
                                        f"{sld} resembles {token} (official: {official_hint})",
                                        "Swapped letters/digits (paypa1, rnicrosoft, g00gle) imitate the brand visually."))
            elif not short and (osa_distance(sld_plain, token, 2) <= 1 or osa_distance(sld_skel, tok_skel, 1) <= 1):
                cands.append(_Candidate(35, "domain.brand.typosquat", f"Typo of the brand '{token}'",
                                        f"{sld} is one edit away from {token} (official: {official_hint})",
                                        "Misspelled brand names catch users who mistype or skim the address."))
            elif len(token) >= 9 and osa_distance(sld_plain, token, 2) <= 2:
                cands.append(_Candidate(28, "domain.brand.typosquat", f"Close misspelling of '{token}'",
                                        f"{sld} is two edits from {token} (official: {official_hint})",
                                        "Misspelled brand names catch users who mistype or skim the address."))
            for part in sld_parts if len(sld_parts) > 1 else []:
                if part == token:
                    w = 30 if gate else 14
                    cands.append(_Candidate(w, "domain.brand.combosquat", f"Brand '{token}' combined with extra words",
                                            f"{sld} contains '{token}' (official: {official_hint})",
                                            "Real brands do not live at 'brand-something' domains; attackers append words like secure or login."))
                elif confusable_skeleton(part) == tok_skel and len(token) >= 3:
                    cands.append(_Candidate(60, "domain.brand.homoglyph", f"Look-alike of '{token}' combined with extra words",
                                            f"{sld} contains a look-alike of {token}",
                                            "Swapped letters/digits imitate the brand while extra words add false credibility."))
            if len(sld_parts) <= 1 and not short and token in sld and sld != token:
                cands.append(_Candidate(25, "domain.brand.combosquat", f"Brand '{token}' embedded in the domain",
                                        f"{sld} contains '{token}' (official: {official_hint})",
                                        "The brand name is glued to other text to appear official."))
            chain = f".{'.'.join(sub_labels)}." if sub_labels else ""
            if chain and any(f".{d}." in chain for d in brand.domains):
                cands.append(_Candidate(60, "domain.brand.official_as_subdomain", "Official domain used as a sub-domain",
                                        f"{'.'.join(sub_labels)}.{registrable} (the real domain is {registrable})",
                                        "'paypal.com.evil.top' belongs to evil.top, not paypal.com; the brand is only a decoy prefix."))
            for label in sub_labels:
                parts = [x for x in re.split(r"[-_]", label) if x]
                lab_skel = confusable_skeleton(label)
                if label == token or token in parts or (not short and token in label):
                    w = 35 if gate else 12
                    cands.append(_Candidate(w, "domain.brand.in_subdomain", f"Brand '{token}' used as a sub-domain",
                                            f"{label}.{registrable} (official: {official_hint})",
                                            "Attackers put the brand in the sub-domain so the URL starts with a familiar name."))
                elif lab_skel == tok_skel and len(token) >= 3:
                    cands.append(_Candidate(60, "domain.brand.homoglyph", f"Look-alike of '{token}' in a sub-domain",
                                            f"{label}.{registrable} (official: {official_hint})",
                                            "Look-alike spelling in the sub-domain imitates the brand."))
            if len(token) >= 4 and path_kw and re.search(rf"(?<![a-z0-9]){re.escape(token)}(?![a-z0-9])", path_text):
                cands.append(_Candidate(14, "domain.brand.in_path", f"Brand '{token}' appears in the path of an unrelated site",
                                        f"{registrable}/…{token}…",
                                        "Fake pages often reuse the brand name in the path to look legitimate."))
        return max(cands, key=lambda c: c.weight) if cands else None

    # ---- keywords ------------------------------------------------------------------------------

    def _host_keyword_hits(self, ctx: AnalysisContext) -> dict[str, tuple[Keyword, bool]]:
        """Keywords found in the host: ``word -> (keyword, exact_token_match)``."""
        p, rules = ctx.parsed, ctx.rules
        raw = f"{p.subdomain}.{p.sld}" if p.subdomain else p.sld
        text = ".".join(_decode_label(label) for label in raw.lower().split("."))
        tokens = {t for t in _SPLIT_RE.split(text) if t}
        squashed = text.replace("-", "").replace(".", "")
        hits: dict[str, tuple[Keyword, bool]] = {}
        for word, kw in rules.keyword_map.items():
            if kw.weight <= 0:
                continue
            if word in tokens:
                hits[word] = (kw, True)
            elif len(word) >= 5 and word in squashed:
                hits[word] = (kw, False)
        return hits

    def _host_keywords(self, hits: dict[str, tuple[Keyword, bool]]) -> list[Finding]:
        if not hits:
            return []
        weight = min(28, round(sum(kw.weight * (1.8 if exact else 0.9) for kw, exact in hits.values())))
        if len({kw.category for kw, _ in hits.values()}) >= 3:
            weight = min(32, weight + 4)
        return [self._f("domain.keywords.host", "Credential/urgency wording inside the host name", max(weight, 1),
                        ", ".join(sorted(hits)),
                        "Words such as login, verify or secure inside a domain are used to make fake sites look official.")]

    def _path_keywords(self, ctx: AnalysisContext) -> list[Finding]:
        p, rules = ctx.parsed, ctx.rules
        text = unquote(f"{p.path} {p.query}").lower()
        tokens = {t for t in _SPLIT_RE.split(text) if t}
        hits = {w: k for w, k in rules.keyword_map.items() if k.weight > 0 and w in tokens}
        if not hits:
            return []
        weight = min(12, sum(k.weight for k in hits.values()))
        return [self._f("domain.keywords.path", "Credential/urgency wording in the URL path", weight,
                        truncate(", ".join(sorted(hits)), 120),
                        "Sensitive wording in the path is only a weak signal on its own; it matters alongside other findings.")]

    def _entropy(self, ctx: AnalysisContext) -> list[Finding]:
        sld = ctx.parsed.sld
        if len(sld) < 12 or "-" in sld or not sld.isalpha():
            return []
        vowel_ratio = sum(ch in _VOWELS for ch in sld) / len(sld)
        if shannon_entropy(sld) > 3.4 and vowel_ratio < 0.2:
            return [self._f("domain.random_name", "Domain name looks randomly generated", 6, sld,
                            "Consonant-heavy random strings are typical of algorithmically generated throw-away domains.")]
        return []

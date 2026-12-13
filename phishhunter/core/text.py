"""Text helpers: safe display, defanging, edit distance and confusable skeletons."""

from __future__ import annotations

import math
import re
import unicodedata
from collections import Counter

_BIDI = "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069\u200e\u200f\u061c"
_ZERO_WIDTH = "\u200b\u200c\u200d\u2060\ufeff\u00ad"
CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
BIDI_RE = re.compile(f"[{_BIDI}]")
ZERO_WIDTH_RE = re.compile(f"[{_ZERO_WIDTH}]")
_UNSAFE_RE = re.compile(f"[\\x00-\\x1f\\x7f-\\x9f{_BIDI}{_ZERO_WIDTH}]")


def _escape_char(match: re.Match[str]) -> str:
    code = ord(match.group())
    return f"\\x{code:02x}" if code < 256 else f"\\u{code:04x}"


def truncate(text: str, limit: int) -> str:
    """Shorten ``text`` to ``limit`` characters, adding an ellipsis when cut."""
    if limit <= 1 or len(text) <= limit:
        return text
    return text[: limit - 1] + "\u2026"


def safe_text(value: object, limit: int = 200) -> str:
    """Make untrusted text safe to print: escape control/bidi/zero-width characters.

    Prevents terminal escape-sequence injection and visual reordering tricks
    (e.g. right-to-left override) when attacker-controlled data is displayed.
    """
    return truncate(_UNSAFE_RE.sub(_escape_char, str(value)), limit)


def defang_url(url: str) -> str:
    """Return a non-clickable form of ``url`` (hxxps://example[.]com/path)."""
    text = re.sub(r"^http", "hxxp", url, flags=re.IGNORECASE)
    match = re.match(r"^([a-z]+://)([^/?#]*)(.*)$", text, flags=re.IGNORECASE | re.DOTALL)
    if not match:
        return text.replace(".", "[.]")
    scheme, authority, rest = match.groups()
    return f"{scheme}{authority.replace('.', '[.]')}{rest}"


def shannon_entropy(text: str) -> float:
    """Shannon entropy (bits/char) of ``text``."""
    if not text:
        return 0.0
    counts = Counter(text)
    total = len(text)
    return -sum((n / total) * math.log2(n / total) for n in counts.values())


def osa_distance(a: str, b: str, limit: int = 3) -> int:
    """Optimal-string-alignment distance (Damerau-Levenshtein, adjacent swaps).

    Returns ``limit + 1`` early when the distance is certainly above ``limit``.
    """
    if a == b:
        return 0
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    prev2: list[int] = []
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i] + [0] * len(b)
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if i > 1 and j > 1 and ca == b[j - 2] and a[i - 2] == cb:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        if min(cur) > limit:
            return limit + 1
        prev2, prev = prev, cur
    return prev[-1]


# Characters that render like ASCII letters. Deliberately compact and curated.
_CONFUSABLES = {
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
    "\u0443": "y", "\u0445": "x", "\u0455": "s", "\u0456": "i", "\u0458": "j",
    "\u0501": "d", "\u0261": "g", "\u04bb": "h", "\u0578": "n", "\u057d": "u",
    "\u051b": "q", "\u051d": "w", "\u04cf": "l", "\u0269": "i", "\u0131": "i",
    "\u03bf": "o", "\u03bd": "v", "\u03c1": "p", "\u03b1": "a", "\u03b5": "e",
    "\u03c4": "t", "\u03ba": "k", "\u03c5": "u", "\u03c7": "x", "\u03b9": "i",
    "\u217c": "l", "\u2170": "i", "\u2113": "l", "\u01c0": "l", "\u0251": "a",
    "\u0432": "b", "\u043d": "h", "\u043c": "m", "\u0442": "t", "\u043a": "k",
}
_LEET = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "|": "l", "!": "l"})


def confusable_skeleton(text: str) -> str:
    """Reduce ``text`` to a visual skeleton for look-alike comparison.

    Folds case/diacritics, maps cross-script homoglyphs and leetspeak digits to
    ASCII, treats i/l/1 alike, removes separators and collapses ``rn``->``m``,
    ``vv``->``w``.
    """
    decomposed = unicodedata.normalize("NFKD", text.lower())
    stripped = "".join(ch for ch in decomposed if not unicodedata.combining(ch))
    mapped = "".join(_CONFUSABLES.get(ch, ch) for ch in stripped).translate(_LEET)
    mapped = re.sub(r"[-_.\s]", "", mapped).replace("i", "l")
    return mapped.replace("rn", "m").replace("vv", "w")


_SCRIPT_FAMILIES = {
    "HIRAGANA": "CJK", "KATAKANA": "CJK", "CJK": "CJK", "HANGUL": "CJK", "BOPOMOFO": "CJK",
}


def scripts_in(text: str) -> set[str]:
    """Return the set of Unicode script families used by the letters of ``text``."""
    found: set[str] = set()
    for ch in text:
        if not ch.isalpha():
            continue
        try:
            name = unicodedata.name(ch).split()[0]
        except ValueError:
            continue
        found.add(_SCRIPT_FAMILIES.get(name, name))
    return found


def homoglyph_chars(text: str) -> list[str]:
    """Characters in ``text`` that are curated look-alikes of ASCII letters."""
    return [ch for ch in text.lower() if ch in _CONFUSABLES]


_URL_IN_TEXT_RE = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)


def defang_text(text: str) -> str:
    """Defang every ``http(s)://`` URL embedded in free text (evidence, notes)."""
    return _URL_IN_TEXT_RE.sub(lambda match: defang_url(match.group()), text)

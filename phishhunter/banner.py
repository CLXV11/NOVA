"""Start-up banner (adapts to narrow phone terminals)."""

from __future__ import annotations

from rich import box
from rich.align import Align
from rich.console import Group, RenderableType
from rich.panel import Panel
from rich.text import Text

from phishhunter import __version__

TAGLINE = "Deep Link & Phishing Analyzer"
SUBLINE = "defensive static analysis • never runs JavaScript"
SUBLINE_SHORT = "static analysis • no JavaScript run"
SUBLINE_ASCII = "static analysis - no JavaScript run"
_GRADIENT = ("bright_cyan", "cyan", "bright_blue", "blue", "bright_magenta", "magenta")

_PHISH = [
    '██████╗ ██╗  ██╗██╗███████╗██╗  ██╗',
    '██╔══██╗██║  ██║██║██╔════╝██║  ██║',
    '██████╔╝███████║██║███████╗███████║',
    '██╔═══╝ ██╔══██║██║╚════██║██╔══██║',
    '██║     ██║  ██║██║███████║██║  ██║',
    '╚═╝     ╚═╝  ╚═╝╚═╝╚══════╝╚═╝  ╚═╝',
]

_HUNTER = [
    '██╗  ██╗██╗   ██╗███╗   ██╗████████╗███████╗██████╗',
    '██║  ██║██║   ██║████╗  ██║╚══██╔══╝██╔════╝██╔══██╗',
    '███████║██║   ██║██╔██╗ ██║   ██║   █████╗  ██████╔╝',
    '██╔══██║██║   ██║██║╚██╗██║   ██║   ██╔══╝  ██╔══██╗',
    '██║  ██║╚██████╔╝██║ ╚████║   ██║   ███████╗██║  ██║',
    '╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═══╝   ╚═╝   ╚══════╝╚═╝  ╚═╝',
]

FULL_ART_WIDTH = max(len(line) for line in (*_PHISH, *_HUNTER))


def banner(width: int, ascii_only: bool = False) -> RenderableType:
    """Return the banner for a terminal `width` columns wide (full art, compact box or ASCII box)."""
    if ascii_only:
        title = Text.assemble((" [ ", "bright_magenta"), ("PHISH", "bold bright_cyan"), ("HUNTER", "bold bright_blue"),
                              (" ]", "bright_magenta"), (f"  v{__version__}", "dim"), justify="center")
        body = Group(title, Text(TAGLINE, style="bold", justify="center"), Text(SUBLINE_ASCII, style="dim", justify="center"))
        return Panel(body, box=box.ASCII, border_style="bright_cyan", padding=(0, 1), expand=False)
    if width >= FULL_ART_WIDTH + 4:
        lines = Text(justify="left")
        art = [*_PHISH, *_HUNTER]
        for index, line in enumerate(art):
            lines.append(line + "\n", style=_GRADIENT[min(index * len(_GRADIENT) // len(art), len(_GRADIENT) - 1)])
        footer = Text.assemble((f" {TAGLINE} ", "bold black on bright_cyan"), (f"  v{__version__}", "bold"))
        sub = Text(SUBLINE, style="dim")
        return Group(Align.left(lines), footer, sub, Text(""))
    title = Text.assemble(("◢◤ ", "bright_magenta"), ("PHISH", "bold bright_cyan"), ("HUNTER", "bold bright_blue"),
                          (" ◥◣", "bright_magenta"), (f"  v{__version__}", "dim"), justify="center")
    body = Group(title, Text(TAGLINE, style="bold", justify="center"), Text(SUBLINE_SHORT, style="dim", justify="center"))
    return Panel(body, box=box.ROUNDED, border_style="bright_cyan", padding=(0, 1), expand=False)

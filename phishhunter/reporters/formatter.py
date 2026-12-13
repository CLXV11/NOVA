"""Terminal report built with Rich: phone-friendly layout with hanging indents.

Every piece of attacker-controlled text goes through :func:\`safe_text\` and is placed in
\`\`Text\`\` objects (never parsed as Rich markup), so a hostile URL or page cannot inject
colours, control sequences or bidi tricks. Long unbreakable strings (URLs) are folded to
the terminal width explicitly - Rich tables would otherwise overflow narrow screens.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import IO

from rich import box
from rich.console import Console, Group, RenderableType
from rich.panel import Panel
from rich.text import Text
from rich.tree import Tree

from phishhunter.banner import banner
from phishhunter.core.models import DnsInfo, Finding, HostIntel, ScanResult, Severity, TlsInfo, Verdict
from phishhunter.core.text import defang_text, defang_url, safe_text, truncate

VERDICT_STYLE = {Verdict.LOW: "bold green", Verdict.MEDIUM: "bold yellow", Verdict.HIGH: "bold red"}
VERDICT_ICON = {Verdict.LOW: "\u2714", Verdict.MEDIUM: "\u26a0", Verdict.HIGH: "\u2716"}
SEVERITY_STYLE = {
    Severity.INFO: "cyan", Severity.LOW: "blue", Severity.MEDIUM: "yellow",
    Severity.HIGH: "dark_orange", Severity.CRITICAL: "bold red",
}


def make_console(*, no_color: bool = False, stderr: bool = False, file: IO[str] | None = None,
                 width: int | None = None, force_terminal: bool | None = None) -> Console:
    """Console with markup/highlighting off (all text is data, not markup)."""
    return Console(file=file, stderr=stderr, width=width, force_terminal=force_terminal,
                   no_color=True if no_color else None, highlight=False, markup=False, emoji=False)


def _free(value: object, defang: bool, limit: int = 240) -> str:
    """Sanitized display text; URLs inside are defanged when requested."""
    text = safe_text(value, limit)
    return defang_text(text) if defang else text


def _url(value: str, defang: bool, limit: int = 300) -> Text:
    text = safe_text(value, limit)
    return Text(defang_url(text) if defang else text)


def hang(console: Console, label: Text | str, body: Text, *, reserve: int = 0, label_style: str = "dim") -> Text:
    """\`\`label\`\` + \`\`body\`\` where wrapped lines are indented under the body (folds long words)."""
    head = Text(label, style=label_style) if isinstance(label, str) else label
    indent = head.cell_len
    available = max(8, console.width - reserve - indent)
    out = Text()
    for index, line in enumerate(body.wrap(console, available, overflow="fold")):
        if index:
            out.append("\n" + " " * indent)
        else:
            out.append_text(head)
        out.append_text(line)
    return out


def gauge(score: int, verdict: Verdict | None, width: int = 20) -> Text:
    filled = round(width * max(0, min(100, score)) / 100)
    style = VERDICT_STYLE.get(verdict, "dim") if verdict else "dim"
    return Text.assemble(("\u2588" * filled, style), ("\u2591" * (width - filled), "dim"))


def _status_style(status: int | None) -> str:
    if status is None:
        return "dim"
    return "green" if status < 300 else "yellow" if status < 400 else "red"


def _finding_block(console: Console, finding: Finding, compact: bool, defang: bool) -> RenderableType:
    style = SEVERITY_STYLE[finding.severity]
    head = Text()
    head.append(f"{finding.severity.value.upper()} ", style=style)
    head.append(f"+{finding.weight} " if finding.weight else "info ", style="bold")
    head.append(safe_text(finding.title, 160), style="bold")
    lines = [hang(console, Text("\u25cf ", style=style), head, label_style=style),
             hang(console, "  \u21b3 ", Text(_free(finding.evidence, defang), style="white"))]
    if not compact:
        lines.append(hang(console, "    ", Text(safe_text(finding.explanation, 400), style="dim italic")))
    return Group(*lines)


def _tls_line(tls: TlsInfo) -> Text:
    line = Text()
    if tls.verified:
        line.append("valid", style="green")
        line.append(f" \u00b7 {tls.version or '?'}")
        if tls.issuer:
            line.append(f" \u00b7 {safe_text(tls.issuer, 70)}")
        if tls.days_left is not None:
            line.append(f" \u00b7 expires in {tls.days_left:.0f}d")
        if tls.age_days is not None:
            line.append(f" \u00b7 issued {tls.age_days:.0f}d ago")
    else:
        line.append(safe_text(tls.error or tls.error_code or "not available", 120), style="red" if tls.connected else "dim")
    return line


def _dns_line(dns: DnsInfo) -> Text:
    bits = []
    if dns.a:
        bits.append("A " + ", ".join(safe_text(x, 40) for x in dns.a[:3]) + (f" (+{len(dns.a) - 3})" if len(dns.a) > 3 else ""))
    if dns.aaaa:
        bits.append(f"AAAA \u00d7{len(dns.aaaa)}")
    if dns.cname:
        bits.append("CNAME " + safe_text(dns.cname[0], 50))
    if dns.ns or "NS" in dns.errors:
        bits.append(f"NS \u00d7{len(dns.ns)}")
    if dns.mx or "MX" in dns.errors:
        bits.append(f"MX \u00d7{len(dns.mx)}")
    if any("v=spf1" in t.lower() for t in dns.txt):
        bits.append("SPF")
    if dns.ttl is not None:
        bits.append(f"TTL {dns.ttl}s")
    if not dns.addresses and dns.errors:
        bits = [", ".join(f"{k}: {v}" for k, v in dns.errors.items())]
    return Text(" \u00b7 ".join(bits))


def _host_block(console: Console, host: str, info: HostIntel) -> RenderableType:
    rows: list[RenderableType] = [Text(safe_text(host, 100), style="bold cyan")]
    if info.dns:
        rows.append(hang(console, "  DNS  ", _dns_line(info.dns)))
    if info.tls:
        rows.append(hang(console, "  TLS  ", _tls_line(info.tls)))
    if info.age:
        if info.age.age_days is not None:
            rows.append(hang(console, "  Age  ", Text(f"registered {(info.age.created or '')[:10]} ({info.age.age_days} days)")))
        elif info.age.error:
            rows.append(hang(console, "  Age  ", Text(safe_text(info.age.error, 80), style="dim")))
    return Group(*rows)


def render_report(console: Console, result: ScanResult, *, defang: bool = True, compact: bool = False) -> None:
    """Print the full report for one scanned URL."""
    if result.status == "error":
        rows = [hang(console, "Input  ", _url(result.input, defang), reserve=4),
                Text(safe_text(result.error or "unknown error", 300), style="red")]
        console.print(Panel(Group(*rows), title="ERROR", title_align="left", border_style="red", box=box.ROUNDED))
        return
    verdict = result.verdict or Verdict.LOW
    style = VERDICT_STYLE[verdict]
    rows = [hang(console, "Score ", Text.assemble((f"{result.score}/100  ", style), gauge(result.score, verdict)), reserve=4),
            hang(console, "URL   ", _url(result.url or result.input, defang), reserve=4)]
    if result.final_url and result.final_url != result.url:
        rows.append(hang(console, "Final ", _url(result.final_url, defang), reserve=4))
    rows.append(hang(console, "Scan  ", Text(f"{result.mode} mode \u00b7 {result.duration_ms / 1000:.1f}s"
                                              + (" \u00b7 trusted domain" if result.trusted else "")), reserve=4))
    console.print(Panel(Group(*rows), title=f"{VERDICT_ICON[verdict]} {verdict.label}", title_align="left",
                        border_style=style.replace("bold ", ""), box=box.HEAVY, padding=(0, 1)))

    chain = result.fetch.chain if result.fetch else []
    if len(chain) > 1 or (chain and chain[0].next_url):
        tree = Tree(Text(f"Redirect chain ({max(0, len(chain) - 1)} redirect(s))", style="bold"), guide_style="dim")
        for hop in chain:
            label = Text.assemble((f"[{hop.status if hop.status is not None else '---'}] ", _status_style(hop.status)),
                                  _url(hop.url, defang, 120))
            if hop.kind not in ("start", "location"):
                label.append(f"  \u2937 {hop.kind}", style="magenta")
            tree.add(label)
        if result.fetch and result.fetch.redirect_limit_hit:
            tree.add(Text("\u2026 limit reached, further hops not followed", style="red"))
        console.print(tree)

    console.print(Text(f"\nFindings ({len(result.findings)})", style="bold"))
    if not result.findings:
        console.print(Text(" \u2714 No suspicious indicators found.", style="green"))
    for finding in result.findings:
        console.print(_finding_block(console, finding, compact, defang))
        console.print()

    if result.page:
        page = result.page
        body = Text.assemble((f'"{safe_text(page.title, 60)}"' if page.title else "(no title)", "white"),
                             f" \u00b7 forms {page.forms} \u00b7 password fields {page.password_fields}")
        console.print(hang(console, "Page   ", body))
        if page.external_form_hosts:
            hosts = ", ".join(_free(h, defang, 60).replace("http://", "") for h in page.external_form_hosts[:3])
            console.print(hang(console, "       ", Text("posts to " + (defang_url("http://" + hosts).split("//", 1)[1] if defang else hosts), style="red")))
    if result.fetch and result.fetch.headers:
        h = result.fetch.headers
        bits = [f"{k}: {safe_text(h[k], 40)}" for k in ("server", "content-type", "x-powered-by") if k in h]
        if bits:
            console.print(hang(console, "Resp   ", Text(" \u00b7 ".join(bits), style="dim")))
    if result.hosts:
        console.print(Text("\nNetwork", style="bold"))
        for host, info in result.hosts.items():
            console.print(_host_block(console, host, info))

    if result.intel and (result.mode == "deep" or any(i.status != "skipped" for i in result.intel)):
        console.print(Text("\nThreat intelligence", style="bold"))
        for status in result.intel:
            icon, color = {"clean": ("\u2714", "green"), "listed": ("\u2716", "red"), "error": ("!", "yellow")}.get(status.status, ("\u2013", "dim"))
            body = Text.assemble((safe_text(status.name, 40), "bold"), (f" \u2014 {safe_text(status.detail, 90)}", "dim"))
            console.print(hang(console, Text(f" {icon} ", style=color), body, label_style=color))

    cover = Text()
    for item in result.analyzers:
        mark, color = {"ok": ("\u2714", "green"), "skipped": ("\u2013", "dim"), "error": ("!", "red")}[item.status]
        cover.append(f"{mark} {safe_text(item.name, 30)}  ", style=color)
    console.print(Text("\nCoverage", style="bold"))
    console.print(cover)
    for item in result.analyzers:
        if item.detail and (item.status == "error" or (item.status == "skipped" and result.mode == "deep")):
            console.print(hang(console, "  ", Text(f"{safe_text(item.name, 30)}: {safe_text(item.detail, 110)}", style="dim italic")))
    for note in result.notes:
        console.print(hang(console, "\u2139 ", Text(_free(note, defang, 200), style="dim italic")))

    console.print()
    console.print(Panel(Text(safe_text(result.recommendation, 900)), title="Recommendation", title_align="left",
                        border_style=style.replace("bold ", ""), box=box.ROUNDED, padding=(0, 1)))


def render_summary(console: Console, results: Sequence[ScanResult], *, defang: bool = True) -> None:
    """Compact list for batch scans (URLs fold under their row)."""
    counts: dict[Verdict | None, int] = {Verdict.HIGH: 0, Verdict.MEDIUM: 0, Verdict.LOW: 0, None: 0}
    console.print(Text("  #  Score  Verdict  URL", style="dim"))
    for index, res in enumerate(results, 1):
        counts[res.verdict if res.status == "ok" else None] += 1
        if res.status == "error":
            label = Text.assemble((f"{index:>3}", "dim"), ("     -  ", ""), ("ERROR   ", "red"))
            target = _url(res.input, defang, 120)
        else:
            verdict = res.verdict or Verdict.LOW
            label = Text.assemble((f"{index:>3}", "dim"), (f"  {res.score:>5}  ", VERDICT_STYLE[verdict]),
                                  (f"{verdict.value.upper():<8}", VERDICT_STYLE[verdict]))
            target = _url(res.url or res.input, defang, 120)
        console.print(hang(console, label, target))
    console.print(Text.assemble(
        (f"{len(results)} scanned", "bold"), " \u00b7 ", (f"{counts[Verdict.HIGH]} high", "red"), " \u00b7 ",
        (f"{counts[Verdict.MEDIUM]} medium", "yellow"), " \u00b7 ", (f"{counts[Verdict.LOW]} low", "green"), " \u00b7 ",
        (f"{counts[None]} error", "dim")))


def render_banner(console: Console) -> None:
    console.print(banner(console.width))


def one_line(result: ScanResult, *, defang: bool = True) -> str:
    """Single-line verdict used by --quiet."""
    verdict = result.verdict.value.upper() if result.verdict else "ERROR"
    target = safe_text(result.url or result.input, 200)
    return f"{verdict:<6} {result.score:>3}  {defang_url(truncate(target, 200)) if defang else target}"

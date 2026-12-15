"""Command-line interface for PhishHunter."""

from __future__ import annotations

import argparse
import contextlib
import csv
import io
import ipaddress
import os
import platform
import sys
from collections.abc import Mapping, Sequence
from importlib import metadata
from pathlib import Path
from typing import TextIO

from rich.progress import BarColumn, MofNCompleteColumn, Progress, SpinnerColumn, TextColumn
from rich.text import Text

from phishhunter import __version__
from phishhunter.analyzers.threat_intel import PROVIDERS, ListFileError
from phishhunter.core.engine import Scanner
from phishhunter.core.models import ScanResult, Verdict
from phishhunter.core.netguard import DnsClient, DnsError
from phishhunter.core.options import DEFAULT_USER_AGENT, ScanOptions
from phishhunter.core.rules import Rules, RulesError, load_rules
from phishhunter.reporters.formatter import (
    glyphs_for,
    hang,
    make_console,
    one_line,
    render_banner,
    render_report,
    render_summary,
    spinner_for,
    wants_ascii,
)
from phishhunter.reporters.json_report import build_report, write_json

EXIT_OK, EXIT_FINDINGS, EXIT_USAGE, EXIT_ERRORS, EXIT_INTERRUPTED = 0, 1, 2, 3, 130
MAX_INPUT_BYTES = 10 * 1024 * 1024
API_KEY_NAMES = tuple(name for provider in PROVIDERS for name in provider.key_names)
_COMMANDS = ("scan", "doctor", "rules")

EXAMPLES = """\
examples:
  phishhunter scan "hxxps://paypa1[.]com/login"          fast offline analysis (defanged input is fine)
  phishhunter scan https://bit.ly/abc -m deep             follow redirects, DNS, TLS, page content
  phishhunter scan -f links.txt --json report.json        batch from a file, export JSON
  phishhunter scan -f links.csv -m deep --fail-on high    exit code 1 if any link is HIGH risk
  phishhunter doctor                                      check your environment (Termux friendly)

exit codes: 0 ok · 1 --fail-on threshold reached · 2 usage error · 3 some URLs could not be analyzed
"""


class UsageError(Exception):
    """Invalid arguments or unreadable input (exit code 2)."""


# ---- argparse helpers ---------------------------------------------------------------------------------


def _float_in(low: float, high: float):
    def parse(value: str) -> float:
        try:
            number = float(value)
        except ValueError as exc:
            raise argparse.ArgumentTypeError(f"'{value}' is not a number") from exc
        if not low <= number <= high:
            raise argparse.ArgumentTypeError(f"must be between {low:g} and {high:g}")
        return number
    return parse


def _int_in(low: int, high: int):
    def parse(value: str) -> int:
        try:
            number = int(value)
        except ValueError as exc:
            raise argparse.ArgumentTypeError(f"'{value}' is not an integer") from exc
        if not low <= number <= high:
            raise argparse.ArgumentTypeError(f"must be between {low} and {high}")
        return number
    return parse


def _ip_arg(value: str) -> str:
    try:
        return str(ipaddress.ip_address(value))
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"'{value}' is not an IP address") from exc


def _existing_file(value: str) -> str:
    if not Path(value).is_file():
        raise argparse.ArgumentTypeError(f"file not found: {value}")
    return value


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="phishhunter", description="PhishHunter - Deep Link & Phishing Analyzer (defensive, static analysis only).",
        formatter_class=argparse.RawDescriptionHelpFormatter, epilog=EXAMPLES)
    parser.add_argument("--version", action="version", version=f"phishhunter {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")

    scan = sub.add_parser("scan", help="analyze one or more URLs", formatter_class=argparse.RawDescriptionHelpFormatter,
                          description="Analyze URLs for phishing indicators. Nothing is executed or opened in a browser.")
    scan.add_argument("urls", nargs="*", metavar="URL", help="links to analyze (defanged hxxp/[.] accepted)")
    scan.add_argument("-f", "--file", action="append", default=[], metavar="FILE",
                      help="read URLs from a .txt (one per line) or .csv (column 'url') file; '-' = stdin")
    scan.add_argument("-m", "--mode", choices=("fast", "deep"), default="fast",
                      help="fast: offline heuristics only (default) | deep: redirects, DNS, TLS, HTML, RDAP, intel APIs")
    scan.add_argument("--timeout", type=_float_in(0.5, 120), metavar="SEC", help="per-request network timeout (default from rules: 8)")
    scan.add_argument("--max-redirects", type=_int_in(0, 20), metavar="N", help="maximum redirects to follow (default 8)")
    scan.add_argument("--max-size", type=_float_in(0.05, 50), metavar="MB", help="maximum page bytes to read (default 2)")
    scan.add_argument("--deadline", type=_float_in(5, 600), metavar="SEC", help="hard wall-clock limit per URL (default 6x timeout, min 30)")
    scan.add_argument("--offline", action="store_true", help="never touch the network, even in deep mode")
    scan.add_argument("--no-intel", action="store_true", help="skip online threat-intelligence APIs")
    scan.add_argument("--no-rdap", action="store_true", help="skip domain-age (RDAP) lookups")
    scan.add_argument("--blocklist", action="append", default=[], metavar="FILE", type=_existing_file,
                      help="local list of bad domains/URLs (repeatable)")
    scan.add_argument("--allowlist", action="append", default=[], metavar="FILE", type=_existing_file,
                      help="local list of trusted domains/URLs (repeatable)")
    scan.add_argument("--rules", metavar="FILE", type=_existing_file, help="custom rules.json (default: built-in)")
    scan.add_argument("--env-file", metavar="FILE", type=_existing_file, help="file with API keys (default: ./.env if present)")
    scan.add_argument("--json", metavar="PATH", help="write a JSON report to PATH ('-' = stdout, no terminal report)")
    scan.add_argument("--no-color", action="store_true", help="disable colours")
    scan.add_argument("--ascii", action="store_true", help="ASCII-only output (also automatic for non-UTF-8 terminals or PHISHHUNTER_ASCII=1)")
    scan.add_argument("--no-banner", action="store_true", help="do not print the banner")
    scan.add_argument("-q", "--quiet", action="store_true", help="one line per URL")
    scan.add_argument("--summary", action="store_true", help="batch: summary table only")
    scan.add_argument("--all-details", action="store_true", help="batch: full report for every URL, not just risky ones")
    scan.add_argument("--brief", action="store_true", help="hide the 'why it matters' explanations")
    scan.add_argument("--no-defang", action="store_true", help="show real clickable URLs (default shows hxxps://example[.]com)")
    scan.add_argument("--workers", type=_int_in(1, 32), default=4, metavar="N", help="parallel scans for batches (default 4)")
    scan.add_argument("--max-urls", type=_int_in(1, 100000), default=5000, metavar="N", help="refuse inputs with more URLs (default 5000)")
    scan.add_argument("--dns-server", action="append", default=[], type=_ip_arg, metavar="IP", help="custom DNS resolver (repeatable)")
    scan.add_argument("--ca-bundle", metavar="FILE", type=_existing_file, help="PEM file with trusted CAs (default: certifi)")
    scan.add_argument("--allow-private", action="store_true", help="allow requests to private/loopback addresses (lab use only)")
    scan.add_argument("--user-agent", metavar="UA", help="custom User-Agent header")
    scan.add_argument("--fail-on", choices=("medium", "high"), help="exit with code 1 when any URL reaches this verdict")

    doctor = sub.add_parser("doctor", help="check the environment (dependencies, DNS, keys, rules)")
    doctor.add_argument("--online", action="store_true", help="also test a real DNS lookup")
    doctor.add_argument("--no-color", action="store_true")
    doctor.add_argument("--ascii", action="store_true")
    doctor.add_argument("--rules", metavar="FILE", type=_existing_file)
    doctor.add_argument("--env-file", metavar="FILE", type=_existing_file)
    doctor.add_argument("--dns-server", action="append", default=[], type=_ip_arg, metavar="IP")

    rules = sub.add_parser("rules", help="validate and summarize a rules file")
    rules.add_argument("--file", metavar="FILE", type=_existing_file, help="rules file (default: built-in)")
    rules.add_argument("--no-color", action="store_true")
    rules.add_argument("--ascii", action="store_true")
    return parser


# ---- input handling -------------------------------------------------------------------------------------------


def _read_text(source: str, stdin: TextIO) -> str:
    if source == "-":
        return stdin.read(MAX_INPUT_BYTES + 1)[:MAX_INPUT_BYTES]
    path = Path(source)
    try:
        if path.stat().st_size > MAX_INPUT_BYTES:
            raise UsageError(f"{source}: file larger than {MAX_INPUT_BYTES // (1024 * 1024)} MB")
        return path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as exc:
        raise UsageError(f"cannot read {source}: {exc.__class__.__name__}") from exc


def parse_url_lines(text: str, *, csv_mode: bool) -> list[str]:
    """Extract URLs from a text/CSV payload (comments and blanks ignored)."""
    if not csv_mode:
        return [line.strip() for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#")]
    rows = [row for row in csv.reader(io.StringIO(text)) if row and any(cell.strip() for cell in row)]
    column = 0
    if rows:
        header = [cell.strip().lower() for cell in rows[0]]
        for name in ("url", "link", "uri"):
            if name in header:
                column = header.index(name)
                rows = rows[1:]
                break
    return [row[column].strip() for row in rows if len(row) > column and row[column].strip() and not row[column].lstrip().startswith("#")]


def collect_urls(args: argparse.Namespace, stdin: TextIO | None = None) -> list[str]:
    urls = list(args.urls)
    for source in args.file:
        text = _read_text(source, stdin or sys.stdin)
        urls.extend(parse_url_lines(text, csv_mode=source.lower().endswith(".csv")))
    unique = list(dict.fromkeys(urls))
    if len(unique) > args.max_urls:
        raise UsageError(f"{len(unique)} URLs exceed --max-urls {args.max_urls}")
    return unique


def load_env(path: str | None) -> dict[str, str]:
    """Environment plus API keys from an env file (only known key names are taken from the file)."""
    from dotenv import dotenv_values

    target = Path(path) if path else Path(".env")
    from_file: dict[str, str] = {}
    if target.is_file():
        values = dotenv_values(target)
        from_file = {k: v for k, v in values.items() if k in API_KEY_NAMES and v}
    return {**from_file, **os.environ}


def build_options(args: argparse.Namespace, rules: Rules, env: Mapping[str, str]) -> ScanOptions:
    limits = rules.limits
    timeout = args.timeout or limits.timeout_seconds
    return ScanOptions(
        mode=args.mode, timeout=timeout,
        max_redirects=limits.max_redirects if args.max_redirects is None else args.max_redirects,
        max_content_bytes=int(args.max_size * 1024 * 1024) if args.max_size else limits.max_content_bytes,
        deadline=args.deadline or min(600.0, max(30.0, timeout * 6)),
        offline=args.offline, intel=not args.no_intel, rdap=not args.no_rdap, allow_private=args.allow_private,
        user_agent=args.user_agent or DEFAULT_USER_AGENT, dns_servers=tuple(args.dns_server), ca_bundle=args.ca_bundle,
        blocklists=tuple(Path(p) for p in args.blocklist), allowlists=tuple(Path(p) for p in args.allowlist), env=dict(env),
    )


# ---- commands ---------------------------------------------------------------------------------------------------


def cmd_scan(args: argparse.Namespace) -> int:
    json_stdout = args.json == "-"
    ascii_mode = wants_ascii(args.ascii)
    console = make_console(no_color=args.no_color, ascii_mode=ascii_mode)
    err = make_console(no_color=args.no_color, stderr=True, ascii_mode=ascii_mode)
    try:
        rules = load_rules(args.rules)
        urls = collect_urls(args)
        if not urls:
            raise UsageError("no URLs given (pass URLs or use -f FILE); see 'phishhunter scan --help'")
        options = build_options(args, rules, load_env(args.env_file))
        scanner = Scanner(options, rules)
    except (RulesError, ListFileError, UsageError) as exc:
        err.print(Text(f"error: {exc}", style="red"))
        return EXIT_USAGE

    show_human = not json_stdout
    if show_human and not (args.quiet or args.no_banner) and console.is_terminal:
        render_banner(console)
    if args.allow_private:
        err.print(Text("warning: --allow-private lets requests reach private/loopback addresses; use only in a lab.", style="yellow"))
    if args.mode == "fast" and not args.offline and show_human and console.is_terminal and not args.quiet:
        err.print(Text("fast mode: offline heuristics only - use -m deep for redirects, DNS, TLS and page content.", style="dim"))

    fancy = show_human and console.is_terminal and not args.quiet
    try:
        if fancy and len(urls) > 1:
            with Progress(SpinnerColumn(spinner_name=spinner_for(console)), TextColumn("{task.description}"), BarColumn(), MofNCompleteColumn(),
                          console=console, transient=True) as progress:
                task = progress.add_task("Scanning", total=len(urls))
                results = scanner.scan_many(urls, workers=args.workers, on_result=lambda i, r: progress.advance(task))
        elif fancy:
            with console.status("Analyzing...", spinner=spinner_for(console)):
                results = scanner.scan_many(urls, workers=1)
        else:
            results = scanner.scan_many(urls, workers=args.workers)
    except KeyboardInterrupt:
        err.print(Text("\ninterrupted", style="yellow"))
        return EXIT_INTERRUPTED

    defang = not args.no_defang
    if show_human:
        _render(console, results, args, defang)
    if args.json:
        try:
            write_json(build_report(results), args.json)
        except OSError as exc:
            err.print(Text(f"error: cannot write JSON report ({exc.__class__.__name__}: {exc.strerror or exc})", style="red"))
            return EXIT_USAGE
        if show_human and not args.quiet:
            console.print(Text(f"JSON report written to {args.json}", style="dim"))
    return _exit_code(results, args.fail_on)


def _render(console, results: Sequence[ScanResult], args: argparse.Namespace, defang: bool) -> None:
    if args.quiet:
        for result in results:
            console.print(Text(one_line(result, defang=defang)))
        return
    if len(results) == 1:
        render_report(console, results[0], defang=defang, compact=args.brief)
        return
    render_summary(console, results, defang=defang)
    if args.summary:
        return
    for result in results:
        if args.all_details or result.status == "error" or (result.verdict and result.verdict is not Verdict.LOW):
            console.rule(style="dim")
            render_report(console, result, defang=defang, compact=args.brief)


def _exit_code(results: Sequence[ScanResult], fail_on: str | None) -> int:
    if fail_on:
        threshold = Verdict.MEDIUM if fail_on == "medium" else Verdict.HIGH
        if any(r.verdict is not None and r.verdict.rank >= threshold.rank for r in results):
            return EXIT_FINDINGS
    return EXIT_ERRORS if any(r.status == "error" for r in results) else EXIT_OK


def cmd_doctor(args: argparse.Namespace) -> int:
    console = make_console(no_color=args.no_color, ascii_mode=wants_ascii(args.ascii))
    render_banner(console)
    glyph = glyphs_for(console)
    problems = 0

    def row(name: str, value: str, ok: bool | None = None) -> None:
        mark = "" if ok is None else (f" {glyph.ok}" if ok else f" {glyph.bad}")
        console.print(hang(console, f"{name:<17}", Text(value + mark, style="" if ok is None else ("green" if ok else "red")), label_style="bold"))

    row("Python", f"{platform.python_version()} on {platform.system()} {platform.machine()}", sys.version_info >= (3, 10))
    row("Termux", "detected" if "com.termux" in os.environ.get("PREFIX", "") else "not detected")
    for package in ("httpx", "rich", "dnspython", "beautifulsoup4", "idna", "certifi", "publicsuffixlist", "python-dotenv"):
        try:
            row(package, metadata.version(package), True)
        except metadata.PackageNotFoundError:
            row(package, f"MISSING {glyph.dash} pip install -r requirements.txt", False)
            problems += 1
    try:
        rules = load_rules(args.rules)
        row("Rules", f"v{rules.version} ({rules.source}) {glyph.dash} {len(rules.brands)} brands, {len(rules.keywords)} keywords", True)
    except RulesError as exc:
        row("Rules", str(exc), False)
        problems += 1
    env = load_env(args.env_file)
    for provider in PROVIDERS:
        present = any(env.get(name) for name in provider.key_names)
        row(provider.name, "API key set" if present else f"no key (optional; set {provider.key_names[0]})")
    dns = DnsClient(tuple(args.dns_server))
    row("DNS", f"{dns.nameserver_source}: {', '.join(str(n) for n in dns.resolver.nameservers[:3])}")
    if args.online:
        try:
            answer = dns.lookup("example.com", "A")
            row("DNS lookup", f"example.com -> {answer.records[0]}", True)
        except DnsError as exc:
            row("DNS lookup", f"failed ({exc.kind}) {glyph.dash} check connectivity or use --dns-server", False)
            problems += 1
    console.print(Text("\nAll good." if not problems else f"\n{problems} problem(s) found.", style="green" if not problems else "red"))
    return EXIT_OK if not problems else EXIT_FINDINGS


def cmd_rules(args: argparse.Namespace) -> int:
    ascii_mode = wants_ascii(args.ascii)
    console = make_console(no_color=args.no_color, ascii_mode=ascii_mode)
    glyph = glyphs_for(console)
    try:
        rules = load_rules(args.file)
    except RulesError as exc:
        make_console(no_color=args.no_color, stderr=True, ascii_mode=ascii_mode).print(Text(f"error: {exc}", style="red"))
        return EXIT_USAGE
    console.print(Text(f"Rules OK {glyph.dash} version {rules.version} ({rules.source})", style="green"))
    console.print(Text(f"thresholds: medium >= {rules.thresholds.medium}, high >= {rules.thresholds.high}"))
    sep = f" {glyph.sep} "
    console.print(Text(sep.join([f"{len(rules.brands)} brands", f"{len(rules.keywords)} keywords", f"{len(rules.suspicious_tlds)} TLDs",
                                 f"{len(rules.hosting_platforms)} hosting platforms", f"{len(rules.shorteners)} shorteners"])))
    return EXIT_OK


def _normalize_argv(argv: list[str]) -> list[str]:
    if not argv:
        return ["--help"]
    if argv[0] in ("-h", "--help", "--version") or argv[0] in _COMMANDS:
        return argv
    return ["scan", *argv]


def main(argv: Sequence[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        with contextlib.suppress(AttributeError, ValueError):
            stream.reconfigure(errors="replace")  # type: ignore[union-attr]
    parser = build_parser()
    try:
        args = parser.parse_args(_normalize_argv(list(sys.argv[1:] if argv is None else argv)))
    except SystemExit as exc:  # argparse exits itself for --help/--version/usage errors
        return int(exc.code) if isinstance(exc.code, int) else EXIT_USAGE
    handlers = {"scan": cmd_scan, "doctor": cmd_doctor, "rules": cmd_rules}
    try:
        return handlers[args.command](args)
    except KeyboardInterrupt:
        return EXIT_INTERRUPTED
    except BrokenPipeError:
        return EXIT_OK

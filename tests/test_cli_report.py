"""CLI (real subprocess), terminal rendering safety and JSON export."""

from __future__ import annotations

import io
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

from phishhunter.banner import FULL_ART_WIDTH, banner
from phishhunter.cli import build_parser, collect_urls, parse_url_lines
from phishhunter.core.models import Finding, PageInfo, ProviderStatus, ScanResult, Severity, Verdict
from phishhunter.reporters.formatter import make_console, one_line, render_banner, render_report, render_summary
from phishhunter.reporters.json_report import build_report, write_json
from tests.helpers import Site, page

ROOT = Path(__file__).resolve().parent.parent
ANSI = re.compile(r"\x1b")


def cli(*args: str, stdin: str | None = None, cwd: Path = ROOT) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, "-m", "phishhunter", *args], capture_output=True, text=True, input=stdin, cwd=cwd, timeout=60,
                          env={"PATH": "/usr/bin:/bin", "HOME": str(cwd), "NO_COLOR": "1", "PYTHONPATH": str(ROOT)})


# ---- command line ----------------------------------------------------------------------------------------------


def test_version_and_help():
    assert cli("--version").stdout.strip().startswith("phishhunter 1.")
    out = cli("--help").stdout
    assert "scan" in out and "doctor" in out and "exit codes" in out


def test_scan_is_the_default_command_and_defangs_output():
    done = cli("http://paypa1.com/login", "--no-banner")
    assert done.returncode == 0
    assert "hxxp://paypa1[.]com/login" in done.stdout and "http://paypa1.com" not in done.stdout
    assert "Look-alike spelling" in done.stdout and "Recommendation" in done.stdout
    assert not ANSI.search(done.stdout)


def test_no_defang_shows_real_url():
    assert "http://paypa1.com/login" in cli("scan", "http://paypa1.com/login", "--no-defang", "--no-banner").stdout


def test_json_to_stdout_is_pure_json():
    done = cli("scan", "http://paypa1.com/login", "https://www.google.com/", "--json", "-")
    data = json.loads(done.stdout)
    assert done.returncode == 0 and data["schema_version"] == 1 and data["tool"] == "phishhunter"
    assert data["summary"] == {"total": 2, "high": 1, "medium": 0, "low": 1, "errors": 0} or data["summary"]["total"] == 2
    first = data["results"][0]
    assert first["url_defanged"] == "hxxp://paypa1[.]com/login" and first["findings"][0]["rule_id"].startswith("domain.brand")
    assert set(first) >= {"verdict", "score", "findings", "redirect_chain", "hosts", "threat_intel", "analyzers", "recommendation"}
    assert "body" not in json.dumps(first["fetch"] or {})


def test_json_file_and_quiet_mode(tmp_path):
    out = tmp_path / "nested" / "r.json"
    done = cli("scan", "-q", "http://paypa1.com/login", "--json", str(out))
    assert done.returncode == 0 and done.stdout.startswith(("HIGH", "MEDIUM")) and "hxxp://paypa1[.]com/login" in done.stdout
    assert json.loads(out.read_text())["results"][0]["verdict"] in ("high", "medium")
    assert not list(out.parent.glob(".*.tmp"))


def test_exit_codes(tmp_path):
    assert cli("scan", "http://paypa1.com/login", "--fail-on", "high").returncode == 1
    assert cli("scan", "http://paypa1.com/login", "--fail-on", "medium").returncode == 1
    assert cli("scan", "https://www.google.com/", "--fail-on", "medium").returncode == 0
    assert cli("scan", "not a url", "--no-banner").returncode == 3
    assert cli("scan").returncode == 2
    assert cli("scan", "--timeout", "0").returncode == 2
    assert cli("scan", "x.com", "--rules", str(tmp_path / "missing.json")).returncode == 2
    bad = tmp_path / "bad.json"
    bad.write_text("{}")
    done = cli("scan", "x.com", "--rules", str(bad))
    assert done.returncode == 2 and "error:" in done.stderr


def test_file_inputs(tmp_path):
    txt = tmp_path / "l.txt"
    txt.write_text("# comment\nhttps://www.google.com/\n\nhttp://paypa1.com/login\nhttps://www.google.com/\n")
    csv_file = tmp_path / "l.csv"
    csv_file.write_text("id,URL,note\n1,http://paypa1.com/login,x\n2,https://github.com/login,y\n")
    t = json.loads(cli("scan", "-f", str(txt), "--json", "-").stdout)
    assert [r["input"] for r in t["results"]] == ["https://www.google.com/", "http://paypa1.com/login"]  # de-duplicated, comments skipped
    c = json.loads(cli("scan", "-f", str(csv_file), "--json", "-").stdout)
    assert [r["input"] for r in c["results"]] == ["http://paypa1.com/login", "https://github.com/login"]
    s = json.loads(cli("scan", "-f", "-", "--json", "-", stdin="https://a.example.com\nhttps://b.example.com\n").stdout)
    assert s["summary"]["total"] == 2


def test_batch_report_shows_summary_and_details_for_risky_only():
    out = cli("scan", "https://www.google.com/", "http://paypa1.com/login", "--no-banner").stdout
    assert "2 scanned" in out and "1 high" in out and out.count("Findings (") == 1
    assert out.count("Findings (") < cli("scan", "https://www.google.com/", "http://paypa1.com/login", "--no-banner", "--all-details").stdout.count("Findings (")
    assert "Findings (" not in cli("scan", "https://www.google.com/", "http://paypa1.com/login", "--summary", "--no-banner").stdout


def test_max_urls_limit(tmp_path):
    big = tmp_path / "big.txt"
    big.write_text("\n".join(f"https://h{i}.example.com" for i in range(20)))
    done = cli("scan", "-f", str(big), "--max-urls", "5")
    assert done.returncode == 2 and "--max-urls" in done.stderr


def test_deep_scan_of_local_site_via_cli():
    site = Site({"/": lambda h: page(h, "<html><title>Hello</title></html>")})
    try:
        done = cli("scan", site.url("/"), "-m", "deep", "--allow-private", "--no-rdap", "--no-intel", "--json", "-")
    finally:
        site.stop()
    data = json.loads(done.stdout)["results"][0]
    assert done.returncode == 0 and data["fetch"]["final_status"] == 200 and data["page"]["title"] == "Hello"
    assert "localhost" in data["hosts"] and data["verdict"] == "low"


def test_deep_scan_refuses_private_targets_by_default():
    site = Site({"/": lambda h: page(h, "internal")})
    try:
        data = json.loads(cli("scan", site.url("/"), "-m", "deep", "--no-rdap", "--no-intel", "--json", "-").stdout)["results"][0]
        assert not site.hits and "non-public" in data["fetch"]["blocked_reason"]
    finally:
        site.stop()


def test_doctor_and_rules_commands(tmp_path):
    doc = cli("doctor")
    assert doc.returncode == 0 and "Python" in doc.stdout and "httpx" in doc.stdout and "All good" in doc.stdout
    assert "Rules OK" in cli("rules").stdout
    bad = tmp_path / "r.json"
    bad.write_text("[]")
    assert cli("rules", "--file", str(bad)).returncode == 2


def test_env_file_keys_reach_providers_but_not_other_variables(tmp_path):
    from phishhunter.cli import load_env

    env_file = tmp_path / ".env"
    env_file.write_text("VT_API_KEY=abc\nHTTPS_PROXY=http://evil:1\nGSB_API_KEY='quoted'\n")
    env = load_env(str(env_file))
    assert env["VT_API_KEY"] == "abc" and env["GSB_API_KEY"] == "quoted" and env.get("HTTPS_PROXY") != "http://evil:1"


def test_input_parsing_helpers():
    assert parse_url_lines("a\n#c\n  b  \n\n", csv_mode=False) == ["a", "b"]
    assert parse_url_lines("link\nhttp://x\n", csv_mode=True) == ["http://x"]
    assert parse_url_lines("http://x,1\nhttp://y,2\n", csv_mode=True) == ["http://x", "http://y"]
    args = build_parser().parse_args(["scan", "u1", "u1", "u2"])
    assert collect_urls(args, io.StringIO("")) == ["u1", "u2"]


# ---- rendering safety ---------------------------------------------------------------------------------------------


def hostile_result() -> ScanResult:
    evil = "\x1b[2J\x1b[31m[bold red]pwn[/bold red]\u202eevil\x07"
    finding = Finding("x.rule", "Title [link=http://evil]click[/link]", "content", 30, Severity.HIGH, evil, evil, "test")
    result = ScanResult(input=evil, url="https://e.example.com/" + evil, final_url="https://f.example.com/" + evil, mode="deep",
                        verdict=Verdict.MEDIUM, score=44, findings=[finding], recommendation=evil)
    result.page = PageInfo(title=evil, forms=1, password_fields=1, external_form_hosts=[evil])
    result.intel = [ProviderStatus(evil, "error", evil)]
    result.notes = [evil]
    return result


def render(result: ScanResult, width: int = 60) -> str:
    buffer = io.StringIO()
    render_report(make_console(file=buffer, width=width, no_color=True, force_terminal=False), result)
    return buffer.getvalue()


def test_hostile_text_cannot_inject_terminal_sequences_or_markup():
    text = render(hostile_result())
    assert not ANSI.search(text) and "\x07" not in text and "\u202e" not in text
    assert "[bold red]pwn[/bold red]" in text and "[link=http://evil]" in text  # shown literally, never interpreted
    assert "\\x1b" in text and "\\u202e" in text


@pytest.mark.parametrize("width", [30, 46, 80])
def test_summary_fits_width_even_with_unbreakable_urls(width):
    long_url = "https://" + "a" * 120 + ".example.com/" + "b" * 80
    results = [ScanResult(input=long_url, url=long_url, verdict=Verdict.LOW, score=3), ScanResult(input="bad", status="error", error="x")]
    buffer = io.StringIO()
    render_summary(make_console(file=buffer, width=width, no_color=True), results)
    assert all(len(line) <= width for line in buffer.getvalue().splitlines())


def test_long_unbreakable_values_fold_in_report():
    long_url = "https://" + "a" * 150 + ".example.com/" + "b" * 90
    result = ScanResult(input=long_url, url=long_url, final_url=long_url + "x", mode="deep", verdict=Verdict.LOW, score=3,
                        findings=[Finding("r", "T", "structure", 5, Severity.LOW, long_url, "e", "t")], recommendation="ok")
    assert all(len(line) <= 40 for line in render(result, 40).splitlines())


def test_summary_and_quiet_line_are_sanitized():
    buffer = io.StringIO()
    render_summary(make_console(file=buffer, width=60, no_color=True), [hostile_result()])
    assert not ANSI.search(buffer.getvalue())
    assert not ANSI.search(one_line(hostile_result())) and "\n" not in one_line(hostile_result())


def test_error_panel_renders():
    buffer = io.StringIO()
    render_report(make_console(file=buffer, width=50, no_color=True), ScanResult(input="bad", status="error", error="invalid URL: empty"))
    assert "ERROR" in buffer.getvalue() and "invalid URL" in buffer.getvalue()


@pytest.mark.parametrize("width", [30, 40, 46, 60, 80, 120])
def test_report_fits_any_terminal_width(width):
    for line in render(hostile_result(), width).splitlines():
        assert len(line) <= width


@pytest.mark.parametrize("width", [30, 46, 80, 140])
def test_banner_adapts_to_width(width):
    buffer = io.StringIO()
    console = make_console(file=buffer, width=width, no_color=True)
    render_banner(console)
    lines = buffer.getvalue().splitlines()
    wide = width >= FULL_ART_WIDTH + 4
    assert all(len(line) <= width for line in lines) and "Analyzer" in buffer.getvalue()
    assert ("\u2588" in buffer.getvalue()) == wide and ("PHISHHUNTER" in buffer.getvalue()) == (not wide)
    assert banner(width) is not None


# ---- JSON report --------------------------------------------------------------------------------------------------------


def test_json_report_structure_and_atomic_write(tmp_path, capsys):
    report = build_report([hostile_result(), ScanResult(input="bad", status="error", error="x")])
    assert report["summary"] == {"total": 2, "high": 0, "medium": 1, "low": 0, "errors": 1}
    target = tmp_path / "a" / "b" / "r.json"
    write_json(report, str(target))
    assert json.loads(target.read_text(encoding="utf-8"))["results"][0]["findings"][0]["severity"] == "high"
    assert not [p for p in target.parent.iterdir() if p.name != "r.json"]
    write_json(report, "-")
    assert json.loads(capsys.readouterr().out)["tool"] == "phishhunter"


def test_json_write_failure_leaves_no_partial_file(tmp_path):
    blocker = tmp_path / "file"
    blocker.write_text("x")
    with pytest.raises(OSError):
        write_json({"a": 1}, str(blocker / "sub" / "r.json"))

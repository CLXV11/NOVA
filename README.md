<p align="center">
  <img src="assets/banner.svg" alt="PhishHunter - Deep Link and Phishing Analyzer" width="100%">
</p>

<p align="center">
  <b>Unwrap the link. Inspect the evidence. Score the risk.</b><br>
  A defensive command-line analyzer for suspicious links: redirect chains, look-alike domains, DNS, TLS and page HTML,
  scored 0-100 with the evidence behind every verdict.
</p>

<p align="center">
  <a href="https://github.com/CLXV11/NOVA/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/CLXV11/NOVA/ci.yml?branch=main&label=CI&style=flat-square"></a>
  <a href="https://github.com/CLXV11/NOVA/releases"><img alt="Release" src="https://img.shields.io/github/v/release/CLXV11/NOVA?style=flat-square&label=release"></a>
  <img alt="Python 3.10 to 3.13" src="https://img.shields.io/badge/python-3.10%20to%203.13-3776ab?style=flat-square">
  <img alt="License MIT" src="https://img.shields.io/badge/license-MIT-22c55e?style=flat-square">
  <img alt="Lint ruff" src="https://img.shields.io/badge/lint-ruff-d7ff64?style=flat-square">
  <img alt="Types mypy" src="https://img.shields.io/badge/types-mypy-2a6db2?style=flat-square">
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> &nbsp;|&nbsp;
  <a href="#see-it-work">Demo</a> &nbsp;|&nbsp;
  <a href="#how-a-scan-works">How it works</a> &nbsp;|&nbsp;
  <a href="#what-it-detects">Detections</a> &nbsp;|&nbsp;
  <a href="#automation">Automation</a> &nbsp;|&nbsp;
  <a href="#safety-model">Safety</a> &nbsp;|&nbsp;
  <a href="#faq">FAQ</a>
</p>

<p align="center">
  <img src="assets/features.svg" alt="Fast, deep and safe" width="100%">
</p>

## Why PhishHunter

Most link checkers answer "bad or not?" and stop. When a message lands in your inbox, a chat or a ticket queue you need to
know **why**: where the link really goes, which part imitates which brand, what the page asks for and where the data would
be sent. PhishHunter is built around that question.

* **Explainable.** Every finding carries a rule id, a weight, the exact evidence and a one-sentence reason. The score is a
  transparent model you can recompute by hand ([docs/SCORING.md](docs/SCORING.md)).
* **Safe by construction.** It reads hostile content, so it never runs JavaScript, never downloads files, refuses private
  network targets and pins every connection to a validated address ([safety model](#safety-model)).
* **Offline first.** `fast` mode needs no network at all and answers in milliseconds. `deep` mode adds the network only
  when you ask for it, and `--offline` is a hard kill-switch.
* **Made for phones.** Pure-Python dependencies install on Termux without a compiler, and the report folds cleanly down to
  30 columns. URLs are defanged by default, so a tap cannot open a malicious page.
* **Yours to tune.** Brands, wording, TLDs, thresholds and limits live in one validated `rules.json`.

## Quick start

### Termux (Android)

```bash
pkg update && pkg install python unzip       # do not upgrade pip inside Termux
termux-setup-storage                         # once, to reach ~/storage/downloads
cd ~/storage/downloads && unzip phishhunter-1.0.0.zip && cd phishhunter-1.0.0
pip install -r requirements.txt              # pure Python, nothing is compiled
python -m phishhunter doctor --online        # checks dependencies, DNS and rules
python -m phishhunter scan "hxxps://paypa1[.]com/login"
pip install .                                # optional: installs the `phishhunter` command
```

Termux has no `/etc/resolv.conf`; PhishHunter detects that and falls back to public resolvers (override with
`--dns-server 9.9.9.9`).

### Linux, macOS, Windows

```bash
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install .
phishhunter doctor
```

From GitHub without cloning: `pipx install git+https://github.com/CLXV11/NOVA.git`.

### First scans

```bash
phishhunter scan "hxxps://paypal[.]com[.]secure-login[.]xyz/verify"     # fast: offline, defanged input is fine
phishhunter scan https://bit.ly/abc -m deep                              # follow redirects, DNS, TLS, HTML, age, intel
phishhunter scan -f links.txt --json report.json                         # batch from a file, export JSON
phishhunter scan -q -f links.txt                                         # one verdict per line
```

## See it work

Fast mode, offline, on a classic "official domain as a sub-domain" trick:

<p align="center">
  <img src="assets/demo-fast.svg" alt="PhishHunter fast-mode report for a look-alike link" width="92%">
</p>

The same report in plain ASCII (`--ascii`, automatic on terminals that are not UTF-8):

```text
+- x HIGH RISK / PHISHING -----------------------------------------------------+
| Score 70/100  ##############......                                           |
| URL   hxxps://paypal[.]com[.]secure-login[.]xyz/verify?next=https://evil.top |
|       /x                                                                     |
| Scan  fast mode | 0.0s                                                       |
+------------------------------------------------------------------------------+

Findings (5)
* CRITICAL +60 Official domain used as a sub-domain
  -> paypal.com.secure-login.xyz (the real domain is secure-login.xyz)

* MEDIUM +13 Credential/urgency wording inside the host name
  -> login, secure

* MEDIUM +12 Redirect parameter points to another site
  -> next=hxxps://evil[.]top/x
```

Deep mode against a local test page that behaves like a credential harvester (redirect, brand imitation, a form that posts
to a raw IP, a hidden frame and a chat-bot exfiltration endpoint):

<p align="center">
  <img src="assets/demo-deep.svg" alt="PhishHunter deep-mode report for a credential-harvesting test page" width="92%">
</p>

## How a scan works

<p align="center">
  <img src="assets/pipeline.svg" alt="Scan pipeline: input, URL structure, domain, network, HTML, age and intel, score" width="100%">
</p>

1. **Input** is normalised like a browser would (backslashes, hidden characters, `3232235777` style IPs, `hxxp` and `[.]`
   defanging, unsupported schemes).
2. **Offline analyzers** inspect the URL shape and the domain: look-alikes, brand names, wording, free hosting, encodings.
3. **Deep mode** follows the redirect chain manually (every hop validated), collects DNS and TLS facts, reads a bounded
   piece of the final page and parses it statically.
4. **Domain age and intelligence** add RDAP registration age, your local lists and, with keys, VirusTotal, URLhaus and
   Google Safe Browsing.
5. **Scoring** combines independent signals (noisy-OR), caps repetition, and only reaches HIGH when the evidence is
   corroborated.

| Score | Verdict | What it means |
| ---: | --- | --- |
| 0 - 29 | SAFE / LOW | No strong indicator. Not a guarantee. |
| 30 - 59 | SUSPICIOUS / MEDIUM | Untrusted. Verify through another channel. |
| 60 - 100 | HIGH RISK / PHISHING | Strong, corroborated evidence. Do not interact. |

Details and a worked example: [docs/SCORING.md](docs/SCORING.md).

## What it detects

<details open>
<summary><b>URL structure</b> - how the link is built</summary>

Plain HTTP; raw and disguised IP addresses (decimal, hex, octal); `trusted@evil` user-info tricks; backslashes; hidden
control, bidirectional and zero-width characters; percent- and Base64-encoded payloads; pre-filled e-mail addresses;
open-redirect parameters; deep sub-domain chains; executable, macro and archive links; URL shorteners; abused TLDs; free
hosting and user-content platforms; unusual ports.
</details>

<details open>
<summary><b>Domain impersonation</b> - who it pretends to be</summary>

Punycode, mixed-script and homoglyph domains; typosquatting; brand look-alikes with digits (`paypa1`, `rnicrosoft`);
combosquatting (`brand-support.com`); a brand or an official domain used as a sub-domain
(`paypal.com.evil.top`); TLD swaps; credential, urgency, reward and delivery wording; random-looking names. 60 built-in
brands (banks, payments, platforms, carriers, crypto and Algerian operators), all editable.
</details>

<details>
<summary><b>Network, DNS and TLS</b> - where it really goes (deep mode)</summary>

HTTP, `Refresh` header and meta-refresh redirects; loops; chain length; HTTPS to HTTP downgrades; cross-domain hops;
file downloads (detected, never fetched); response headers; A, AAAA, CNAME, MX, NS and TXT records, short TTLs and
fast-flux; private addresses behind public names; certificate validity, issuer, age, protocol version and name match.
</details>

<details>
<summary><b>Page content</b> - what it asks for (deep mode, static HTML)</summary>

Password, card, one-time-code and wallet-seed fields; forms that post to another domain, to an IP or over plain HTTP;
brand imitation and hot-linked brand assets; link text that lies about its target; hidden or overlay frames;
meta-refresh and stub redirect scripts; obfuscated scripts; Telegram, Discord and e-mail-relay exfiltration endpoints.
</details>

<details>
<summary><b>Age and intelligence</b></summary>

Registration age through RDAP; VirusTotal v3, URLhaus and Google Safe Browsing v4 when you provide keys; local block-lists
and allow-lists in plain text.
</details>

The complete list of rule ids is in [docs/DETECTIONS.md](docs/DETECTIONS.md).

## Configuration

| What | How |
| --- | --- |
| Rules, brands, thresholds | `--rules my_rules.json` ([reference](docs/RULES.md)); validate with `phishhunter rules --file my_rules.json` |
| Local lists | `--blocklist bad.txt`, `--allowlist trusted.txt` (domains, URLs, `prefix*`, `# comments`) |
| API keys | `.env` or environment: `VT_API_KEY`, `URLHAUS_AUTH_KEY`, `GSB_API_KEY` (see `.env.example`) |
| Limits | `--timeout`, `--max-redirects`, `--max-size`, `--deadline`, `--workers` |
| Output | `--json PATH`, `-q`, `--summary`, `--all-details`, `--brief`, `--ascii`, `--no-color`, `--no-defang` |

Only the three API-key names are ever read from an env file; a stray `HTTPS_PROXY` in a `.env` is ignored. Keys never appear
in output, errors or JSON. With keys, deep mode sends the **URL** to those providers.

## Automation

```bash
phishhunter scan -f links.csv -m deep --fail-on high --json report.json    # exit code 1 if any link is HIGH
phishhunter scan -f - --json - < links.txt | jq '.results[] | {url, score, verdict}'
```

| Exit code | Meaning |
| ---: | --- |
| 0 | Scan finished, no link reached the `--fail-on` threshold |
| 1 | At least one link reached the `--fail-on` threshold |
| 2 | Usage error (bad option, unreadable file, invalid rules) |
| 3 | Some inputs were not valid URLs |
| 130 | Interrupted |

The JSON report (`schema_version: 1`) contains, per URL: `score`, `verdict`, `findings[]` (`rule_id`, `severity`, `weight`,
`category`, `evidence`, `explanation`), `redirect_chain[]`, `hosts{dns, tls, age}`, `page`, `threat_intel[]`, `analyzers[]`
(coverage), `recommendation` and defanged copies of every URL. Response bodies are never included.

## Safety model

| Threat while analysing hostile links | What PhishHunter does |
| --- | --- |
| Script execution, drive-by content | JavaScript is never executed, nothing is rendered, binary and attachment responses are not read |
| SSRF: links aimed at your network | Every hop is resolved first; loopback, private, link-local, CGNAT and reserved addresses (including IPv4-mapped, 6to4, Teredo and NAT64 forms) are refused |
| DNS rebinding | The connection is pinned to the validated IP (correct `Host` header and SNI) and the peer address is checked again after connecting |
| Resource exhaustion | Hard limits on time, redirects and decoded body size; decompression bombs stop at the cap |
| Terminal injection | Escape sequences, bidirectional and zero-width characters are escaped before display; nothing is parsed as markup |
| Accidental clicks | URLs are shown defanged (`hxxps://example[.]com`) unless you pass `--no-defang` |
| Credential and key leakage | Credentials in a URL are never sent; keys are never printed; env files may only supply known key names |
| Broken or malicious servers | Malformed redirects, headers and HTML produce findings or notes, never a crash; one failing analyzer never aborts a scan |

Report a weakness privately: [SECURITY.md](SECURITY.md).

## Architecture

```text
phishhunter/
  cli.py                 scan, doctor and rules commands
  banner.py              adaptive banner: full art, compact box, ASCII
  core/                  models, rules loader, scoring, engine, netguard (SSRF + DNS), urlutils, text
  analyzers/             url_structure, domain_spoofing, network_tls_dns, html_content, domain_age, threat_intel
  reporters/             formatter (terminal), json_report
  config/rules.json      brands, keywords, weights, thresholds
tests/                   350 tests: local HTTP/TLS servers, a real UDP DNS server, mocked APIs
docs/                    scoring, rules reference, detection catalogue, publishing checklist
```

An analyzer is a class with `name`, `needs_network` and `analyze(ctx) -> list[Finding]`; add it to
`default_analyzers()` in `core/engine.py`. A threat-intelligence provider is a class with `name`, `key_names` and `check()`.
See [CONTRIBUTING.md](CONTRIBUTING.md).

## Quality and verification

* 350 automated tests pass on **Python 3.10, 3.11, 3.12 and 3.13**; `ruff` and `mypy` are clean; CI runs the same
  matrix and builds and smoke-tests the wheel.
* Network code is exercised against real local HTTP and TLS servers (valid, expired, self-signed and mismatching
  certificates), a real local DNS server and mocked API transports. Hostile HTML, hostile redirects and hostile text have
  dedicated tests.
* The package installs from `requirements.txt` into a clean environment and runs end to end.

**What this does not claim**

* It is a heuristic analyzer. LOW is not a guarantee of safety; HIGH is strong evidence, not proof.
* JavaScript is never run, so forms built by scripts and scanner-specific cloaking can look cleaner than they are.
* The bundled corpus (46 legitimate and 33 phishing links) is synthetic. It guards against regressions and false positives on
  well-known sites; it does not measure accuracy on real campaigns. Calibrate on your own labelled links.
* Third-party services (VirusTotal, URLhaus, Safe Browsing, RDAP) are covered by mocked tests. Run
  `phishhunter doctor --online` and a deep scan with your own keys before depending on them.
* Windows and macOS are expected to work (pure Python) but are not in the CI matrix.

## FAQ

**Does it open the link in a browser?** No. It sends plain `GET` requests with strict limits and parses the response statically.

**Why does `fast` mode exist?** To triage hundreds of links instantly, on a plane, or when you do not want to touch the
network at all. Many tricks (look-alike domains, `@` tricks, disguised IPs) are visible in the URL alone.

**Why is a clearly bad link only MEDIUM?** The model needs corroboration before it says HIGH. A single signal, however
strong, is held at 59 unless it is critical (a feed hit, a brand look-alike). The report states when this happens.

**Can I scan internal sites?** Only with `--allow-private`, which switches the SSRF guard off. Use it in a lab, not on
untrusted input.

**How do I silence my own domains?** Put them in an allow-list (`--allowlist`); naming heuristics are relaxed, evidence from
the page and the network still counts.

**A verdict is wrong.** Please open a *Misclassified link* issue with the defanged URL; real examples are what improve the rules.

## Contributing

Bug reports, false-positive and false-negative reports, new rules and providers are welcome. Start with
[CONTRIBUTING.md](CONTRIBUTING.md); the development loop is `pip install -e ".[dev]"` then `ruff check . && mypy phishhunter && pytest`.

## Arabic summary

**PhishHunter** أداة دفاعية لتحليل الروابط المشبوهة من سطر الأوامر: تتبّع التحويلات خطوة بخطوة، وتفحص بنية الرابط والنطاق
(تقليد العلامات التجارية والأحرف المتشابهة)، وسجلات DNS وشهادة TLS، ومحتوى صفحة HTML (نماذج كلمات المرور وإرسال البيانات
إلى نطاق آخر)، ثم تعطي تقييمًا من 0 إلى 100 مع الدليل على كل مؤشر.

* الوضع الافتراضي `fast` يعمل دون إنترنت؛ استخدم `-m deep` للفحص العميق.
* لا تُنفَّذ أي أكواد جافاسكريبت ولا يُفتح متصفح ولا تُحمَّل ملفات، وتُعرض الروابط معطّلة (`hxxps://...[.]...`) حتى لا يُنقر عليها بالخطأ.
* التشغيل على Termux: `pkg install python unzip` ثم `pip install -r requirements.txt` ثم `python -m phishhunter scan "hxxps://example[.]com"`.
* نتيجة «منخفضة» لا تعني أن الرابط آمن بالضرورة، و«عالية» دليل قوي وليست إثباتًا.

## License

[MIT](LICENSE). Use it to analyse links you are allowed to analyse, and respect the terms of the services you query.

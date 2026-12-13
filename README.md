# PhishHunter — Deep Link & Phishing Analyzer

Defensive, **static** analysis of links: unwrap redirect chains, inspect the URL, the domain, DNS, the TLS
certificate and the landing page's HTML, query threat-intelligence feeds, and get an explainable risk score
(0–100) with the exact evidence behind every verdict.

* **Never executes JavaScript and never opens a browser.** Only plain `GET` requests with hard limits.
* **Two modes:** `fast` (offline, instant, nothing leaves your device) and `deep` (network, DNS, TLS, HTML, RDAP, APIs).
* **Phone-first output:** folds to any terminal width (tested down to 30 columns), URLs are *defanged* by default so
  you can't tap a malicious link by accident.
* **Pure-Python dependencies** — installs cleanly on Termux/Android, Linux, macOS and Windows (Python ≥ 3.10).

```
┏━ ✖ HIGH RISK / PHISHING ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Score 66/100  █████████████░░░░░░░                           ┃
┃ URL   hxxps://paypal[.]com[.]secure-login[.]xyz/verify       ┃
┃ Scan  fast mode · 0.0s                                       ┃
┗━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┛
● CRITICAL +60 Official domain used as a sub-domain
  ↳ paypal.com.secure-login.xyz (the real domain is
    secure-login.xyz)
    'paypal.com.evil.top' belongs to evil.top, not paypal.com;
    the brand is only a decoy prefix.
● MEDIUM +13 Credential/urgency wording inside the host name
  ↳ login, secure
```

## Install

### Termux (Android)

```bash
pkg update && pkg install python unzip          # do NOT run "pip install --upgrade pip" inside Termux
termux-setup-storage                            # once, to reach ~/storage/downloads
cd ~/storage/downloads && unzip phishhunter-1.0.0.zip && cd phishhunter-1.0.0
pip install -r requirements.txt                 # all pure Python — nothing is compiled
python -m phishhunter doctor --online           # environment check
python -m phishhunter scan "hxxps://paypa1[.]com/login"
# optional: install the `phishhunter` command
pip install .
```

Termux has no `/etc/resolv.conf`; PhishHunter detects this and falls back to public resolvers automatically
(override with `--dns-server 9.9.9.9`).

### Linux / macOS / Windows

```bash
python -m venv .venv && source .venv/bin/activate     # Windows: .venv\Scripts\activate
pip install .                                         # or: pip install -r requirements.txt
phishhunter doctor
```

## Usage

```bash
phishhunter scan URL [URL ...]                         # fast mode (offline) — defanged input is accepted
phishhunter scan https://bit.ly/abc -m deep            # redirects + DNS + TLS + HTML + domain age + intel
phishhunter scan -f links.txt --json report.json       # batch (txt: one per line · csv: column "url" · "-" = stdin)
phishhunter scan -f links.csv -m deep --fail-on high   # CI/pipelines: exit code 1 if any link is HIGH
phishhunter scan -q -f links.txt                       # one line per URL
phishhunter doctor                                     # dependencies, DNS, API keys, rules
phishhunter rules --file my_rules.json                 # validate a custom rules file
```

| Option | Meaning |
| --- | --- |
| `-m fast\|deep` | `fast` is offline heuristics only (default). `deep` adds network checks. |
| `--offline` | Hard kill-switch: never touch the network, even with `-m deep`. |
| `--no-intel` / `--no-rdap` | Skip threat-intel APIs / domain-age lookups. |
| `--timeout S` `--max-redirects N` `--max-size MB` `--deadline S` | Network limits (defaults: 8 s, 8 hops, 2 MB, 6×timeout per URL). |
| `--blocklist F` `--allowlist F` | Local lists of bad / trusted domains and URLs (repeatable). |
| `--rules F` | Replace the built-in rules (brands, keywords, weights, thresholds). |
| `--json PATH` | Write a JSON report (`-` = JSON only on stdout). |
| `--no-defang` `--no-color` `--no-banner` `--brief` `-q` `--summary` `--all-details` | Output control. |
| `--workers N` | Parallel scans for batches (default 4). |
| `--fail-on medium\|high` | Exit code 1 when any URL reaches that verdict. |
| `--allow-private` | Allow loopback/private targets (lab use only — disables the SSRF guard). |

**Exit codes:** `0` done · `1` `--fail-on` threshold reached · `2` usage error · `3` some inputs were not valid URLs · `130` interrupted.

## What it checks

| Module | Signals |
| --- | --- |
| `url_structure` | http vs https, raw / obfuscated IPs (`3232235777`, `0xC0.0xA8.1.1`), `user@host` tricks, backslashes, hidden control / bidi / zero-width characters, percent- and Base64-encoded payloads, pre-filled e-mails, open-redirect parameters, deep sub-domains, executable/macro/archive links, URL shorteners, free-hosting platforms, abused TLDs |
| `domain_spoofing` | Punycode / mixed-script / homoglyph domains, typosquatting, combosquatting, brand-in-sub-domain (`paypal.com.evil.top`), TLD swaps, credential / urgency wording, random-looking names. 60+ brands incl. banks, carriers, crypto and Algerian operators — all editable |
| `network_tls_dns` | Manual redirect chain (HTTP, `Refresh` header, `<meta refresh>`), loops, HTTPS→HTTP downgrades, cross-domain hops, downloads (never fetched), response headers, DNS A/AAAA/CNAME/MX/NS/TXT + TTL/fast-flux, TLS version/issuer/validity/age and certificate-vs-domain match |
| `html_content` | Password / card / OTP / seed-phrase fields, forms posting to another domain or plain HTTP, brand imitation, hot-linked brand assets, text-vs-link mismatches, hidden iframes, meta-refresh, obfuscated or stub-redirect scripts, Telegram/Discord/e-mail-relay exfiltration endpoints |
| `domain_age` | Registration date through RDAP (IANA bootstrap) — brand-new domains score high |
| `threat_intel` | VirusTotal v3, URLhaus, Google Safe Browsing v4 (optional keys) + your local block-lists |

Every finding carries: rule id, severity, weight, **the exact evidence**, and a plain-language reason.

### Scoring in one paragraph

Each finding is an independent "chance it is malicious"; scores combine with a noisy-OR (`1 − Π(1 − w)`), repeated
findings in the same category count with diminishing weight, **HIGH needs corroboration** (two signal categories or
one critical signal such as a feed hit), and official/allow-listed domains ignore minor naming heuristics. Bands:
`0–29 SAFE/LOW`, `30–59 SUSPICIOUS/MEDIUM`, `60–100 HIGH RISK/PHISHING` (editable in `rules.json`).

## Threat-intelligence keys (optional)

Copy `.env.example` to `.env` (or export the variables). Without keys those providers are simply reported as *skipped*.

| Variable | Service |
| --- | --- |
| `VT_API_KEY` | VirusTotal (free tier: 4 requests/min — rate limits are handled gracefully) |
| `URLHAUS_AUTH_KEY` | abuse.ch URLhaus (free key; sent as `Auth-Key`) |
| `GSB_API_KEY` | Google Safe Browsing Lookup API v4 (non-commercial use) |

Only these key names are read from an env file — a stray `HTTPS_PROXY` in a `.env` is ignored. Keys never appear in
output, errors or JSON. Privacy note: deep mode with keys sends the **URL** to those providers.

## Customising the rules

`phishhunter/config/rules.json` holds brands (tokens + official domains), keyword weights, abused TLDs, shorteners,
free-hosting platforms, sensitive-field patterns, exfiltration patterns, thresholds and limits. Copy it, edit it and run
`phishhunter scan --rules my_rules.json …`; the file is strictly validated (clear errors, no silent fallbacks).

Block/allow lists are plain text: `example.com` (covers sub-domains), `domain:*.bad.test`, `https://x.test/path`,
`https://x.test/kit/*` (prefix), `# comments`.

## Safety model

* Static analysis only: no JavaScript execution, no rendering, no file downloads (binary/attachment responses are
  detected from headers and **not read**).
* **SSRF guard:** every hop is resolved first; loopback/private/link-local/CGNAT/reserved targets (including IPv4-mapped,
  6to4, Teredo, NAT64 forms) are refused. The connection is **pinned to the validated IP** (correct `Host` header + TLS SNI),
  and the peer address is re-checked after connecting (DNS-rebinding guard).
* Hard limits: timeout, redirect count, wall-clock deadline, decoded-body size (gzip bombs cannot exceed it).
* Credentials embedded in a URL are never sent. If a certificate is invalid the page is still fetched *for analysis only*
  (nothing is submitted) and the problem is reported.
* Terminal-injection hardening: every attacker-controlled string is escaped before display (ANSI, bidi, zero-width).
* Parsers are defensive: hostile HTML, malformed redirects and broken servers produce findings or notes, never crashes;
  one failing analyzer never aborts a scan.

## JSON report

`schema_version: 1` → `summary`, and per URL: `url`, `url_defanged`, `final_url`, `score`, `verdict`, `findings[]`
(`rule_id`, `severity`, `weight`, `category`, `evidence`, `explanation`), `redirect_chain[]`, `hosts{dns,tls,age}`,
`page`, `threat_intel[]`, `analyzers[]` (coverage), `recommendation`, timings. Response bodies are never included.

## Architecture

```
phishhunter/
  cli.py                 argparse CLI: scan · doctor · rules
  banner.py              adaptive banner (full art / compact for phones)
  core/                  models · rules loader · scoring · engine · netguard · urlutils · text
  analyzers/             url_structure · domain_spoofing · network_tls_dns · html_content · domain_age · threat_intel
  reporters/             formatter (Rich terminal) · json_report
  config/rules.json      brands, keywords, weights, thresholds
tests/                   314 tests (local HTTP/TLS servers, a real UDP DNS server, mocked APIs)
```

Add an analyzer: implement `name`, `needs_network` and `analyze(ctx) -> list[Finding]` (see `analyzers/__init__.py`),
append it in `core/engine.py::default_analyzers`. Raise `AnalyzerSkipped` when it cannot run. Add a threat-intel
provider by adding a class with `name`, `key_names` and `check()` to `analyzers/threat_intel.py::PROVIDERS`.

## Development

```bash
pip install -e ".[dev]"
pytest            # 314 tests, ~25 s
ruff check . && mypy phishhunter
```

Verified on Python 3.10 and 3.12 (tests, `ruff`, `mypy`).

## Honest limitations

* **Heuristics, not a verdict machine.** A LOW score is not a guarantee of safety; a HIGH score is strong evidence,
  not proof. Always confirm important findings by other means.
* Because JavaScript is never run, pages that build their login form with JS, or that show different content to
  scanners (cloaking), can look cleaner than they are.
* The built-in regression corpus (46 legitimate / 32 phishing URLs) is **synthetic** and written alongside the rules; it
  guards against regressions and false positives on famous sites but does not measure accuracy on real-world feeds.
  Calibrate thresholds on your own data.
* Network features were validated against local servers, a local DNS server and mocked API responses. The live
  third-party services (VirusTotal, URLhaus, Safe Browsing, RDAP/IANA) follow their published formats but are only
  exercised for real when you run the tool online with your keys — run `phishhunter doctor --online` and a deep scan first.
* The SSRF guard checks the address again after connecting, but a request is sent before that second check; rebinding
  can therefore reach a private host once at most, and its response is discarded.
* Scan only links you are authorised to analyse; respect the terms of the services you query.

## نبذة بالعربية

**PhishHunter** أداة دفاعية لتحليل الروابط المشبوهة: تتبّع التحويلات، وفحص بنية الرابط والنطاق (تقليد العلامات التجارية، الأحرف المتشابهة)،
وسجلات DNS وشهادة TLS، ومحتوى صفحة HTML (نماذج كلمات المرور وإرسال البيانات لنطاق آخر)، مع تقييم من 0 إلى 100 وشرح لكل مؤشر.

* **التشغيل على Termux:** `pkg install python unzip` ثم فك الضغط، ثم `pip install -r requirements.txt` ثم
  `python -m phishhunter scan "hxxps://example[.]com"`.
* الوضع الافتراضي `fast` يعمل **دون إنترنت**؛ استخدم `-m deep` للفحص العميق. الروابط تُعرض **معطّلة** (`hxxps://…[.]…`) حتى لا تضغط عليها بالخطأ.
* لا تُنفَّذ أي أكواد جافاسكريبت ولا يُفتح متصفح ولا تُحمَّل ملفات.
* النتيجة «منخفضة» لا تعني أن الرابط آمن بالضرورة، و«عالية» دليل قوي لكنه ليس إثباتًا.

## License

MIT — see [LICENSE](LICENSE).

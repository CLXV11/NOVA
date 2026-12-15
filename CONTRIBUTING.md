# Contributing to PhishHunter

Thank you for helping. Detection quality improves with real examples, so reports of misclassified links are as valuable
as code.

## Development setup

```bash
git clone https://github.com/CLXV11/NOVA.git && cd REPO
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
ruff check . && mypy phishhunter && pytest
```

The suite uses local HTTP/TLS servers, a local UDP DNS server and mocked API transports: it needs no internet access and
never touches real services. Python 3.10 to 3.13 are supported; CI runs all four.

## Ground rules

* **Safety first.** Code that touches the network must go through the existing guard (`core/netguard.py`, `SafeFetcher`).
  Anything attacker-controlled that reaches the terminal must pass `safe_text` and be placed in a `Text` object, never in
  Rich markup.
* **Every rule is evidence.** A finding needs a stable `rule_id`, a weight, the exact evidence and a one-sentence reason
  a non-expert can follow.
* **False positives are bugs.** A new heuristic must come with at least one legitimate URL or page that must stay LOW
  (add it to `tests/test_corpus.py` or the analyzer tests) and one example that it catches.
* **Fail soft.** An analyzer may raise `AnalyzerSkipped`; any other exception is contained by the engine, but should still
  be treated as a bug.
* **No secrets, no live malware.** Tests and fixtures use defanged or invented domains (`example.test`, `.example`).

## Adding a detection

1. Implement it in the right analyzer (`analyzers/`), or add data to `config/rules.json` when it is just a word, brand or TLD.
2. Add tests: positive case, negative case on a legitimate look-alike, and the corpus entry.
3. Regenerate the catalogue: `python scripts/gen_detections.py`.
4. Add a line to `CHANGELOG.md`.

## Adding a threat-intelligence provider

Add a class with `name`, `key_names` and `check(urls, client, key) -> ProviderOutcome` to `analyzers/threat_intel.py`, append it
to `PROVIDERS`, never echo server-provided text or the key into results, and cover success, not-found, auth failure, rate
limit, malformed body and network error with `httpx.MockTransport` tests.

## Pull requests

Keep changes focused, explain the *why*, and fill in the template. Commit messages use the imperative mood
("Detect homoglyph combos in sub-domains"). By contributing you agree that your work is released under the MIT license.

## Conduct

Be respectful and constructive; assume good faith; no harassment or discrimination. Maintainers may remove comments or
contributions that break these rules.

## Artwork

`python scripts/build_assets.py` regenerates everything in `assets/` (it needs `pip install resvg-py` for the PNG renders).

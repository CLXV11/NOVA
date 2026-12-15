# How the score is computed

PhishHunter turns a list of findings into one number between 0 and 100 and a verdict. The model is deliberately small so
that a human can check any result by hand.

## 1. Every finding is a probability

Each finding has a **weight** from 1 to 100: roughly "how likely is a link to be malicious given only this signal".
A weight of 0 is informational (shown, never scored). Weights live next to the rule in the analyzers; word lists and
brand data live in [`rules.json`](RULES.md).

## 2. Findings combine as independent evidence (noisy-OR)

```
score = 100 * (1 - product over findings of (1 - weight / 100))
```

Two weak hints add up, but no number of weak hints can exceed 100, and one weak hint never reaches HIGH on its own.

**Diminishing returns.** Inside one category (`structure`, `domain`, `network`, `dns`, `tls`, `age`, `content`,
`intel`) findings are sorted by weight and multiplied by `1.0, 0.75, 0.5, 0.35, 0.35 ...` so that ten variations of the
same hint do not drown out everything else.

### Worked example

`hxxps://paypal[.]com[.]secure-login[.]xyz/verify?next=https://evil.top/x` in fast mode:

| Category | Rule | Weight | Multiplier | Effective | Remaining doubt |
| --- | --- | ---: | ---: | ---: | ---: |
| domain | `domain.brand.official_as_subdomain` | 60 | 1.00 | 60.00 | 0.4000 |
| domain | `domain.keywords.host` | 13 | 0.75 | 9.75 | 0.3610 |
| domain | `domain.keywords.path` | 4 | 0.50 | 2.00 | 0.3538 |
| structure | `url.redirect_param` | 12 | 1.00 | 12.00 | 0.3113 |
| structure | `url.tld.suspicious` | 5 | 0.75 | 3.75 | 0.2997 |

Score = 100 x (1 - 0.2997) = **70**, which is HIGH.

## 3. Verdict bands

| Score | Verdict | Meaning |
| --- | --- | --- |
| 0 - 29 | SAFE / LOW | No strong indicator. Not a guarantee. |
| 30 - 59 | SUSPICIOUS / MEDIUM | Treat as untrusted; verify through another channel. |
| 60 - 100 | HIGH RISK / PHISHING | Strong, corroborated evidence. Do not interact. |

Thresholds are configurable (`thresholds` in `rules.json`).

## 4. Guards against false positives

* **HIGH needs corroboration.** A score of 60 or more becomes HIGH only if at least one of these holds, otherwise it is
  held at 59 and the report says why:
  1. findings from **two different categories** with weight 10 or more;
  2. **three independent strong signals** (weight 25 or more, three different rule ids). Rules that only describe what a
     page *asks for* (`html.form.password`, `html.form.sensitive_field`) never count, so an ordinary payment form cannot
     corroborate itself;
  3. one **critical** signal (weight 60 or more): a feed or list hit, a brand look-alike, an official domain used as a
     sub-domain, a `trusted@evil` URL.
* **Trusted domains.** On an official brand domain or an allow-listed domain, `structure` and `domain` findings of weight
  15 or lower are ignored, so `accounts.google.com/signin` is not penalised for containing the word "signin". Content,
  network, TLS and intel findings still count.
* **Short brand names need context.** Tokens shorter than six characters (`apple`, `chase`, `zoom`) only count when the
  URL also contains credential wording, so `phase.com` and `the-chase.com` are left alone.

## 5. Tuning

Change `thresholds`, `scoring.*` (diminishing factors, corroboration requirements) and the word lists in your own
rules file, validate it and use it:

```bash
phishhunter rules --file my_rules.json
phishhunter scan --rules my_rules.json -f links.txt --json out.json
```

Re-run the test corpus after changing weights: `pytest tests/test_corpus.py -s` prints precision and recall on the bundled
(synthetic) corpus. For real calibration, measure on your own labelled links.

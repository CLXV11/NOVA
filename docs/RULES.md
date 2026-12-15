# rules.json reference

`phishhunter/config/rules.json` is loaded and strictly validated at start-up. Copy it, edit it and pass it with
`--rules my_rules.json`. A wrong type, an out-of-range weight or an invalid regular expression stops the run with a precise
message; there are no silent fallbacks. Check a file without scanning:

```bash
phishhunter rules --file my_rules.json
```

| Key | Type | Purpose |
| --- | --- | --- |
| `version` | string | Shown in `doctor` and `rules`. |
| `thresholds` | `{medium, high}` | Verdict bands, `0 < medium < high <= 100`. |
| `scoring` | object | `diminishing` factors, `high_requires_categories`, `critical_bypass_weight`, `trusted_ignore_max_weight`, `strong_signal_weight`, `high_requires_strong_signals`, `not_corroborating_rules`. See [SCORING.md](SCORING.md). |
| `limits` | object | Defaults for `timeout_seconds`, `max_redirects`, `max_content_bytes`. Command-line flags override them. |
| `keywords` | `{category: {word: weight}}` | Credential, account, urgency, reward, delivery and crypto wording. Host matches count 1.8x, path matches 1x. |
| `suspicious_tlds` | `{tld: weight}` | Frequently abused top-level domains. |
| `url_shorteners` | list | Domains that hide a destination (expanded in deep mode). |
| `hosting_platforms` | list of `{domain, weight, label, path_prefix?}` | Free hosting and user-content platforms; also used to avoid RDAP age lookups on shared domains. |
| `executable_extensions`, `macro_extensions`, `archive_extensions` | lists | File types that raise `url.file.*`. |
| `redirect_params` | list | Query parameters treated as redirect targets. |
| `sensitive_fields` | list of `{pattern, label, weight}` | Regexes matched against form field names, ids, placeholders and autocomplete values. |
| `exfil_patterns` | list of `{pattern, label, weight}` | Endpoints that phishing kits send stolen data to (chat bots, webhooks, mail relays). |
| `brands` | `{key: {tokens, domains}}` | `tokens`: names to look for. `domains`: **official registrable domains; the first one is the primary** shown in advice. |

## Recipes

Add a brand (an Algerian bank, say):

```json
"mybank": { "tokens": ["mybank"], "domains": ["mybank.dz", "mybank-online.dz"] }
```

Make credential wording in host names weigh more: raise the weights under `keywords.auth`. Add
`"login-portal.example.com"` domains you trust to an allow-list file (`--allowlist`) instead of the brand table when you
only need to silence naming heuristics for your own sites.

Keep a test with your change: a handful of legitimate URLs that must stay LOW and a few look-alikes that must not.

# Security policy

## Supported versions

| Version | Supported |
| --- | --- |
| 1.x | Yes |

## Reporting a vulnerability

Please report vulnerabilities in PhishHunter itself **privately**, using GitHub's
[private vulnerability reporting](https://github.com/CLXV11/NOVA/security/advisories/new). Do not open a public issue.

Include the version (`phishhunter --version`), the command line, a minimal reproduction and the impact you see. The
maintainers aim to acknowledge a report within 7 days and to agree on a disclosure date with you once a fix is ready.

## What counts as a vulnerability

PhishHunter analyses hostile input by design, so these are in scope:

* a way to make it contact a private, loopback, link-local or otherwise non-public address (SSRF guard bypass, DNS
  rebinding, redirect or encoding tricks, IPv6 mapped/embedded forms);
* execution of attacker-controlled code or content (script execution, unsafe parsing, unsafe deserialisation);
* terminal injection through attacker-controlled text (escape sequences, bidirectional or zero-width characters);
* disclosure of API keys or other secrets through output, JSON, errors or logs;
* unbounded resource use from a single input (memory, CPU, time, disk), or a crash that aborts a batch;
* path traversal or unsafe file handling in the list, rules, env-file, input or JSON-output options.

Not vulnerabilities (please open a normal issue, ideally with the *Misclassified link* template): a phishing page scored
too low, a legitimate site scored too high, a missing brand or keyword.

## Hardening you can rely on

The safety model is documented in the README and exercised by the test suite: SSRF guard with IP pinning, post-connect peer
check, hard limits on time, redirects and decoded body size, escaped output, defanged URLs, key-name allow-list for env
files. If you find a case these do not cover, that is exactly what this policy is for.

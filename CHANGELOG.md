# Changelog

All notable changes are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/) and the project
uses [Semantic Versioning](https://semver.org/).

## [1.0.0]

First stable release.

### Added
- Six analyzers: URL structure, domain impersonation, network/DNS/TLS, static HTML content, domain age (RDAP) and threat
  intelligence (VirusTotal, URLhaus, Google Safe Browsing, local block and allow lists).
- Fast (offline) and deep modes, `--offline` kill-switch, batch scanning from txt/csv/stdin, JSON export, exit codes for CI.
- Explainable scoring (noisy-OR with diminishing returns and corroboration rules) and an externalised, validated `rules.json`.
- Phone-first terminal report with defanged URLs, adaptive banner, `--ascii` output and the `doctor` and `rules` commands.
- Safety model: SSRF guard with IP pinning and post-connect peer check, hard limits on time, redirects and body size, no
  JavaScript execution, no file downloads, escaped terminal output, key-name allow-list for env files.
- Automated checks: 300+ tests, ruff, mypy, CI on Python 3.10 to 3.13.

# Publishing checklist

Everything needed to put PhishHunter on GitHub (and optionally PyPI) with a clean first release.

## 1. Repository settings

| Setting | Value |
| --- | --- |
| Repository name | `NOVA` |
| Visibility | Public |
| Default branch | `main` |
| License | MIT (already in `LICENSE`) |

**About / description** (GitHub limit is 350 characters):

```
Defensive phishing link analyzer for the command line. Unwraps redirect chains, inspects URL, domain, DNS, TLS and page HTML, and returns an explainable 0-100 risk score. Offline fast mode, Termux friendly, never runs JavaScript.
```

**Website:** leave empty, or point to the PyPI page once published.

**Topics** (20, lowercase, the GitHub maximum):

```
phishing  phishing-detection  anti-phishing  url-analysis  link-analysis
cybersecurity  security-tools  blue-team  threat-intelligence  osint
incident-response  python  cli  termux  dns
tls  redirect-analysis  virustotal  urlhaus  safe-browsing
```

**Social preview:** the source artwork is `assets/social-preview.svg`. Export it as a PNG at 1280 x 640 (for example, in Figma or Inkscape), then open Settings, General, Social preview and upload the PNG.

**Features to enable:** Issues, Discussions (optional), Private vulnerability reporting (Settings, Code security).
**Branch protection for `main`:** require the `CI` checks and a pull request before merging.

## 2. Put your account name in the docs

```bash
python scripts/set_owner.py CLXV11 NOVA
```

This replaces every `CLXV11/NOVA` placeholder (badges, links, security policy, package URLs).

## 3. First push and release

```bash
git init -b main
git add .
git commit -m "Release PhishHunter 1.0.0"
git remote add origin https://github.com/CLXV11/NOVA.git
git push -u origin main
# wait for the CI workflow to turn green, then:
git tag -a v1.0.0 -m "PhishHunter 1.0.0"
git push origin v1.0.0
```

The `Release` workflow checks that the tag matches `phishhunter.__version__`, runs lint, types and tests, builds the wheel,
sdist and a source zip, writes `SHA256SUMS.txt` and publishes the GitHub release using `docs/releases/v1.0.0.md` as its body
(the banner in that file is `assets/release-v1.0.0.svg`).

For the next release: bump `__version__`, add the section to `CHANGELOG.md`, copy `docs/releases/v1.0.0.md` to
`docs/releases/vX.Y.Z.md`, update the corresponding SVG assets, commit, tag, push.

## 4. Optional: PyPI

1. Create the project on PyPI with a **trusted publisher**: owner = CLXV11, repository = `NOVA`,
   workflow = `release.yml`, environment = `pypi`.
2. In the GitHub repository create the environment `pypi` and the variable `PUBLISH_TO_PYPI` = `true`.
3. Push a tag. The `pypi` job uploads the wheel and sdist without any stored token.

The name `phishhunter` was unregistered on PyPI when this was written; check again before relying on it.
README images use relative paths, which GitHub resolves but PyPI does not; the package page will show text only unless you
switch them to absolute URLs.

## 5. After publishing

* `pipx install git+https://github.com/CLXV11/NOVA.git` works for users who do not use PyPI.
* Pin an issue with the *Misclassified link* template link: real examples are the best way to improve detection.

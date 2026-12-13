"""Offline (fast-mode) regression corpus.

The phishing list mixes the classic URL tricks documented by anti-phishing groups (look-alike
domains, brand-in-subdomain, '@' tricks, obfuscated IPs, free-hosting abuse ...). It is a
*synthetic* corpus: it guards against regressions and false positives on well-known sites,
and says nothing about accuracy on real-world phishing feeds.
"""

from __future__ import annotations

import pytest

from phishhunter.core.engine import Scanner
from phishhunter.core.models import Verdict
from phishhunter.core.options import ScanOptions

LEGIT = [
    "https://www.google.com/search?q=cats", "https://accounts.google.com/signin/v2/identifier?service=mail&continue=https://mail.google.com/",
    "https://mail.google.com/mail/u/0/", "https://myaccount.google.com/security", "https://support.google.com/accounts/answer/185833",
    "https://github.com/login", "https://api.github.com/repos/python/cpython", "https://www.paypal.com/signin", "https://paypal.me/someuser",
    "https://login.microsoftonline.com/common/oauth2/v2.0/authorize?client_id=1&redirect_uri=https://portal.azure.com/",
    "https://learn.microsoft.com/en-us/azure/active-directory/", "https://appleid.apple.com/sign-in", "https://www.apple.com/shop/buy-iphone",
    "https://www.amazon.com/ap/signin?openid.return_to=https://www.amazon.com/", "https://en.wikipedia.org/wiki/Phishing",
    "https://news.ycombinator.com/login?goto=news", "https://stackoverflow.com/users/login", "https://www.bbc.co.uk/news",
    "https://www.reddit.com/r/paypal/comments/abc/is_this_legit/", "https://docs.python.org/3/library/urllib.parse.html",
    "https://www.linkedin.com/login", "https://twitter.com/i/flow/login", "https://www.facebook.com/login.php", "https://www.netflix.com/login",
    "https://www.ebay.com/signin/", "https://www.dropbox.com/login", "https://zoom.us/signin", "https://www.chase.com/personal/online-banking",
    "https://secure.bankofamerica.com/login/sign-in/signOnV2Screen.go", "https://www.wellsfargo.com/", "https://www.hsbc.co.uk/",
    "https://www.poste.dz/", "https://www.djezzy.dz/", "https://www.mobilis.dz/", "https://www.ooredoo.dz/",
    "https://cdn.jsdelivr.net/npm/lodash@4/lodash.min.js", "https://example.com/account/verify-email?token=abc123", "https://shop.example.org/checkout/payment",
    "https://stripe.com/docs/payments", "https://www.python.org/downloads/", "https://pypi.org/project/httpx/", "https://www.spotify.com/account/overview/",
    "https://apply.com/", "https://phase.com/", "https://www.binance.com/en/my/security", "https://www.coinbase.com/signin",
]

PHISH = [
    "http://paypa1.com/login", "https://paypal.com.secure-login.xyz/verify", "https://paypal-support.com/account", "https://secure-paypal.net/",
    "https://login.microsoftonline.com.evil-site.top/oauth2/authorize", "http://amaz0n-delivery.top/track", "https://appleid.apple.com.verify-account.click/",
    "https://netflix-billing-update.com/login", "https://facebook-security-check.xyz/recover", "https://www.paypal.com@evil.top/signin",
    "http://3232235777/login", "http://0xC0.0xA8.1.1/paypal/login", "https://xn--pypal-4ve.com/", "https://\u0430\u0440\u0440\u04cf\u0435.com/",
    "https://g00gle-account-verify.com/", "https://paypal-login.web.app/", "https://dhl-parcel-tracking.top/customs-fee", "https://secure-chase-login.com/",
    "https://www.google.com.evil.example/search", "https://bankofamerica-secure-login.xyz/", "https://wellsfargo.account-verify.top/",
    "https://metamask-wallet-connect.io/airdrop", "https://microsoft.com.office365-login.top/", "http://rnicrosoft-support.com/", "https://amazon.account-security.help/signin",
    "http://secure-paypa1-login.xyz/signin", "https://paypall.com/signin", "https://instagram-verify-account.com/login", "https://djezzy-offre-gratuite.xyz/",
    "javascript:alert(document.cookie)", "https://login-paypal.pages.dev/", "https://steamcommunity.com.gift-claim.top/trade", "https://apple-id-locked.icu/unlock",
]


@pytest.fixture(scope="module")
def results(rules):
    scanner = Scanner(ScanOptions(mode="fast"), rules)
    return {u: scanner.scan(u) for u in [*LEGIT, *PHISH]}


def test_no_false_positives_on_well_known_sites(results):
    wrong = {u: (results[u].score, [f.rule_id for f in results[u].findings if f.weight]) for u in LEGIT if results[u].verdict is not Verdict.LOW}
    assert not wrong, wrong


def test_every_phishing_pattern_is_at_least_suspicious(results):
    missed = {u: (results[u].score, [f.rule_id for f in results[u].findings]) for u in PHISH if results[u].verdict is Verdict.LOW}
    assert not missed, missed


def test_classic_tricks_are_high(results):
    must_be_high = ["http://paypa1.com/login", "https://paypal.com.secure-login.xyz/verify", "https://www.paypal.com@evil.top/signin",
                    "https://xn--pypal-4ve.com/", "https://www.google.com.evil.example/search", "javascript:alert(document.cookie)",
                    "http://secure-paypa1-login.xyz/signin", "http://amaz0n-delivery.top/track"]
    assert all(results[u].verdict is Verdict.HIGH for u in must_be_high), {u: results[u].score for u in must_be_high}


def test_metrics_report(results):
    tp = sum(results[u].verdict is not Verdict.LOW for u in PHISH)
    fp = sum(results[u].verdict is not Verdict.LOW for u in LEGIT)
    precision, recall = tp / (tp + fp), tp / len(PHISH)
    print(f"\ncorpus: {len(LEGIT)} legit / {len(PHISH)} phishing -> precision {precision:.2f}, recall {recall:.2f}")
    assert precision == 1.0 and recall >= 0.95

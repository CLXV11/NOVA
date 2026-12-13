from __future__ import annotations

import copy
import json

import pytest

from phishhunter.core.models import Verdict, make_finding
from phishhunter.core.rules import RulesError, load_rules, parse_rules
from phishhunter.core.scoring import compute_score


def finding(weight: int, category: str = "domain", rule: str = "x"):
    return make_finding(rule, "t", category, weight, "e", "w", "test")


def test_empty_is_low(rules):
    out = compute_score([], rules)
    assert (out.score, out.verdict) == (0, Verdict.LOW)


def test_noisy_or_math(rules):
    out = compute_score([finding(35, "domain"), finding(30, "structure")], rules)
    assert out.score == round((1 - 0.65 * 0.70) * 100)


def test_diminishing_returns_within_category(rules):
    one = compute_score([finding(20)], rules).score
    three = compute_score([finding(20), finding(20), finding(20)], rules).score
    separate = compute_score([finding(20, "a"), finding(20, "b"), finding(20, "c")], rules).score
    assert one < three < separate


def test_single_weak_signal_never_reaches_high(rules):
    assert compute_score([finding(25)], rules).verdict is Verdict.LOW
    assert compute_score([finding(35)], rules).verdict is Verdict.MEDIUM


def test_high_requires_corroboration(rules):
    same_category = compute_score([finding(50, "domain", "a"), finding(50, "domain", "b"), finding(40, "domain", "c")], rules)
    assert same_category.verdict is Verdict.MEDIUM and same_category.score == rules.thresholds.high - 1
    assert any("corroborated" in n for n in same_category.notes)
    two_categories = compute_score([finding(50, "domain"), finding(40, "content")], rules)
    assert two_categories.verdict is Verdict.HIGH


def test_critical_signal_bypasses_corroboration(rules):
    assert compute_score([finding(70, "intel")], rules).verdict is Verdict.HIGH
    assert compute_score([finding(60, "domain")], rules).verdict is Verdict.HIGH


def test_info_findings_do_not_score(rules):
    assert compute_score([finding(0, "network")], rules).score == 0


def test_trusted_domain_ignores_minor_naming_noise_only(rules):
    noisy = [finding(5, "structure"), finding(12, "domain")]
    assert compute_score(noisy, rules, trusted=True).score == 0
    assert compute_score(noisy, rules, trusted=False).score > 0
    kept = compute_score([finding(40, "content"), finding(12, "domain")], rules, trusted=True)
    assert kept.score == 40  # content evidence still counts on an official domain


def test_score_bounds(rules):
    out = compute_score([finding(100, "a"), finding(100, "b")], rules)
    assert out.score == 100 and out.verdict is Verdict.HIGH


# ---- rules file validation ----------------------------------------------------------------------------------


@pytest.fixture
def data():
    from importlib import resources

    return json.loads((resources.files("phishhunter") / "config" / "rules.json").read_text(encoding="utf-8"))


def test_builtin_rules_are_valid(rules):
    assert rules.version and len(rules.brands) > 50 and rules.thresholds.medium < rules.thresholds.high
    assert rules.brand_map["paypal"].primary == "paypal.com" and "paypal.com" in rules.brand_map["paypal"].domains
    assert rules.same_family("live.com", "microsoft.com") and not rules.same_family("paypal.com", "google.com")
    assert rules.platform_for("x.web.app", "/") and not rules.platform_for("example.com", "/")
    assert rules.platform_for("docs.google.com", "/forms/d/1") and not rules.platform_for("docs.google.com", "/document/d/1")


@pytest.mark.parametrize(("mutate", "needle"), [
    (lambda d: d["thresholds"].update(medium=70, high=60), "medium < high"),
    (lambda d: d["thresholds"].update(medium=-1), "weight"),
    (lambda d: d["keywords"]["auth"].update(login=500), "weight"),
    (lambda d: d["keywords"].update(bad="oops"), "word -> weight"),
    (lambda d: d["exfil_patterns"].append({"pattern": "(", "label": "x", "weight": 5}), "regular expression"),
    (lambda d: d.pop("brands"), "brands"),
    (lambda d: d["brands"].update(x={"tokens": ["x"], "domains": []}), "official domain"),
    (lambda d: d["scoring"].update(diminishing=[]), "diminishing"),
    (lambda d: d["limits"].update(timeout_seconds=0), "limits"),
    (lambda d: d.update(url_shorteners=[1]), "non-empty strings"),
])
def test_invalid_rules_are_rejected_with_clear_errors(data, mutate, needle):
    broken = copy.deepcopy(data)
    mutate(broken)
    with pytest.raises(RulesError, match=needle):
        parse_rules(broken)


def test_rules_file_errors(tmp_path):
    with pytest.raises(RulesError, match="cannot read"):
        load_rules(tmp_path / "missing.json")
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    with pytest.raises(RulesError, match="invalid JSON"):
        load_rules(bad)
    arr = tmp_path / "arr.json"
    arr.write_text("[]")
    with pytest.raises(RulesError, match="JSON object"):
        load_rules(arr)


def test_custom_rules_file_round_trip(tmp_path, data):
    data["version"] = "custom-1"
    path = tmp_path / "r.json"
    path.write_text(json.dumps(data))
    assert load_rules(path).version == "custom-1" and load_rules(path).source == str(path)

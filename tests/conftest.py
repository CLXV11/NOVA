from __future__ import annotations

import pytest

from phishhunter.analyzers import domain_age
from phishhunter.core.options import ScanOptions
from phishhunter.core.rules import Rules, load_rules
from tests.helpers import Pki


@pytest.fixture(scope="session")
def rules() -> Rules:
    return load_rules()


@pytest.fixture(autouse=True)
def _reset_caches():
    domain_age.clear_cache()
    yield


@pytest.fixture
def lab_options():
    """Deep-mode options that may talk to 127.0.0.1 (lab use) and never call real APIs."""

    def make(**overrides) -> ScanOptions:
        base = {"mode": "deep", "timeout": 3.0, "deadline": 30.0, "allow_private": True, "rdap": False, "intel": False, "env": {}}
        base.update(overrides)
        return ScanOptions(**base)

    return make


@pytest.fixture(scope="session")
def pki(tmp_path_factory) -> Pki:
    return Pki(tmp_path_factory.mktemp("pki"))

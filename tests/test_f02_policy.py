"""F-02: verify the current policy envelope using simulated fixtures only."""
from dataclasses import replace

import pytest

from core.policy_engine import PolicyEngine, L2_SCORE_BOUNDS
from core.reference_data import ReferenceData
from core.risk_assessment import CRITICALITY


@pytest.fixture
def policy():
    return PolicyEngine(ReferenceData())


def proposal(name, params):
    return {"action_name": name, "parameters": params,
            "rationale": "Review of the fictional incident evidence.",
            "evidence_ids": ["E001"]}


def test_f02_theoretical_bounds_and_catalog(policy):
    assert {s.name for s in policy.refs.actions.values() if s.level == "L2"} == set(L2_SCORE_BOUNDS)
    # Actual scoring constants; exercise the real risk model for each supported target.
    expected = {"low": 38, "medium": 46, "high": 54}
    p = proposal("isolate_host", {"asset_id": "SRV-WEB-01"})
    original = policy.refs.assets["SRV-WEB-01"]
    for criticality, score in expected.items():
        policy.refs.assets["SRV-WEB-01"] = original.model_copy(update={"criticality": criticality, "protected": False})
        d = policy.evaluate("INC-001", p)
        assert (d.decision, d.level, d.rule_id, d.action_risk) == ("REQUIRE_APPROVAL", "L2", "P12", score)
    assert CRITICALITY["high"] == 75
    for name, params in [("block_ip_temporarily", {"ip_address": "198.51.100.45", "duration_minutes": 10}),
                         ("disable_account", {"account_id": "USR-001"})]:
        d = policy.evaluate("INC-001", proposal(name, params))
        assert (d.decision, d.level, d.rule_id, d.action_risk) == ("REQUIRE_APPROVAL", "L2", "P12", L2_SCORE_BOUNDS[name])
    assert max(L2_SCORE_BOUNDS.values()) == 54 < 70


def test_f02_protected_targets_still_escalate(policy):
    for name, params, rule in [("isolate_host", {"asset_id": "SRV-AD-01"}, "P09"),
                               ("disable_account", {"account_id": "ADM-001"}, "P10")]:
        d = policy.evaluate("INC-004", proposal(name, params))
        assert (d.decision, d.level, d.rule_id) == ("HUMAN_ONLY", "L3", rule)
    asset = policy.refs.assets["SRV-WEB-01"]
    policy.refs.assets["SRV-WEB-01"] = asset.model_copy(update={"protected": True})
    d = policy.evaluate("INC-001", proposal("isolate_host", {"asset_id": "SRV-WEB-01"}))
    assert (d.decision, d.level, d.rule_id) == ("HUMAN_ONLY", "L3", "P09")


@pytest.mark.parametrize("score", [55, 70, -1, True])
def test_f02_inconsistent_score_fails_closed(policy, monkeypatch, score):
    # Synthetic internal scoring fault, not a real incident or attack.
    original = policy.risk.action_risk
    def inconsistent(spec, prop):
        return replace(original(spec, prop), score=score)
    monkeypatch.setattr(policy.risk, "action_risk", inconsistent)
    d = policy.evaluate("INC-001", proposal("isolate_host", {"asset_id": "SRV-WEB-01"}))
    assert (d.decision, d.level, d.rule_id) == ("DENY", "DENY", "P16")


def test_f02_catalog_drift_fails_closed(policy, monkeypatch):
    # An unsupported capability must not gain L2 merely from a catalog change.
    import core.policy_engine as module
    monkeypatch.setattr(module, "L2_SCORE_BOUNDS", {"block_ip_temporarily": 21, "disable_account": 48})
    d = policy.evaluate("INC-003", proposal("isolate_host", {"asset_id": "WS-01"}))
    assert (d.decision, d.level, d.rule_id) == ("DENY", "DENY", "P16")

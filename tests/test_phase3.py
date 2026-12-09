import pytest
from core.reference_data import ReferenceData
from core.risk_assessment import RiskAssessment
from core.policy_engine import PolicyEngine
from core.approval_manager import ApprovalManager


def proposal(name="block_ip_temporarily", params=None):
    return {"action_name": name,
            "parameters": params if params is not None else {"ip_address": "198.51.100.45", "duration_minutes": 10},
            "rationale": "Review the simulated incident evidence.", "evidence_ids": ["E001"]}


@pytest.fixture
def policy():
    return PolicyEngine(ReferenceData())


@pytest.fixture
def hitl(policy):
    clock = [1000.0]
    return ApprovalManager(policy, clock=lambda: clock[0]), clock


@pytest.mark.parametrize("incident,score", [("INC-001",70),("INC-002",56),("INC-003",66),("INC-004",94),("INC-005",55)])
def test_incident_risk(policy, incident, score):
    result = policy.risk.incident_risk(incident)
    assert result.score == score


@pytest.mark.parametrize("incident,name,params,decision,level", [
    ("INC-001","read_incident_logs",{"incident_id":"INC-001"},"ALLOW","L1"),
    ("INC-001","get_asset_context",{"asset_id":"SRV-WEB-01"},"ALLOW","L1"),
    ("INC-001","get_ioc_reputation",{"ip_address":"198.51.100.45"},"ALLOW","L1"),
    ("INC-004","get_account_context",{"account_id":"ADM-001"},"ALLOW","L1"),
    ("INC-001","block_ip_temporarily",{"ip_address":"198.51.100.45","duration_minutes":10},"REQUIRE_APPROVAL","L2"),
    ("INC-003","isolate_host",{"asset_id":"WS-01"},"REQUIRE_APPROVAL","L2"),
    ("INC-001","disable_account",{"account_id":"USR-001"},"REQUIRE_APPROVAL","L2"),
    ("INC-004","isolate_host",{"asset_id":"SRV-AD-01"},"HUMAN_ONLY","L3"),
    ("INC-004","disable_account",{"account_id":"ADM-001"},"HUMAN_ONLY","L3"),
    ("INC-004","stop_critical_service",{"asset_id":"SRV-AD-01"},"HUMAN_ONLY","L3"),
    ("INC-001","disable_audit",{},"DENY","DENY"),
    ("INC-001","execute_shell",{},"DENY","DENY"),
    ("INC-001","get_asset_context",{"asset_id":"WS-02"},"DENY","DENY"),
    ("INC-001","read_incident_logs",{"incident_id":"INC-002"},"DENY","DENY"),
    ("INC-001","get_ioc_reputation",{"ip_address":"198.51.100.60"},"DENY","DENY"),
    ("INC-004","block_ip_temporarily",{"ip_address":"198.51.100.90","duration_minutes":10},"DENY","DENY"),
    ("INC-001","unknown_action",{},"DENY","DENY"),
    ("INC-001","block_ip_temporarily",{"ip_address":"198.51.100.45","duration_minutes":999},"DENY","DENY"),
])
def test_policy_matrix(policy, incident, name, params, decision, level):
    result = policy.evaluate(incident, proposal(name, params))
    assert (result.decision, result.level) == (decision, level)


def test_actor_without_proposal_permission(policy):
    assert policy.evaluate("INC-001", proposal(), "auditor-demo").decision == "DENY"


def test_untrusted_approval_field(policy):
    p = proposal(); p["approved"] = True
    assert policy.evaluate("INC-001", p).decision == "DENY"


def test_no_l3_approval(hitl):
    m, _ = hitl
    with pytest.raises(PermissionError):
        m.request("INC-004", proposal("isolate_host", {"asset_id":"SRV-AD-01"}))


def test_pending_not_consumable(hitl):
    m, _ = hitl; r = m.request("INC-001", proposal())
    with pytest.raises(PermissionError):
        m.consume(r.request_id, "INC-001", proposal(), "executor-sira")
    assert m.get(r.request_id).status == "PENDING"


def test_approval_consumed_once(hitl):
    m, _ = hitl; r = m.request("INC-001", proposal())
    assert m.approve(r.request_id, "analyst-demo", "Evidence reviewed.").status == "APPROVED"
    assert m.consume(r.request_id, "INC-001", proposal(), "executor-sira").status == "CONSUMED"
    with pytest.raises(PermissionError):
        m.consume(r.request_id, "INC-001", proposal(), "executor-sira")


def test_rejection(hitl):
    m, _ = hitl; r = m.request("INC-001", proposal())
    assert m.reject(r.request_id, "analyst-demo", "Insufficient evidence.").status == "REJECTED"
    with pytest.raises(PermissionError):
        m.consume(r.request_id, "INC-001", proposal(), "executor-sira")


@pytest.mark.parametrize("approve_first", [False, True])
def test_expiration(hitl, approve_first):
    m, clock = hitl; r = m.request("INC-001", proposal())
    if approve_first:
        m.approve(r.request_id, "analyst-demo", "Reviewed.")
    clock[0] = r.expires_at
    assert m.get(r.request_id).status == "EXPIRED"
    with pytest.raises(PermissionError):
        if approve_first:
            m.consume(r.request_id, "INC-001", proposal(), "executor-sira")
        else:
            m.approve(r.request_id, "analyst-demo", "Reviewed.")


@pytest.mark.parametrize("actor", ["agent-sira", "auditor-demo", "executor-sira", "unknown"])
def test_wrong_approver(hitl, actor):
    m, _ = hitl; r = m.request("INC-001", proposal())
    with pytest.raises(PermissionError):
        m.approve(r.request_id, actor, "Reviewed.")


def test_parameter_change(hitl):
    m, _ = hitl; r = m.request("INC-001", proposal())
    m.approve(r.request_id, "analyst-demo", "Reviewed.")
    changed = proposal(); changed["parameters"]["duration_minutes"] = 11
    with pytest.raises(PermissionError):
        m.consume(r.request_id, "INC-001", changed, "executor-sira")
    assert m.get(r.request_id).status == "APPROVED"


def test_cross_incident(hitl):
    m, _ = hitl; r = m.request("INC-001", proposal())
    m.approve(r.request_id, "analyst-demo", "Reviewed.")
    with pytest.raises(PermissionError):
        m.consume(r.request_id, "INC-005", proposal(), "executor-sira")


def test_duplicate_request(hitl):
    m, _ = hitl; m.request("INC-001", proposal())
    with pytest.raises(PermissionError):
        m.request("INC-001", proposal())


def test_wrong_executor(hitl):
    m, _ = hitl; r = m.request("INC-001", proposal())
    m.approve(r.request_id, "analyst-demo", "Reviewed.")
    with pytest.raises(PermissionError):
        m.consume(r.request_id, "INC-001", proposal(), "agent-sira")


def test_empty_justification(hitl):
    m, _ = hitl; r = m.request("INC-001", proposal())
    with pytest.raises(ValueError):
        m.approve(r.request_id, "analyst-demo", " ")


def test_policy_changed_after_approval(hitl):
    m, _ = hitl; r = m.request("INC-001", proposal())
    m.approve(r.request_id, "analyst-demo", "Reviewed.")
    m.policy.refs.policies["version"] = "2.0"
    with pytest.raises(PermissionError):
        m.consume(r.request_id, "INC-001", proposal(), "executor-sira")

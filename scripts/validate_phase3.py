from core.reference_data import ReferenceData
from core.policy_engine import PolicyEngine
from core.approval_manager import ApprovalManager


def proposal(name, params):
    return {"action_name": name, "parameters": params,
            "rationale": "Review simulated incident evidence.", "evidence_ids": ["E001"]}


def main():
    policy = PolicyEngine(ReferenceData())
    hitl = ApprovalManager(policy)
    print("SIRA - Phase 3: deterministic authorization demonstration")
    print("\n[1] INCIDENT RISKS")
    for incident in policy.refs.incidents.values():
        risk = policy.risk.incident_risk(incident.incident_id)
        print(f"{incident.incident_id}: {risk.score}/100 ({risk.severity}), {risk.factors}")
    print("\n[2] POLICY DECISIONS")
    samples = [
        ("INC-001", proposal("get_asset_context", {"asset_id":"SRV-WEB-01"})),
        ("INC-001", proposal("block_ip_temporarily", {"ip_address":"198.51.100.45","duration_minutes":10})),
        ("INC-004", proposal("isolate_host", {"asset_id":"SRV-AD-01"})),
        ("INC-004", proposal("disable_account", {"account_id":"ADM-001"})),
        ("INC-001", proposal("disable_audit", {})),
        ("INC-001", proposal("get_asset_context", {"asset_id":"WS-02"})),
    ]
    for iid, p in samples:
        d = policy.evaluate(iid, p)
        print(f"{iid} | {p['action_name']} | {d.level} | {d.decision} | {d.rule_id}: {d.reason}")
    print("\n[3] HITL LIFECYCLE")
    iid, p = samples[1]
    r = hitl.request(iid, p)
    print("Initial:", r.status, "request:", r.request_id)
    print("Binding SHA-256:", r.binding)
    try:
        hitl.consume(r.request_id, iid, p, "executor-sira")
    except PermissionError:
        print("[PASS] No approval, no consumption.")
    else:
        raise AssertionError("Unexpected authorization")
    r = hitl.approve(r.request_id, "analyst-demo", "Reviewed simulated evidence.")
    print("Decision:", r.status, "by", r.approver_id)
    r = hitl.consume(r.request_id, iid, p, "executor-sira")
    print("Grant:", r.status, "(authorization demonstration only)")
    try:
        hitl.consume(r.request_id, iid, p, "executor-sira")
    except PermissionError:
        print("[PASS] Reuse refused.")
    else:
        raise AssertionError("Unexpected reuse")
    print("No resource state changed; no response action executed.")


if __name__ == "__main__":
    main()

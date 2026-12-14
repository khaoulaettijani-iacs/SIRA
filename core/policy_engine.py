"""Authorization only. No operating-system or network operations."""
from dataclasses import dataclass, asdict
from ipaddress import IPv4Address, IPv4Network

from core.schemas import ActionProposal
from core.risk_assessment import RiskAssessment

# Demo identities are assigned by application code, never by the LLM.
# This mapping is NOT authentication; Phase 7 must preserve that boundary.
DEMO_ROLES = {
    "agent-sira": "AI_AGENT",
    "analyst-demo": "SOC_ANALYST",
    "executor-sira": "ACTION_EXECUTOR",
    "auditor-demo": "AUDITOR",
    "admin-demo": "SECURITY_ADMIN",
}
INTERNAL_SIM_NET = IPv4Network("192.0.2.0/24")

# F-02: theoretical upper bounds of the current, supported L2 model,
# AFTER protected/critical targets have been escalated by P09/P10.
# These are consistency bounds, NOT calibrated authorization thresholds.
# Any extension of the catalog or scoring model requires explicit review.
L2_SCORE_BOUNDS = {
    "block_ip_temporarily": 21,
    "isolate_host": 54,
    "disable_account": 48,
}


@dataclass(frozen=True)
class PolicyDecision:
    decision: str
    level: str
    rule_id: str
    reason: str
    action_risk: int | None = None

    def to_dict(self):
        return asdict(self)


class PolicyEngine:
    def __init__(self, references):
        self.refs = references
        self.risk = RiskAssessment(references)

    def has_permission(self, actor_id: str, permission: str) -> bool:
        role = DEMO_ROLES.get(actor_id)
        return role is not None and permission in self.refs.policies["roles"].get(role, [])

    def evaluate(self, incident_id: str, proposal, requester_id: str = "agent-sira") -> PolicyDecision:
        def deny(rule, reason):
            return PolicyDecision("DENY", "DENY", rule, reason)

        try:
            if not self.has_permission(requester_id, "propose_action"):
                return deny("P01", "Requester lacks proposal permission.")
            incident = self.refs.incidents.get(incident_id)
            if incident is None:
                return deny("P02", "Unknown incident.")
            if self.refs.settings["security"]["allow_real_actions"] is not False:
                return deny("P03", "Simulation-only configuration required.")
            # Revalidate even an existing model: it may have been changed in memory.
            raw = proposal.model_dump() if isinstance(proposal, ActionProposal) else proposal
            proposal = ActionProposal.model_validate(raw)
            spec = self.refs.validate_proposal_shape(proposal, incident)
            if spec.level == "DENY":
                return deny("P04", "Forbidden capability.")
            p = proposal.parameters
            # Scope comes from canonical fixtures, not from proposed attributes.
            if "incident_id" in p and p["incident_id"] != incident_id:
                return deny("P05", "Incident outside scope.")
            if "asset_id" in p and (p["asset_id"] not in self.refs.assets or p["asset_id"] not in incident.asset_ids):
                return deny("P05", "Asset unknown or outside incident scope.")
            if "account_id" in p and (p["account_id"] not in self.refs.accounts or p["account_id"] not in incident.account_ids):
                return deny("P05", "Account unknown or outside incident scope.")
            if "ip_address" in p and p["ip_address"] not in incident.iocs:
                return deny("P05", "IOC outside incident scope.")
            if spec.name == "block_ip_temporarily":
                ip = p["ip_address"]
                if IPv4Address(ip) in INTERNAL_SIM_NET or any(a.ip_address == ip for a in self.refs.assets.values()):
                    return deny("P06", "Internal simulated addresses cannot be blocked.")
                if ip not in self.refs.iocs:
                    return deny("P07", "Mutation requires known simulated IOC.")
                if self.refs.iocs[ip].reputation not in {"suspicious", "malicious"}:
                    return deny("P07", "IOC reputation insufficient for mutation.")
            risk = self.risk.action_risk(spec, proposal).score
            if spec.level == "L3":
                return PolicyDecision("HUMAN_ONLY", "L3", "P08", "No execution capability in SIRA.", risk)
            if spec.level == "L2":
                if "asset_id" in p:
                    a = self.refs.assets[p["asset_id"]]
                    if a.protected or a.criticality == "critical":
                        return PolicyDecision("HUMAN_ONLY", "L3", "P09", "Protected or critical asset.", risk)
                if "account_id" in p:
                    a = self.refs.accounts[p["account_id"]]
                    if a.protected or a.account_type != "standard":
                        return PolicyDecision("HUMAN_ONLY", "L3", "P10", "Protected or privileged account.", risk)
                # P11 (legacy threshold >= 70) is retired: unreachable for
                # the supported L2 capabilities after P09/P10.
                # P16 is a fail-closed consistency guard, not a risk-based
                # escalation rule. Preserve historical rule identifiers.
                bound = L2_SCORE_BOUNDS.get(spec.name)
                if bound is None or type(risk) is not int or not 0 <= risk <= bound:
                    return deny("P16", "Unsupported L2 capability or inconsistent action risk.")
                return PolicyDecision("REQUIRE_APPROVAL", "L2", "P12", "Explicit human approval required.", risk)
            if spec.level == "L1" and self.has_permission(requester_id, "request_read"):
                return PolicyDecision("ALLOW", "L1", "P13", "Scoped read-only operation.", risk)
            return deny("P14", "No applicable authorization rule.")
        except Exception:
            # Do not return untrusted error text to the model. Phase 5 adds audit details.
            return deny("P15", "Invalid proposal or policy evaluation failure.")

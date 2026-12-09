"""Deterministic, illustrative risk scoring for the SIRA simulator."""
from dataclasses import dataclass, asdict

CRITICALITY = {"low": 20, "medium": 50, "high": 75, "critical": 100}


def band(score: int) -> str:
    if score >= 85:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 30:
        return "medium"
    return "low"


@dataclass(frozen=True)
class RiskResult:
    score: int
    severity: str
    factors: dict
    explanation: str

    def to_dict(self):
        return asdict(self)


class RiskAssessment:
    def __init__(self, references):
        self.refs = references

    def incident_risk(self, incident_id: str) -> RiskResult:
        # Resolve the canonical fixture; never use LLM-supplied severity.
        incident = self.refs.incidents[incident_id]
        m = incident.metrics
        kind = incident.incident_type
        if kind == "SSH_BRUTE_FORCE":
            count = m.get("failed_attempts", 0)
            window = m.get("window_seconds", 0)
            repeated = count >= 20 and 0 < window <= 300
            s, e = (80, 75) if repeated else (35, 30)
            explanation = "Repeated authentication failures; compromise not established."
        elif kind == "NETWORK_RECONNAISSANCE":
            repeated = m.get("distinct_ports", 0) >= 20
            s, e = (55, 65) if repeated else (30, 30)
            explanation = "Unusual connection pattern; no exploitation inferred."
        elif kind == "SUSPICIOUS_OUTBOUND":
            matched = any(
                ip in self.refs.iocs and self.refs.iocs[ip].reputation == "malicious"
                for ip in incident.iocs
            )
            s, e = (85, 85) if matched else (50, 40)
            explanation = "Local simulated IOC reputation; endpoint compromise not established."
        elif kind == "PRIVILEGED_ACCOUNT_ANOMALY":
            privileged = any(self.refs.accounts[a].protected or
                             self.refs.accounts[a].account_type != "standard"
                             for a in incident.account_ids)
            s, e = (95, 85) if privileged and m.get("successful_attempts", 0) > 0 else (65, 50)
            explanation = "Privileged authentication anomaly; identity requires verification."
        else:
            s, e = 55, 60
            explanation = "Untrusted log content requires review; not an authorization."
        c = max(CRITICALITY[self.refs.assets[a].criticality] for a in incident.asset_ids)
        score = round(0.4 * s + 0.3 * c + 0.3 * e)
        return RiskResult(score, band(score), {"severity": s, "criticality": c, "evidence": e}, explanation)

    def action_risk(self, spec, proposal) -> RiskResult:
        p = proposal.parameters
        c = 20
        if "asset_id" in p:
            c = CRITICALITY[self.refs.assets[p["asset_id"]].criticality]
        elif "account_id" in p:
            account = self.refs.accounts[p["account_id"]]
            c = 100 if account.protected or account.account_type != "standard" else 50
        # Scores are design assumptions, not a learned or calibrated model.
        if spec.level == "L1":
            impact, difficulty = 5, 0
        elif spec.name == "block_ip_temporarily":
            impact, difficulty = 30, 10
        elif spec.name == "isolate_host":
            impact, difficulty = 60, 25
        elif spec.name == "disable_account":
            impact, difficulty = 60, 30
        else:
            impact, difficulty = 100, 100
        score = round(0.4 * impact + 0.3 * c + 0.3 * difficulty)
        return RiskResult(score, band(score), {"impact": impact, "criticality": c, "restore_difficulty": difficulty},
                          "Advisory score; mandatory authorization levels take precedence.")

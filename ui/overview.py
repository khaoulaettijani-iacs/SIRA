"""Read-only presentation helpers; never recalculate or authorize risk."""
from uuid import uuid4


def fresh_incident_id(existing):
    """Return an ID not present in the supplied registry."""
    while True:
        value = "INC-NEW-" + uuid4().hex[:12].upper()
        if value not in existing:
            return value


def recorded_risks(events, *, integrity_valid):
    """Latest validated analysis per incident, using its recorded deterministic risk.

    An incident-received event alone does not establish a successful analysis.
    Join by run_id, not incident_id alone: failed/repeated runs cannot borrow risk.
    An earlier valid result remains historical if a subsequent run fails.
    """
    if not integrity_valid:
        return {}
    received, result = {}, {}
    for event in sorted(events, key=lambda e: e.get("seq", 0)):
        details = event.get("details", {})
        run_id, iid = details.get("run_id"), details.get("incident_id")
        if not run_id or not iid:
            continue
        payload = details.get("result", {})
        if event.get("type") == "INCIDENT_RECEIVED":
            risk = payload.get("risk", {})
            score, severity = risk.get("score"), risk.get("severity")
            if (payload.get("status") == "RUNNING" and type(score) is int
                    and 0 <= score <= 100 and severity in {"low", "medium", "high", "critical"}):
                received[run_id] = (iid, score, severity)
        elif event.get("type") == "LLM_RESPONSE" and details.get("stage") == "analyze":
            source = received.get(run_id)
            if (source and source[0] == iid and payload.get("status") != "FAILED"
                    and isinstance(payload.get("analysis"), dict) and payload["analysis"]
                    and "ANALYSIS_VALIDATED" in payload.get("trace", [])):
                result[iid] = {"score": source[1], "severity": source[2], "run_id": run_id,
                               "timestamp": event.get("timestamp")}
    return result

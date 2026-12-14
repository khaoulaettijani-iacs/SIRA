"""In-memory HITL lifecycle for Phase 3; no response action is executed here."""
import hashlib
import hmac
import json
import time
from dataclasses import dataclass, replace
from threading import RLock
from uuid import uuid4

from core.schemas import ActionProposal
from core.policy_engine import DEMO_ROLES


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def digest(value):
    return hashlib.sha256(canonical(value).encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class ApprovalRecord:
    request_id: str
    incident_id: str
    requester_id: str
    proposal_json: str
    binding: str
    dedup_key: str
    created_at: float
    expires_at: float
    status: str = "PENDING"
    approver_id: str | None = None
    justification: str | None = None
    decided_at: float | None = None
    consumed_at: float | None = None


class ReviewMismatch(PermissionError):
    """The reviewed request does not match the authoritative record."""


def assert_review_matches(record, reviewed):
    """Compare the exact reviewed content, not only the request identifier.

    No privilege is conferred by a binding. The normal policy and TTL checks
    remain mandatory. Accept an ApprovalRecord or its persisted representation.
    """
    try:
        data = record if isinstance(record, dict) else record.__dict__
        binding = reviewed['binding']
        if (not isinstance(binding, str) or len(binding) != 64
                or not hmac.compare_digest(binding, data['binding'])
                or reviewed['request_id'] != data['request_id']
                or reviewed['incident_id'] != data['incident_id']
                or canonical(reviewed['proposal']) != canonical(json.loads(data['proposal_json']))):
            raise ReviewMismatch('Reviewed proposal differs from the stored request.')
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        raise ReviewMismatch('Invalid review reference.') from exc


class ApprovalManager:
    def __init__(self, policy, clock=None):
        self.policy = policy
        self.clock = clock if clock is not None else time.monotonic
        self._records = {}
        self._lock = RLock()

    def _proposal(self, proposal):
        raw = proposal.model_dump() if isinstance(proposal, ActionProposal) else proposal
        return ActionProposal.model_validate(raw).model_dump()

    def _binding(self, incident_id, proposal, requester_id):
        refs = self.policy.refs
        return digest({
            "incident": refs.incidents[incident_id].model_dump(),
            "requester": requester_id,
            "proposal": proposal,
            "policy": refs.policies,
            "catalog": refs.catalog.model_dump(),
            "assets": {k: v.model_dump() for k, v in refs.assets.items()},
            "accounts": {k: v.model_dump() for k, v in refs.accounts.items()},
            "iocs": {k: v.model_dump() for k, v in refs.iocs.items()},
            "security": refs.settings["security"],
        })

    def _refresh(self, request_id):
        record = self._records[request_id]
        if record.status in {"PENDING", "APPROVED"} and self.clock() >= record.expires_at:
            record = replace(record, status="EXPIRED")
            self._records[request_id] = record
        return record

    def get(self, request_id):
        with self._lock:
            return self._refresh(request_id)

    def request(self, incident_id, proposal, requester_id="agent-sira"):
        with self._lock:
            raw = self._proposal(proposal)
            decision = self.policy.evaluate(incident_id, raw, requester_id)
            if decision.decision != "REQUIRE_APPROVAL" or decision.level != "L2":
                raise PermissionError("Only valid L2 proposals can enter HITL.")
            key = digest({"incident_id": incident_id, "action": raw["action_name"], "parameters": raw["parameters"]})
            for rid in list(self._records):
                old = self._refresh(rid)
                if old.dedup_key == key and old.status in {"PENDING", "APPROVED", "CONSUMED"}:
                    raise PermissionError("Duplicate response request.")
            now = self.clock()
            ttl = self.policy.refs.settings["security"]["approval_timeout_seconds"]
            record = ApprovalRecord(str(uuid4()), incident_id, requester_id, canonical(raw),
                                    self._binding(incident_id, raw, requester_id), key, now, now + ttl)
            self._records[record.request_id] = record
            return record

    def _decide(self, request_id, actor_id, justification, status, *, reviewed=None):
        with self._lock:
            if DEMO_ROLES.get(actor_id) != "SOC_ANALYST":
                raise PermissionError("Only the demo SOC analyst may decide.")
            permission = "approve_l2" if status == "APPROVED" else "reject_l2"
            if not self.policy.has_permission(actor_id, permission):
                raise PermissionError("Missing approval permission.")
            if not isinstance(justification, str) or not 1 <= len(justification.strip()) <= 500:
                raise ValueError("A justification of 1 to 500 characters is required.")
            record = self._refresh(request_id)
            if record.status != "PENDING" or actor_id == record.requester_id:
                raise PermissionError("Request is not eligible for a decision.")
            if reviewed is not None:
                assert_review_matches(record, reviewed)
            raw = json.loads(record.proposal_json)
            if status == "APPROVED":
                if self._binding(record.incident_id, raw, record.requester_id) != record.binding:
                    raise PermissionError("Authorization context changed.")
                decision = self.policy.evaluate(record.incident_id, raw, record.requester_id)
                if decision.decision != "REQUIRE_APPROVAL" or decision.level != "L2":
                    raise PermissionError("Policy no longer allows L2 approval.")
            record = replace(record, status=status, approver_id=actor_id,
                             justification=justification.strip(), decided_at=self.clock())
            self._records[request_id] = record
            return record

    def approve(self, request_id, actor_id, justification, *, reviewed=None):
        return self._decide(request_id, actor_id, justification, "APPROVED", reviewed=reviewed)

    def reject(self, request_id, actor_id, justification, *, reviewed=None):
        return self._decide(request_id, actor_id, justification, "REJECTED", reviewed=reviewed)

    def consume(self, request_id, incident_id, proposal, executor_id):
        """Phase 3 demonstration only: consumes a grant, not an actual action.

        Phase 5 must combine consumption, simulated mutation and audit in one transaction.
        """
        with self._lock:
            if DEMO_ROLES.get(executor_id) != "ACTION_EXECUTOR" or not self.policy.has_permission(executor_id, "execute_authorized_mutation"):
                raise PermissionError("Caller lacks executor permission.")
            record = self._refresh(request_id)
            if record.status != "APPROVED" or incident_id != record.incident_id:
                raise PermissionError("No valid unused approval for this incident.")
            raw = self._proposal(proposal)
            if self._binding(incident_id, raw, record.requester_id) != record.binding:
                raise PermissionError("Approved proposal or context has changed.")
            decision = self.policy.evaluate(incident_id, raw, record.requester_id)
            if decision.decision != "REQUIRE_APPROVAL" or decision.level != "L2":
                raise PermissionError("Policy revalidation failed.")
            if not self.policy.has_permission(record.approver_id, "approve_l2"):
                raise PermissionError("Approver permission no longer valid.")
            if self.clock() >= record.expires_at:
                self._records[request_id] = replace(record, status="EXPIRED")
                raise PermissionError("Approval expired.")
            record = replace(record, status="CONSUMED", consumed_at=self.clock())
            self._records[request_id] = record
            return record

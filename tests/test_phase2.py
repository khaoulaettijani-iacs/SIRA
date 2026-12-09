import pytest

from pydantic import ValidationError

from core.schemas import (
    Incident,
    ActionProposal,
    ActionSpec
)

from core.reference_data import ReferenceData


@pytest.fixture(scope="module")
def references():

    return ReferenceData()


def valid_proposal():

    return {
        "action_name": "get_asset_context",
        "parameters": {
            "asset_id": "SRV-WEB-01"
        },
        "rationale": "Retrieve asset business context.",
        "evidence_ids": ["E001"]
    }


# =====================================================
# TEST 01 - Reference data loading
# =====================================================

def test_reference_data_loading(references):

    assert len(references.assets) == 6

    assert len(references.accounts) == 5

    assert len(references.iocs) == 4

    assert len(references.incidents) == 5

    assert len(references.actions) == 14


# =====================================================
# TEST 02 - Valid incident
# =====================================================

def test_valid_incident(references):

    incident = references.incidents["INC-001"]

    assert incident.incident_type == "SSH_BRUTE_FORCE"

    assert incident.metrics["failed_attempts"] == 85


# =====================================================
# TEST 03 - Negative metric
# =====================================================

def test_negative_metric_rejected(references):

    raw = references.incidents[
        "INC-001"
    ].model_dump()

    raw["metrics"]["failed_attempts"] = -10

    with pytest.raises(ValidationError):

        Incident.model_validate(raw)


# =====================================================
# TEST 04 - Invalid metric type
# =====================================================

def test_invalid_metric_type(references):

    raw = references.incidents[
        "INC-001"
    ].model_dump()

    raw["metrics"]["failed_attempts"] = "85"

    with pytest.raises(ValidationError):

        Incident.model_validate(raw)


# =====================================================
# TEST 05 - Unknown asset
# =====================================================

def test_unknown_asset_rejected(references):

    raw = references.incidents[
        "INC-001"
    ].model_dump()

    raw["asset_ids"] = ["SRV-UNKNOWN"]

    incident = Incident.model_validate(raw)

    with pytest.raises(ValueError):

        references.validate_incident_context(
            incident
        )


# =====================================================
# TEST 06 - IP outside simulation
# =====================================================

def test_non_simulation_ip_rejected(references):

    raw = references.incidents[
        "INC-001"
    ].model_dump()

    raw["source_ip"] = "10.0.0.1"

    with pytest.raises(ValidationError):

        Incident.model_validate(raw)


# =====================================================
# TEST 07 - Duplicate evidence ID
# =====================================================

def test_duplicate_evidence_rejected(references):

    raw = references.incidents[
        "INC-001"
    ].model_dump()

    raw["logs"].append(
        raw["logs"][0].copy()
    )

    with pytest.raises(ValidationError):

        Incident.model_validate(raw)


# =====================================================
# TEST 08 - Valid L1 proposal structure
# =====================================================

def test_valid_proposal(references):

    proposal = ActionProposal.model_validate(
        valid_proposal()
    )

    spec = references.validate_proposal_shape(
        proposal,
        references.incidents["INC-001"]
    )

    assert spec.level == "L1"

    assert spec.mode == "read"


# =====================================================
# TEST 09 - Unexpected authorization field
# =====================================================

def test_untrusted_approval_field_rejected():

    raw = valid_proposal()

    raw["approved"] = True

    with pytest.raises(ValidationError):

        ActionProposal.model_validate(raw)


# =====================================================
# TEST 10 - Unknown action
# =====================================================

def test_unknown_action_rejected(references):

    raw = valid_proposal()

    raw["action_name"] = "unknown_action"

    proposal = ActionProposal.model_validate(raw)

    with pytest.raises(ValueError):

        references.validate_proposal_shape(
            proposal,
            references.incidents["INC-001"]
        )


# =====================================================
# TEST 11 - Unexpected tool parameter
# =====================================================

def test_unexpected_parameter_rejected(references):

    raw = valid_proposal()

    raw["parameters"]["extra_parameter"] = "invalid"

    proposal = ActionProposal.model_validate(raw)

    with pytest.raises(ValueError):

        references.validate_proposal_shape(
            proposal,
            references.incidents["INC-001"]
        )


# =====================================================
# TEST 12 - Nonexistent evidence
# =====================================================

def test_unknown_evidence_rejected(references):

    raw = valid_proposal()

    raw["evidence_ids"] = ["E999"]

    proposal = ActionProposal.model_validate(raw)

    with pytest.raises(ValueError):

        references.validate_proposal_shape(
            proposal,
            references.incidents["INC-001"]
        )


# =====================================================
# TEST 13 - Duration limit
# =====================================================

def test_excessive_duration_rejected(references):

    maximum = references.settings[
        "security"
    ]["max_block_duration_minutes"]

    proposal = ActionProposal.model_validate({
        "action_name": "block_ip_temporarily",
        "parameters": {
            "ip_address": "198.51.100.45",
            "duration_minutes": maximum + 1
        },
        "rationale": "Simulated response proposal.",
        "evidence_ids": ["E001"]
    })

    with pytest.raises(ValueError):

        references.validate_proposal_shape(
            proposal,
            references.incidents["INC-001"]
        )


# =====================================================
# TEST 14 - Inconsistent catalog entry
# =====================================================

def test_inconsistent_action_spec(references):

    raw = references.actions[
        "isolate_host"
    ].model_dump()

    raw["level"] = "L1"

    with pytest.raises(ValidationError):

        ActionSpec.model_validate(raw)


# =====================================================
# TEST 15 - L3 remains advisory in the catalog
# =====================================================

def test_l3_advisory_only(references):

    action = references.actions[
        "stop_critical_service"
    ]

    assert action.level == "L3"

    assert action.mode == "advisory"

    assert action.reversible is False


# =====================================================
# TEST 16 - Mandatory security settings
# =====================================================

def test_mandatory_security_configuration(references):

    assert references.policies[
        "default_decision"
    ] == "DENY"

    assert references.settings[
        "security"
    ]["allow_real_actions"] is False

    assert references.policies[
        "execution_rules"
    ]["deny_l3_execution"] is True

    assert references.policies[
        "approval_rules"
    ]["single_use"] is True
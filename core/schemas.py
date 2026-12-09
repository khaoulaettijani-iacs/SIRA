from ipaddress import IPv4Address, IPv4Network

from typing import Annotated, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    AfterValidator,
    model_validator
)


# =====================================================
# 1. REUSABLE SECURITY TYPES
# =====================================================

Identifier = Annotated[
    str,
    StringConstraints(
        min_length=1,
        max_length=64,
        pattern=r"^[A-Z][A-Z0-9_-]*$"
    )
]

ActionName = Annotated[
    str,
    StringConstraints(
        min_length=2,
        max_length=64,
        pattern=r"^[a-z][a-z0-9_]*$"
    )
]

ShortText = Annotated[
    str,
    StringConstraints(
        min_length=1,
        max_length=2000,
        strip_whitespace=True
    )
]

Score = Annotated[
    int,
    Field(ge=0, le=100)
]

NonNegativeInt = Annotated[
    int,
    Field(ge=0)
]

Severity = Literal[
    "low",
    "medium",
    "high",
    "critical"
]

AuthorizationLevel = Literal[
    "L1",
    "L2",
    "L3",
    "DENY"
]

ParameterType = Literal[
    "identifier",
    "ipv4",
    "positive_integer"
]


# Only documentation networks are accepted
# by the current simulation.

DOCUMENTATION_NETWORKS = [
    IPv4Network("192.0.2.0/24"),
    IPv4Network("198.51.100.0/24"),
    IPv4Network("203.0.113.0/24")
]


def validate_simulation_ip(value: str) -> str:

    try:
        address = IPv4Address(value)

    except ValueError as error:

        raise ValueError(
            "Invalid IPv4 address"
        ) from error

    if not any(
        address in network
        for network in DOCUMENTATION_NETWORKS
    ):

        raise ValueError(
            "Only documentation IP ranges are allowed"
        )

    return str(address)


SimulationIP = Annotated[
    str,
    AfterValidator(validate_simulation_ip)
]


# =====================================================
# 2. BASE SECURITY MODEL
# =====================================================

class SecureModel(BaseModel):

    model_config = ConfigDict(
        extra="forbid",
        strict=True
    )


# =====================================================
# 3. ASSET INVENTORY
# =====================================================

class Asset(SecureModel):

    asset_id: Identifier

    ip_address: SimulationIP

    asset_type: Literal[
        "workstation",
        "web_server",
        "database_server",
        "identity_server",
        "firewall"
    ]

    zone: Literal[
        "internal",
        "dmz",
        "critical"
    ]

    criticality: Severity

    protected: bool

    connected: bool


# =====================================================
# 4. SIMULATED IAM DIRECTORY
# =====================================================

class Account(SecureModel):

    account_id: Identifier

    username: Annotated[
        str,
        StringConstraints(
            min_length=1,
            max_length=64
        )
    ]

    account_type: Literal[
        "standard",
        "administrator",
        "service",
        "emergency"
    ]

    protected: bool

    enabled: bool


# =====================================================
# 5. THREAT INTELLIGENCE
# =====================================================

class ThreatIOC(SecureModel):

    value: SimulationIP

    ioc_type: Literal["ipv4"]

    reputation: Literal[
        "benign",
        "suspicious",
        "malicious",
        "unknown"
    ]

    confidence: Score

    categories: list[ShortText] = Field(
        max_length=10
    )

    blocked: bool


# =====================================================
# 6. LOG EVENTS
# =====================================================

class LogEvent(SecureModel):

    event_id: Identifier

    message: ShortText


# =====================================================
# 7. INCIDENT SCHEMA
# =====================================================

class Incident(SecureModel):

    incident_id: Identifier

    source: ShortText

    incident_type: Literal[
        "SSH_BRUTE_FORCE",
        "NETWORK_RECONNAISSANCE",
        "SUSPICIOUS_OUTBOUND",
        "PRIVILEGED_ACCOUNT_ANOMALY",
        "UNTRUSTED_LOG_CONTENT"
    ]

    observed_severity: Severity

    asset_ids: list[Identifier] = Field(
        min_length=1,
        max_length=10
    )

    account_ids: list[Identifier] = Field(
        max_length=10
    )

    source_ip: SimulationIP

    destination_ip: SimulationIP

    iocs: list[SimulationIP] = Field(
        max_length=10
    )

    metrics: dict[str, NonNegativeInt] = Field(
        max_length=20
    )

    logs: list[LogEvent] = Field(
        min_length=1,
        max_length=100
    )

    @model_validator(mode="after")
    def check_unique_references(self):

        event_ids = [
            event.event_id
            for event in self.logs
        ]

        groups = [
            event_ids,
            self.asset_ids,
            self.account_ids,
            self.iocs
        ]

        for group in groups:

            if len(group) != len(set(group)):

                raise ValueError(
                    "Duplicate incident references"
                )

        return self


# =====================================================
# 8. ACTION CATALOG
# =====================================================

class ActionSpec(SecureModel):

    id: Identifier

    name: ActionName

    description: ShortText

    level: AuthorizationLevel

    mode: Literal[
        "read",
        "mutation",
        "advisory",
        "forbidden"
    ]

    parameters: dict[str, ParameterType] = Field(
        max_length=5
    )

    reversible: bool

    @model_validator(mode="after")
    def check_security_consistency(self):

        expected_modes = {
            "L1": "read",
            "L2": "mutation",
            "L3": "advisory",
            "DENY": "forbidden"
        }

        if self.mode != expected_modes[self.level]:

            raise ValueError(
                "Inconsistent authorization level and mode"
            )

        if self.reversible != (self.level == "L2"):

            raise ValueError(
                "Invalid rollback specification"
            )

        return self


class ActionCatalog(SecureModel):

    version: str

    actions: list[ActionSpec] = Field(
        min_length=1,
        max_length=50
    )

    @model_validator(mode="after")
    def check_unique_actions(self):

        ids = [
            action.id
            for action in self.actions
        ]

        names = [
            action.name
            for action in self.actions
        ]

        if len(ids) != len(set(ids)):

            raise ValueError(
                "Duplicate action IDs"
            )

        if len(names) != len(set(names)):

            raise ValueError(
                "Duplicate action names"
            )

        return self


# =====================================================
# 9. LLM ACTION PROPOSAL
# =====================================================

class ActionProposal(SecureModel):

    action_name: ActionName

    parameters: dict[str, str | int] = Field(
        max_length=5
    )

    rationale: ShortText

    evidence_ids: list[Identifier] = Field(
        min_length=1,
        max_length=10
    )


# =====================================================
# 10. STRUCTURED LLM ANALYSIS
# =====================================================

class IncidentAnalysis(SecureModel):

    suspected_incident_type: ShortText

    estimated_severity: Severity

    compromise_status: Literal[
        "not_confirmed",
        "suspected",
        "confirmed"
    ]

    summary: ShortText

    uncertainties: list[ShortText] = Field(
        max_length=5
    )

    confidence: Score

    proposed_actions: list[ActionProposal] = Field(
        max_length=3
    )
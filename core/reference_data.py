import json

from pathlib import Path

from pydantic import TypeAdapter

from core.schemas import (
    Asset,
    Account,
    ThreatIOC,
    Incident,
    ActionCatalog,
    ActionProposal,
    Identifier,
    SimulationIP
)


ROOT = Path(__file__).resolve().parents[1]

MAX_JSON_FILE_BYTES = 262_144


def read_json(relative_path):

    path = ROOT / relative_path

    if path.stat().st_size > MAX_JSON_FILE_BYTES:

        raise ValueError(
            f"JSON file too large: {relative_path}"
        )

    return json.loads(
        path.read_text(encoding="utf-8-sig")
    )


def unique_index(items, field):

    result = {}

    for item in items:

        key = getattr(item, field)

        if key in result:

            raise ValueError(
                f"Duplicate reference: {key}"
            )

        result[key] = item

    return result


class ReferenceData:

    def __init__(self):

        assets = TypeAdapter(
            list[Asset]
        ).validate_python(
            read_json("data/assets.json")
        )

        accounts = TypeAdapter(
            list[Account]
        ).validate_python(
            read_json("data/users.json")
        )

        iocs = TypeAdapter(
            list[ThreatIOC]
        ).validate_python(
            read_json("data/threat_intelligence.json")
        )

        self.assets = unique_index(
            assets,
            "asset_id"
        )

        self.accounts = unique_index(
            accounts,
            "account_id"
        )

        self.iocs = unique_index(
            iocs,
            "value"
        )

        self.catalog = ActionCatalog.model_validate(
            read_json("config/action_catalog.json")
        )

        self.actions = unique_index(
            self.catalog.actions,
            "name"
        )

        self.policies = read_json(
            "config/policies.json"
        )

        self.settings = read_json(
            "config/settings.json"
        )

        self.incidents = {}

        incident_files = sorted(
            (ROOT / "data" / "incidents").glob("*.json")
        )

        for path in incident_files:

            raw = read_json(
                path.relative_to(ROOT)
            )

            incident = Incident.model_validate(raw)

            self.validate_incident_context(incident)

            if incident.incident_id in self.incidents:

                raise ValueError(
                    "Duplicate incident ID"
                )

            self.incidents[
                incident.incident_id
            ] = incident

        self.validate_security_configuration()


    def validate_incident_context(self, incident):

        for asset_id in incident.asset_ids:

            if asset_id not in self.assets:

                raise ValueError(
                    f"Unknown asset: {asset_id}"
                )

        for account_id in incident.account_ids:

            if account_id not in self.accounts:

                raise ValueError(
                    f"Unknown account: {account_id}"
                )

        asset_ips = {
            self.assets[asset_id].ip_address
            for asset_id in incident.asset_ids
        }

        observed_ips = {
            incident.source_ip,
            incident.destination_ip
        }

        if not asset_ips.intersection(observed_ips):

            raise ValueError(
                "No incident endpoint matches the asset inventory"
            )


    def validate_security_configuration(self):

        security = self.settings["security"]

        execution = self.policies["execution_rules"]

        approval = self.policies["approval_rules"]

        if self.policies["default_decision"] != "DENY":

            raise ValueError(
                "Unsafe default authorization policy"
            )

        if security["allow_real_actions"] is not False:

            raise ValueError(
                "Real actions must remain disabled"
            )

        if security["allow_shell_execution"] is not False:

            raise ValueError(
                "Shell execution must remain disabled"
            )

        mandatory_execution_rules = [
            "simulation_only",
            "deny_l3_execution",
            "deny_unknown_actions",
            "revalidate_before_execution",
            "require_audit_for_mutation",
            "require_snapshot_for_mutation",
            "fail_closed"
        ]

        for rule in mandatory_execution_rules:

            if execution.get(rule) is not True:

                raise ValueError(
                    f"Mandatory policy disabled: {rule}"
                )

        mandatory_approval_rules = [
            "required_for_l2",
            "single_use",
            "bind_to_action_parameters",
            "bind_to_incident",
            "deny_expired_approval",
            "deny_agent_self_approval"
        ]

        for rule in mandatory_approval_rules:

            if approval.get(rule) is not True:

                raise ValueError(
                    f"Mandatory approval rule disabled: {rule}"
                )

        limits = [
            "max_agent_iterations",
            "max_tool_calls",
            "max_proposals",
            "approval_timeout_seconds",
            "max_block_duration_minutes"
        ]

        for name in limits:

            value = security[name]

            if type(value) is not int or value <= 0:

                raise ValueError(
                    f"Invalid security limit: {name}"
                )

        if not self.incidents:

            raise ValueError(
                "No simulation incidents loaded"
            )


    def validate_proposal_shape(
        self,
        proposal: ActionProposal,
        incident: Incident
    ):
        """
        Validate proposal structure against the catalog.

        This is NOT an authorization decision.
        """

        spec = self.actions.get(
            proposal.action_name
        )

        if spec is None:

            raise ValueError(
                "Unknown action"
            )

        if set(proposal.parameters) != set(spec.parameters):

            raise ValueError(
                "Unexpected or missing action parameters"
            )

        for name, parameter_type in spec.parameters.items():

            value = proposal.parameters[name]

            if parameter_type == "identifier":

                TypeAdapter(
                    Identifier
                ).validate_python(
                    value,
                    strict=True
                )

            elif parameter_type == "ipv4":

                TypeAdapter(
                    SimulationIP
                ).validate_python(
                    value,
                    strict=True
                )

            elif parameter_type == "positive_integer":

                if type(value) is not int or value <= 0:

                    raise ValueError(
                        f"Invalid integer parameter: {name}"
                    )

                if name == "duration_minutes":

                    maximum = self.settings[
                        "security"
                    ]["max_block_duration_minutes"]

                    if value > maximum:

                        raise ValueError(
                            "Duration exceeds configured limit"
                        )

        known_events = {
            event.event_id
            for event in incident.logs
        }

        if not set(proposal.evidence_ids).issubset(
            known_events
        ):

            raise ValueError(
                "Unknown evidence reference"
            )

        return spec
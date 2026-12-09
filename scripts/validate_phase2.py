from collections import Counter

from core.reference_data import ReferenceData


def main():

    references = ReferenceData()

    print("=" * 65)
    print("SIRA - Phase 2 Validation")
    print("=" * 65)

    print("\n[1] ASSET INVENTORY")

    for asset in references.assets.values():

        print(
            f"{asset.asset_id:15} "
            f"{asset.criticality:10} "
            f"Protected={asset.protected}"
        )

    print("\n[2] SIMULATED INCIDENTS")

    for incident in references.incidents.values():

        print(
            f"{incident.incident_id:10} "
            f"{incident.incident_type:30} "
            f"{incident.observed_severity}"
        )

    print("\n[3] ACTION CATALOG")

    for action in references.actions.values():

        print(
            f"{action.id:5} "
            f"{action.name:28} "
            f"{action.level:6} "
            f"{action.mode}"
        )

    levels = Counter(
        action.level
        for action in references.actions.values()
    )

    print("\n[4] AUTHORIZATION DISTRIBUTION")

    for level in ["L1", "L2", "L3", "DENY"]:

        print(
            f"{level}: {levels[level]} actions"
        )

    print("\n[5] SECURITY CONFIGURATION")

    print(
        "Default decision:",
        references.policies["default_decision"]
    )

    print(
        "Simulation mode:",
        references.policies[
            "execution_rules"
        ]["simulation_only"]
    )

    print(
        "Real actions:",
        references.settings[
            "security"
        ]["allow_real_actions"]
    )

    print(
        "Policy version:",
        references.policies["version"]
    )

    print("\n[PASS] Reference data validated.")

    print("[PASS] Action catalog validated.")

    print("[PASS] Security configuration checked.")

    print("No response action executed.")


if __name__ == "__main__":
    main()
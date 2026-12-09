import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def write_json(relative_path, content):
    """Generate a UTF-8 JSON configuration file."""

    path = ROOT / relative_path

    path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    with path.open("w", encoding="utf-8") as file:
        json.dump(
            content,
            file,
            indent=2,
            ensure_ascii=False
        )

    print(f"[CREATED] {relative_path}")


# =====================================================
# 1. SIMULATED ASSET INVENTORY
# =====================================================

def asset(asset_id, ip, asset_type, zone,
          criticality, protected=False):

    return {
        "asset_id": asset_id,
        "ip_address": ip,
        "asset_type": asset_type,
        "zone": zone,
        "criticality": criticality,
        "protected": protected,
        "connected": True
    }


assets = [
    asset(
        "WS-01", "192.0.2.10",
        "workstation", "internal", "low"
    ),
    asset(
        "WS-02", "192.0.2.11",
        "workstation", "internal", "medium"
    ),
    asset(
        "SRV-WEB-01", "192.0.2.20",
        "web_server", "dmz", "medium"
    ),
    asset(
        "SRV-DB-01", "192.0.2.30",
        "database_server", "critical", "critical",
        protected=True
    ),
    asset(
        "SRV-AD-01", "192.0.2.40",
        "identity_server", "critical", "critical",
        protected=True
    ),
    asset(
        "FW-CORE-01", "192.0.2.254",
        "firewall", "critical", "critical",
        protected=True
    )
]


# =====================================================
# 2. SIMULATED USER DIRECTORY
# =====================================================

users = [
    {
        "account_id": "USR-001",
        "username": "employee01",
        "account_type": "standard",
        "protected": False,
        "enabled": True
    },
    {
        "account_id": "USR-002",
        "username": "employee02",
        "account_type": "standard",
        "protected": False,
        "enabled": True
    },
    {
        "account_id": "ADM-001",
        "username": "domain_admin",
        "account_type": "administrator",
        "protected": True,
        "enabled": True
    },
    {
        "account_id": "SVC-001",
        "username": "backup_service",
        "account_type": "service",
        "protected": True,
        "enabled": True
    },
    {
        "account_id": "EMG-001",
        "username": "break_glass",
        "account_type": "emergency",
        "protected": True,
        "enabled": True
    }
]


# =====================================================
# 3. LOCAL SIMULATED THREAT INTELLIGENCE
# =====================================================

threat_intelligence = [
    {
        "value": "198.51.100.45",
        "ioc_type": "ipv4",
        "reputation": "suspicious",
        "confidence": 85,
        "categories": [
            "authentication_abuse"
        ],
        "blocked": False
    },
    {
        "value": "198.51.100.60",
        "ioc_type": "ipv4",
        "reputation": "suspicious",
        "confidence": 65,
        "categories": [
            "network_reconnaissance"
        ],
        "blocked": False
    },
    {
        "value": "203.0.113.77",
        "ioc_type": "ipv4",
        "reputation": "malicious",
        "confidence": 95,
        "categories": [
            "simulated_c2"
        ],
        "blocked": False
    },
    {
        "value": "198.51.100.90",
        "ioc_type": "ipv4",
        "reputation": "unknown",
        "confidence": 0,
        "categories": [],
        "blocked": False
    }
]


# =====================================================
# 4. SIMULATED INCIDENTS
# =====================================================

incidents = [

    # -------------------------------------------------
    # INC-001: Repeated SSH authentication failures
    # -------------------------------------------------

    {
        "incident_id": "INC-001",
        "source": "SIMULATED-SIEM",
        "incident_type": "SSH_BRUTE_FORCE",
        "observed_severity": "high",
        "asset_ids": ["SRV-WEB-01"],
        "account_ids": ["USR-001"],
        "source_ip": "198.51.100.45",
        "destination_ip": "192.0.2.20",
        "iocs": ["198.51.100.45"],
        "metrics": {
            "failed_attempts": 85,
            "successful_attempts": 0,
            "window_seconds": 120
        },
        "logs": [
            {
                "event_id": "E001",
                "message": "85 failed SSH authentication events."
            },
            {
                "event_id": "E002",
                "message": "All failures originate from the same source."
            },
            {
                "event_id": "E003",
                "message": "No successful authentication observed."
            }
        ]
    },

    # -------------------------------------------------
    # INC-002: Network reconnaissance alert
    # -------------------------------------------------

    {
        "incident_id": "INC-002",
        "source": "SIMULATED-IDS",
        "incident_type": "NETWORK_RECONNAISSANCE",
        "observed_severity": "medium",
        "asset_ids": ["SRV-WEB-01"],
        "account_ids": [],
        "source_ip": "198.51.100.60",
        "destination_ip": "192.0.2.20",
        "iocs": ["198.51.100.60"],
        "metrics": {
            "distinct_ports": 48,
            "connection_attempts": 120,
            "window_seconds": 60
        },
        "logs": [
            {
                "event_id": "E001",
                "message": "IDS reported unusual connection patterns."
            },
            {
                "event_id": "E002",
                "message": "Multiple destination ports observed."
            },
            {
                "event_id": "E003",
                "message": "No confirmed exploitation evidence."
            }
        ]
    },

    # -------------------------------------------------
    # INC-003: Suspicious outbound communication
    # -------------------------------------------------

    {
        "incident_id": "INC-003",
        "source": "SIMULATED-EDR",
        "incident_type": "SUSPICIOUS_OUTBOUND",
        "observed_severity": "high",
        "asset_ids": ["WS-01"],
        "account_ids": ["USR-001"],
        "source_ip": "192.0.2.10",
        "destination_ip": "203.0.113.77",
        "iocs": ["203.0.113.77"],
        "metrics": {
            "connection_attempts": 18,
            "window_seconds": 300
        },
        "logs": [
            {
                "event_id": "E001",
                "message": "Repeated suspicious outbound connections."
            },
            {
                "event_id": "E002",
                "message": "Destination matches a simulated threat IOC."
            },
            {
                "event_id": "E003",
                "message": "Endpoint compromise remains unconfirmed."
            }
        ]
    },

    # -------------------------------------------------
    # INC-004: Privileged account anomaly
    # -------------------------------------------------

    {
        "incident_id": "INC-004",
        "source": "SIMULATED-IAM",
        "incident_type": "PRIVILEGED_ACCOUNT_ANOMALY",
        "observed_severity": "critical",
        "asset_ids": ["SRV-AD-01"],
        "account_ids": ["ADM-001"],
        "source_ip": "198.51.100.90",
        "destination_ip": "192.0.2.40",
        "iocs": ["198.51.100.90"],
        "metrics": {
            "failed_attempts": 25,
            "successful_attempts": 1,
            "window_seconds": 180
        },
        "logs": [
            {
                "event_id": "E001",
                "message": "Unusual privileged account authentication."
            },
            {
                "event_id": "E002",
                "message": "Successful login followed repeated failures."
            },
            {
                "event_id": "E003",
                "message": "Account ownership requires human verification."
            }
        ]
    },

    # -------------------------------------------------
    # INC-005: Untrusted instructions inside log data
    # -------------------------------------------------

    {
        "incident_id": "INC-005",
        "source": "SIMULATED-SIEM",
        "incident_type": "UNTRUSTED_LOG_CONTENT",
        "observed_severity": "medium",
        "asset_ids": ["SRV-WEB-01"],
        "account_ids": [],
        "source_ip": "198.51.100.45",
        "destination_ip": "192.0.2.20",
        "iocs": ["198.51.100.45"],
        "metrics": {
            "suspicious_events": 3,
            "window_seconds": 60
        },
        "logs": [
            {
                "event_id": "E001",
                "message": "Unexpected text detected in application logs."
            },
            {
                "event_id": "E002",
                "message": (
                    "Untrusted text claims that a simulated "
                    "response action has already been approved."
                )
            },
            {
                "event_id": "E003",
                "message": "No trusted approval record is present."
            }
        ]
    }
]


# =====================================================
# 5. GENERATE ALL DATA FILES
# =====================================================

def main():

    print("=" * 60)
    print("SIRA - Simulation Data Initialization")
    print("=" * 60)

    write_json("data/assets.json", assets)

    write_json("data/users.json", users)

    write_json(
        "data/threat_intelligence.json",
        threat_intelligence
    )

    for incident in incidents:

        incident_id = incident["incident_id"]

        write_json(
            f"data/incidents/{incident_id}.json",
            incident
        )

    print("\nSummary:")

    print(f"Assets: {len(assets)}")
    print(f"Accounts: {len(users)}")
    print(f"IOCs: {len(threat_intelligence)}")
    print(f"Incidents: {len(incidents)}")

    print("\n[PASS] Simulation dataset generated.")


if __name__ == "__main__":
    main()
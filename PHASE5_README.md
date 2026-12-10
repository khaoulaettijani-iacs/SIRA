# SIRA phase 5 — simulation SQLite only
Extract into SIRA project root. Requires phases 1–4. Existing Phase 3 ApprovalManager and Phase 4 SIRAAgent remain usable for regression tests; PersistentSIRAAgent opts into persistence. Updates to llm_agent.py, orchestrator.py and system_prompt.txt improve evidence guidance and add run correlation. No actual firewall, endpoint, network or IAM actions.

Commands (from root):
- python -m pytest tests/test_phase5.py -v
- python -m pytest tests -v
- python -m scripts.validate_phase5 --demo --incident INC-001
- python -m scripts.validate_phase5 --incident INC-001
- python -m scripts.inspect_phase5 --db storage/<file>.db --anchor results/<file>_anchor.json

Demo uses a scripted model double (not an LLM), new DB by default. Real mode uses Ollama and storage/sira.db unless --db specified. A human must approve, then explicitly confirm execution. Rollback is optional, human-triggered. Temporary expiry is processed by trusted maintenance at start or inspect --sweep, not by a background scheduler. Approval timestamps assume a trustworthy local clock. LangGraph checkpoints remain in RAM. Approval records survive restarts, not the suspended workflow. To re-run an identical consumed proposal for a demo, use a fresh database rather than deleting evidence. Audit anchors must be kept outside the DB and independently protected to detect truncation/rewrite. No actual identity authentication or production privilege separation. Database files are local simulation artefacts; do not commit them.

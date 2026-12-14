# F-03 — WYSIWYS (review integrity)

The SQLite approval registry is the authoritative presentation source. A review
is rendered only if its incident, request ID, canonical proposal and binding
match the LangGraph checkpoint. The console requires the displayed binding for
every decision, including rejection. A fingerprint of the rendered proposals
keys the Streamlit review form and its widgets to avoid carrying an old choice
into a changed form on rerun.

The orchestrator verifies the decision reference before any decision and the
approval manager compares the reviewed proposal again within the SQLite write
transaction. Normal checks of roles, policy, expiry and single use remain.
The approval and rejection audit records include `reviewed_binding` when it
was explicitly provided, and retain the F-01 `operator`. The console executor
also compares the approved request with the record within its transaction.

No schema migration or rewriting of prior audit records. Prior pending reviews
can be freshly displayed and reviewed. Historical grants cannot retroactively
prove F-03. The trusted CLI / low-level tests may use the original API without
an explicitly submitted binding; they still have the existing policy checks.
The updated CLI validation scripts send the displayed binding.

Scope: consistency of the human review within the trusted local application;
not a digital signature, proof of human comprehension or protection against a
privileged attacker controlling all storage/processes. Resource version binding
(F-07), reconciliation of operational tables (F-05), and full decision context
are separate. Each approval is atomic; a batch of reviews is not a single
cross-database transaction. No real infrastructure action is included.

Run `python -m pytest tests/test_f03_review_integrity.py -v`, then the entire
suite. Existing F-01 and console V2 tests are adapted only to supply the new
required binding, preserving their assertions. Test count target: 151 (143+8).

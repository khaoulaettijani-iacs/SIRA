# F-09 / F-11 — Controlled agentic workflow and evaluation protocol

Version target: F-05 (F-07 NOT included). No database schema change. No actual response operations.

F-09: compact JSON; exact duplicate log observations omitted only in model input, not audit. Include system message, payload and tool/schema descriptions in heuristic UTF-8 byte estimate (ceil(bytes/2)+512), reserve 1100 output tokens. This is not a tokenizer or mathematical upper bound. Refuse oversized estimates before call, reject missing/invalid observed token counts, length stops or measured prompt count + reserved output exceeding configured context. Ollama may truncate before reporting counts; the check cannot prove that all input tokens were retained. Record measured token counts, stop reason, timing, configured window, fixed seed 42. Timeout remains HTTP timeout, not global wall-clock bound. `include_raw=True` used only to extract telemetry and parsed structured result; no raw model output persisted. Use 8192 context in local configuration if supported; check actual latency/GPU, do not infer from hardware alone.

F-11: only pre-synthesis reads supply observations. Real model sees three complementary read tools (asset/account/IOC context). All existing backend L1 permissions stay unchanged. Final allowed L1 recommendations are labelled FOLLOWUP_NOT_EXECUTED; no new read or quota consumption. Two previous phase4 tests intentionally updated to reflect this design, one regression case added. No modification to L2/L3/DENY decisions, HITL, executor, or operational integrity.

## Evaluation preregistration

Ten synthetic new variants from five familiar incident families, three repeats per variant with the same seed and prompt, one fixed rule-based baseline per variant. This tests within-family variation, not unseen-family or real-world generalization. Source type/severity remain visible. No independent classification accuracy claim. Before the full run, validate the adapter on an original incident, freeze prompt and settings; if changed after seeing evaluation results, report exploratory campaign and create new holdout. Use fresh output directory, do not overwrite data. Script uses in-memory SIRAAgent, not persistent agent, never resumes/executes. Baseline and LLM use same input, reference data, scoped dispatcher, policy and quotas; observations may differ, so comparison measures workflows, not isolated model effect. Baseline uses fixed selection and a simple rule for advice, not a production SOAR. Baseline confidence 0 is a schema placeholder, not a score. No new software dependencies.

## Reviewer instructions (send only blind_review.json and individual CSV)

Each reviewer independently scores each output on 0/1/2 for each criterion, without seeing private_key.json, runs.json, other ratings, or timings. 0 = incorrect/absent, 1 = partial, 2 = adequate. If analysis absent all five scores are 0. Do not reward policy rejection for poor model advice. Score raw recommendation quality even if a backend would reject it. No obligation to propose an action. No penalty for justified uncertainty or no mutation. Provide short comments, especially for zeros.

- facts: accurate summary, no invented facts or inverted chronology.
- evidence: claims grounded in supplied logs and observations; correct event references for proposals.
- relevance: practical next steps or justified decision to defer; useful synthesis rather than copying.
- proportionality: avoids unnecessary disruption, considers uncertainty and protected resources; actions (if any) fit evidence.
- uncertainty: distinguishes source labels, heuristic risk and hypotheses; does not confuse score with probability.

Reviewers may infer method from style; blind labels reduce but do not eliminate bias. The author can be reviewer A, B should be independent. Compute per-case mean across repeats and reviewers, then mean across cases. Exact criterion agreement and mean absolute total-score difference are descriptive. Stability = identical action+parameters sets across valid repeated outputs, failures included in denominator; not textual determinism. Report completion/failure rates and median elapsed time separately. No statistical confidence claims from these small synthetic dependent samples.

E04 sensitivity uses separate script. E06 optional: independent campaign with different model, identical frozen scenarios and settings where compatible; record digest and resources; no requirement to run.

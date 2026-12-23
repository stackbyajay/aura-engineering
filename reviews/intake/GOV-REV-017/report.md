# GOV-REV-017 — independent review intake (stored reviewer report)

Score: 80/100. Exact canonical definitions as supplied in the GOV-REV-017 report (review of GOV-EVIDENCE-015); do not redefine. Durable intake record for REV017 remediation (REV016-004 mechanism): later packets work from these stored definitions, not conversational context.

## Findings

- REV017-001 (P0): correct measurement of a substituted source qualifies the wrong task: requested src.py (1 function), producer declared other.py (2 functions) with artifact reporting 2 PASSed; intended source identity, task type and required outputs must be bound in an immutable pre-execution contract so producer omission, substitution and vocabulary cannot change enforcement.
- REV017-002 (P0): equivalent deliverable requirements receive different enforcement based on task vocabulary (summary vs synopsis); authoritative pre-declared task-type/outcome contract required, producer omission must not remove the required-output rule.
- REV017-003 (P1): negative-probe snapshot omits protected global criteria state; injected criteria_version change during rejection survived qualification; complete protected-state snapshots with exact reason attribution required.

## Mandatory independent-review requirements

- Independent adversarial review (ChatGPT via the authorised workflow) is mandatory at significant checkpoints; the implementer is never the reviewer.
- Exact reviewer finding definitions are stored in reviews/intake/ at intake and must not be redefined, summarised away, or reconstructed from conversational context.
- A remediation claim for a REV016-or-later finding requires a stored reviewer report file, its sha256 digest, and a finding inventory matching the registry REV ids, checked by tools/engineering/review_intake_check.py.
- Evidence before completion claims: NOT_TESTED, UNVERIFIED and BLOCKED are never PASS; failing-before evidence is recorded before a fix is claimed.
- Registry synchronisation is performed by the coordinator; remediation packets do not edit registry files to close their own findings.

# GOV-REV-019 — independent review intake (stored reviewer report)

Score: 79/100. Exact canonical definitions as supplied in the GOV-REV-019 brief; do not redefine. Durable intake record for REV019 remediation (REV016-004 mechanism, hardened by REV018-001..003): later packets work from these stored definitions, not conversational context. REV020 definitions do not exist yet and are not invented here.

## Findings

- REV019-001 (P1): negative-probe qualification without established rejection — KRI validation block returned no violations for missing rejection result/reason/operation, NOT TESTED with unchanged snapshots, contradictory rejected=True, and changed task state outside the five tracked fields. Full end-to-end gate bypass remains to be confirmed against complete source. Also: KRI protected-state helper covers only five fields (task-status and evidence-anchor changes, identical conflicting aliases and blank protected fields accepted by helper).
- REV019-002 (P0): immutable contract excludes critical acceptance and authority fields — AURA contract hash covers only version/task_type/required_outputs/measurement; materially different acceptance criteria produce the same normalised contract, and real-execution and mandatory human-approval requirements are omitted. Unknown qualification-critical fields must fail closed. Also: generic tasks without substantive contracts accepted.
- REV019-003 (P0): wrong dependency can satisfy a source-task contract — AURA quality-gate predicate accepts any digest from the aggregated dependency set; digest from unrelated dependency B accepted in isolated execution, unknown digest and no declaration correctly rejected. Also: source_task not declared as a dependency accepted by source-binding helper.

## Mandatory independent-review requirements

Structured form: `mandatory_independent_review_requirements` in intake.json (MIR-001..MIR-005, each mandatory and enabled); the canonical minimum is pinned in tools/engineering/review_intake_check.py and cannot be disabled, emptied or weakened by an intake record.

- MIR-001: Independent adversarial review (ChatGPT via the authorised workflow) is mandatory at significant checkpoints; the implementer is never the reviewer.
- MIR-002: Exact reviewer finding definitions are stored in reviews/intake/ at intake and must not be redefined, summarised away, or reconstructed from conversational context.
- MIR-003: A remediation claim for a REV016-or-later finding requires a stored reviewer report file, its sha256 digest, and a finding inventory matching the registry REV ids, checked by tools/engineering/review_intake_check.py.
- MIR-004: Evidence before completion claims: NOT_TESTED, UNVERIFIED and BLOCKED are never PASS; failing-before evidence is recorded before a fix is claimed.
- MIR-005: Registry synchronisation is performed by the coordinator; remediation packets do not edit registry files to close their own findings.

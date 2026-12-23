# GOV-REV-021 — independent review intake (stored reviewer report)

Score: 82/100. Exact canonical definitions from GOV-REV-021; do not redefine. Durable intake record: later packets work from these stored definitions, not conversational context.

## Findings

- REV021-001 (P1): protected-state normalisation hides nested mutations — evidence-anchor generation change with same digest, and secondary task-status change, returned no violations in both KRI snapshot helper and AURA validation block.
- REV021-002 (P1): rejection reason and result aliases remain ambiguous — result=REJECTED with status=PASS and arbitrary non-blank reason without expected reason produced no violation; KRI helper defaults rejected=True.
- REV021-003 (P0): acceptance criteria can exist outside the immutable contract — criteria placed exclusively outside the contract returned no violations in both quality-gate blocks; AURA contract builder accepted no substantive contract, unrecognised "quickcheck" task type, and contract-declared dependencies despite empty execution dependency list.
- REV021-004 (P0): dependency-specific checks permit cross-task digest contamination — correct A digest plus incorrect B digest in pooled producer declarations, same short task ID across workflows, and unrelated digest inside dependency output were incorrectly accepted; KRI block accepted mixed producer declarations.

## Mandatory independent-review requirements

- MIR-001: Independent adversarial review (ChatGPT via the authorised workflow) is mandatory at significant checkpoints; the implementer is never the reviewer.
- MIR-002: Exact reviewer finding definitions are stored in reviews/intake/ at intake and must not be redefined, summarised away, or reconstructed from conversational context.
- MIR-003: A remediation claim for a REV016-or-later finding requires a stored reviewer report file, its sha256 digest, and a finding inventory matching the registry REV ids, checked by tools/engineering/review_intake_check.py.
- MIR-004: Evidence before completion claims: NOT_TESTED, UNVERIFIED and BLOCKED are never PASS; failing-before evidence is recorded before a fix is claimed.
- MIR-005: Registry synchronisation is performed by the coordinator; remediation packets do not edit registry files to close their own findings.

# GOV-REV-022 — independent review intake (stored reviewer report)

Score: 83/100. Exact canonical definitions from GOV-REV-022; do not redefine. Durable intake record: later packets work from these stored definitions, not conversational context.

## Findings

- REV022-001 (P0): coordinated registry data substitution remains possible — AURA intake checker accepted coordinated definition replacement and status modification without checker-code change; fabricated fixture references accepted by both.
- REV022-002 (P0): AURA accepts fabricated durable review receipts — invented finding ID/definition, substituted severity and score 100 with self-generated hashes and no registry returned no violations, including via absolute path.
- REV022-003 (P1): protected snapshot canonicalisation is not lossless — serialisation collisions, colliding normalised keys, nested string changes and absent-vs-null field addition undetected.
- REV022-004 (P0): acceptance criteria can be borrowed from another claim — claim C1 satisfied scoped check using criteria in C2's contract; contradictory authority aliases accepted.
- REV022-005 (P0): multi-contract producer accounting and workflow identity ambiguous — different fully qualified dependency ID sharing a unique suffix accepted; two contracts using globally pooled source declarations without ownership accepted.
- REV022-006 (P1): mandatory policy presence/content can be satisfied out of scope — requirements list inside unrelated evidence object, canonical IDs with substituted “review unnecessary” descriptions, and required=false policy section all returned no violations.

## Mandatory independent-review requirements

- MIR-001: Independent adversarial review (ChatGPT via the authorised workflow) is mandatory at significant checkpoints; the implementer is never the reviewer.
- MIR-002: Exact reviewer finding definitions are stored in reviews/intake/ at intake and must not be redefined, summarised away, or reconstructed from conversational context.
- MIR-003: A remediation claim for a REV016-or-later finding requires a stored reviewer report file, its sha256 digest, and a finding inventory matching the registry REV ids, checked by tools/engineering/review_intake_check.py.
- MIR-004: Evidence before completion claims: NOT_TESTED, UNVERIFIED and BLOCKED are never PASS; failing-before evidence is recorded before a fix is claimed.
- MIR-005: Registry synchronisation is performed by the coordinator; remediation packets do not edit registry files to close their own findings.

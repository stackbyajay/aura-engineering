# GOV-REV-020 — independent review intake (stored reviewer report)

Score: 81/100. Exact canonical definitions from GOV-REV-020; do not redefine. Durable intake record: later packets work from these stored definitions, not conversational context.

## Findings

- REV020-001 (P0): canonical registry definitions and closure authority remain unbound — replacing a registry definition with arbitrary text or changing status to CLOSED was accepted by both intake checkers (severity downgrade correctly rejected); implementation agent can still promote its own findings at checker level.
- REV020-002 (P0): manifest intake reference does not establish durable receipt — with the actual report removed, supplying the correct publicly available pinned reference still granted coverage in the isolated KRI manifest block.
- REV020-003 (P1): AURA manifest review-policy validation permits adjacent bypasses — omitted mandatory-requirements list, empty camelCase variant, deeply nested disabling field and waived=true on a mandatory requirement were accepted by the isolated policy block.
- REV020-004 (P1): registry containment and malformed-record validation incomplete — AURA accepted missing/invalid severity and noncanonical finding ID; KRI accepted non-finite 1e999; both accepted registry ancestor-directory symlink outside the repository.

## Mandatory independent-review requirements

- MIR-001: Independent adversarial review (ChatGPT via the authorised workflow) is mandatory at significant checkpoints; the implementer is never the reviewer.
- MIR-002: Exact reviewer finding definitions are stored in reviews/intake/ at intake and must not be redefined, summarised away, or reconstructed from conversational context.
- MIR-003: A remediation claim for a REV016-or-later finding requires a stored reviewer report file, its sha256 digest, and a finding inventory matching the registry REV ids, checked by tools/engineering/review_intake_check.py.
- MIR-004: Evidence before completion claims: NOT_TESTED, UNVERIFIED and BLOCKED are never PASS; failing-before evidence is recorded before a fix is claimed.
- MIR-005: Registry synchronisation is performed by the coordinator; remediation packets do not edit registry files to close their own findings.

# GOV-REV-018 — independent review intake (stored reviewer report)

Score: 77/100. Exact canonical definitions as supplied in the
GOV-REV-018 fresh audit brief; do not redefine. Durable intake
record for REV018 remediation (REV016-004 mechanism, hardened by
REV018-001..003): later packets work from these stored
definitions, not conversational context. REV019 definitions do
not exist yet and are not invented here.

## Findings

- REV018-001 (P0): review-intake authenticity and canonical
  definition substitution. Independently reproduced: both intake
  checkers accepted coordinated substitution of reviewer report,
  finding definitions and digests, and accepted downgrading a P0
  finding to P1. AURA accepted an arbitrary replacement finding
  definition.
- REV018-002 (P0): mandatory independent-review requirements can
  be neutralised. AURA accepted explicitly disabling mandatory
  independent-review requirements.
- REV018-003 (P1): intake path containment and malformed-record
  handling.

## Mandatory independent-review requirements

Structured form: `mandatory_independent_review_requirements` in
intake.json (MIR-001..MIR-005, each mandatory and enabled); the
canonical minimum is pinned in
tools/engineering/review_intake_check.py and cannot be disabled,
emptied or weakened by an intake record.

- MIR-001: Independent adversarial review (ChatGPT via the
  authorised workflow) is mandatory at significant checkpoints;
  the implementer is never the reviewer.
- MIR-002: Exact reviewer finding definitions are stored in
  reviews/intake/ at intake and must not be redefined,
  summarised away, or reconstructed from conversational context.
- MIR-003: A remediation claim for a REV016-or-later finding
  requires a stored reviewer report file, its sha256 digest, and
  a finding inventory matching the registry REV ids, checked by
  tools/engineering/review_intake_check.py.
- MIR-004: Evidence before completion claims: NOT_TESTED,
  UNVERIFIED and BLOCKED are never PASS; failing-before evidence
  is recorded before a fix is claimed.
- MIR-005: Registry synchronisation is performed by the
  coordinator; remediation packets do not edit registry files to
  close their own findings.

# Independent-review intake (REV016-004, hardened REV018-001..003)

Mandatory independent-review requirements were repeatedly lost
between review packets because the reviewer report and its finding
inventory were not stored durably in-repo. From GOV-REV-016 onward
every independent review is intaken here before its findings are
worked:

```
reviews/intake/GOV-REV-<nnn>/
  report.md     stored reviewer report (exact finding definitions)
  intake.json   {review_id, score, report, report_sha256,
                 findings: [{id, severity, definition}, ...],
                 mandatory_independent_review_requirements:
                   [{id, mandatory, enabled}, ...]}
```

`tools/engineering/review_intake_check.py` (run by
`make engineering-check`) fails the gate when:

- **Authenticity (REV018-001):** the record does not match the
  canonical pin in the checker code
  (`CANONICAL_INTAKE_PINS`: score, stored-report sha256, and each
  finding's severity and definition sha256). Coordinated
  substitution of report + definitions + digests inside
  `reviews/intake/`, arbitrary replacement definitions, severity
  downgrades, deleting a pinned intake, or intaking an unpinned
  review all fail. Pinning a new review is a deliberate,
  separately reviewed edit of the checker constant — an intake
  record cannot authenticate itself. Trust boundary: a change
  that also rewrites the pin constant in the same commit is a
  visible code-review trust decision; no in-repo checker can
  authenticate its own code.
- **Mandatory requirements (REV018-002):** the canonical minimum
  MIR-001..MIR-005 is not carried structurally with
  `mandatory`/`enabled` exactly true, or unknown fields (e.g.
  `independent_review_required: false`) try to disable them:
  - MIR-001 independent adversarial review is mandatory at
    significant checkpoints; the implementer is never the reviewer.
  - MIR-002 exact finding definitions are stored at intake and
    never redefined or reconstructed from conversational context.
  - MIR-003 a remediation claim requires the stored report, its
    digest, and an inventory matching the registry REV ids,
    checked by this checker in `engineering-check`.
  - MIR-004 evidence before claims; NOT_TESTED/UNVERIFIED/BLOCKED
    are never PASS; failing-before evidence is recorded first.
  - MIR-005 registry synchronisation is coordinator-owned;
    remediation packets do not edit registry files to close
    their own findings.
- **Containment/malformed (REV018-003):** intake paths escape
  `reviews/intake/<GOV-REV-nnn>/` (traversal, absolute paths,
  symlink components, extra files, a report not named exactly
  `report.md`), or records are malformed (strict JSON with
  duplicate-key rejection, exact key sets and types). Malformed
  input fails closed; the checker never crashes and never passes.
- the finding inventory does not match the registry REV ids for
  that review (exact ids; a lone aggregate `REV<nnn>` registry
  placeholder is accepted only while the coordinator sync of the
  exact ids is pending, and a partial exact sync fails);
- a registry REV finding from GOV-REV-016 onward has no intake
  record covering it. Reviews before GOV-REV-016 predate this
  mechanism and are exempt by epoch, not by omission: the epoch
  is the `INTAKE_REQUIRED_FROM` constant in the checker.

Registry files (`reviews/findings/*`) remain coordinator-owned;
intake never edits them.

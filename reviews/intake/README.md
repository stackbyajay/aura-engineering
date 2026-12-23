# Independent-review intake (REV016-004)

Mandatory independent-review requirements were repeatedly lost
between review packets because the reviewer report and its finding
inventory were not stored durably in-repo. From GOV-REV-016 onward
every independent review is intaken here before its findings are
worked:

```
reviews/intake/GOV-REV-<nnn>/
  report.md     stored reviewer report (exact finding definitions)
  intake.json   {review_id, score, report, report_sha256,
                 findings: [{id, severity, definition}, ...]}
```

`tools/engineering/review_intake_check.py` (run by
`make engineering-check`) fails the gate when:

- an intake record is missing, malformed, or its stored report is
  missing / digest-mismatched / does not carry every inventoried
  finding id and severity;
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

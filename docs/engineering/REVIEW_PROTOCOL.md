# Review Protocol
G0-G4 checkpoints, separate ChatGPT session per project, evidence-first packet (see ENGINEERING_FRAMEWORK.md).
Findings tracked with IDs/severity/states; disputed findings get reproduction + counter-evidence, then Ajay escalation.

## Review intake (REV016-004)
Every independent review from GOV-REV-016 onward is stored in-repo under `reviews/intake/GOV-REV-<nnn>/` (reviewer report + sha256 digest + exact finding inventory in `intake.json`) before its findings are worked. `make engineering-check` runs `tools/engineering/review_intake_check.py` and fails if a registry REV finding lacks an intake record, a stored report is missing/digest-mismatched, or inventory and registry REV ids disagree. See `reviews/intake/README.md`.

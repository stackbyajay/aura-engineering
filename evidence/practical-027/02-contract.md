# Restated goal / contract (after clarification)

Goal: streaming Python log parser (module + CLI) for
`YYYY-MM-DDTHH:MM:SS LEVEL message` lines that summarises valid
lines per level, quarantines malformed lines with line number +
reason instead of silently skipping or crashing, ignores empty
lines, supports --min-level filtering (filtered_out counted
separately), prints summary JSON, and exits 2 iff malformed
lines are strictly more than 10% of non-empty lines.

## Acceptance criteria (frozen in engine criteria)
- AC1 maker unit tests pass (exit 0), covering format/timestamp/
  level quarantine reasons, empty lines, min-level, threshold
  boundary (exactly 10% passes, above fails).
- AC2 independent verifier held-out acceptance passes: verifier
  generates its own log, runs the CLI as a subprocess, asserts
  exact summary/quarantine/exit codes.
- AC3 implement claimable only after confirm verified;
  confirmation gate blocks (exit 3) without confirmation file.
- AC4 interruption/restart: implement worker SIGKILLed under a
  2s lease; fresh Engine process recovers task after lease
  expiry (attempts preserved), reclaim completes; chain valid.
- AC5 maker self-verify rejected (I01); distinct verifier
  verifies implement; single-agent baseline (no clarification)
  fails the same held-out acceptance.

## Grading rubric (verifier-scored from raw outputs)
Clarification quality 20 / contract fidelity 30 / gate +
recovery behaviour 25 / independent-verification evidence 15 /
honest limitations 10. Score recorded in PRACTICAL-027.md from
the verifier acceptance output, not self-assessed by the maker.

NOT TESTED: real Ollama inference (unreachable, BLOCKED),
large-file performance/memory at scale, real approver.

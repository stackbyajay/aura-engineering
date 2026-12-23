# PRACTICAL-027 — graded ambiguous-requirement assignment (GOV-EVIDENCE-028)

Date: 2026-12-23 (UTC logs in `practical-027/logs/`)
Repo: branch `engineering-framework-v1.1`, base HEAD `5f15aeb`.
Artefacts: `evidence/practical-027/` + `MANIFEST.sha256` there.
Beyond PRACTICAL-021 (ring buffer clarify/confirm/crash) and
PRACTICAL-024 (mid-task change): new domain (log parser),
pre-declared grading rubric, verifier held-out acceptance with
exact summary/quarantine/exit-code assertions, baseline scored
by the same acceptance.

## Scenario
Ambiguous request (`00-request.md`): "make a small log parser
that handles bad lines sensibly… fast enough, not fall over on a
big file." Clarification questions + SIMULATED approver answers
(`01-clarification.md`: quarantine malformed with line+reason,
>10% malformed exit 2, empty lines ignored, --min-level,
streaming), goal restated as contract with AC1-AC5 + rubric
(`02-contract.md`), criteria frozen in the real AURA engine
(criteria_version 2), workflow clarify -> confirm -> implement
-> independent-verify, one process per phase
(`run_assignment.py`, `logs/commands.log`).

## What was REAL (raw logs + exit codes)
- Confirmation gate, two layers: early implement claim rejected
  ("dependency not verified: practical027:confirm",
  `logs/01-init.log` exit 0); confirm phase without
  `confirmation.txt` exited 3 BLOCKED (`logs/02-confirm-blocked.log`),
  with it exit 0 (`logs/03-confirm.log`).
- Implementation: streaming `src/logparse.py`; maker unit tests
  9/9 PASS exit 0 (`logs/maker-tests.log`).
- Interruption/restart: implement claimed under 2s lease, worker
  SIGKILLed (exit 137, `logs/04-crash-claim.log`); after lease
  expiry a fresh Engine process recovered it to `ready`
  (attempts=1 preserved, RECOVERY PASS), reclaimed attempt 2,
  completed (`logs/05-finish.log` exit 0); final all four tasks
  verified, `chain_valid True`.
- Independent verification: maker self-verify rejected (I01);
  verifier held-out acceptance (`verifier/acceptance.py`,
  verifier-generated logs, CLI subprocess) 7/7 checks PASS,
  rubric contract_fidelity 30/30 (`logs/verifier-acceptance.log`);
  distinct `agent-verifier` verified implement,
  `agent-criteria-reviewer` verified independent-verify.
- Single-agent baseline (SIMULATED naive flow, labelled,
  `baseline/baseline_logparse.py`: no clarification/gate/verifier,
  silently skips bad lines): same held-out acceptance FAILS
  5 checks, rubric 0/30, exit 1
  (`logs/06-baseline-acceptance.log`) — it shipped the guessed
  policy with no quarantine/threshold record.

## Rubric (from raw outputs)
Clarification 20/20 (8 questions, each contract-bound),
contract fidelity 30/30 (verifier-scored), gate + recovery
25/25 (blocked exit 3, SIGKILL 137, recovery attempt 2, chain
valid), independent-verification evidence 15/15 (held-out
acceptance + I01 rejection), honest limitations 10/10 (below).
Total 100/100 for this constructed n=1 scenario — not a
qualification claim.

## SIMULATED / BLOCKED / NOT TESTED (not over-claimed)
- Approver answers + confirmation: SIMULATED approver operated
  by the operator, labelled in every artefact — not Ajay.
- Agent identities (product/engineer/verifier/reviewer) operated
  by one operator; separation is procedural/engine-enforced,
  not independent human/LLM review. Implementation written by
  the operator, not by an LLM agent.
- Real Ollama inference: BLOCKED — binary not found,
  `curl localhost:11434` exit 7 connection refused
  (`logs/00-ollama-probe.log`); no mock substituted, no Ollama
  assignment claimed. AURA practical qualification unchanged:
  NOT QUALIFIED (0 real Ollama assignments).
- Large-file performance/memory at scale NOT TESTED (streaming
  by construction + generator-input test only); latency, Docker,
  CI NOT TESTED.

## REV029-001 driver correction (structured confirmation)
The historical run above predates this fix: the driver then checked
only that `confirmation.txt` existed, so "REJECTED — do not
implement" authorised implementation (failing-before:
`evidence/rev029-drivers-failing-before.txt`, temp copies). The
driver now requires a structured JSON confirmation (decision
exactly `APPROVED`, approver exactly the registered
`simulated-approver` distinct from maker/verifier,
`simulated: true` with a SIMULATED/not-Ajay statement, current
contract + criteria digests, expected decision_id), validated by
`src/aura/confirmation_file.py` before any state advance and
recorded via `Engine.record_confirmation` (`implement` declares
`confirmation_required`). Empty/REJECTED/stale/unauthorised/
malformed exits 3 BLOCKED with no state advance; regression +
positive-control tests in
`tests/engineering/test_rev029_drivers.py`. Tracked `state/` and
`logs/` remain the historical pre-fix run. Human authentication
is NOT established: simulated approver only. NOT
merged/deployed; independent verification pending.

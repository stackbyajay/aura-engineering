# PRACTICAL-024 — mid-task requirement change + baseline (GOV-EVIDENCE-024)

Date: 2026-12-23 (UTC logs in `practical-024/logs/00-environment.log`)
Repo: branch `engineering-framework-v1.1`, HEAD
`6d148203b1451edf75eb174847a11d515b37465f`. No commit/push/merge/deploy;
artefacts untracked under `evidence/practical-024/`. Registry/intake
pins and `evidence/PRACTICAL-021*` untouched.

## Scenario
Small real task: C11 int16 audio ring buffer. Contract v1
(`practical-024/01-contract-v1.md`): fail-on-full, oldest preserved.
Implemented and v1 tests passing (10/10) with implement claimed but
NOT completed — then a mid-task change
(`02-change-request.md`, SIMULATED approver injected by operator):
overflow becomes DROP-OLDEST + dropped counter for a live monitor.
Contract v2 restated in `03-contract-v2.md` with invalidated v1
criteria listed. Executed through the real AURA engine
(`run_assignment.py`, one process per phase): workflow
clarify -> confirm-v1 -> implement, then restate-v2 -> reconfirm-v2
-> implement-v2. Engine global criteria frozen via
`change_criteria` (reviewed by `agent-criteria-reviewer`): contract
v1 = engine criteria_version 2, contract v2 = criteria_version 3.

## What was REAL (executed, raw logs + exit codes in `logs/`, `commands.log`)
- Change detected/restated: change digest != contract-v1 digest,
  goal restated as contract v2, invalidated criteria listed
  (`logs/02-change.log`, exit 0).
- Contract updated/versioned + old criteria invalidated by engine:
  `change_criteria` v2 moved verified clarify/confirm-v1 to
  done+stale_criteria and running implement to running+stale;
  completing the superseded v1 implement was rejected
  ("dependency not verified: practical024:confirm-v1").
- Re-confirmation gate enforced two layers: early implement-v2 claim
  rejected ("dependency not verified: practical024v2:reconfirm-v2");
  reconfirm phase without `confirmation-v2.txt` exited 3 BLOCKED
  (`logs/03-reconfirm-blocked.log`), with it exit 0
  (`logs/04-reconfirm.log`). Implementation was blocked until then.
- Completion verified against NEW criteria only: v2 gcc
  `-std=c11 -Wall -Wextra -Werror` exit 0, v2 unit tests 13/13 PASS
  exit 0 (drop-oldest, surviving FIFO, dropped counter exact, burst
  overwrite); v1 test against v2 code FAILS exit 1 (5/10, superseded
  criteria no longer met); maker self-verify rejected (I01);
  distinct `agent-verifier` verified implement-v2
  (`logs/05-finish.log`, exit 0). Final: restate/reconfirm/
  implement-v2 verified, old implement running+stale (never
  completed, 86400s lease disclosed in driver), `chain_valid True`,
  27 hash-chained events; fresh-process restart loads state, chain
  still valid (`logs/06-restart.log`, exit 0).

## Defect found (real, reproduced)
After `change_criteria` invalidates a verified dependency chain, a
fresh Engine process cannot load persisted state: I03 "active but dep
not verified" (`check_state` exempts stale_artifact, not
stale_criteria), and Engine exposes no cancel/supersede wrapper
(`InvariantMachine.cancel` exists, not on Engine). Reproduced
standalone in `defect_repro.py` (`logs/07-defect-repro.log`, exit 0 =
defect reproduced). Workaround used in the main run, disclosed in
driver and verdict reasons: superseded clarify/confirm-v1 re-verified
in dependency order with fresh evidence marking them historical/
superseded, not v1 authorisation. Without it the workflow bricks on
restart — a genuine gap for mid-task changes, not hidden.

## Single-agent baseline (SIMULATED / single-operator, labelled)
`baseline/run_baseline.py`: same task, same change file offered, but
no clarification/confirmation/criteria-versioning/invalidation gate
and no distinct verifier; by construction it never reads the change
file (visible in source). Observable difference: baseline built v1,
v1 tests 10/10, SELF-APPROVED and DONE under the old requirement
(`logs/08-baseline.log`, exit 0); v2 acceptance against the
baseline-shipped v1 source FAILS exit 1 (7/13;
`logs/09-baseline-v2-acceptance.log`). I.e. it shipped the wrong/old
requirement with no invalidation record. Honest limits: scripted
naive flow run by the same operator, not an independent agent/LLM;
n=1 constructed scenario; a baseline instructed to watch for changes
could behave differently; no cost/time/quality comparison claimed.

## What was SIMULATED (not real, do not over-claim)
- Clarification answers, both confirmations and the change request:
  SIMULATED approver (labelled in contract/change/confirmation files
  and task outputs) — not Ajay, not a real user session. The change
  file was pre-authored by the operator and only read at the change
  phase.
- Agent identities (product/engineer/verifier/criteria-reviewer/
  orchestrator) all operated by one operator/script. Identity
  separation, criteria-review and no-self-approval are real engine
  checks; independent human/LLM review is NOT demonstrated.

## NOT TESTED / BLOCKED
- Real Ollama inference: NOT TESTED. Single reachability check
  `curl -sS -m 3 http://localhost:11434/api/tags` exit 7, HTTP 000
  (`logs/00-environment.log`). REAL mode BLOCKED per
  `src/aura/llm.py` (code inspected; not executed this packet since
  reachability already failed); no mock downgrade, no model
  installed, no mock output presented as LLM work.
- Latency: NOT TESTED (no timing measurement). Thread-safety:
  NOT TESTED/not claimed — buffer is caller-serialised only;
  concurrent drop-oldest SPSC is not implemented or claimed.
  Kernel/RTOS/hardware, MPMC, multi-channel/float: NOT TESTED.
- Restart-after-criteria-change without the re-verify workaround:
  FAILS (defect above), not PASS.

## Reproduce
```bash
cd evidence/practical-024
rm -rf state/* logs/* confirmation-v2.txt   # fresh run only
python3 run_assignment.py init      # v1 claimed, tests pass, mid-task
python3 run_assignment.py change    # invalidation + gate rejection
python3 run_assignment.py reconfirm # exit 3 until confirmation-v2.txt
# create confirmation-v2.txt (simulated approver), then:
python3 run_assignment.py reconfirm
python3 run_assignment.py finish
python3 run_assignment.py restart
python3 defect_repro.py             # exit 0 = defect reproduced
python3 baseline/run_baseline.py 02-change-request.md
```
Existing repo suite: `make test` exit 0, 327 tests OK
(`logs/10-existing-tests.log`; RESULT: FAIL lines there are
fault-injection fixture output inside passing tests). Secret-scan
and sha256sums: `logs/11-supplementary.log`. No repo source modified.

## Packet028 correction (REV028-001)
The header above records the original run: artefacts were untracked,
so a branch/archive packet omitted this whole tree -- including
`src/test_v1.c` and `src/test_v2.c` -- and the C reproduction failed
for the reviewer. The tree is now tracked in git with
`MANIFEST.sha256` (compiled `logs/test_*` binaries and
`state/state.lock` excluded; they are rebuilt/recreated).
`tools/engineering/practical_evidence_check.py` (wired into
`make engineering-check`) fails closed if a referenced practical
source is missing, unlisted in the manifest, hash-mismatched or
untracked. Exact C reproduction from the repo root:

```bash
gcc -std=c11 -Wall -Wextra -Werror -O2 -o /tmp/test_v1 \
  evidence/practical-024/src/v1/audio_ring.c \
  evidence/practical-024/src/test_v1.c
/tmp/test_v1          # expect: v1 tests: 10/10 PASS, exit 0
gcc -std=c11 -Wall -Wextra -Werror -O2 -o /tmp/test_v2 \
  evidence/practical-024/src/v2/audio_ring.c \
  evidence/practical-024/src/test_v2.c
/tmp/test_v2          # expect: v2 tests: 13/13 PASS, exit 0
(cd evidence/practical-024 && sha256sum -c MANIFEST.sha256)
```
Re-verified 2026-12-23 in packet028: both gcc exit 0, both tests
exit 0. Approver remains SIMULATED (above); real Ollama remains
NOT TESTED.

## REV029-001 driver correction (structured confirmation)
The historical run above predates this fix: the driver then checked
only that `confirmation-v1.txt`/`confirmation-v2.txt` existed, so
"REJECTED — do not implement" authorised v1 implementation
(claimed in `init`) and v2 re-confirmation (failing-before:
`evidence/rev029-drivers-failing-before.txt`, temp copies). The
driver now requires structured JSON confirmations for both gates
(decision exactly `APPROVED`, approver exactly the registered
`simulated-approver` distinct from maker/verifier,
`simulated: true` with a SIMULATED/not-Ajay statement, current
v1/v2 contract + criteria digests, expected decision_id; the
genuine v1 confirmation replayed as v2 is stale and blocks),
validated by `src/aura/confirmation_file.py` -- v1 before any
state is created -- and recorded via
`Engine.record_confirmation` (`implement`/`implement-v2` declare
`confirmation_required`). Empty/REJECTED/stale/unauthorised/
malformed exits 3 BLOCKED with no state advance; regression +
positive-control tests in
`tests/engineering/test_rev029_drivers.py`. Tracked `state/` and
`logs/` remain the historical pre-fix run. Human authentication
is NOT established: simulated approver only. NOT
merged/deployed; independent verification pending.

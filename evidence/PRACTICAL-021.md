# PRACTICAL-021 — practical AURA qualification (GOV-EVIDENCE-021)

Date: 2026-12-23 (UTC logs in `practical-021/logs/00-environment.log`)
Repo: branch `engineering-framework-v1.1`, HEAD
`baefcbf91b56a42ada6852cc8683734e3d33aea1`. No commit/push/merge/deploy
was made; all artefacts are untracked under `evidence/practical-021/`.
REV022 definitions do not exist yet and none are invented here.

## Assignment
Ambiguous request: "Make a low-latency audio ring buffer."
Clarification questions, simulated answers, restated goal and acceptance
criteria: `practical-021/01-clarification.md`. Executed through the real
AURA engine (`src/aura/engine.py` via `practical-021/run_assignment.py`,
one process per phase) as workflow `practical021`:
clarify (product) -> confirm (product, deps clarify) ->
implement (engineering, deps confirm), verified by `agent-verifier`.
The AURA CLI was also exercised for real (`doctor`, `submit`;
`logs/00-environment.log`).

## What was REAL (executed, raw logs + exit codes recorded)
- Confirmation gate, two layers: early `implement` claim before confirm
  verified was rejected by the engine ("dependency not verified:
  practical021:confirm", `logs/01-init.log`, init exit 0); confirm phase
  without `confirmation.txt` exited 3 BLOCKED
  (`logs/02-confirm-blocked.log`), with it exit 0 (`logs/03-confirm.log`).
- C11 SPSC int16 ring buffer (`src/spsc_ring.{h,c}`): power-of-two
  capacity, full capacity usable, fail-on-full/no overwrite, C11 atomics
  acquire/release, no allocation/locks after init.
  `gcc -std=c11 -Wall -Wextra -Werror -O2` exit 0, no warnings
  (`logs/gcc.log`); unit tests exit 0, 10/10 PASS incl. empty/full edges,
  FIFO after full, 100k interleaved wraparound sequence
  (`logs/unit-tests.log`), standalone rerun exit 0
  (`logs/06-supplementary.log`).
- Interruption/restart recovery: implement claimed with 2s lease, worker
  process SIGKILLed (shell exit 137, `logs/04-crash-claim.log`); after
  lease expiry a fresh Engine process recovered the task to `ready`
  (attempts=1, assignee cleared, `recovered` chain event), reclaimed as
  attempt 2 and completed (`logs/05-finish.log`, finish exit 0).
- Maker != verifier enforced: maker self-verify rejected (I01);
  distinct `agent-verifier` verified all three tasks; final statuses all
  `verified`, `chain_valid True`, 15 hash-chained evidence events
  (`state/evidence.jsonl`, `state/state.json`; sha256sums in
  `logs/06-supplementary.log`).

## What was SIMULATED (not real, do not over-claim)
- Clarification answers and the confirmation were supplied by a
  SIMULATED approver (labelled in `01-clarification.md`,
  `confirmation.txt` and task outputs) — not Ajay, not a real user
  session, not human approval.
- Agent identities (product/engineer/verifier/orchestrator) were all
  operated by one operator process/script. Identity separation and
  no-self-approval are real engine checks; independent human or LLM
  review is NOT demonstrated.
- The interruption was a deliberate SIGKILL of the claiming worker, not
  an unplanned crash/power loss.

## NOT TESTED / BLOCKED
- Real Ollama inference: NOT TESTED. `curl http://localhost:11434/api/tags`
  exit 7 (connection refused), `OllamaClient.available()=False`, REAL
  mode correctly BLOCKED with no mock downgrade
  (`logs/00-environment.log`). No model was installed; no mock output
  was presented as LLM work.
- Latency: NOT TESTED. No timing measurement was taken, so no
  "low-latency" number is claimed.
- ThreadSanitizer: BLOCKED in this VM (runtime exit 66, "unexpected
  memory mapping", `logs/06-supplementary.log`) — data-race freedom is
  NOT TESTED by TSan. A supplementary real two-thread producer/consumer
  sequence test (200k samples, outside the verified task output)
  passed without the sanitizer (gcc exit 0, test exit 0, same log);
  that checks FIFO sequence under real threads, not race freedom.
- Kernel/RTOS/hardware, MPMC, multi-channel/float samples, upstream
  posting, deployment: NOT TESTED / not attempted.

## Reproduce
```bash
cd evidence/practical-021
python3 run_assignment.py init        # gate rejection shown
python3 run_assignment.py confirm     # exit 3 until confirmation.txt exists
python3 run_assignment.py crash-claim # SIGKILL, exit 137; wait >2s
python3 run_assignment.py finish      # recovery, gcc, tests, verify
```
Note: re-running against the existing `state/` is not a fresh run;
delete `state/`, `confirmation.txt` and `logs/test_*` first for a clean
reproduction. Existing repo test suite: `make test` exit 0, 308 tests
OK (`logs/07-existing-tests.log`; RESULT: FAIL lines in that log are
fault-injection fixture output inside passing tests, not suite
failures). No repo source was modified (`git status` shows only the
new untracked evidence paths).

## Packet028 correction (REV028-001)
The header above records the original run: artefacts were untracked,
so a branch/archive packet omitted this whole tree -- including
`src/test_spsc_ring.c` -- and the C reproduction failed for the
reviewer. The tree is now tracked in git with `MANIFEST.sha256`
(compiled `logs/test_*` binaries and `state/state.lock` excluded;
they are rebuilt/recreated). `tools/engineering/practical_evidence_check.py`
(wired into `make engineering-check`) fails closed if a referenced
practical source is missing, unlisted in the manifest, hash-mismatched
or untracked. Exact C reproduction from the repo root:

```bash
gcc -std=c11 -Wall -Wextra -Werror -O2 -o /tmp/test_spsc_ring \
  evidence/practical-021/src/spsc_ring.c \
  evidence/practical-021/src/test_spsc_ring.c
/tmp/test_spsc_ring   # expect: RESULT PASS all tests, exit 0
(cd evidence/practical-021 && sha256sum -c MANIFEST.sha256)
```
Re-verified 2026-12-23 in packet028: gcc exit 0, test exit 0
(10/10 PASS lines). Approver remains SIMULATED (above); real
Ollama remains NOT TESTED.

## REV029-001 driver correction (structured confirmation)
The historical run above predates this fix: the driver then checked
only that `confirmation.txt` existed, so an empty file -- and even
"REJECTED — do not implement" -- authorised implementation
(failing-before: `evidence/rev029-drivers-failing-before.txt`,
temp copies). The driver now requires a structured JSON
confirmation (decision exactly `APPROVED`, approver exactly the
registered `simulated-approver` distinct from maker/verifier,
`simulated: true` with a SIMULATED/not-Ajay statement, current
contract + criteria digests, expected decision_id), validated by
`src/aura/confirmation_file.py` before any state advance and
recorded via `Engine.record_confirmation` (`implement` declares
`confirmation_required`). Empty/REJECTED/stale/unauthorised/
malformed exits 3 BLOCKED with no state advance; regression +
positive-control tests in
`tests/engineering/test_rev029_drivers.py`. Tracked `state/` and
`logs/` remain the historical pre-fix run; a fresh run (delete
`state/` first, keep the structured `confirmation.txt`) uses the
new gate. Human authentication is NOT established: simulated
approver only. NOT merged/deployed; independent verification
pending.

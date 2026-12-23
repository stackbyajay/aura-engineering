# Baseline Evidence — Framework v1.1 (2026-12-23)

Environment: Linux VM, Python 3.12.3. Baseline commit
`d4307b401b754f00d71a65cda4f7f890dc308190` (branch
`engineering-framework-v1`, Framework v1.0.0, gates F01–F15).
Branch for this work: `engineering-framework-v1.1`. No merge, no deploy.

## Baseline rerun commands and actual results (before v1.1 changes)

```bash
git checkout d4307b4   # or engineering-framework-v1
make test              # PYTHONPATH=src python3 -m unittest discover -s tests -v
make engineering-check
python3 tools/engineering/quality_gate.py evidence/example-manifest.json --json
```

Actual baseline results:

- `make test`: **60 tests, 1 failure** —
  `test_defect_injection.test_seeded_defects_caught_and_perf_gate_trips`:
  seeded defects D1–D3 CAUGHT, controls PASS, but
  `P1-perf-regression clean_median=11219311 fps threshold=15221918 fps
  [0.5 x baseline 30443837 fps]`. Machine-dependent perf baseline recorded
  on faster hardware; **pre-existing, not a v1.1 regression**. Re-record
  with the benchmark's `--update-baseline` on target hardware (not done
  here — silently rebasing a perf gate is exactly what F14/F25 forbid).
- `make engineering-check`: **18 tests OK**.
- Example manifest gate: `PASS`, exit 0, framework 1.0.0.
- Flaky race found during v1.1 verification and confirmed at baseline:
  `test_concurrent_claim_single_winner` failed 2/10 runs at d4307b4
  (two claim winners). Root cause: `Engine._recover()` reset every
  `running` task to `ready` on load, unlocked, so concurrent Engine
  construction un-claimed the winner. Fixed in v1.1 (GOV-11): recovery
  only for expired leases, under lock. After fix: `tests.test_engine`
  20/20 consecutive runs OK.

## v1.1 results (this branch, before commit)

```bash
make engineering-check   # dependency-check + mutation-check + engineering tests
make test                # full suite
make quality-gate MANIFEST=evidence/example-manifest.json
python3 tools/engineering/dependency_check.py tests/engineering/fixtures/bad_deps; echo exit:$?
```

- dependency-check: PASS on real tree; negative fixture FAIL exit 1
  (non-stdlib `requests`, `engine→llm` forbidden, impure invariants,
  import cycle `aura.engine->aura.llm->aura.engine`).
- mutation-check: **8/8 mutants KILLED** (M1 I01, M2 I10, M3 I07, M4 I03,
  M5 I04, M6 I08, M7 F08, M8 F18). Note: M7 initially SURVIVED because the
  probe only asserted F08 was present; probe tightened with a
  clean-manifest negative assertion, then killed. Recorded honestly —
  that is the mutation check working as intended.
- engineering tests: **49 tests OK** (18 baseline + 15 gate F16–F30 +
  12 invariants/property + 4 dependency/mutation).
- full suite: **91 tests**. First v1.1 run: 1 failure, only the
  pre-existing machine-dependent perf gate above. Final verification run:
  **91 tests OK** (perf gate passed under lower load). The perf gate is
  therefore intermittent on this VM — recorded as such, not claimed as
  reliably green.
- NOT_TESTED: real Ollama inference, Docker build, CI, kernel build,
  hardware, VPS deploy (explicitly out of scope: no merge/deploy).
- Independent ChatGPT review: REVIEW_PENDING (implementer does not
  self-review). Verdict: CONDITIONAL GO for branch review, not release.

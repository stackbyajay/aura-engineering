# Governance (GOV) Findings Closure Matrix — Framework v1.1

Provenance: no GOV-* findings existed in this repo before v1.1 (searched
2026-12-23); rows below are governance gaps derived from the v1.0.0
baseline audit, not external reviewer findings. Closure rule (framework):
code change alone never closes a finding — status stays
FIXED_PENDING_VERIFICATION until independent review (ChatGPT, separate
session) + Ajay acceptance. Nothing here is VERIFIED_CLOSED yet.

| ID | Gap at baseline d4307b4 | Fix in v1.1 | Rerun evidence command | Status |
|---|---|---|---|---|
| GOV-01 | No baseline evidence record with rerun commands; perf-gate failure could be mistaken for regression | `BASELINE_V1_1.md` with exact commands/results incl. pre-existing perf failure | see BASELINE_V1_1.md | FIXED_PENDING_VERIFICATION |
| GOV-02 | Architecture described in prose only; layering unenforced | `ARCHITECTURE_MAP.md` + `dependency_check.py` (AST, stdlib-only, cycle + layering rules) | `make dependency-check` | FIXED_PENDING_VERIFICATION |
| GOV-03 | No negative fixture proving dependency rules bite | `tests/engineering/fixtures/bad_deps/` (cycle, forbidden, non-stdlib, impure invariants) asserted FAIL | `python3 tools/engineering/dependency_check.py tests/engineering/fixtures/bad_deps` (exit 1) | FIXED_PENDING_VERIFICATION |
| GOV-04 | Invariants I01–I10 implicit/scattered; cancelled, budget-restart, criteria-change, idempotency-conflict unimplemented | `src/aura/invariants.py` state machine + `check_state` audit | `python3 -m unittest tests.engineering.test_invariants -v` | FIXED_PENDING_VERIFICATION |
| GOV-05 | No property/state-sequence testing; only example tests | seeded random legal+illegal op sequences (30×60) asserting invariants, budget monotonicity, cancelled terminality | same as GOV-04 | FIXED_PENDING_VERIFICATION |
| GOV-06 | Test effectiveness unproven (tests could be theatre) | `mutation_check.py`: 8 mutants across I01/I03/I04/I07/I08/I10/F08/F18, probe must pass on original and fail on mutant | `make mutation-check` | FIXED_PENDING_VERIFICATION |
| GOV-07 | Quality gate stopped at F15; duplicate ids, impossible timing, mock-as-real claim, mandatory NOT_TESTED under GO, anonymous/stale review, metric arithmetic, budget reset, cancelled-as-complete, criteria-hash drift, idempotency conflict, expired lease, unverified deps, embedded secrets, score-overrides-fail all unchecked | gate extended F16–F30, each with a failing fixture test | `python3 -m unittest tests.engineering.test_quality_gate -v` | FIXED_PENDING_VERIFICATION |
| GOV-08 | `make engineering-check` ran gate tests only | now also runs dependency-check + mutation-check first | `make engineering-check` | FIXED_PENDING_VERIFICATION |
| GOV-09 | Independent review of the framework itself | review packet = this branch diff + BASELINE_V1_1.md; ChatGPT session not run by implementer | n/a — REVIEW_PENDING | OPEN |
| GOV-11 | Concurrent claim race: `_recover()` un-claimed live running tasks on Engine load (2/10 baseline failures, two winners) | recovery only for expired leases, under lock; recovery test semantics updated + live-task assertion | `for i in $(seq 20); do PYTHONPATH=src python3 -m unittest tests.test_engine; done` (20/20 OK) | FIXED_PENDING_VERIFICATION |
| GOV-10 | Real-integration qualification (Ollama/Docker/CI/kernel/hardware) | unchanged, honestly NOT_TESTED; no mock substituted | n/a | OPEN (NOT_TESTED) |

## Rerun commands (all)

```bash
git checkout engineering-framework-v1.1
make engineering-check          # dependency + mutation + engineering tests
make test                       # full suite (incl. engineering)
make quality-gate MANIFEST=evidence/example-manifest.json
python3 tools/engineering/dependency_check.py tests/engineering/fixtures/bad_deps; echo exit:$?  # expect 1
```

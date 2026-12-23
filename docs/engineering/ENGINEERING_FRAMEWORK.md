# AI Engineering Operating Framework v1.0.0
Owner: Ajay Kumar Nandam. Lead: Muse. Independent adversarial reviewer: ChatGPT.
Canonical spec shared by KRI and AURA; project adaptations in STATUS.md. KRI stays independently usable.

## Loop
DISCOVER→DEFINE→PLAN→BASELINE→IMPLEMENT→EXECUTE→VERIFY→REVIEW→CORRECT→REVERIFY→ACCEPTANCE_READY.
States: BLOCKED FAILED TIMED_OUT CANCELLED REVIEW_PENDING HUMAN_DECISION_REQUIRED.
Bounds: max 3 consecutive failed corrections, max 2 review rounds/increment, explicit timeouts/budgets, retry must change approach/evidence.

## Task contract (required per major task)
id, project, objective, user outcome, priority, scope, non-goals, dependencies, assumptions,
acceptance criteria (fixed before implementation; weakening needs independent review = F14),
required test levels, quality gates, authorised boundaries, budget, evidence, escalation, rollback.

## Test levels
L1 static/lint, L2 unit, L3 mock/synthetic, L4 real dependency, L5 e2e user workflow,
L6 recovery/concurrency, L7 deployment/operational, L8 hardware. Mock never labelled real (F03);
real tests never silently fall back to mock; skipped/failed/timeout stay visible.

## Honest status
PASS FAIL ERROR BLOCKED SKIPPED NOT_TESTED TIMED_OUT CANCELLED UNVERIFIED NOT_APPLICABLE.
Separate: implementation progress, execution progress (real numerator/denominator else indeterminate),
validation coverage, test success rate (passed/(passed+failed), N/A if none), integration qualification,
release readiness. Zero builds: success N/A, qualification NOT_TESTED (F04). No score overrides a mandatory gate.

## Evidence manifest
JSON validated by `tools/engineering/quality_gate.py <manifest> [--json]` (exit 0 PASS/1 FAIL/2 ERROR).
Fields: commit, verdict, implementer(+aliases), review_required, review{status,reviewer},
approvals{verifier,approver}, claims[{id,status,kind,evidence_ids,required_levels,regression_of,regression_test_id}],
evidence[{id,commit,result,exit_code,level,dependency_mode,integration_level,command,environment,started,completed,artifact}],
findings[{id,severity P0-P3,status,accepted_by}], metrics{executed,success_rate_percent,builds_executed,build_success_rate_percent},
execution{consecutive_failed_corrections,max_failed_corrections,budget_used,budget_limit,interrupted,state},
acceptance_criteria{weakened_during_implementation,change_reviewed_by}.
Evidence binds to exact commit (stale = F09). Redact secrets; no large artifacts in git.

## Findings
IDs KRI-REV-/AURA-REV-/FRAMEWORK-REV-NNNN. States OPEN CONFIRMED IN_PROGRESS FIXED_PENDING_VERIFICATION
VERIFIED_CLOSED DISPUTED DEFERRED ACCEPTED_RISK (human accepted_by required). Code change alone never closes.

## Review checkpoints
G0 requirements, G1 architecture, G2 complex debugging, G3 implementation, G4 release qualification.
Packet: commit, criteria, diff, commands+actual results, environment, real-integration evidence,
known failures, NOT_TESTED, limitations, disagreements, specific questions. Evidence before Muse's verdict.
Separate ChatGPT sessions per project. Unavailable => REVIEW_PENDING, never self-review substitute.
No self-approval incl. aliases/role changes (F08).

## Framework validation F01-F15
Executable fixtures in tests/engineering/test_quality_gate.py: F01 no-evidence completion, F02 missing real
integration, F03 mock-as-real, F04 zero-exec 100%, F05 failed-as-pass, F06 unresolved P0/P1, F07 missing review,
F08 self-approval, F09 stale evidence, F10 retry bound, F11 budget, F12 interrupted-complete,
F13 regression without test, F14 weakened criteria, F15 deployment without L7. Plus positive control.

## Scoring rubric (100)
Behaviour/persistence 10, contracts 10, loop/bounds 15, evidence 15, gates 15, adversarial review 10,
regression/learning 10, KRI qualification 7.5, AURA qualification 7.5. Documented intent != readiness.

## Commands
`make engineering-check` (gate self-tests), `make quality-gate MANIFEST=path`, `make evidence-check MANIFEST=path`.

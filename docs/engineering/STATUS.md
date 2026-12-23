# AURA Engineering Status
Framework v1.1.0 branch engineering-framework-v1.1 (from v1.0.0 d4307b4).
Baseline: 60 tests, 1 pre-existing machine-dependent perf-gate failure,
18 engineering tests OK; concurrent-claim race confirmed at baseline (2/10).
v1.1: invariants I01-I10 module + property tests, dependency check +
negative fixture, mutation check 8/8 killed, gate F16-F30, architecture
map, GOV closure matrix, claim-race fix (GOV-11). Engineering 49 tests OK;
full suite 91 tests (perf gate intermittent on this VM: failed baseline + first v1.1 run, passed final run).
Evidence: docs/engineering/BASELINE_V1_1.md, GOV_CLOSURE_MATRIX.md.
NOT_TESTED: real Ollama/Docker build/CI/kernel/hardware; VPS still v0.2.1,
nothing merged or deployed. Independent ChatGPT review REVIEW_PENDING.
Verdict: CONDITIONAL GO (branch ready for independent review; not release).

## Unreleased — Framework v1.1.0
- GOV-EVIDENCE-014 (independent adversarial probe of packet013; REV015 definitions unavailable, no REV015 IDs invented; findings IV-AURA-1..9 for coordinator mapping): provider key variants (providerName/llm_provider/...) cannot evade agreement; kernel/no-op relevance by shell-segment target parsing (echo kernel && make test, noop chains never qualify); artifact contract by content sniffing + camelCase declarations + count-schema variants; embedded self digest and source-prefix variants (parent_artifact/origin/inputArtifact) enforced; registry strict JSON/shape/duplicate-ID validation with idempotent regeneration; mutation KILLED requires whole trusted traceback chain + observed probe raise (mutant-invoked probe helper = ERROR); probe reason codes from .code attribute only (forged message/SystemExit = FAIL); stale evidence relabel (id/note/timestamp/caller criteria stamp) cannot restore verified; status() reloads persisted state and revalidates provider/kernel/artifact/audit (external change/tamper shows invalidated). NOT merged/deployed; independent re-score pending.
- GOV-EVIDENCE-013 (REV013/014, 75/100 NO-GO): fresh-evidence/compatibility-review rebinds task criteria so ordinary acceptance_binding() works after criteria revision (stale V1/five-field still rejected); idempotent registry regeneration/migration (tools/engineering/registry_sync.py, generate/migrate twice byte-identical, coordinator registry files untouched); mutation KILLED only for probe's own assertion code-object origin; probe_rev010 exact invariant codes per trial (I99 = FAIL); all provider identities must agree/be real and kernel-build requires a relevant kernel-build command (generic true/no-op never qualifies real); trusted artifact contract (strict JSON duplicate-key/NaN/Infinity rejection, non-empty-object schema, count fields non-negative int, status() revalidates and shows invalidated); embedded source digest must equal actual upstream digest and summary needs its own distinct output artifact. NOT merged/deployed; independent re-score pending.
- REV008: ONE authoritative atomic acceptance operation (`invariants.accept_task`, used by Engine.verify) validating principal identity closure (alias collisions rejected), always-required attempt+output+lease-generation binding, anchored non-empty complete evidence chain, contract/criteria binding, qualifying execution (provider-failure/mock-subclass output never verified), independent review and human acceptance; lease generations on claim/complete/heartbeat; tampered criteria-version audit; reason-specific mutation classification (KILLED/SURVIVED/ERROR/INVALID/TIMEOUT/NOT_RUN). Registry REV008-001..009 appended. NOT merged/deployed; independent review pending.
- Invariants I01-I10 state machine + property tests; dependency check + negative fixture; mutation check 8/8; quality gate F16-F30; architecture map; GOV closure matrix; concurrent-claim race fix (lease-expiry-only recovery). 49 engineering tests OK, full suite 91 tests (pre-existing perf gate intermittent on this VM). NOT merged/deployed; independent review pending.

## v0.5.0
- Explicit MOCK/REAL/FAULT_INJECTION modes, no silent downgrade; adversarial tests; CI workflow; qualification report.

# Changelog
## v0.4.0
Assignments 1-3 + improvements: lease/cycle/alias hardening, Ollama localhost LLM adapter with labelled mock fallback, paired baseline trials (team 2/2 vs single 0/2 defect catch), TSan PASS via setarch -R, synthetic kernel patch qualification (8/8 seeded, both majors). 35 tests PASS. NOT TESTED: real Ollama execution (not running in VM), real kernel/linux-next, hardware, Docker, CI.
## v0.3.0
Assignment 1 multi-agent execution engine: distinct agent invocations, dependency-gated tasks, hash-chained evidence log, handoff hashes, verifier rejection/rework, no self-approval, concurrency/idempotency/recovery/corrupt-state tests, firmware manifest validation workload. 26 tests PASS. NOT TESTED: real LLM agents inside engine, hardware, kernel build, Docker build, CI.
## v0.2.0
- MVP orchestrator CLI, persistent state, ring-buffer benchmark
## v0.1.0
- Phase 0 research and architecture
## v0.2.1
Validation hardening: atomic/quarantined state, input validation, edge tests (16), C/RTOS-sim/perf/kernel-source benchmarks, honest NOT TESTED list.
## Research update 2026-12-22
Best open-source projects/papers survey added (Paperclip, LangGraph, Temporal, OpenHands, SWE-agent, DORA, Team Topologies, kernel process, Zephyr Twister) with adopt/defer decisions.

## v0.2.2
ChatGPT-review P0: VPS deploy documented as verified, Docker hardened (non-root user, .dockerignore, slim copy), MIT licence added, CI notes with intended workflow, README About/status. Docker build + CI still NOT TESTED.

## Unreleased
- Assignment 2: C11 embedded audio pipeline benchmark (1M frames, overload, ASan/UBSan).

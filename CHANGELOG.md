# Changelog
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

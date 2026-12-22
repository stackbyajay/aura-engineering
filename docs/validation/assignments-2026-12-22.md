# Assignments 1-3 + improvements — 2026-12-22 (v0.4.0)

## Assignment 1 engine hardening
Lease (claim lease_seconds, heartbeat, expired-lease reclaim, complete-after-expiry
denied), dependency cycle/unknown/duplicate rejection, alias identity registry
(alias-resolved maker != verifier). Tests PASS.

## LLM worker adapter
`src/aura/llm.py`: Ollama localhost-only (localhost:11434, bounded retries/timeout,
invalid-response rejection), explicit labelled mock fallback (provider="mock" in
output, never presented as real). LLMWorker claims/completes; verifier is separate.
Ollama was NOT running in this VM (curl localhost:11434 unavailable), so real-LLM
execution is NOT TESTED here; mock path tested. On Ajay's Mac/VPS with Ollama up,
same code uses the real model.

## Baseline paired trials
`src/aura/baseline.py`, 2 paired trials, deterministic seeded-defect manifest:
team caught defect 2/2 before release (rework, 2 attempts); single-agent shipped
defect 2/2 (weak self-check). Measures process value, not LLM quality.

## Assignment 2 TSan
gcc TSan PASS under `setarch $(uname -m) -R` (ASLR off per-process):
10/10 x 200k frames, 1M frames, overload — zero race warnings.
Plain invocation fails ~90% with TSan "unexpected memory mapping" (VM ASLR
incompatibility, not a race). Clang TSan NOT TESTED (runtime not installed).
Makefile tsan target updated to use setarch -R when available.

## Assignment 3 kernel qualification (synthetic)
`src/aura/kernel_review.py`: 3 controlled series (correct ACCEPT / dependency
NEEDS_REBASE / buildable-defective REJECT), gcc -fsyntax-only build check,
8/8 seeded findings found incl. both majors, precision 1.0 on synthetic set.
NOT TESTED: real kernel tree, linux-next applicability, ASoC runtime/QEMU,
real KRI integration in this run, upstream (none attempted, by design).

## NOT TESTED overall
Real Ollama LLM execution (not running here), hardware/ALSA, Docker build, CI,
VPS redeploy of v0.4.0, real kernel build/runtime.

KRI local evidence (19 Dec runs, inspected read-only): real lore series apply +
base-pinned checkpatch + linux-next apply evidenced (wcd9378 PASS, Shikra,
AudioReach 25/25). No kernel compilation/hardware in KRI Phase 1; no cross-gcc
or kernel tree in this VM, so real build qualification remains NOT TESTED.

# EXEC-036 — Ollama autonomous AURA assignment (audio streaming buffer)

Date: 2026-12-23/24 IST. Branch `engineering-framework-v1.1`.
Artefacts: `evidence/exec-036/` (+ `MANIFEST.sha256` there).
Assignment: ambiguous request (`00-request.md`) → lead clarification →
SIMULATED approver answers (operator, not Ajay) → lead contract →
implementer C library → independent verification, all as tasks in the
real AURA engine (`exec036:clarify|contract|implement|verify`, distinct
agents, hash-chained evidence, `chain_valid True`, all 4 verified).
No scripted/fake model responses; code extracted verbatim from labelled
fenced blocks, never operator-edited. Transcripts (prompt+response,
tokens, seconds; no credentials, Gemini thoughtSignature not stored)
in `exec-036/transcripts/`.

## Provider reality (exact)

- Local VM initially had NO Ollama (no binary, no :11434). VPS
  qwen2.5:3b is private and was NOT accessed. Local install WAS
  feasible for a small model only: RAM available 206–1708 MB during
  the run, so qwen2.5:3b was not feasible locally. Ollama 0.40.25
  (1675 MB tar.zst; /tmp 512 MB tmpfs attempt failed, workspace
  scratch used, one transfer-close + resume) served on 127.0.0.1:11434
  with context 4096, parallel 1. Model qwen2.5:0.5b Q4_K_M, 397 MB,
  digest `a8b0c515…c67`. Full probe: `exec-036/logs/00-ollama-probe.log`.
  Scratch install + server removed after the run (not committed).
- 7 real model calls, 577.47 model-seconds, 6552 prompt + 8439 output
  tokens: 6× Ollama qwen2.5:0.5b, 1× Gemini `gemini-3.5-flash-lite`
  labelled **SUBSTITUTED** (implementer attempt 4, see below).
- AURA `LLMWorker`/`OllamaClient` not used: it exposes no generation
  options or token usage. Engine claim/complete/verify used directly;
  provider labelled in every task output. This is an adapter gap, noted.

## What happened per role (unscripted)

- Lead clarify (Ollama, 12.41 s, 157/126 tok): 10 questions covering
  format/capacity/overflow/underrun/threading/allocation/API/errors/
  testing — largely echoing the prompt's hint list. Gate APPROVED.
- Lead contract (Ollama, 88.97 s, 773/1200 tok, hit cap): POOR.
  Emitted buggy implementation despite "no code", omitted
  `audio_buf_free_space`, `reset()` freed caller storage, `available()`
  did pointer arithmetic. Operator gate checked only 3 API names →
  APPROVED: gate too weak (finding, recorded in log, not rewritten).
  Approver answers stayed authoritative for implementation.
- Implementer (Ollama qwen2.5:0.5b): 3 attempts, 3 rejections
  (amendment counter = 3). A1 (239 s, 2600 tok cap): copied the lead
  contract's buggy code, repetition loop, 1 unlabelled fence.
  A2 (78 s): one unlabelled block, semantically broken (no head/tail/
  count). A3 (123 s, cap): labelled header+test but no `.c`.
  Operator prompt amendments between attempts (drop poisoned contract
  text; distilled spec) are documented in `run_assignment.py`.
  Conclusion: 0.5b cannot perform this implementer role; this says
  nothing about VPS qwen2.5:3b (NOT TESTED here).
- Implementer attempt 4 (**Gemini SUBSTITUTED**, 8.28 s, 527/1656 tok):
  extracted h/c/test verbatim; gcc `-std=c11 -Wall -Wextra -Werror`
  clean; model test PASS; held-out acceptance (operator-written from
  approver answers BEFORE implementation, hash pre-committed in
  `logs/acceptance-precommit.sha256`, never shown to implementer)
  35/35 PASS incl. wrap-around, drop-newest overflow, partial write,
  NULL handling, capacity-1, 500-step interleaved vs reference queue.
  Extra operator run under ASan+UBSan: acceptance + model test PASS.
  Final code in `exec-036/src/`, test in `exec-036/tests/`.
- Verifier review (Ollama, 27.59 s, 1958/88 tok): `VERDICT: APPROVE`
  but shallow/generic with a vague edge-case caveat — weak evidence;
  the deterministic acceptance above is the substantive verification.
- Engine enforcement observed: maker self-verify rejected I01 on every
  attempt (`logs/self-verify-probe.log`); rejected task required new
  reassessment to re-claim; lead role rejected as reviewer (I01),
  distinct `agent-reviewer` verified the verify task.
- Runner defects found+recovered (documented in logs 04b/08b):
  empty `files_sha256:{}` output rejected IV-017 leaving task running
  (recovered via existing lease, then verifier rejection); lead-as-
  reviewer assumption wrong. Both fixed in `run_assignment.py`.

## Counters

model_calls 7 (ollama 6, gemini-SUBSTITUTED 1), implement_attempts 4,
amendments_rejections 3, compile_runs 2, test_runs 2 (attempts 1–3
failed extraction before compile; ASan runs extra, uncounted),
prompt_tokens 6552, output_tokens 8439, model_seconds 577.47.

## NOT TESTED / BLOCKED / not claimed

- VPS Ollama qwen2.5:3b: NOT TESTED (private, no access from lane).
  Whether 3b can do lead/implementer/verifier roles remains open.
- Real SPSC concurrency (threads/ISR, memory ordering): NOT TESTED —
  single-threaded semantics only, per contract.
- Hardware/RTOS/kernel, Docker, CI: NOT TESTED. No merge, no deploy.
- Approver was SIMULATED (operator); gate verifications operator-
  operated distinct agents; separation is engine-enforced identity,
  not independent human review. ChatGPT adversarial review: NOT done
  in this lane (REVIEW PENDING if required by framework gates).
- AURA practical qualification: this is the first real local-Ollama
  assignment run, but implementer success required SUBSTITUTED Gemini,
  so an all-Ollama autonomous assignment is still NOT QUALIFIED.

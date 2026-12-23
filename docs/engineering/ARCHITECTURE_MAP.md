# AURA Architecture Map (Framework v1.1)

Executable counterpart: `tools/engineering/dependency_check.py`
(`make dependency-check`) fails the build if this map is violated.
Negative fixture: `tests/engineering/fixtures/bad_deps/` (cycle +
forbidden import + non-stdlib import + impure invariants).

## Modules and layers

| Module | Responsibility | May import | Must not import |
|---|---|---|---|
| `src/aura/invariants.py` | I01–I10 state machine + pure audit `check_state` | stdlib only | any `aura.*` (pure) |
| `src/aura/manifest.py` | firmware manifest validation | stdlib only | any `aura.*` |
| `src/aura/confirmation_file.py` | structured confirmation-file validation for practical drivers (REV029-001); records via the engine gate passed in, imports no engine code | stdlib only | any `aura.*` |
| `src/aura/engine.py` | multi-agent execution, anchored hash-chained evidence log, lease generations, principal registry; verify delegates to `invariants.accept_task` | stdlib, `invariants` | `llm`, `cli`, `workload` |
| `src/aura/llm.py` | Ollama (localhost-only) / mock / fault modes | stdlib | `engine`, `cli`, `workload` |
| `src/aura/baseline.py`, `kernel_review.py` | paired trials, synthetic kernel qualification | stdlib | `cli`, `workload` |
| `src/aura/workload.py` | demo workflow driver | `engine`, `manifest` | `cli` |
| `src/aura/cli.py`, `__main__.py` | CLI entry | `engine`, `llm`, … | — |
| `tools/engineering/quality_gate.py` | evidence-manifest gate F01–F30 | stdlib only | `aura.*` (gate independence) |
| `tools/engineering/dependency_check.py` | this map, enforced | stdlib only | `aura.*` |
| `tools/engineering/mutation_check.py` | mutant-kill proof for invariants/gate | stdlib only | `aura.*` |

Global rules: stdlib only in `src/aura` + `tools/engineering`; no import
cycles. Rationale: the gate must not share code (or bugs) with the thing it
gates; invariants stay pure so they can audit any state dict, including
engine state, without coupling.

## Task state machine (invariants.py)

```
pending --claim(deps verified, I03)--> running --complete(assignee, lease
  ^                                      |  valid I04, new output I06)--> done
  |                                      |                               |
  ready (lease expired/reclaimed)        |              verify(maker!=verifier I01,
  ^                                      |               evidence PASS I02,
  rejected --claim(reassessment I06)-----+               real-if-required I10)
  ^                                                              |
  +------------------- verify(reject) ------------------- verified (terminal)
any non-terminal --cancel--> cancelled (terminal, I05; stale ops rejected)
```

Cross-cutting: budget monotonic + restart-persistent (I07), idempotency
keys bound to payload hash (I08), criteria frozen by hash, change needs
independent review (I09). `check_state(state)` audits a persisted dict
without trusting the transitions that produced it.

## Data / evidence flow

objective → task contract (criteria hash frozen, I09) → submit
(idempotency key, I08) → claim (deps+lease) → complete (output+evidence,
hash-bound) → independent verify → evidence manifest → quality gate
F01–F30 → review packet (G0–G4) → human acceptance. Mock evidence is
labelled `dependency_mode=mock` end-to-end and can never satisfy a
real-integration claim (I10/F03/F18).

## Known gaps (honest)

- REV008: `engine.py` verify delegates to `invariants.accept_task`, the
  ONE authoritative atomic acceptance operation (principal, task/attempt,
  lease generation, output hash, contract/criteria binding, evidence
  completeness incl. anchored chain, qualifying execution, independent
  review, human acceptance). Claim/complete lease-generation and principal
  registration are likewise shared; engine adds locking/persistence/log.
- Real Ollama, Docker build, CI, kernel/hardware: NOT_TESTED (see STATUS).
- Independent ChatGPT review of v1.1: REVIEW_PENDING at commit time.

# AURA Engineering

## About
AURA Engineering is Ajay's virtual embedded-systems AI engineering
company: Ajay is Founder/CEO, AI agents act on demand (CTO/orchestrator,
product, research/architecture, kernel/RTOS/performance engineering,
independent verification, DevOps, security) to turn a high-level
objective into a tested, documented, reproducible deliverable.
Principles: plan first, research before building, reuse over reinvention,
evidence over assumptions, independent verification (maker ≠ approver),
honest PASS/FAIL/NOT TESTED reporting, versioned Git releases.

Status: v0.4.0 — multi-agent execution engine (distinct agent
invocations, dependency tasks, hash-chained evidence, verifier
rejection/rework, no self-approval) + CLI, 35 tests.
Demo: `PYTHONPATH=src python3 -m aura.workload state/demo` Deployed on Ajay's VPS (see
`docs/operations/deploy.md`). Not production-ready; kernel/RTOS/
hardware benchmarks are roadmap items, honestly marked NOT TESTED.
Existing projects (KRI patch review, n8n workflows) are customers of
AURA, not rebuilt inside it.

## Quick start
```bash
git clone https://github.com/stackbyajay/aura-engineering.git
cd aura-engineering
cp .env.example .env   # add your own API keys; never commit .env
make setup && make doctor && make demo
```
Docker: `docker compose up --build` (runs as non-root user `aura`)

CLI: `PYTHONPATH=src python3 -m aura submit "ring buffer"`

Model route: local Ollama first (free, offline); paid APIs
(e.g. Kimi) optional with your own key and budget approval.
Latest Kimi flagship cannot run offline on consumer hardware
(~500GB+ weights) — use its API/cloud route if needed.

Licence: MIT (see `LICENSE`). CI: see `docs/operations/ci.md`.

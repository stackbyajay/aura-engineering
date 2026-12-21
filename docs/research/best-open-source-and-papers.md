# Best open-source projects & papers — reference for AURA (researched 2026-12-22)

Rule: inspire/reuse, do not copy code without licence check. Vendor/marketing claims flagged; primary sources preferred.

## Agent organisation / orchestration
| Project | What to learn/reuse | AURA decision |
|---|---|---|
| Paperclip (MIT, Node+React+Postgres) — org chart, goal alignment, atomic task checkout, budgets hard-stop, governance/approvals, heartbeat wake queue, audit log | Company layer above agents; human as board | Adopt model now; runtime deferred until multi-agent volume justifies Postgres ops |
| LangGraph (MIT) — StateGraph, checkpointers (SQLite/Postgres), interrupt() human-in-loop, parallel supersteps | Durable graph state, resume, approval gates | Candidate when workflow branches/cycles outgrow deterministic CLI |
| Temporal (MIT) — durable execution, event-history replay, activity retries/timeouts, idempotency requirement | Crash recovery without re-running completed side effects | Candidate for long-running VPS jobs; heavy for MVP |
| OpenHands (MIT, ICLR 2025; SDK MLSys 2026) — sandboxed shell/browser/code, event stream, benchmark harness (SWE-Bench etc.) | Engineering agent runtime + evaluation discipline | Reference for sandbox + benchmark design; not embedded yet |
| SWE-agent (MIT, NeurIPS 2024) — Agent-Computer Interface design improves agents without model change | Simple actions, concise informative feedback, guardrails | Apply ACI principles to AURA tools |
| CrewAI / AutoGen | Role crews / conversational agents | CrewAI optional; AutoGen maintenance risk — avoid new dependency |
| n8n (existing Ajay infra) | Triggers, Slack approval, schedules | Reuse as trigger/approval layer, not core state |

## Engineering organisation research
- DORA / Accelerate: capabilities (CI, test automation, small batches, loosely coupled teams, observability, security shift-left) predict delivery; measure lead time, deployment frequency, change failure, recovery (+rework). AI amplifies existing strengths/weaknesses — fix process first.
- Team Topologies (Skelton & Pais): stream-aligned default; platform reduces cognitive load (thinnest viable platform); enabling time-limited; complicated-subsystem sparingly. AURA roles = responsibilities, activated on demand.
- Linux kernel process (docs.kernel.org): maintainer trees, one change per patch, why in commit message, checkpatch gate, Signed-off-by/DCO, review tags, linux-next integration, merge window + rc stabilisation, no regressions. AURA kernel work mirrors this; KRI reused for patch review.
- Zephyr Twister: build/run matrix across boards, QEMU/native_sim, build-only honesty — model for AURA benchmark reporting (PASS vs build-only vs NOT TESTED).
- NASA systems engineering / V-model, Stage-Gate, Toyota: requirements traceability, verification at each level, stop-the-line on defects — applied proportionately, no bureaucracy.

## Papers
- OpenHands, arXiv:2407.16741 (ICLR 2025); OpenHands SDK, arXiv:2511.03690 (MLSys 2026)
- SWE-agent, arXiv:2405.15793 (NeurIPS 2024)
- SWE-bench (Jimenez et al.) — real GitHub issue benchmark; report cost/task alongside resolve rate

## Sources
- https://raw.githubusercontent.com/paperclipai/paperclip/master/README.md
- https://arxiv.org/html/2511.03690
- https://ar5iv.labs.arxiv.org/html/2407.16741
- https://arxiv.org/html/2405.15793
- https://docs.temporal.io/durable-execution
- https://docs.kernel.org/6.0/process/2.Process.html
- https://docs.zephyrproject.org/latest/develop/test/twister.html

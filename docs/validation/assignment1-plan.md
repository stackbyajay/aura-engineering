# Assignment 1 Plan — Genuine Multi-Agent Execution (ChatGPT/Copilot feedback)
Goal: prove AURA executes, not just plans. Gates:
1. Distinct agent invocations (agent_id + invocation_id per action) in hash-chained evidence log.
2. Dependency tasks: cannot claim until deps verified.
3. Handoffs carry output SHA-256; tamper detected on verify.
4. Verifier rejection -> rework -> re-verify; no self-approval (maker != verifier).
5. Concurrency: single claim wins; idempotency: duplicate workflow submit is no-op.
6. Recovery: running task reset on reload; corrupt state quarantined.
7. Workload: firmware build-manifest validation utility, validated by engine workflow.
NOT TESTED: real LLM agents in engine (agents are role identities invoking deterministic tools), hardware, kernel build.

## Result
26 tests PASS (16 existing + 9 engine). Evidence: assignment1-evidence.jsonl (13 entries, chain valid).
Distinct worker subagents used in development: firmware-spec a646ea0a, verifier-checklist 46f6b05e.
Score vs gates: execution 8/10, collaboration 7/10, reliability 7/10, autonomy 4/10 (deterministic agents, no LLM loop yet).

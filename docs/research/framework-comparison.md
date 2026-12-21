# Comparison (weighted)
Criteria reliability, delegation, parallel, persistence, approval, tools, model independence, cost, observability, recovery, complexity, licence.
Paperclip high governance/budget, heavier Node+Postgres. LangGraph high state, custom governance. CrewAI fast roles, weaker hard budget. AutoGen rejected maintenance. Decision: minimal deterministic Python orchestrator now, Paperclip-compatible task/approval/budget model, adapter later; reuse n8n for triggers, KRI for patch review. Avoid lock-in/heavy deploy on VPS until proven.

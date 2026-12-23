#!/usr/bin/env python3
"""Defect repro (found in practical-024): after change_criteria
invalidates a verified dependency chain, a FRESH Engine process
cannot load the persisted state (I03 'active but dep not verified';
the stale_artifact exception in check_state has no stale_criteria
counterpart), and Engine exposes no cancel/supersede wrapper
(InvariantMachine.cancel exists but is not on Engine). The main
assignment works around this by re-verifying the superseded
clarify/confirm records with fresh evidence in dependency order;
without that, the workflow bricks on restart. Exit 0 = defect
reproduced as described; exit 1 = behaviour changed (recheck)."""
import pathlib, sys, tempfile
ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
from aura.engine import Engine, EngineError, acceptance_binding

d = tempfile.mkdtemp(); p = pathlib.Path(d)
e = Engine(p / "s.json", p / "ev.jsonl")
for a, r, au in [("prod", "product", None), ("eng", "engineering", None),
                 ("ver", "verifier", "admin"), ("crit", "reviewer", "admin")]:
    e.register_agent(a, role=r, authority=au)
e.change_criteria(["v1 criteria"], reviewed_by="crit")
e.submit_workflow("w", [
    {"id": "clarify", "title": "c", "role": "product",
     "task_type": "analysis", "acceptance_criteria": ["q"]},
    {"id": "confirm", "title": "cf", "role": "product",
     "deps": ["clarify"], "task_type": "review",
     "acceptance_criteria": ["confirmed"]},
    {"id": "implement", "title": "i", "role": "engineering",
     "deps": ["confirm"], "task_type": "implementation",
     "acceptance_criteria": ["v1 tests"]}])
for tid in ("w:clarify", "w:confirm"):
    c = e.claim(tid, "prod", "product")
    done = e.complete(tid, "prod", {"x": 1},
                      lease_generation=c["lease_generation"])
    e.verify(tid, "ver", True, **acceptance_binding(done))
e.claim("w:implement", "eng", "engineering", lease_seconds=86400)
e.change_criteria(["v2 criteria"], reviewed_by="crit")
print("in-process statuses after criteria change:",
      {k: v["status"] for k, v in e.status()["tasks"].items()})
print("Engine has cancel wrapper:", hasattr(Engine, "cancel"))
try:
    Engine(p / "s.json", p / "ev.jsonl")
    print("RELOAD OK: defect NOT reproduced (behaviour changed)")
    raise SystemExit(1)
except EngineError as ex:
    print(f"DEFECT REPRODUCED: fresh Engine load rejected: {ex}")
    raise SystemExit(0)

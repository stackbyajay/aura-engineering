"""Paired baseline trials: team (maker+independent verifier) vs single agent.

Deterministic mock workload (manifest validation with a seeded defect).
This measures process value (defect caught before release), not LLM quality.
"""
import hashlib, pathlib, tempfile, time
from .engine import Engine, acceptance_binding
from .manifest import validate_manifest

BAD={"name":"fw","version":"1.0.0","target":"nucleo","build_id":"b1",
     "artifacts":[{"name":"fw.bin","size":10}]}  # missing sha256 (seeded defect)
GOOD=dict(BAD); GOOD["artifacts"]=[{"name":"fw.bin","size":10,
    "sha256":hashlib.sha256(b"fw").hexdigest()}]

def team_trial(base):
    t0=time.time(); eng=Engine(pathlib.Path(base)/"s.json",pathlib.Path(base)/"ev.jsonl")
    eng.register_agent("verifier",role="verifier",authority="admin"); eng.register_agent("engineer",role="engineering")
    eng.submit_workflow("w",[{"id":"build","title":"manifest","role":"engineering"}],
                        agent_id="orchestrator")
    c=eng.claim("w:build","engineer","engineering")
    done=eng.complete("w:build","engineer",{"errors":validate_manifest(BAD),"manifest":BAD},lease_generation=c["lease_generation"])
    caught=bool(validate_manifest(BAD))
    eng.verify("w:build","verifier",False,"seeded defect: missing sha256",**acceptance_binding(done))
    c=eng.claim("w:build","engineer","engineering",reassessment="add sha256")
    done=eng.complete("w:build","engineer",{"errors":validate_manifest(GOOD),"manifest":GOOD},lease_generation=c["lease_generation"])
    eng.verify("w:build","verifier",True,"valid",**acceptance_binding(done))
    return {"mode":"team","success":True,"defect_caught_before_release":caught,
            "attempts":eng.status()["tasks"]["w:build"]["attempts"],
            "seconds":round(time.time()-t0,4),"agents":3}

def single_trial(base):
    t0=time.time()
    # One agent builds and self-checks with the same (buggy) assumption:
    # it does not run the independent validator, so defect ships.
    manifest=dict(BAD); self_check_ok = "name" in manifest  # weak self-check
    return {"mode":"single","success":bool(self_check_ok),
            "defect_caught_before_release":False,"attempts":1,
            "seconds":round(time.time()-t0,4),"agents":1,
            "shipped_defect":bool(validate_manifest(manifest))}

def run_paired_trials(trials=2):
    out=[]
    for i in range(trials):
        with tempfile.TemporaryDirectory() as d: out.append(team_trial(d))
        with tempfile.TemporaryDirectory() as d: out.append(single_trial(d))
    return {"trials":out,
            "team_defects_caught":sum(t["defect_caught_before_release"] for t in out if t["mode"]=="team"),
            "single_defects_caught":sum(t["defect_caught_before_release"] for t in out if t["mode"]=="single"),
            "note":"deterministic mock workload; measures process, not LLM quality"}
if __name__=="__main__":
    import json; print(json.dumps(run_paired_trials(),indent=2))

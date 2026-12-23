"""Assignment 1 workload: distinct agents execute manifest validation workflow."""
import hashlib, json, pathlib
from .engine import Engine, acceptance_binding
from .manifest import validate_manifest

def run_demo(base):
    base=pathlib.Path(base); base.mkdir(parents=True,exist_ok=True)
    eng=Engine(base/"state.json",base/"evidence.jsonl")
    specs=[{"id":"spec","title":"Manifest spec","role":"research"},
           {"id":"build","title":"Validate firmware manifest","role":"engineering","deps":["spec"]},
           {"id":"release","title":"Release check","role":"engineering","deps":["build"]}]
    eng.register_agent('agent-verifier',role='verifier',authority="admin"); eng.register_agent('verifier',role='verifier',authority="admin")
    eng.register_agent('agent-researcher',role='research'); eng.register_agent('agent-engineer',role='engineering'); eng.register_agent('agent-engineer2',role='engineering')
    eng.submit_workflow("manifest-v1",specs,agent_id="agent-orchestrator")
    # research agent
    c=eng.claim("manifest-v1:spec","agent-researcher","research")
    done=eng.complete("manifest-v1:spec","agent-researcher",{"fields":["name","version","target","build_id","artifacts"]},lease_generation=c["lease_generation"])
    eng.verify("manifest-v1:spec","agent-verifier",True,"spec complete",**acceptance_binding(done))
    # engineering agent: first attempt missing sha256 -> verifier rejects -> rework
    bad={"name":"fw","version":"1.0.0","target":"nucleo","build_id":"b1","artifacts":[{"name":"fw.bin","size":10}]}
    c=eng.claim("manifest-v1:build","agent-engineer","engineering")
    done=eng.complete("manifest-v1:build","agent-engineer",{"errors":validate_manifest(bad)},lease_generation=c["lease_generation"])
    eng.verify("manifest-v1:build","agent-verifier",False,"manifest invalid: missing sha256",**acceptance_binding(done))
    good=dict(bad); good["artifacts"]=[{"name":"fw.bin","size":10,"sha256":hashlib.sha256(b"fw").hexdigest()}]
    c=eng.claim("manifest-v1:build","agent-engineer","engineering",reassessment="add sha256 to artifacts")
    done=eng.complete("manifest-v1:build","agent-engineer",{"errors":validate_manifest(good),"manifest":good},lease_generation=c["lease_generation"])
    eng.verify("manifest-v1:build","agent-verifier",True,"manifest valid",**acceptance_binding(done))
    c=eng.claim("manifest-v1:release","agent-engineer2","engineering")
    done=eng.complete("manifest-v1:release","agent-engineer2",{"release":"ready"},lease_generation=c["lease_generation"])
    eng.verify("manifest-v1:release","agent-verifier",True,"ok",**acceptance_binding(done))
    return {"tasks":eng.status()["tasks"],"evidence":eng.log.entries(),"chain_valid":eng.chain_valid()}
if __name__=="__main__":
    import sys; print(json.dumps(run_demo(sys.argv[1] if len(sys.argv)>1 else "state/demo"),indent=2))

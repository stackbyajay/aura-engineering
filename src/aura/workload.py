"""Assignment 1 workload: distinct agents execute manifest validation workflow."""
import hashlib, json, pathlib
from .engine import Engine
from .manifest import validate_manifest

def run_demo(base):
    base=pathlib.Path(base); base.mkdir(parents=True,exist_ok=True)
    eng=Engine(base/"state.json",base/"evidence.jsonl")
    specs=[{"id":"spec","title":"Manifest spec","role":"research"},
           {"id":"build","title":"Validate firmware manifest","role":"engineering","deps":["spec"]},
           {"id":"release","title":"Release check","role":"engineering","deps":["build"]}]
    eng.register_agent('agent-verifier',role='verifier'); eng.register_agent('verifier',role='verifier')
    eng.submit_workflow("manifest-v1",specs,agent_id="agent-orchestrator")
    # research agent
    eng.claim("manifest-v1:spec","agent-researcher","research")
    eng.complete("manifest-v1:spec","agent-researcher",{"fields":["name","version","target","build_id","artifacts"]})
    eng.verify("manifest-v1:spec","agent-verifier",True,"spec complete")
    # engineering agent: first attempt missing sha256 -> verifier rejects -> rework
    bad={"name":"fw","version":"1.0.0","target":"nucleo","build_id":"b1","artifacts":[{"name":"fw.bin","size":10}]}
    eng.claim("manifest-v1:build","agent-engineer","engineering")
    eng.complete("manifest-v1:build","agent-engineer",{"errors":validate_manifest(bad)})
    eng.verify("manifest-v1:build","agent-verifier",False,"manifest invalid: missing sha256")
    good=dict(bad); good["artifacts"]=[{"name":"fw.bin","size":10,"sha256":hashlib.sha256(b"fw").hexdigest()}]
    eng.claim("manifest-v1:build","agent-engineer","engineering")
    eng.complete("manifest-v1:build","agent-engineer",{"errors":validate_manifest(good),"manifest":good})
    eng.verify("manifest-v1:build","agent-verifier",True,"manifest valid",expected_output_hash=eng.status()["tasks"]["manifest-v1:build"]["output_hash"])
    eng.claim("manifest-v1:release","agent-engineer2","engineering")
    eng.complete("manifest-v1:release","agent-engineer2",{"release":"ready"})
    eng.verify("manifest-v1:release","agent-verifier",True,"ok")
    return {"tasks":eng.status()["tasks"],"evidence":eng.log.entries(),"chain_valid":eng.log.verify_chain()}
if __name__=="__main__":
    import sys; print(json.dumps(run_demo(sys.argv[1] if len(sys.argv)>1 else "state/demo"),indent=2))

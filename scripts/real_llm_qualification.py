#!/usr/bin/env python3
"""10 real Ollama inferences driving engine tasks; REAL mode, no mock downgrade.
Writes docs/validation/real-llm-evidence.jsonl (hashes, timing, model)."""
import hashlib, json, pathlib, sys, tempfile, time
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/"src"))
from aura.engine import Engine, acceptance_binding
from aura.llm import get_llm_for_mode, ExecutionMode, LLMWorker
MODEL=sys.argv[1] if len(sys.argv)>1 else "smollm2:135m"
PROMPTS=[f"Task {i}: In one short sentence, name one check for embedded firmware release {i}." for i in range(10)]
def main():
    llm=get_llm_for_mode(ExecutionMode.REAL,model=MODEL,timeout=120,retries=1)
    out=pathlib.Path(__file__).resolve().parents[1]/"docs/validation/real-llm-evidence.jsonl"
    with tempfile.TemporaryDirectory() as d:
        e=Engine(f"{d}/s.json",f"{d}/ev.jsonl"); e.register_agent("independent-verifier",role="verifier",authority="admin")
        ids=e.submit_workflow("real-llm",[{"id":f"t{i}","title":p,"role":"eng"} for i,p in enumerate(PROMPTS)])
        recs=[]
        for i,(tid,p) in enumerate(zip(ids,PROMPTS)):
            w=LLMWorker(e,f"llm-worker-{i%3}","eng",llm=llm); t0=time.time()
            r=w.run_task(tid,p); dt=round(time.time()-t0,2)
            txt=json.dumps(r["output"])[:500]
            e.verify(tid,"independent-verifier", "error" not in r["output"], "real output present", **acceptance_binding(r))
            rec={"task":tid,"model":MODEL,"provider":"ollama","seconds":dt,
                 "output_sha256":hashlib.sha256(txt.encode()).hexdigest(),"output_preview":txt[:200]}
            recs.append(rec); print(json.dumps(rec))
        out.write_text("\n".join(json.dumps(r) for r in recs)+"\n")
        print(f"WROTE {out} chain={e.chain_valid()}")
if __name__=="__main__": main()

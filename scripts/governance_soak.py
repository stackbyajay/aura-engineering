#!/usr/bin/env python3
"""Governance soak: many workflows, maker!=verifier, rejection/rework, chain verify."""
import pathlib, sys, tempfile, time, json
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/"src"))
from aura.engine import Engine
def main(n=50):
    with tempfile.TemporaryDirectory() as d:
        e=Engine(f"{d}/s.json",f"{d}/ev.jsonl"); e.register_agent("verifier1",role="verifier"); t0=time.time(); rejected=0
        for i in range(n):
            ids=e.submit_workflow(f"soak{i}",[{"id":"a","title":"make","role":"eng"},{"id":"b","title":"ship","role":"rel","deps":["a"]}])
            e.claim(ids[0],"maker1","eng"); e.complete(ids[0],"maker1",{"i":i,"v":1})
            if i%5==0:
                e.verify(ids[0],"verifier1",False,"seeded defect"); rejected+=1
                e.claim(ids[0],"maker1","eng"); e.complete(ids[0],"maker1",{"i":i,"v":2})
            e.verify(ids[0],"verifier1",True,expected_output_hash=e.status()["tasks"][ids[0]]["output_hash"])
            e.claim(ids[1],"maker2","rel"); e.complete(ids[1],"maker2",{"ship":i}); e.verify(ids[1],"verifier1",True)
        ok=e.log.verify_chain(); st=e.status()
        verified=sum(1 for t in st["tasks"].values() if t["status"]=="verified")
        print(json.dumps({"workflows":n,"verified_tasks":verified,"rejections_reworked":rejected,"chain_valid":ok,"seconds":round(time.time()-t0,2)}))
        assert ok and verified==2*n
if __name__=="__main__": main(int(sys.argv[1]) if len(sys.argv)>1 else 50)

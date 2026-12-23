#!/usr/bin/env python3
"""REV007-004: assertion-based runner; RESULT PASS only if chain valid and all verified."""
import pathlib,sys,tempfile
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/"src"))
from aura.engine import Engine, acceptance_binding
def run(base=None, tamper=False):
    d=tempfile.TemporaryDirectory(); base=base or d.name
    e=Engine(f"{base}/s.json",f"{base}/ev.jsonl");e.register_agent("verifier",role="verifier")
    e.submit_workflow("w",[{"id":"a","title":"A","role":"dev"}]);c=e.claim("w:a","maker","dev");done=e.complete("w:a","maker",{"x":1},lease_generation=c["lease_generation"]);e.verify("w:a","verifier",True,**acceptance_binding(done))
    if tamper:
        p=pathlib.Path(base)/"ev.jsonl";p.write_text(p.read_text().replace("verified","verifieX"))
    chain=e.log.verify_chain(); statuses={t["status"] for t in e.status()["tasks"].values()}
    ok = chain is True and statuses=={"verified"}
    print("chain_valid:",chain,"statuses:",sorted(statuses))
    print("RESULT: PASS" if ok else "RESULT: FAIL")
    return 0 if ok else 1
if __name__=="__main__":sys.exit(run(tamper="--tamper" in sys.argv))

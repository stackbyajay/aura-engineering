#!/usr/bin/env python3
"""REV007-004/REV009-003: assertion-based runner; RESULT PASS only if the
ANCHORED evidence chain is valid (deletion of the final event, emptying or
truncation fails) and all tasks are verified."""
import pathlib,sys,tempfile
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/"src"))
from aura.engine import Engine, EngineError, acceptance_binding
def check(base):
    """Re-open persisted state and validate anchored chain + statuses."""
    try:
        e=Engine(f"{base}/s.json",f"{base}/ev.jsonl")
    except EngineError as ex:
        print("chain_valid: False",ex); print("RESULT: FAIL"); return 1
    chain=e.chain_valid(); statuses={t["status"] for t in e.status()["tasks"].values()}
    ok = chain is True and statuses=={"verified"}
    print("chain_valid:",chain,"statuses:",sorted(statuses))
    print("RESULT: PASS" if ok else "RESULT: FAIL")
    return 0 if ok else 1
def run(base=None, tamper=False):
    d=tempfile.TemporaryDirectory(); base=base or d.name
    e=Engine(f"{base}/s.json",f"{base}/ev.jsonl");e.register_agent("verifier",role="verifier",authority="admin");e.register_agent("maker",role="dev")
    e.submit_workflow("w",[{"id":"a","title":"A","role":"dev"}]);c=e.claim("w:a","maker","dev");done=e.complete("w:a","maker",{"x":1},lease_generation=c["lease_generation"]);e.verify("w:a","verifier",True,**acceptance_binding(done))
    if tamper:
        p=pathlib.Path(base)/"ev.jsonl"
        if tamper=="delete-final":
            lines=p.read_text().splitlines(); p.write_text("\n".join(lines[:-1])+"\n")
        elif tamper=="empty":
            p.write_text("")
        else:
            p.write_text(p.read_text().replace("verified","verifieX"))
    return check(base)
if __name__=="__main__":
    tamper="delete-final" if "--tamper-delete-final" in sys.argv else ("empty" if "--tamper-empty" in sys.argv else "--tamper" in sys.argv)
    sys.exit(run(tamper=tamper))

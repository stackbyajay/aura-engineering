import json,pathlib,sys,tempfile,threading,unittest
ROOT=pathlib.Path(__file__).resolve().parents[1]; sys.path.insert(0,str(ROOT/"src"))
from aura.engine import Engine,EngineError,acceptance_binding
from aura.manifest import validate_manifest
from aura.workload import run_demo
SPECS=[{"id":"a","title":"A","role":"engineering"},{"id":"b","title":"B","role":"engineering","deps":["a"]}]
class EngineTests(unittest.TestCase):
 def setUp(self):
  self.d=tempfile.TemporaryDirectory(); p=pathlib.Path(self.d.name)
  self.e=Engine(p/"s.json",p/"ev.jsonl"); self.e.register_agent("ver1",role="verifier",authority="admin"); self.e.register_agent("eng1",role="engineering")
  [self.e.register_agent(f"eng{i}",role="engineering") for i in range(8)]
  self.e.submit_workflow("w",SPECS)
 def tearDown(self): self.d.cleanup()
 def test_dependency_gate(self):
  with self.assertRaises(EngineError): self.e.claim("w:b","eng1","engineering")
 def test_no_self_approval_and_rework(self):
  c=self.e.claim("w:a","eng1","engineering"); done=self.e.complete("w:a","eng1",{"x":1},lease_generation=c["lease_generation"])
  with self.assertRaises(EngineError): self.e.verify("w:a","eng1",True,**acceptance_binding(done))
  self.e.verify("w:a","ver1",False,"bad",**acceptance_binding(done))
  c=self.e.claim("w:a","eng1","engineering",reassessment="fix x"); done=self.e.complete("w:a","eng1",{"x":2},lease_generation=c["lease_generation"])
  self.e.verify("w:a","ver1",True,**acceptance_binding(done)); assert self.e.status()["tasks"]["w:a"]["attempts"]==2
 def test_idempotent_submit(self):
  assert self.e.submit_workflow("w",SPECS)==["w:a","w:b"]
  assert len(self.e.status()["tasks"])==2
 def test_concurrent_claim_single_winner(self):
  results=[]
  def try_claim(i):
   eng=Engine(pathlib.Path(self.d.name)/"s.json",pathlib.Path(self.d.name)/"ev.jsonl")
   try: eng.claim("w:a",f"eng{i}","engineering"); results.append("ok")
   except EngineError: results.append("fail")
  ts=[threading.Thread(target=try_claim,args=(i,)) for i in range(8)]
  [t.start() for t in ts]; [t.join() for t in ts]
  assert results.count("ok")==1, results
 def test_hash_tamper_detected(self):
  c=self.e.claim("w:a","eng1","engineering"); done=self.e.complete("w:a","eng1",{"x":1},lease_generation=c["lease_generation"])
  self.e.state["tasks"]["w:a"]["output"]={"x":999}; self.e._save()
  with self.assertRaises(EngineError): self.e.verify("w:a","ver1",True,**acceptance_binding(done))
 def test_recovery_running_reset(self):
  # v1.1 GOV-11: recovery only after lease expiry (crashed worker);
  # a live running task must NOT be un-claimed by a new Engine.
  self.e.claim("w:a","eng1","engineering")
  e2=Engine(pathlib.Path(self.d.name)/"s.json",pathlib.Path(self.d.name)/"ev.jsonl")
  assert e2.status()["tasks"]["w:a"]["status"]=="running"
  e2.state["tasks"]["w:a"]["lease_expires"]=0; e2._save()  # lease lapses
  e3=Engine(pathlib.Path(self.d.name)/"s.json",pathlib.Path(self.d.name)/"ev.jsonl")
  assert e3.status()["tasks"]["w:a"]["status"]=="ready"
 def test_corrupt_state_quarantined(self):
  p=pathlib.Path(self.d.name)/"bad.json"; p.write_text("{bad")
  with self.assertRaises(EngineError): Engine(p,pathlib.Path(self.d.name)/"ev2.jsonl")
  assert list(pathlib.Path(self.d.name).glob("*.corrupt-*"))
 def test_evidence_chain_and_distinct_agents(self):
  with tempfile.TemporaryDirectory() as d:
   r=run_demo(d); assert r["chain_valid"]
   agents={e["agent_id"] for e in r["evidence"]}
   assert {"agent-orchestrator","agent-researcher","agent-engineer","agent-verifier"}<=agents
   assert any(e["event"]=="rejected" for e in r["evidence"])
   assert all(t["status"]=="verified" for t in r["tasks"].values())
 def test_manifest_validation(self):
  assert validate_manifest({"name":"fw","version":"1.0","target":"t","build_id":"b","artifacts":[]})
  good={"name":"fw","version":"1.0.0","target":"t","build_id":"b","artifacts":[{"name":"a.bin","size":1,"sha256":"a"*64}]}
  assert validate_manifest(good)==[]
if __name__=="__main__": unittest.main()
class Concurrency20Tests(unittest.TestCase):
 def test_20_concurrent_submissions_preserved(self):
  with tempfile.TemporaryDirectory() as d:
   p=pathlib.Path(d)
   def sub(i):
    Engine(p/"s.json",p/"ev.jsonl").submit_workflow(f"w{i}",[{"id":"a","title":"A","role":"engineering"}])
   ts=[threading.Thread(target=sub,args=(i,)) for i in range(20)]
   [t.start() for t in ts]; [t.join() for t in ts]
   assert len(Engine(p/"s.json",p/"ev.jsonl").status()["workflows"])==20

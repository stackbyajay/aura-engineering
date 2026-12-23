import pathlib,sys,tempfile,time,unittest
ROOT=pathlib.Path(__file__).resolve().parents[1]; sys.path.insert(0,str(ROOT/"src"))
from aura.engine import Engine,EngineError,acceptance_binding
from aura.llm import MockLLM,OllamaClient,LLMWorker,LLMError,get_llm
from aura.baseline import run_paired_trials
from aura.kernel_review import run_qualification
SPECS=[{"id":"a","title":"A","role":"engineering"}]
class HardeningTests(unittest.TestCase):
 def setUp(self):
  self.d=tempfile.TemporaryDirectory(); p=pathlib.Path(self.d.name)
  self.e=Engine(p/"s.json",p/"ev.jsonl"); self.e.register_agent("verifier",role="verifier",authority="admin"); self.e.register_agent("eng1",role="engineering"); self.e.register_agent("eng2",role="engineering"); self.e.submit_workflow("w",SPECS)
 def tearDown(self): self.d.cleanup()
 def test_cycle_rejected(self):
  with self.assertRaises(EngineError):
   self.e.submit_workflow("c",[{"id":"a","title":"A","role":"r","deps":["b"]},
                               {"id":"b","title":"B","role":"r","deps":["a"]}])
 def test_unknown_dep_and_duplicate(self):
  with self.assertRaises(EngineError):
   self.e.submit_workflow("u",[{"id":"a","title":"A","role":"r","deps":["zzz"]}])
  with self.assertRaises(EngineError):
   self.e.submit_workflow("d",SPECS+SPECS)
 def test_alias_cannot_self_approve(self):
  self.e.register_agent("eng1",aliases=["e-one","ENG1-alt"],role="engineering")
  c=self.e.claim("w:a","e-one","engineering"); done=self.e.complete("w:a","eng1",{"x":1},lease_generation=c["lease_generation"])
  with self.assertRaises(EngineError): self.e.verify("w:a","ENG1-alt",True,**acceptance_binding(done))
  self.e.verify("w:a","verifier",True,**acceptance_binding(done))
 def test_lease_expiry_reclaim_and_complete_denied(self):
  c=self.e.claim("w:a","eng1","engineering",lease_seconds=0.01); time.sleep(0.02)  # lease expired
  with self.assertRaises(EngineError): self.e.complete("w:a","eng1",{"x":1},lease_generation=c["lease_generation"])
  c=self.e.claim("w:a","eng2","engineering")  # reclaim expired lease
  self.e.heartbeat("w:a","eng2",lease_generation=c["lease_generation"]); done=self.e.complete("w:a","eng2",{"x":2},lease_generation=c["lease_generation"])
  self.e.verify("w:a","verifier",True,**acceptance_binding(done))
class LLMTests(unittest.TestCase):
 def test_mock_worker_and_independent_verify(self):
  with tempfile.TemporaryDirectory() as d:
   p=pathlib.Path(d); e=Engine(p/"s.json",p/"ev.jsonl"); e.register_agent("verifier",role="verifier",authority="admin"); e.submit_workflow("w",SPECS)
   w=LLMWorker(e,"llm-eng","engineering",llm=MockLLM())
   out=w.run_task("w:a","Do task A")
   assert out["output"]["provider"]=="mock"
   e.verify("w:a","verifier",True,**acceptance_binding(out))
 def test_ollama_localhost_only_and_fallback_labelled(self):
  with self.assertRaises(LLMError): OllamaClient(base_url="https://example.com")
  llm=get_llm()  # ollama if running locally, else labelled mock
  assert llm.provider in ("ollama","mock")
 def test_ollama_unavailable_bounded(self):
  c=OllamaClient(base_url="http://localhost:9",timeout=1,retries=1)
  assert not c.available()
  with self.assertRaises(LLMError): c.generate("hi")
class BaselineKernelTests(unittest.TestCase):
 def test_paired_baseline(self):
  r=run_paired_trials(2)
  assert r["team_defects_caught"]==2 and r["single_defects_caught"]==0
 def test_kernel_qualification_synthetic(self):
  r=run_qualification()
  assert r["seeded_found"]>=7 and r["majors_found"]==2
  assert r["results"]["correct"]["verdict"]=="ACCEPT"
  assert r["results"]["dependency"]["verdict"]=="NEEDS_REBASE"
  assert r["results"]["defective"]["verdict"]=="REJECT"
if __name__=="__main__": unittest.main()

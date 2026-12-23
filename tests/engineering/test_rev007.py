import sys,unittest,pathlib,tempfile,json
ROOT=pathlib.Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT/"src"));sys.path.insert(0,str(ROOT/"tools/engineering"))
from aura.invariants import InvariantMachine,InvariantError,new_state
from aura.engine import Engine,EngineError
from aura.llm import LLMWorker
from quality_gate import validate
def done(m):
 m.register_agent("ver",role="verifier");m.submit("t","dev");m.claim("t","maker","dev");m.complete("t","maker",{"v":1},evidence=[{"result":"PASS","dependency_mode":"real"}]);return m
class T(unittest.TestCase):
 def test_001_unregistered_and_wrong_role(self):
  m=done(InvariantMachine(new_state()))
  with self.assertRaises(InvariantError):m.verify("t","stranger",True)
  m.register_agent("engonly",role="engineering")
  with self.assertRaises(InvariantError):m.verify("t","engonly",True)
  m.verify("t","ver",True)
 def test_002_string_false(self):
  m=done(InvariantMachine(new_state()))
  for bad in ("false","true",1,0,None,[]):
   with self.assertRaises(InvariantError):m.verify("t","ver",bad)
 def test_003_obsolete_output(self):
  m=done(InvariantMachine(new_state()));h=m.state["tasks"]["t"]["output_hash"]
  with self.assertRaises(InvariantError):m.verify("t","ver",True,expected_output_hash="old")
  m.verify("t","ver",True,expected_output_hash=h,expected_attempt=1)
 def test_003_engine_and_001_002(self):
  with tempfile.TemporaryDirectory() as d:
   e=Engine(f"{d}/s.json",f"{d}/e.jsonl");e.register_agent("ver",role="verifier");e.submit_workflow("w",[{"id":"a","title":"A","role":"dev"}]);e.claim("w:a","maker","dev");e.complete("w:a","maker",{"v":2})
   with self.assertRaises(EngineError):e.verify("w:a","stranger",True)
   with self.assertRaises(EngineError):e.verify("w:a","ver","false")
   with self.assertRaises(EngineError):e.verify("w:a","ver",True,expected_output_hash="v1hash")
   e.verify("w:a","ver",True)
 def test_005_provider_forced(self):
  class Fake:
   provider="mock"
   def generate(self,p,model=None):return json.dumps({"result":"x","provider":"ollama"})
  with tempfile.TemporaryDirectory() as d:
   e=Engine(f"{d}/s.json",f"{d}/e.jsonl");e.submit_workflow("w",[{"id":"a","title":"A","role":"dev"}])
   out=LLMWorker(e,"w1","dev",llm=Fake()).run_task("w:a","hi");self.assertEqual(out["output"]["provider"],"unknown")  # unrecognised provider object not trusted
 def test_validator_remaining(self):
  import copy
  sys.path.insert(0,str(ROOT/"tests/engineering"))
  from test_quality_gate import good
  m=good();m["acceptance_criteria"]["criteria_version"]=2;m["evidence"][0]["criteria_version"]=1
  self.assertTrue(validate(copy.deepcopy(m)))
  m=good();del m["review"]["decision"];self.assertTrue(validate(m))
  m=good();m["human_approval_required"]=True;self.assertTrue(validate(m))
  m=good();m["claims"][0]["id"]=["x"];self.assertTrue(validate(m))
if __name__=="__main__":unittest.main()

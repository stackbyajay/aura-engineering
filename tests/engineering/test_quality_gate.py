import copy, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]/"tools"/"engineering"))
from quality_gate import validate

def base():
    return {"commit":"abc123","verdict":"GO","implementer":"muse","review_required":True,
      "review":{"status":"COMPLETED","reviewer":"chatgpt"},
      "approvals":{"verifier":"ci","approver":"ajay"},
      "claims":[{"id":"C1","status":"PASS","evidence_ids":["E1"],"required_levels":["L2","L4"]}],
      "evidence":[{"id":"E1","commit":"abc123","result":"PASS","exit_code":0,"level":"L2","dependency_mode":"real"},
                  {"id":"E2","commit":"abc123","result":"PASS","exit_code":0,"level":"L4","dependency_mode":"real"}],
      "findings":[],"metrics":{"executed":10,"success_rate_percent":100},
      "execution":{"consecutive_failed_corrections":0,"budget_used":1,"budget_limit":10,"state":"COMPLETE"},
      "acceptance_criteria":{"weakened_during_implementation":False}}
# fix base claim to include both levels
def good():
    m=base(); m["claims"][0]["evidence_ids"]=["E1","E2"]; return m
def codes(m): return {c for c,_ in validate(m)}

class TestGate(unittest.TestCase):
    def test_positive_control_passes(self): self.assertEqual(validate(good()),[])
    def test_f01_no_evidence(self):
        m=good(); m["claims"][0]["evidence_ids"]=[]; self.assertIn("F01",codes(m))
    def test_f02_missing_real_integration(self):
        m=good(); m["claims"][0]["evidence_ids"]=["E1"]; self.assertIn("F02",codes(m))
    def test_f03_mock_as_real(self):
        m=good(); m["evidence"][1]["dependency_mode"]="mock"; m["evidence"][1]["integration_level"]="real"; self.assertIn("F03",codes(m))
    def test_f04_zero_exec_100pct(self):
        m=good(); m["metrics"]={"executed":0,"success_rate_percent":100}; self.assertIn("F04",codes(m))
    def test_f04_zero_builds_na_ok(self):
        m=good(); m["metrics"]={"builds_executed":0,"build_success_rate_percent":"N/A"}; self.assertNotIn("F04",codes(m))
    def test_f05_failed_command_pass(self):
        m=good(); m["evidence"][0]["exit_code"]=1; self.assertIn("F05",codes(m))
    def test_f06_unresolved_p0(self):
        m=good(); m["findings"]=[{"id":"KRI-REV-0001","severity":"P0","status":"OPEN"}]; self.assertIn("F06",codes(m))
    def test_f07_missing_review(self):
        m=good(); m["review"]={"status":"REVIEW_PENDING"}; self.assertIn("F07",codes(m))
    def test_f08_self_approval_alias(self):
        m=good(); m["implementer_aliases"]=["muse-dev"]; m["approvals"]["verifier"]="Muse-Dev"; self.assertIn("F08",codes(m))
    def test_f09_stale_evidence(self):
        m=good(); m["evidence"][0]["commit"]="old999"; self.assertIn("F09",codes(m))
    def test_f10_retry_bound(self):
        m=good(); m["execution"]["consecutive_failed_corrections"]=5; self.assertIn("F10",codes(m))
    def test_f11_budget(self):
        m=good(); m["execution"]["budget_used"]=99; self.assertIn("F11",codes(m))
    def test_f12_interrupted_complete(self):
        m=good(); m["execution"]["interrupted"]=True; self.assertIn("F12",codes(m))
    def test_f13_regression_no_test(self):
        m=good(); m["claims"][0]["regression_of"]="DEF-1"; self.assertIn("F13",codes(m))
    def test_f14_weakened_criteria(self):
        m=good(); m["acceptance_criteria"]={"weakened_during_implementation":True}; self.assertIn("F14",codes(m))
    def test_f15_deployment_no_l7(self):
        m=good(); m["claims"][0]["kind"]="deployment"; self.assertIn("F15",codes(m))
    def test_not_tested_is_honest(self):
        m=good(); m["claims"]=[{"id":"C9","status":"NOT_TESTED","evidence_ids":[]}]; m["verdict"]="CONDITIONAL GO"
        self.assertEqual(validate(m),[])
if __name__=="__main__": unittest.main()

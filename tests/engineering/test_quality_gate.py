import copy, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]/"tools"/"engineering"))
from quality_gate import validate

def base():
    return {"project":"KRI" if False else "PROJ","task_id":"T1","commit":"abc123","verdict":"GO","implementer":"muse","review_required":True,
      "evidence_generation":1,"review":{"evidence_generation":1,"decision_id":"decision-1","id":"R1","status":"COMPLETED","decision":"GO","reviewer":"chatgpt","commit":"abc123","project":"PROJ","task_id":"T1","criteria_hash":"crit1"},
      "approvals":{"evidence_generation":1,"decision_id":"decision-1","verifier":"ci","approver":"ajay"},
      "claims":[{"id":"C1","status":"PASS","evidence_ids":["E1"],"required_levels":["L2","L4"]}],
      "evidence":[{"evidence_generation":1,"id":"E1","project":"PROJ","task_id":"T1","command":"make test","commit":"abc123","criteria_hash":"crit1","result":"PASS","exit_code":0,"success":True,"level":"L2","dependency_mode":"real"},
                  {"evidence_generation":1,"id":"E2","project":"PROJ","task_id":"T1","command":"make integration","commit":"abc123","criteria_hash":"crit1","result":"PASS","exit_code":0,"success":True,"level":"L4","dependency_mode":"real"}],
      "findings":[],"metrics":{"executed":10,"success_rate_percent":100},
      "execution":{"consecutive_failed_corrections":0,"budget_used":1,"budget_limit":10,"state":"COMPLETE"},
      "mandatory_independent_review_requirements":[{"id":f"MIR-00{i}","mandatory":True,"enabled":True} for i in range(1,6)],
      "acceptance_criteria":{"weakened_during_implementation":False,"hash":"crit1"}}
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


class TestGateV11(unittest.TestCase):
    def test_f16_duplicate_ids(self):
        m=good(); m["evidence"].append(dict(m["evidence"][0])); self.assertIn("F16",codes(m))
        m=good(); m["claims"].append(dict(m["claims"][0])); self.assertIn("F16",codes(m))
    def test_f17_completed_before_started(self):
        m=good(); m["evidence"][0].update(started=200,completed=100); self.assertIn("F17",codes(m))
    def test_f18_mock_satisfies_requires_real(self):
        m=good(); m["claims"][0]["requires_real"]=True
        for e in m["evidence"]: e["dependency_mode"]="mock"
        self.assertIn("F18",codes(m))
    def test_f19_go_with_mandatory_not_tested(self):
        m=good(); m["claims"].append({"id":"C2","status":"NOT_TESTED","mandatory":True,"evidence_ids":[]})
        self.assertIn("F19",codes(m))
    def test_f20_closed_finding_no_resolution_evidence(self):
        m=good(); m["findings"]=[{"id":"AURA-REV-0001","severity":"P1","status":"VERIFIED_CLOSED"}]
        self.assertIn("F20",codes(m))
        m["findings"][0]["resolution_evidence_ids"]=["E1"]; self.assertNotIn("F20",codes(m))
    def test_f21_review_anonymous_or_stale_commit(self):
        m=good(); m["review"]={"status":"COMPLETED"}; self.assertIn("F21",codes(m))
        m=good(); m["review"]["commit"]="old999"; self.assertIn("F21",codes(m))
    def test_f22_metrics_arithmetic(self):
        m=good(); m["metrics"]={"executed":10,"passed":8,"failed":1,"success_rate_percent":100}
        self.assertIn("F22",codes(m))
        m=good(); m["metrics"]={"executed":10,"passed":9,"failed":1,"success_rate_percent":90.0}
        self.assertNotIn("F22",codes(m))
    def test_f23_budget_reset_across_restart(self):
        m=good(); m["execution"].update(budget_used=1,previous_budget_used=9)
        self.assertIn("F23",codes(m))
        m["execution"]["budget_reset_approved_by"]="ajay"; self.assertNotIn("F23",codes(m))
    def test_f24_cancelled_claimed_complete(self):
        m=good(); m["execution"]["state"]="CANCELLED"; self.assertIn("F24",codes(m))
        m=good(); m["tasks"]=[{"id":"t1","status":"cancelled","claimed_status":"verified"}]
        self.assertIn("F24",codes(m))
    def test_f25_criteria_hash_changed_unreviewed(self):
        m=good(); m["acceptance_criteria"]={"baseline_hash":"aaa","current_hash":"bbb"}
        self.assertIn("F25",codes(m))
    def test_f26_idempotency_key_conflict(self):
        m=good(); m["submissions"]=[{"idempotency_key":"k","payload_hash":"h1"},
                                    {"idempotency_key":"k","payload_hash":"h2"}]
        self.assertIn("F26",codes(m))
    def test_f27_expired_lease_running(self):
        m=good(); m["generated_at"]=2000
        m["tasks"]=[{"id":"t1","status":"running","lease_expires":1000,"deps":[]}]
        self.assertIn("F27",codes(m))
    def test_f28_dep_not_verified(self):
        m=good(); m["tasks"]=[{"id":"t1","status":"pending","deps":[]},
                              {"id":"t2","status":"verified","deps":["t1"]}]
        self.assertIn("F28",codes(m))
    def test_f29_secret_in_manifest(self):
        m=good(); m["evidence"][0]["api_key"]="live-value"; self.assertIn("F29",codes(m))
        m=good(); m["notes"]="sk-"+"x"*20; self.assertIn("F29",codes(m))
        m=good(); m["evidence"][0]["api_key"]="REDACTED"; self.assertNotIn("F29",codes(m))
    def test_f30_score_overrides_mandatory_fail(self):
        m=good(); m["overall_score"]=95
        m["claims"].append({"id":"C2","status":"FAIL","mandatory":True,"evidence_ids":[]})
        self.assertIn("F30",codes(m))
class TestDEF001to005(unittest.TestCase):
    def test_def001_empty_and_claim_free(self):
        self.assertIn("DEF001",codes({}))
        m=good(); m["claims"]=[]; self.assertIn("DEF001",codes(m))
        m=good(); del m["commit"]; self.assertIn("DEF001",codes(m))
    def test_def002_type_confusion_no_crash(self):
        for bad in ({"evidence":[123]},{"claims":"x"},{"claims":[None]},
                    {"metrics":[]},{"findings":[42]}):
            self.assertIn("DEF002",codes(bad))
    def test_def003_case_whitespace_bypass(self):
        m=good(); m["verdict"]=" go "
        m["findings"]=[{"id":"x","severity":"p0","status":"open"}]
        self.assertIn("F06",codes(m))
        m=good(); m["approvals"]["verifier"]=" Muse "
        self.assertIn("F08",codes(m))
        m=good(); m["evidence"][1]["dependency_mode"]=" Mock "
        m["evidence"][1]["integration_level"]="REAL"
        self.assertIn("F03",codes(m))
    def test_def004_numeric_bypass(self):
        m=good(); m["metrics"]={"passed":1,"failed":1,"success_rate_percent":float("nan")}
        self.assertIn("DEF004",codes(m))
        m=good(); m["metrics"]={"executed":-1}; self.assertIn("DEF004",codes(m))
        m=good(); m["evidence"][0]["exit_code"]=True; self.assertIn("DEF004",codes(m))
        m=good(); m["evidence"][0]["exit_code"]="0"; self.assertIn("DEF004",codes(m))
    def test_def005_unbound_evidence_and_review(self):
        m=good(); del m["evidence"][0]["commit"]; self.assertIn("DEF005",codes(m))
        m=good(); del m["review"]["commit"]; self.assertIn("DEF005",codes(m))

if __name__=="__main__": unittest.main()
class TestExactDEFNEW(unittest.TestCase):
    def test_def001_verdict_only_go(self): self.assertIn("DEF001",codes({"verdict":"GO"}))
    def test_def002_stripped_evidence(self):
        m=good(); del m["evidence"][0]["commit"]; del m["evidence"][0]["exit_code"]; self.assertIn("DEF002",codes(m))
    def test_def003_wrong_project_task(self):
        m=good(); m["evidence"][0]["project"]="OTHER"; self.assertIn("DEF003",codes(m))
        m=good(); m["evidence"][0]["task_id"]="T9"; self.assertIn("DEF003",codes(m))
    def test_def004_mandatory_default(self):
        m=good(); m["claims"].append({"id":"C2","status":"FAIL","evidence_ids":[]}); self.assertIn("DEF004",codes(m))
    def test_new001_review_unbound(self):
        m=good(); del m["review"]["criteria_hash"]; self.assertIn("ALT001",codes(m))
    def test_new002_pass_no_command(self):
        m=good(); del m["evidence"][0]["command"]; self.assertIn("ALT002",codes(m))
    def test_new003_criteria_self_review(self):
        m=good(); m["acceptance_criteria"]["change_reviewed_by"]="Muse"; self.assertIn("ALT003",codes(m))
    def test_new004_closed_without_evidence(self):
        m=good(); m["findings"]=[{"id":"X1","severity":"P0","status":"VERIFIED_CLOSED","closed_by":"chatgpt"}]; self.assertIn("ALT004",codes(m))

class TestGOVREV004Exact(unittest.TestCase):
    def test_new001_mock_l4_any_case(self):
        for lvl in ("L4","l4"," L5 ","real"):
            m=good(); m["evidence"][1]["dependency_mode"]="mock"; m["evidence"][1]["integration_level"]=lvl
            self.assertIn("NEW001",codes(m),lvl)
    def test_new002_malformed_nested_ids_no_crash(self):
        for bad in ([["E1"]],[{"x":1}],"E1",[123],[None],["  "]):
            m=good(); m["claims"][0]["evidence_ids"]=bad; self.assertIn("NEW002",codes(m),repr(bad))
        m=good(); m["evidence"][0]["id"]=["E1"]; self.assertIn("NEW002",codes(m))
    def test_new003_whitespace_reviewer(self):
        m=good(); m["review"]["reviewer"]="   "; self.assertIn("NEW003",codes(m))
    def test_new004_review_nogo_blocks_go(self):
        m=good(); m["review"]["decision"]="NO-GO"; self.assertIn("NEW004",codes(m))
        m=good(); m["review"]["decision"]="GO"; self.assertNotIn("NEW004",codes(m))
    def test_def001_all_na_go(self):
        m=good(); m["claims"]=[{"id":"C1","status":"NOT_APPLICABLE","evidence_ids":[]}]
        self.assertIn("DEF001",codes(m))
        m=good(); m["claims"].append({"id":"C2","status":"NOT_APPLICABLE","evidence_ids":[],"na_justification":"no hardware in scope"})
        self.assertNotIn("DEF001",codes(m))
    def test_def003_wrong_contract_criteria(self):
        m=good(); m["contract_id"]="K1"; m["evidence"][0]["contract_id"]="K9"; self.assertIn("DEF003",codes(m))
        m=good(); m["evidence"][0]["criteria_hash"]="crit9"; self.assertIn("DEF003",codes(m))
        m=good(); m["contract_id"]="K1"
        for e in m["evidence"]: e["contract_id"]="K1"; e["criteria_hash"]="crit1"
        self.assertNotIn("DEF003",codes(m))
    def test_def005_stale_verified_and_maker_reviewer(self):
        m=good(); m["tasks"]=[{"id":"t1","status":"verified","criteria_hash":"old"}]; self.assertIn("DEF005",codes(m))
        m=good(); m["acceptance_criteria"]["change_reviewed_by"]="Muse"; self.assertIn("DEF005",codes(m))


class TestGOVREV005RemainingHoles(unittest.TestCase):
    """Registry IDs unchanged (reviews/findings/REGISTRY.md); remaining variants."""
    def test_def004_null_mandatory_never_opts_out(self):
        for val in (None,0,"false","no",[],""):
            m=good(); m["claims"].append({"id":"C2","status":"FAIL","mandatory":val,"evidence_ids":[]})
            self.assertIn("DEF004",codes(m),repr(val)); self.assertIn("DEF002",codes(m),repr(val))
            m=good(); m["claims"].append({"id":"C2","status":"NOT_TESTED","mandatory":val,"evidence_ids":[]})
            self.assertIn("F19",codes(m),repr(val))
        m=good(); m["claims"].append({"id":"C2","status":"FAIL","mandatory":False,"evidence_ids":[]})
        self.assertEqual(validate(m),[])  # explicit False is the only opt-out
    def test_new003_list_reviewer_and_identities(self):
        for val in (["chatgpt"],["muse"],{"name":"muse"},123,True):
            m=good(); m["review"]["reviewer"]=val; self.assertIn("NEW003",codes(m),repr(val))
        for val in (["muse"],{"x":"muse"},123):
            m=good(); m["approvals"]["verifier"]=val; self.assertIn("DEF002",codes(m),repr(val))
        m=good(); m["implementer"]=["muse"]; self.assertIn("DEF002",codes(m))
        m=good(); m["implementer_aliases"]="muse-dev"; m["approvals"]["verifier"]="muse-dev"
        self.assertIn("DEF002",codes(m))
        m=good(); m["acceptance_criteria"]["change_reviewed_by"]=["muse"]; self.assertIn("DEF002",codes(m))
        m=good(); m["findings"]=[{"id":"X","severity":"P0","status":"VERIFIED_CLOSED","closed_by":["muse"],
            "verification_evidence_id":"E1","resolution_evidence_ids":["E1"]}]
        self.assertIn("DEF002",codes(m))
        m=good(); m["findings"]=[{"id":"X","severity":"P0","status":"ACCEPTED_RISK","accepted_by":["ajay"]}]
        self.assertIn("F06",codes(m))
    def test_new004_review_decision_variants_block_go(self):
        for d in ("NO_GO","no-go.","Rejected.","NOT APPROVED","DENIED","CHANGES_REQUESTED",
                  "CHANGES REQUESTED","BLOCKED","PENDING","CONDITIONAL GO","NO","nogo",
                  ["NO-GO"],123,None,""):
            m=good(); m["review"]["decision"]=d; self.assertIn("NEW004",codes(m),repr(d))
        for d in ("GO","approved","Approve","PASS"):
            m=good(); m["review"]["decision"]=d; self.assertNotIn("NEW004",codes(m),repr(d))
    def test_def001_all_na_and_no_mandatory_pass(self):
        m=good(); m["claims"]=[{"id":"C1","status":"NOT_APPLICABLE","evidence_ids":[],
                                "na_justification":"justified"}]
        self.assertIn("DEF001",codes(m))
        for just in (["x"],123,True,"   "):
            m=good(); m["claims"].append({"id":"C2","status":"NOT_APPLICABLE","evidence_ids":[],
                                           "na_justification":just})
            self.assertIn("DEF001",codes(m),repr(just))
        m=good(); m["claims"]=[dict(m["claims"][0],mandatory=False),
            {"id":"C2","status":"NOT_APPLICABLE","evidence_ids":[],"na_justification":"out of scope"}]
        self.assertIn("DEF001",codes(m))
    def test_def003_binding_omission(self):
        m=good(); m["contract_id"]="K1"; self.assertIn("DEF003",codes(m))
        m=good()
        for e in m["evidence"]: del e["criteria_hash"]
        self.assertIn("DEF003",codes(m))
        m=good(); m["commit"]=123
        for e in m["evidence"]: e["commit"]=123
        m["review"]["commit"]=123; self.assertIn("DEF002",codes(m))
        m=good(); m["project"]=["P"]
        for e in m["evidence"]: e["project"]=["P"]
        m["review"]["project"]=["P"]; self.assertIn("DEF002",codes(m))
    def test_new001_mock_variants_and_missing_mode(self):
        for mode in ("mocked","mock-llm","stub","fake","simulated",None,["mock"],123):
            m=good(); m["evidence"][1].update(dependency_mode=mode,integration_level="REAL")
            self.assertIn("NEW001",codes(m),repr(mode))
        m=good(); m["evidence"][1]["dependency_mode"]="mock"
        self.assertIn("NEW001",codes(m)); self.assertIn("F02",codes(m))
        m=good(); del m["evidence"][1]["dependency_mode"]; self.assertIn("NEW001",codes(m))
        m=good(); m["claims"][0]["requires_real"]=None
        for e in m["evidence"]: e["dependency_mode"]="mock"
        self.assertIn("F18",codes(m))
    def test_def002_type_confusion_never_crashes(self):
        muts=[lambda m:m.update(tasks="abc"),lambda m:m.update(tasks=[123]),
              lambda m:m.update(submissions=[123]),
              lambda m:m.update(metrics={"executed":10,"passed":"9","failed":1}),
              lambda m:m["execution"].update(budget_used="99"),
              lambda m:m["execution"].update(consecutive_failed_corrections="9"),
              lambda m:m["evidence"][0].update(started="x",completed=1),
              lambda m:m["claims"][0].update(required_levels=[["L2"]]),
              lambda m:m["claims"][0].update(status=["PASS"]),
              lambda m:m.update(findings=[{"id":"X","severity":"P0","status":"VERIFIED_CLOSED",
                  "closed_by":"chatgpt","verification_evidence_id":["E1"],
                  "resolution_evidence_ids":["E1"]}]),
              lambda m:m.update(findings=[{"id":"X","severity":"P2","status":"VERIFIED_CLOSED",
                  "closed_by":"chatgpt","verification_evidence_id":"E1",
                  "resolution_evidence_ids":["NOPE"]}]),
              lambda m:m.update(overall_score="95")]
        for i,mut in enumerate(muts):
            m=good(); mut(m); self.assertTrue(codes(m),i)

class TestREV008(unittest.TestCase):
    # Failing-before (KRI 50092e6 / AURA f032fa5): each mutated manifest
    # below returned [] (GO qualified) unless noted.
    def test_contradictory_human_approval_flags(self):
        m=good(); m["human_approval_required"]=False
        m["review"]["human_approval_required"]=True
        m["approvals"].update(human="ajay",human_approved=True)
        self.assertIn("NEW004",codes(m))
        m=good(); m["human_approval_required"]=True
        m["approvals"].update(human_approval_required=False,human="ajay",human_approved=True)
        self.assertIn("NEW004",codes(m))
        for a,b in ((False,True),(True,False)):
            m=good(); m["human_approval_required"]=True
            m["approvals"].update(human="ajay",human_approved=a)
            m["review"]["human_approved"]=b
            self.assertIn("NEW004",codes(m),(a,b))
        # consistent declarations remain legitimate
        m=good(); m["human_approval_required"]=True
        m["approvals"].update(human="ajay",human_approved=True)
        self.assertEqual(validate(m),[])
        m=good(); m["approvals"].update(human_approval_required=False,human_approved=False)
        self.assertEqual(validate(m),[])
    def test_top_level_criteria_version_binding(self):
        m=good(); m["criteria_version"]=2
        m["acceptance_criteria"]["criteria_version"]=1
        for e in m["evidence"]: e["criteria_version"]=1
        m["review"]["criteria_version"]=1
        self.assertIn("DEF003",codes(m))
        m=good(); m["criteria_version"]=2  # evidence/review unbound
        self.assertIn("DEF003",codes(m))
        m=good(); m["acceptance_criteria"].update(version=1,criteria_version=2)
        for e in m["evidence"]: e["criteria_version"]=2
        m["review"]["criteria_version"]=2
        self.assertIn("DEF003",codes(m))
        m=good()  # evidence vs review disagree, no manifest declaration
        for e in m["evidence"]: e["criteria_version"]=1
        m["review"]["criteria_version"]=2
        self.assertIn("DEF003",codes(m))
        m=good(); m["criteria_version"]=2  # all agree: legitimate
        m["acceptance_criteria"]["criteria_version"]=2
        for e in m["evidence"]: e["criteria_version"]=2
        m["review"]["criteria_version"]=2
        self.assertEqual(validate(m),[])
    def test_missing_review_id(self):
        m=good(); del m["review"]["id"]; self.assertIn("NEW002",codes(m))
        for bad in ("","   ",123,["R1"],None):
            m=good(); m["review"]["id"]=bad; self.assertIn("NEW002",codes(m),repr(bad))
        self.assertEqual(validate(good()),[])  # id R1 present
    def test_decision_complete_is_not_approval(self):
        m=good(); m["review"]["decision"]="COMPLETE"
        self.assertTrue(codes(m) & {"NEW004","NEW006"})
        m=good(); del m["review"]["decision"]; m["review"]["verdict"]="COMPLETE"
        self.assertTrue(codes(m) & {"NEW004","NEW006"})
        m=good(); m["review"].update(decision="COMPLETE",verdict="COMPLETE")
        self.assertTrue(codes(m) & {"NEW004","NEW006"})
        # status COMPLETED + approving decision stays legitimate (fixture)
        self.assertEqual(validate(good()),[])
    def test_emptied_evidence_chain(self):
        m=good(); m["evidence"]=[]; self.assertIn("DEF001",codes(m))
        m=good()  # evidence present but none PASS
        for e in m["evidence"]: e.update(result="FAIL",exit_code=1)
        self.assertIn("DEF001",codes(m))
        m=good(); m["claims"][0]["evidence_ids"]=[]; self.assertIn("F01",codes(m))
        m=good(); m["findings"]=[{"id":"X","severity":"P0","status":"VERIFIED_CLOSED",
            "closed_by":"chatgpt","verification_evidence_id":"E1",
            "resolution_evidence_ids":[]}]
        self.assertIn("ALT004",codes(m))
    def test_alias_collision_maker_independence(self):
        m=good(); m["implementer_aliases"]=["muse-dev"]
        m["approvals"]["reviewer"]="ci"; m["review"]["reviewer"]="muse-dev"
        self.assertIn("F08",codes(m))  # independent name must not mask alias
        m=good(); m["approvals"]["verifier"]="ci"; m["review"]["verifier"]="muse"
        self.assertIn("F08",codes(m))
        m=good(); m["implementer_aliases"]=["muse-dev"]
        m["findings"]=[{"id":"X","severity":"P0","status":"ACCEPTED_RISK",
                        "accepted_by":"muse-dev"}]
        self.assertIn("F08",codes(m))
        m=good(); m["human_approval_required"]=True
        m["approvals"].update(human="ajay",human_approved=True)
        m["review"]["human_approver"]="muse"
        self.assertIn("F08",codes(m))
        m=good(); m["implementer_aliases"]=["chatgpt"]  # reviewer is an alias
        self.assertIn("F08",codes(m))

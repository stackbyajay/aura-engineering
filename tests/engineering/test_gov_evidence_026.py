# Labels: REV024-001 REV024-002 REV025-001 REV026-001 REV026-002 REV026-003
"""REV024/025/026 label regressions. Exact reviewer definitions
were unavailable (labels only, supplied by parent); definitions
registered in the registry are label + reproduced behaviour with
that caveat stated, never invented reviewer text.
Failing-before evidence: evidence/rev024-026-failing-before.txt
(at HEAD 78c53eb). Each defect has a positive control.
"""
import copy, hashlib, json, pathlib, shutil, sys, tempfile
import unittest
ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tools/engineering"))
sys.path.insert(0, str(ROOT / "tests/engineering"))
import quality_gate
import review_intake_check
from review_intake_check import check as intake_check
from quality_gate import validate
from test_quality_gate import good
from aura.engine import Engine, EngineError, acceptance_binding
from aura.invariants import check_state

EV = [{"result": "PASS", "dependency_mode": "real",
       "command": "run v1", "exit_code": 0, "success": True}]


def codes(m, **kw):
    return {c for c, _ in validate(m, **kw)}


def sha_bytes(b):
    return hashlib.sha256(b).hexdigest()


def fresh(d, full=True):
    p = pathlib.Path(d)
    shutil.copytree(ROOT / "reviews", p / "reviews")
    if full:
        shutil.copytree(ROOT / "tests", p / "tests",
                        ignore=shutil.ignore_patterns("__pycache__"))
    return p


def coordinated(p, mutate_reg=None, mutate_base=None):
    """Mutate registry, regenerate baseline digests + anchor, and
    simulate the legitimate coordinator checker-pin update by
    returning the new pins (caller monkeypatches them in)."""
    rf = p / "reviews/findings/registry.json"
    reg = json.loads(rf.read_text())
    if mutate_reg:
        mutate_reg(reg)
    reg_bytes = (json.dumps(reg, indent=2, sort_keys=True)
                 + "\n").encode()
    rf.write_bytes(reg_bytes)
    bf = p / "reviews/findings/registry_baseline.json"
    base = json.loads(bf.read_text())
    for x in reg["findings"]:
        base[x["id"]] = sha_bytes(x["definition"].encode())
    base["__superseded_history__"] = {
        x["id"]: sha_bytes(x["definition"].encode())
        for x in reg["superseded_history"]}
    base["__record_hashes__"] = {
        x["id"]: review_intake_check.record_digest(x)
        for x in reg["findings"]}
    base["__history_record_hashes__"] = {
        x["id"]: review_intake_check.record_digest(x)
        for x in reg["superseded_history"]}
    if mutate_base:
        mutate_base(base, reg)
    base_bytes = (json.dumps(base, indent=2, sort_keys=True)
                  + "\n").encode()
    bf.write_bytes(base_bytes)
    af = p / "reviews/findings/registry_anchor.json"
    anch = json.loads(af.read_text())
    anch["registry_sha256"] = sha_bytes(reg_bytes)
    anch["baseline_sha256"] = sha_bytes(base_bytes)
    anch_bytes = (json.dumps(anch, indent=2, sort_keys=True)
                  + "\n").encode()
    af.write_bytes(anch_bytes)
    return {"registry_anchor.json": sha_bytes(anch_bytes),
            "REGISTRY.md": sha_bytes(
                (p / "reviews/findings/REGISTRY.md").read_bytes())}


class PinPatch:
    """Simulate coordinator pin update in a temp registry copy."""
    def __init__(self, pins):
        self.pins = pins

    def __enter__(self):
        self.old = review_intake_check.CANONICAL_REGISTRY_PINS
        review_intake_check.CANONICAL_REGISTRY_PINS = self.pins
        return self

    def __exit__(self, *exc):
        review_intake_check.CANONICAL_REGISTRY_PINS = self.old


class Rev026001CriteriaPersistence(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory()
        p = pathlib.Path(self.d.name)
        self.sp, self.ep = p / "s.json", p / "ev.jsonl"
        e = self.e = Engine(self.sp, self.ep)
        e.register_agent("maker", role="engineering")
        e.register_agent("ver", role="verifier", authority="admin")
        e.register_agent("critrev", role="reviewer",
                         authority="admin")
        e.submit_workflow("w", [
            {"id": "a", "title": "A", "role": "engineering",
             "requires_real": True},
            {"id": "b", "title": "B", "role": "engineering",
             "requires_real": True, "deps": ["a"]}])
        for tid in ("w:a", "w:b"):
            c = e.claim(tid, "maker", "engineering")
            done = e.complete(tid, "maker", {"v": 1}, evidence=EV,
                              lease_generation=c["lease_generation"])
            e.verify(tid, "ver", True, **acceptance_binding(done))

    def tearDown(self):
        self.d.cleanup()

    def binding(self, e, tid):
        st = e.status(); t = st["tasks"][tid]
        b = acceptance_binding(t)
        b.update(expected_criteria_hash=st["criteria_hash"],
                 expected_criteria_version=st["criteria_version"],
                 expected_evidence_generation=
                 t["evidence_generation"])
        return b

    def test_restart_after_criteria_change_chain_recovers(self):
        e = self.e
        self.assertEqual(
            e.change_criteria(["c2"], reviewed_by="critrev"), 2)
        # fresh process-equivalent: persisted stale chain loads
        e2 = Engine(self.sp, self.ep)
        st = e2.status()
        for tid in ("w:a", "w:b"):
            t = st["tasks"][tid]
            self.assertEqual((t["status"], t["stale_criteria"]),
                             ("done", True))
        self.assertTrue(e2.chain_valid())
        # fail-closed execution: downstream cannot re-verify
        # before its dependency, stale evidence cannot verify
        with self.assertRaises(EngineError):
            e2.verify("w:b", "ver", True,
                      **self.binding(e2, "w:b"))
        with self.assertRaises(EngineError):
            e2.verify("w:a", "ver", True,
                      **self.binding(e2, "w:a"))
        # recovery in dependency order after restart
        for tid in ("w:a", "w:b"):
            e2.add_evidence(tid, "maker",
                            [dict(EV[0],
                                  command="run v2 criteria v2")])
            self.assertEqual(
                e2.verify(tid, "ver", True,
                          **self.binding(e2, tid))["status"],
                "verified")
        e3 = Engine(self.sp, self.ep)
        self.assertEqual(
            {t["status"] for t in e3.status()["tasks"].values()},
            {"verified"})
        self.assertTrue(e3.chain_valid())

    def test_running_stale_downstream_restart_and_complete_blocked(self):
        # b running when criteria change invalidates verified a
        e = Engine(self.sp, self.ep)
        e.submit_workflow("x", [
            {"id": "a", "title": "A", "role": "engineering",
             "requires_real": True},
            {"id": "b", "title": "B", "role": "engineering",
             "requires_real": True, "deps": ["a"]}])
        c = e.claim("x:a", "maker", "engineering")
        done = e.complete("x:a", "maker", {"v": 1}, evidence=EV,
                          lease_generation=c["lease_generation"])
        e.verify("x:a", "ver", True, **acceptance_binding(done))
        cb = e.claim("x:b", "maker", "engineering")
        e.change_criteria(["c3"], reviewed_by="critrev")
        e2 = Engine(self.sp, self.ep)  # must not brick
        t = e2.status()["tasks"]["x:b"]
        self.assertEqual((t["status"], t["stale_criteria"]),
                         ("running", True))
        # completion fail-closed until dep re-verified
        with self.assertRaises(EngineError):
            e2.complete("x:b", "maker", {"v": 2}, evidence=EV,
                        lease_generation=cb["lease_generation"])

    def test_check_state_stale_criteria_not_verified_exempt(self):
        # verified+stale_criteria is still tamper, never exempt
        st = copy.deepcopy(self.e.status())
        st["tasks"]["w:a"]["stale_criteria"] = True
        self.assertIn("I09", {c for c, _ in check_state(st)})
        # done+stale chain audits clean (awaiting re-verification)
        self.e.change_criteria(["c2"], reviewed_by="critrev")
        st = self.e.status()
        self.assertNotIn("I03", {c for c, _ in check_state(st)})

    def test_cancel_wrapper_admin_only_and_restart(self):
        e = self.e
        e.change_criteria(["c2"], reviewed_by="critrev")
        e2 = Engine(self.sp, self.ep)
        with self.assertRaises(EngineError):  # non-admin cannot
            e2.cancel("w:b", "maker")
        with self.assertRaises(EngineError):  # unknown identity
            e2.cancel("w:b", "nobody")
        t = e2.cancel("w:b", "admin")
        self.assertEqual(t["status"], "cancelled")
        with self.assertRaises(EngineError):  # terminal
            e2.cancel("w:b", "admin")
        e3 = Engine(self.sp, self.ep)
        self.assertEqual(e3.status()["tasks"]["w:b"]["status"],
                         "cancelled")
        self.assertTrue(e3.chain_valid())
        kinds = [json.loads(l)["event"]
                 for l in self.ep.read_text().splitlines()]
        self.assertIn("cancelled", kinds)


class Rev024001HistoryPin(unittest.TestCase):
    def test_positive_control(self):
        self.assertEqual(intake_check(ROOT), [])

    def test_history_rewrite_fails_even_after_pin_update(self):
        variants = [
            lambda r: r.update(history_notes=["rewritten"]),
            lambda r: r.update(history_notes=[]),
            lambda r: r.update(history_notes=
                               list(reversed(r["history_notes"]))),
            lambda r: r.update(history_notes=
                               r["history_notes"][:-1]),
            lambda r: r["history_notes"].__setitem__(0, "edited"),
            lambda r: r.update(history_notes=
                               r["history_notes"]
                               + [r["history_notes"][0]]),
        ]
        for mut in variants:
            with tempfile.TemporaryDirectory() as d:
                p = fresh(d)
                pins = coordinated(p, mut)
                with PinPatch(pins):
                    failures = intake_check(p)
                self.assertTrue(
                    any("REV024-001" in f for f in failures),
                    failures)

    def test_history_append_only_passes_after_pin_update(self):
        with tempfile.TemporaryDirectory() as d:
            p = fresh(d)
            pins = coordinated(
                p, lambda r: r.update(
                    history_notes=r["history_notes"]
                    + ["GOV-EVIDENCE-999: appended note"]))
            with PinPatch(pins):
                self.assertEqual(intake_check(p), [])

    def test_record_hashes_verified(self):
        variants = [
            lambda b, r: b.update(__record_hashes__={
                k: "0" * 64 for k in b["__record_hashes__"]}),
            lambda b, r: b.update(__history_record_hashes__={
                k: "0" * 64
                for k in b["__history_record_hashes__"]}),
            lambda b, r: b.pop("__record_hashes__"),
            lambda b, r: b.pop("__history_record_hashes__"),
            lambda b, r: b["__record_hashes__"].pop(
                next(iter(b["__record_hashes__"]))),
        ]
        for mut in variants:
            with tempfile.TemporaryDirectory() as d:
                p = fresh(d)
                pins = coordinated(p, mutate_base=mut)
                with PinPatch(pins):
                    failures = intake_check(p)
                self.assertTrue(
                    any("REV024-001" in f for f in failures),
                    failures)

    def test_superseded_record_fields_bound(self):
        def mut(r):
            r["superseded_history"][0]["severity"] = "P3"
            r["superseded_history"][0]["status"] = "OPEN"
        with tempfile.TemporaryDirectory() as d:
            p = fresh(d)
            # baseline record hashes NOT regenerated for the
            # mutated superseded record: simulate by regenerating
            # then restoring the original history record hash
            orig = json.loads(
                (p / "reviews/findings/registry_baseline.json")
                .read_text())["__history_record_hashes__"]
            pins = coordinated(
                p, mut,
                mutate_base=lambda b, r: b.update(
                    __history_record_hashes__=orig))
            with PinPatch(pins):
                failures = intake_check(p)
            self.assertTrue(
                any("REV024-001" in f for f in failures), failures)


class Rev024002MalformedIds(unittest.TestCase):
    def test_gate_malformed_and_duplicate_ids(self):
        def mut(fn):
            m = good(); fn(m); return m
        cases = [
            mut(lambda m: (m["evidence"][0].update(id=" E1 "),
                           m["claims"][0].update(
                               evidence_ids=[" E1 ", "E2"]))),
            mut(lambda m: m["evidence"].append(
                {**m["evidence"][0], "id": "e1"})),
            mut(lambda m: m["evidence"].append(
                {**m["evidence"][0], "id": "E1 "})),
            mut(lambda m: m["evidence"].append(
                {**m["evidence"][0], "id": "E\u200b1"})),
            mut(lambda m: m["claims"].append(
                {**copy.deepcopy(m["claims"][0]), "id": "c1"})),
            mut(lambda m: m.update(tasks=[
                {"id": "t1", "status": "verified", "deps": []},
                {"id": "T1", "status": "verified", "deps": []}])),
            mut(lambda m: m["claims"][0].update(
                evidence_ids=["E1", "E1", "E2"])),
            mut(lambda m: m["claims"][0].update(
                evidence_ids=[" E1", "E2"])),
            mut(lambda m: (m["evidence"][0].update(id="\uff25" "1"),
                           m["claims"][0].update(
                               evidence_ids=["\uff25" "1", "E2"]))),
            mut(lambda m: m["review"].update(
                decision_id=" decision-1 ")),
            mut(lambda m: m["approvals"].update(
                decision_id="decision-1 ")),
            mut(lambda m: m["claims"][0].update(id=" C1")),
            mut(lambda m: m.update(findings=[
                {"id": "F1", "severity": "P3", "status": "OPEN"},
                {"id": "f1", "severity": "P3", "status": "OPEN"}])),
            mut(lambda m: m.update(tasks=[
                {"id": "t1", "status": "verified", "deps": []},
                {"id": "t2", "status": "verified",
                 "deps": ["t1", "T1"]}])),
        ]
        for m in cases:
            self.assertIn("REV024-002", codes(m), m)
        self.assertEqual(validate(good()), [])  # positive control

    def test_gate_intake_ref_malformed_ids(self):
        intake = json.loads(
            (ROOT / "reviews/intake/GOV-REV-019/intake.json")
            .read_text())
        for ref in (
                {"review_id": " GOV-REV-019 ",
                 "report": "reviews/intake/GOV-REV-019/report.md",
                 "report_sha256": intake["report_sha256"],
                 "score": intake["score"],
                 "findings": [x["id"]
                              for x in intake["findings"]]},
                {"review_id": "GOV-REV-019",
                 "report": "reviews/intake/GOV-REV-019/report.md",
                 "findings": ["REV019-001", "REV019-001"]},
                {"review_id": "GOV-REV-019",
                 "report": "reviews/intake/GOV-REV-019/report.md",
                 "findings": [" REV019-001"]}):
            m = good(); m["review_intake"] = ref
            self.assertTrue(
                codes(m, base_dir=str(ROOT))
                & {"REV024-002", "REV020-002", "REV022-002"}, ref)

    def test_intake_duplicate_superseded_ids(self):
        with tempfile.TemporaryDirectory() as d:
            p = fresh(d)
            pins = coordinated(
                p, lambda r: r["superseded_history"].append(
                    copy.deepcopy(r["superseded_history"][0])))
            with PinPatch(pins):
                failures = intake_check(p)
            self.assertTrue(
                any("REV024-002" in f for f in failures), failures)


class Rev025001EvidencePseudoContract(unittest.TestCase):
    def test_evidence_contract_declarations_fail_closed(self):
        variants = [
            {"task_contract": {"bogus_field": 1}},
            {"task_contract": {}},
            {"contract": {"acceptance_criteria": ["x"]}},
            {"pre_execution_contract":
             {"acceptance_criteria": ["x"]}},
            {"acceptance_criteria": ["trivial"]},
            {"required_outputs": [{"name": "summary"}]},
            {"output_contract": [{"name": "summary"}]},
            {"measurement": {"metric": "functions",
                             "source_path": "x.py",
                             "source_sha256": "a" * 64}},
            {"details": {"task_contract":
                         {"requires_real": False}}},
            {"taskContract": {"acceptance_criteria": ["x"]}},
        ]
        for extra in variants:
            m = good(); m["evidence"][0].update(extra)
            self.assertIn("REV025-001", codes(m), extra)
        # nested under claim/task evidence too
        m = good()
        m["claims"][0]["evidence"] = [
            {"task_contract": {"acceptance_criteria": ["x"]}}]
        self.assertIn("REV025-001", codes(m))
        m = good()
        m["tasks"] = [{"id": "t1", "status": "verified",
                       "deps": [], "evidence": [
                           {"required_outputs":
                            [{"name": "summary"}]}]}]
        self.assertIn("REV025-001", codes(m))
        self.assertEqual(validate(good()), [])  # positive control

    def test_pseudo_contract_never_satisfies_requirement(self):
        m = good()
        m["claims"][0].update(kind="summary", task_type="summary")
        m["evidence"][0]["task_contract"] = {
            "task_type": "summary",
            "acceptance_criteria": ["x"],
            "required_outputs": [{"name": "summary"}]}
        self.assertTrue(codes(m) & {"REV015-003", "REV017-002",
                                    "REV025-001"})


class Rev026003RegistrySync(unittest.TestCase):
    def test_label_findings_registered_individually(self):
        reg = json.loads(
            (ROOT / "reviews/findings/registry.json").read_text())
        by_id = {x["id"]: x for x in reg["findings"]}
        for fid in ("REV024-001", "REV024-002", "REV025-001",
                    "REV026-001", "REV026-002", "REV026-003"):
            self.assertIn(fid, by_id)
            self.assertEqual(by_id[fid]["status"],
                             "FIXED_PENDING_VERIFICATION")
            self.assertIn("label only", by_id[fid]["definition"])
            self.assertIn("not invented",
                          by_id[fid]["definition"])
        # aggregates preserved in superseded history, not deleted
        sup = {x["id"] for x in reg["superseded_history"]}
        self.assertTrue({"REV024", "REV025"} <= sup)
        self.assertNotIn("REV024", by_id)
        self.assertNotIn("REV025", by_id)
        # REV023 remains definition-pending OPEN (not closed here)
        self.assertEqual(by_id["REV023"]["status"], "OPEN")
        self.assertEqual(intake_check(ROOT), [])

    def test_unpinned_label_finding_fails_closed(self):
        # an exact REV>=016 finding with no intake and no pinned
        # label registration must still fail (no blanket waiver)
        def mut(r):
            r["findings"].append({
                "id": "REV099-001", "definition": "invented",
                "severity": "P1",
                "status": "FIXED_PENDING_VERIFICATION",
                "regression": "none", "source": "label only"})
        with tempfile.TemporaryDirectory() as d:
            p = fresh(d)
            pins = coordinated(p, mut)
            with PinPatch(pins):
                failures = intake_check(p)
            self.assertTrue(
                any("REV099-001" in f for f in failures), failures)

    def test_label_definition_substitution_fails(self):
        def mut(r):
            for x in r["findings"]:
                if x["id"] == "REV026-001":
                    x["definition"] = "trivial substituted text"
        with tempfile.TemporaryDirectory() as d:
            p = fresh(d)
            pins = coordinated(p, mut)
            with PinPatch(pins):
                failures = intake_check(p)
            self.assertTrue(
                any("REV026-003" in f for f in failures), failures)


if __name__ == "__main__":
    unittest.main()

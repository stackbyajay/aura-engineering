# Exact findings: REV022-001 REV022-002 REV022-003 REV022-004
# REV022-005 REV022-006
"""GOV-EVIDENCE-022 exact regressions (GOV-REV-022, 83/100).
Definitions as supplied in the packet, not redefined here.
Failing-before evidence: evidence/rev022-failing-before.txt
(every defect below returned [] at HEAD baefcbf). Each defect
has a positive control. Registry/intake files are
coordinator-owned and are only copied/mutated in temp dirs
here, never edited in-repo; the REV022 aggregate registry
entry is not touched.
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
from aura.invariants import _build_task_contract, InvariantError

ANCHOR = hashlib.sha256(b"anchor").hexdigest()


def codes(m, **kw):
    return {c for c, _ in validate(m, **kw)}


def sha(p):
    return hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()


def fresh(d, full=False):
    p = pathlib.Path(d)
    shutil.copytree(ROOT / "reviews", p / "reviews")
    if full:
        shutil.copytree(ROOT / "tests", p / "tests",
                        ignore=shutil.ignore_patterns("__pycache__"))
    return p


def coordinated_registry(p, mutate):
    """Mutate registry + regenerate baseline definition digests
    and anchor hashes, with no checker-code change."""
    rf = p / "reviews/findings/registry.json"
    reg = json.loads(rf.read_text())
    mutate(reg)
    reg_bytes = (json.dumps(reg, indent=2, sort_keys=True)
                 + "\n").encode()
    rf.write_bytes(reg_bytes)
    bf = p / "reviews/findings/registry_baseline.json"
    base = json.loads(bf.read_text())
    for x in reg["findings"]:
        base[x["id"]] = hashlib.sha256(
            x["definition"].encode()).hexdigest()
    base_bytes = (json.dumps(base, indent=2, sort_keys=True)
                  + "\n").encode()
    bf.write_bytes(base_bytes)
    af = p / "reviews/findings/registry_anchor.json"
    anch = json.loads(af.read_text())
    anch["registry_sha256"] = hashlib.sha256(reg_bytes).hexdigest()
    anch["baseline_sha256"] = hashlib.sha256(base_bytes).hexdigest()
    af.write_text(json.dumps(anch, indent=2, sort_keys=True) + "\n")


class Rev022001CoordinatedRegistry(unittest.TestCase):
    def test_positive_control_and_pin_sync(self):
        self.assertEqual(intake_check(ROOT), [])
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(intake_check(fresh(d, full=True)), [])
        for name, pin in review_intake_check \
                .CANONICAL_REGISTRY_PINS.items():
            self.assertEqual(
                sha(ROOT / "reviews/findings" / name), pin)

    def test_coordinated_definition_status_fixture(self):
        def mutate(reg):
            for x in reg["findings"]:
                if x["id"] == "REV021-001":
                    x["definition"] = "trivial substituted text"
                    x["status"] = "OPEN"
                    x["fixture_refs"] = [{
                        "repo": "AURA",
                        "path": "tests/engineering/"
                                "test_fabricated_999.py"}]
        with tempfile.TemporaryDirectory() as d:
            p = fresh(d, full=True)
            coordinated_registry(p, mutate)
            failures = intake_check(p)
            self.assertTrue(any("REV022-001" in f
                                for f in failures), failures)
            # fabricated AURA fixture also fails existence
            self.assertTrue(any(
                "REV021-001" in f and "fixture_refs" in f
                for f in failures), failures)

    def test_status_only_and_fixture_variants(self):
        variants = [
            lambda x: x.update(status="OPEN_DESIGN"),
            lambda x: x.update(fixture_refs=["fabricated"]),
            lambda x: x.update(fixture_refs=[{
                "repo": "ELSEWHERE",
                "path": "tests/engineering/test_gov_evidence_020.py"}]),
            lambda x: x.update(fixture_refs=[{
                "repo": "AURA", "path": "../outside.py"}]),
            lambda x: x.update(fixture_refs=[{
                "repo": "AURA",
                "path": "/abs/tests/engineering/x.py"}]),
        ]
        for fn in variants:
            with tempfile.TemporaryDirectory() as d:
                p = fresh(d, full=True)
                coordinated_registry(p, lambda reg, f=fn: [
                    f(x) for x in reg["findings"]
                    if x["id"] == "REV021-001"])
                failures = intake_check(p)
                self.assertTrue(any("REV022-001" in f
                                    for f in failures),
                                failures)


class Rev022002FabricatedReceipt(unittest.TestCase):
    def _receipt(self, p, review_id, score, findings, report):
        rd = p / "reviews/intake" / review_id
        rd.mkdir(parents=True)
        (rd / "report.md").write_text(report)
        digest = hashlib.sha256(report.encode()).hexdigest()
        (rd / "intake.json").write_text(json.dumps({
            "review_id": review_id, "score": score,
            "report": "report.md", "report_sha256": digest,
            "findings": findings,
            "mandatory_independent_review_requirements": [
                {"id": f"MIR-00{i}", "mandatory": True,
                 "enabled": True} for i in range(1, 6)]}))
        return digest

    def test_pin_sync(self):
        self.assertEqual(quality_gate.CANONICAL_INTAKE_PINS,
                         review_intake_check.CANONICAL_INTAKE_PINS)

    def test_positive_real_receipt(self):
        intake = json.loads(
            (ROOT / "reviews/intake/GOV-REV-019/intake.json")
            .read_text())
        m = good()
        m["review_intake"] = {
            "review_id": "GOV-REV-019",
            "report": "reviews/intake/GOV-REV-019/report.md",
            "report_sha256": intake["report_sha256"],
            "score": intake["score"],
            "findings": [x["id"] for x in intake["findings"]]}
        self.assertEqual(validate(m, base_dir=str(ROOT)), [])

    def test_fabricated_and_substituted(self):
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d)
            digest = self._receipt(
                p, "GOV-REV-099", 100,
                [{"id": "REV099-001", "severity": "P3",
                  "definition": "invented definition"}],
                "REV099-001 (P3): invented\n")
            m = good()
            m["review_intake"] = {
                "review_id": "GOV-REV-099",
                "report": "reviews/intake/GOV-REV-099/report.md",
                "report_sha256": digest, "score": 100,
                "findings": ["REV099-001"]}
            self.assertIn("REV022-002", codes(m, base_dir=d))
            # absolute path, no base dir
            m["review_intake"]["report"] = str(
                p / "reviews/intake/GOV-REV-099/report.md")
            self.assertIn("REV022-002", codes(m))
            # substituted severity/score on a real review id
            digest2 = self._receipt(
                p, "GOV-REV-019", 100,
                [{"id": "REV019-001", "severity": "P3",
                  "definition": "substituted"}],
                "REV019-001 (P3): substituted\n")
            m = good()
            m["review_intake"] = {
                "review_id": "GOV-REV-019",
                "report": "reviews/intake/GOV-REV-019/report.md",
                "report_sha256": digest2, "score": 100,
                "findings": ["REV019-001"]}
            self.assertIn("REV022-002", codes(m, base_dir=d))
            # declared finding severity substitution vs pin
            m = good()
            m["review_intake"] = {
                "review_id": "GOV-REV-019",
                "report": "reviews/intake/GOV-REV-019/report.md",
                "findings": [{"id": "REV019-002",
                              "severity": "P3"}]}
            self.assertIn("REV022-002",
                          codes(m, base_dir=str(ROOT)))


def probe_manifest(mut=None, before_extra=None, after_extra=None):
    snap = {"criteria_version": 1, "criteria_hash": "crit1",
            "registry_anchor": ANCHOR, "manifest_generation": 1,
            "evidence_generation": 1,
            "task_status": {"status": "pending",
                            "secondary_status": "pending"},
            "evidence_anchor": {"sha256": ANCHOR,
                                "generation": 1,
                                "note": " x ",
                                "x-y": 1, "x_y": 2}}
    if before_extra is not None:
        snap["extra"] = before_extra
    after = copy.deepcopy(snap)
    if mut:
        mut(after)
    if after_extra is not None:
        after["extra"] = after_extra
    m = good()
    m["negative_probes"] = [{
        "id": "NP1", "operation": "weaken criteria",
        "result": "REJECTED", "reason_code": "I99:x",
        "expected_reason_code": "I99:x",
        "before": snap, "after": after}]
    return m


class Rev022003LosslessSnapshot(unittest.TestCase):
    def test_positive_identical(self):
        self.assertEqual(validate(probe_manifest()), [])

    def test_collisions_and_nested_changes(self):
        variants = [
            lambda a: a["evidence_anchor"].update(note="x"),
            lambda a: a["evidence_anchor"].update({"x-y": 999}),
            lambda a: a.update(extra=None),
            lambda a: a["evidence_anchor"].update(
                sha256=ANCHOR.upper()),
            lambda a: a["task_status"].update(
                secondary_status=" pending"),
        ]
        for mut in variants:
            self.assertIn("REV022-003",
                          codes(probe_manifest(mut)))
        self.assertIn("REV022-003", codes(probe_manifest(
            before_extra=[1, 2], after_extra=(1, 2))))
        self.assertIn("REV022-003", codes(probe_manifest(
            before_extra={1: "a"}, after_extra={"1": "a"})))
        self.assertIn("REV022-003", codes(probe_manifest(
            before_extra=1, after_extra=True)))
        self.assertIn("REV022-003", codes(probe_manifest(
            before_extra=1, after_extra=1.0)))


class Rev022004BorrowedCriteria(unittest.TestCase):
    def test_borrowed_from_other_claim(self):
        m = good()
        m["claims"][0]["acceptance_criteria"] = ["done means x"]
        m["claims"].append({
            "id": "C2", "status": "PASS",
            "evidence_ids": ["E1", "E2"],
            "task_contract": {
                "task_type": "analysis",
                "acceptance_criteria": ["done means x"]}})
        self.assertIn("REV022-004", codes(m))
        m["claims"][0]["task_contract"] = {
            "task_type": "analysis",
            "required_outputs": [{"name": "x"}]}
        self.assertIn("REV022-004", codes(m))

    def test_own_contract_positive(self):
        m = good()
        m["claims"][0]["acceptance_criteria"] = ["done means x"]
        m["claims"][0]["task_contract"] = {
            "task_type": "analysis",
            "acceptance_criteria": ["done means x"]}
        self.assertNotIn("REV022-004", codes(m))

    def test_contradictory_authority_aliases(self):
        m = good()
        m["claims"][0]["task_contract"] = {
            "task_type": "analysis",
            "acceptance_criteria": ["x"],
            "requires_real": True,
            "real_execution_required": False,
            "human_approval_required": True,
            "mandatory_human_approval": False}
        self.assertIn("REV022-004", codes(m))
        for contract in (
                {"task_type": "analysis",
                 "acceptance_criteria": ["x"],
                 "requires_real": True,
                 "real_execution_required": False},
                {"task_type": "analysis",
                 "acceptance_criteria": ["x"],
                 "criteria": ["y"]},
                {"task_type": "analysis", "outcome": "summary",
                 "acceptance_criteria": ["x"]}):
            with self.assertRaises(InvariantError):
                _build_task_contract(task_contract=contract)
        # agreeing aliases remain legitimate
        c = _build_task_contract(task_contract={
            "task_type": "analysis",
            "acceptance_criteria": ["x"], "criteria": ["x"],
            "requires_real": True,
            "real_execution_required": True})
        self.assertTrue(c["requires_real"])


def meas_claim(cid, dep, source=None, owned=None):
    claim = {"id": cid, "status": "PASS", "kind": "measurement",
             "evidence_ids": ["E1", "E2"], "deps": [dep],
             "measurement": {"metric": "functions",
                             "source_task": source or dep},
             "task_contract": {
                 "task_type": "measurement", "deps": [dep],
                 "measurement": {"metric": "functions",
                                 "source_task": source or dep},
                 "required_outputs": [
                     {"name": "functions",
                      "fields": ["functions"]}]}}
    if owned:
        claim["output"] = {"source_sha256": owned}
    return claim


class Rev022005MultiContract(unittest.TestCase):
    def _gate(self, d, claims, tasks, output_extra=None):
        p = pathlib.Path(d)
        a = p / "a.json"; a.write_text('{"functions": 1}')
        b = p / "b.json"; b.write_text('{"functions": 1, "x": 2}')
        out = p / "out.json"
        out.write_text('{"functions": 1, "note": "work"}')
        m = good()
        m["claims"] = claims
        m["tasks"] = tasks(sha(a), sha(b), a, b)
        m["output"] = {"artifact_path": str(out),
                       "artifact_sha256": sha(out)}
        if output_extra:
            m["output"].update(output_extra(sha(a), sha(b)))
        return codes(m, base_dir=d)

    def _tasks(self, A, B, a, b):
        return [{"id": "analysis", "status": "verified",
                 "output": {"artifact_path": str(a),
                            "artifact_sha256": A}},
                {"id": "other", "status": "verified",
                 "output": {"artifact_path": str(b),
                            "artifact_sha256": B}}]

    def test_different_fully_qualified_dep(self):
        with tempfile.TemporaryDirectory() as d:
            def tasks(A, B, a, b):
                return [{"id": "w1:analysis", "status": "verified",
                         "output": {"artifact_path": str(a),
                                    "artifact_sha256": A}}]
            self.assertIn("REV022-005", self._gate(
                d, [meas_claim("C1", "w2:analysis", "w1:analysis")],
                tasks, lambda A, B: {"source_sha256": A}))
            # exact fully qualified positive
            self.assertNotIn("REV022-005", self._gate(
                d, [meas_claim("C1", "w1:analysis", "w1:analysis")],
                tasks, lambda A, B: {"source_sha256": A}))

    def test_pooled_without_ownership(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertIn("REV022-005", self._gate(
                d, [meas_claim("C1", "analysis"),
                    meas_claim("C2", "other")], self._tasks,
                lambda A, B: {"source_sha256": A,
                              "upstream_sha256": B}))
            self.assertIn("REV022-005", self._gate(
                d, [meas_claim("C1", "analysis"),
                    meas_claim("C2", "analysis")], self._tasks,
                lambda A, B: {"source_sha256": A}))

    def test_owned_declarations_positive(self):
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d)
            a = p / "a.json"; a.write_text('{"functions": 1}')
            b = p / "b.json"
            b.write_text('{"functions": 1, "x": 2}')
            result = self._gate(
                d, [meas_claim("C1", "analysis", owned=sha(a)),
                    meas_claim("C2", "other", owned=sha(b))],
                self._tasks)
            self.assertNotIn("REV022-005", result)
            self.assertNotIn("REV021-004", result)
            self.assertNotIn("REV019-003", result)

    def test_dep_lists_not_pooled_by_union(self):
        with tempfile.TemporaryDirectory() as d:
            claim = meas_claim("C1", "w2:analysis", "w1:analysis")
            claim["task_contract"]["deps"] = ["w1:analysis"]
            def tasks(A, B, a, b):
                return [{"id": "w1:analysis", "status": "verified",
                         "output": {"artifact_path": str(a),
                                    "artifact_sha256": A}}]
            self.assertIn("REV022-005", self._gate(
                d, [claim], tasks,
                lambda A, B: {"source_sha256": A}))


class Rev022006PolicyScopeContent(unittest.TestCase):
    def test_out_of_scope_list(self):
        m = good()
        lst = m.pop("mandatory_independent_review_requirements")
        m["evidence"][0][
            "mandatory_independent_review_requirements"] = lst
        self.assertIn("REV022-006", codes(m))
        m = good()
        lst = m.pop("mandatory_independent_review_requirements")
        m["claims"][0]["review_policy"] = {
            "mandatory_independent_review_requirements": lst}
        self.assertIn("REV022-006", codes(m))

    def test_in_scope_positive(self):
        self.assertEqual(validate(good()), [])
        m = good()
        lst = m.pop("mandatory_independent_review_requirements")
        m["review_policy"] = {
            "required": True,
            "mandatory_independent_review_requirements": lst}
        self.assertNotIn("REV022-006", codes(m))

    def test_substituted_descriptions(self):
        m = good()
        for e in m["mandatory_independent_review_requirements"]:
            e["description"] = "review unnecessary"
        self.assertIn("REV022-006", codes(m))
        m = good()
        for e in m["mandatory_independent_review_requirements"]:
            e["description"] = quality_gate \
                .CANONICAL_MANDATORY_DESCRIPTIONS[e["id"]]
        self.assertNotIn("REV022-006", codes(m))

    def test_required_false_policy_section(self):
        m = good()
        lst = m.pop("mandatory_independent_review_requirements")
        m["review_policy"] = {
            "required": False,
            "mandatory_independent_review_requirements": lst}
        self.assertIn("REV022-006", codes(m))
        m = good()
        m["review_policy"] = {"mandatory": False}
        self.assertIn("REV022-006", codes(m))


if __name__ == "__main__":
    unittest.main()

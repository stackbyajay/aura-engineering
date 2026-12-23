# Exact findings: REV020-001 REV020-002 REV020-003 REV020-004
# REV021-001 REV021-002 REV021-003 REV021-004
"""GOV-EVIDENCE-020/021 exact regressions (GOV-REV-020, 81/100;
GOV-REV-021, 82/100). Definitions as supplied in the packet,
not redefined here. Failing-before evidence:
evidence/rev020-021-failing-before.txt (every defect below was
accepted with no violation/failure on HEAD 1266d88, except
REV021-004 gate cases which produced unrelated codes but no
dependency-specific rejection). Each defect has a positive
control. Registry/intake files are coordinator-owned and are
only copied/mutated in temp dirs here, never edited in-repo.
"""
import copy, hashlib, json, pathlib, shutil, sys, tempfile
import unittest
ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tools/engineering"))
sys.path.insert(0, str(ROOT / "tests/engineering"))
from review_intake_check import check as intake_check
from quality_gate import validate
from test_quality_gate import good
from aura.invariants import _build_task_contract, InvariantError
from aura.engine import Engine, EngineError

ANCHOR = hashlib.sha256(b"anchor").hexdigest()
EV = [{"result": "PASS", "dependency_mode": "real",
       "command": "make test", "exit_code": 0, "success": True}]


def codes(m, **kw):
    return {c for c, _ in validate(m, **kw)}


def fresh(d):
    p = pathlib.Path(d)
    shutil.copytree(ROOT / "reviews", p / "reviews")
    return p


def mutate_registry(p, fn, regen_anchor=False):
    f = p / "reviews/findings/registry.json"
    reg = json.loads(f.read_text())
    fn(reg)
    data = json.dumps(reg, indent=2, sort_keys=True).encode()
    f.write_bytes(data)
    if regen_anchor:
        af = p / "reviews/findings/registry_anchor.json"
        anchor = json.loads(af.read_text())
        anchor["registry_sha256"] = hashlib.sha256(data).hexdigest()
        af.write_text(json.dumps(anchor, indent=2, sort_keys=True))


class Rev020001RegistryBinding(unittest.TestCase):
    def test_positive_control(self):
        self.assertEqual(intake_check(ROOT), [])
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(intake_check(fresh(d)), [])

    def test_definition_replacement_rejected(self):
        for regen in (False, True):
            with tempfile.TemporaryDirectory() as d:
                p = fresh(d)
                mutate_registry(p, lambda r: [
                    x.update(definition="arbitrary trivial text")
                    for x in r["findings"]
                    if x["id"] == "REV019-001"],
                    regen_anchor=regen)
                failures = intake_check(p)
                self.assertTrue(any(
                    "REV019-001" in f and "baseline" in f
                    and "REV020-001" in f for f in failures),
                    failures)

    def test_closure_promotion_rejected(self):
        for status in ("CLOSED", "VERIFIED_CLOSED", "RESOLVED",
                       "DONE", "FIXED"):
            with tempfile.TemporaryDirectory() as d:
                p = fresh(d)
                # even with a regenerated anchor, closure is not
                # an implementation-agent action
                mutate_registry(p, lambda r, s=status: [
                    x.update(status=s) for x in r["findings"]
                    if x["id"] == "REV019-001"],
                    regen_anchor=True)
                failures = intake_check(p)
                self.assertTrue(any(
                    "closure" in f and "REV020-001" in f
                    for f in failures), (status, failures))

    def test_severity_downgrade_still_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p = fresh(d)
            mutate_registry(p, lambda r: [
                x.update(severity="P3") for x in r["findings"]
                if x["id"] == "REV019-002"], regen_anchor=True)
            self.assertTrue(intake_check(p))


class Rev020002DurableReceipt(unittest.TestCase):
    def _manifest(self):
        intake = json.loads(
            (ROOT / "reviews/intake/GOV-REV-019/intake.json")
            .read_text())
        m = good()
        m["review_intake"] = {
            "review_id": "GOV-REV-019",
            "report": "reviews/intake/GOV-REV-019/report.md",
            "report_sha256": intake["report_sha256"],
            "findings": [x["id"] for x in intake["findings"]]}
        return m, intake

    def test_positive_receipt(self):
        m, _ = self._manifest()
        self.assertEqual(validate(m, base_dir=str(ROOT)), [])
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d)
            shutil.copytree(ROOT / "reviews", p / "reviews")
            self.assertNotIn("REV020-002",
                             codes(m, base_dir=d))

    def test_report_removed_reference_grants_no_coverage(self):
        m, intake = self._manifest()
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d)
            (p / "reviews/intake/GOV-REV-019").mkdir(parents=True)
            (p / "reviews/intake/GOV-REV-019/intake.json") \
                .write_text(json.dumps(intake))  # report removed
            self.assertIn("REV020-002", codes(m, base_dir=d))
        # no base dir: receipt cannot be established
        self.assertIn("REV020-002", codes(m))
        # string / grouped-field references likewise
        for mutate in (
                lambda m: m.update(
                    review_intake="GOV-REV-019"),
                lambda m: (m.pop("review_intake"), m.update(
                    intake_review_id="GOV-REV-019",
                    intake_report_sha256="a" * 64))):
            m2, _ = self._manifest()
            mutate(m2)
            with tempfile.TemporaryDirectory() as d:
                self.assertIn("REV020-002",
                              codes(m2, base_dir=d))

    def test_digest_and_inventory_mismatch(self):
        m, _ = self._manifest()
        m["review_intake"]["report_sha256"] = "b" * 64
        self.assertIn("REV020-002",
                      codes(m, base_dir=str(ROOT)))
        m, _ = self._manifest()
        m["review_intake"]["findings"] = ["REV019-999"]
        self.assertIn("REV020-002",
                      codes(m, base_dir=str(ROOT)))


class Rev020003PolicyBypasses(unittest.TestCase):
    def test_positive_control(self):
        self.assertEqual(validate(good()), [])
        m = good()
        m["mandatoryIndependentReviewRequirements"] = m.pop(
            "mandatory_independent_review_requirements")
        self.assertNotIn("REV020-003", codes(m))

    def test_omitted_and_empty_camelcase(self):
        m = good()
        del m["mandatory_independent_review_requirements"]
        self.assertIn("REV020-003", codes(m))
        m = good()
        m["mandatoryIndependentReviewRequirements"] = []
        self.assertIn("REV020-003", codes(m))
        m = good()
        m["review_policy"] = {}
        self.assertIn("REV020-003", codes(m))

    def test_deeply_nested_disabling(self):
        m = good()
        node = m
        for _ in range(50):
            node["nested"] = {}
            node = node["nested"]
        node["independentReviewRequired"] = False
        self.assertIn("REV020-003", codes(m))

    def test_waived_mandatory_requirement(self):
        m = good()
        m["mandatory_independent_review_requirements"][0][
            "waived"] = True
        self.assertIn("REV020-003", codes(m))
        m = good()
        m["review_policy"] = {
            "mandatory_independent_review_requirements":
                m["mandatory_independent_review_requirements"],
            "waived": True}
        self.assertIn("REV020-003", codes(m))


class Rev020004RegistryMalformed(unittest.TestCase):
    def test_missing_invalid_severity_noncanonical_id(self):
        variants = [
            lambda r: r["findings"][0].pop("severity"),
            lambda r: r["findings"][0].update(severity="critical"),
            lambda r: r["findings"][0].update(severity=None),
            lambda r: r["findings"][0].update(id="def001"),
            lambda r: r["findings"][0].update(id="DEF_001"),
            lambda r: r["findings"][0].update(id=" DEF001"),
            lambda r: r["findings"][0].update(definition=""),
            lambda r: r["findings"][0].update(status="WHATEVER"),
        ]
        for fn in variants:
            with tempfile.TemporaryDirectory() as d:
                p = fresh(d)
                mutate_registry(p, fn, regen_anchor=True)
                failures = intake_check(p)
                self.assertTrue(any("REV020-00" in f
                                    for f in failures),
                                failures)

    def test_ancestor_symlink_escapes(self):
        for part in ("findings", "intake"):
            with tempfile.TemporaryDirectory() as d:
                p = fresh(d)
                outside = pathlib.Path(d) / f"outside-{part}"
                shutil.move(str(p / f"reviews/{part}"),
                            str(outside))
                (p / f"reviews/{part}").symlink_to(
                    outside, target_is_directory=True)
                failures = intake_check(p)
                self.assertTrue(any("symlink" in f
                                    for f in failures),
                                (part, failures))
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d)
            outside = p / "outside-reviews"
            shutil.copytree(ROOT / "reviews", outside)
            (p / "reviews").symlink_to(outside,
                                        target_is_directory=True)
            self.assertTrue(intake_check(p))

    def test_nonfinite_and_missing_binding_files(self):
        for name in ("registry.json", "registry_baseline.json",
                     "registry_anchor.json"):
            with tempfile.TemporaryDirectory() as d:
                p = fresh(d)
                f = p / f"reviews/findings/{name}"
                f.write_text(f.read_text().replace(
                    '"registry_version": 2',
                    '"registry_version": 1e999')
                    if name == "registry.json"
                    else '{"x": 1e999}')
                self.assertTrue(intake_check(p), name)
            with tempfile.TemporaryDirectory() as d:
                p = fresh(d)
                (p / f"reviews/findings/{name}").unlink()
                self.assertTrue(intake_check(p), name)


def probe_manifest(mut=None, **kw):
    snap = {"criteria_version": 1, "criteria_hash": "crit1",
            "registry_anchor": ANCHOR, "manifest_generation": 1,
            "evidence_generation": 1,
            "task_status": {"status": "pending",
                            "secondary_status": "pending"},
            "evidence_anchor": {"sha256": ANCHOR,
                                "generation": 1}}
    after = copy.deepcopy(snap)
    if mut:
        mut(after)
    probe = {"id": "NP1", "operation": "weaken criteria",
             "result": "REJECTED", "reason_code": "I99:x",
             "expected_reason_code": "I99:x",
             "before": snap, "after": after}
    probe.update(kw)
    m = good()
    m["negative_probes"] = [probe]
    return m


class Rev021001LosslessSnapshot(unittest.TestCase):
    def test_positive_identical_nested(self):
        self.assertNotIn("REV021-001",
                         codes(probe_manifest()))

    def test_nested_mutations_detected(self):
        for mut in (
                lambda a: a["evidence_anchor"].update(
                    generation=2),
                lambda a: a["task_status"].update(
                    secondary_status="verified"),
                lambda a: a.update(extra={"nested": [1, 2]})):
            self.assertIn("REV021-001",
                          codes(probe_manifest(mut)))


class Rev021002AliasAmbiguity(unittest.TestCase):
    def test_positive_control(self):
        self.assertEqual(validate(probe_manifest()), [])

    def test_result_status_contradiction(self):
        self.assertIn("REV021-002",
                      codes(probe_manifest(status="PASS")))
        self.assertIn("REV021-002",
                      codes(probe_manifest(rejected=False)))

    def test_arbitrary_reason_without_expected(self):
        m = probe_manifest(reason_code="whatever happened")
        del m["negative_probes"][0]["expected_reason_code"]
        self.assertIn("REV021-002", codes(m))
        self.assertIn("REV021-002", codes(probe_manifest(
            reason_code="I99:other")))
        self.assertIn("REV021-002", codes(probe_manifest(
            reason="I99:different")))


class Rev021003CriteriaOutsideContract(unittest.TestCase):
    def test_gate_criteria_outside(self):
        m = good()
        m["claims"][0]["acceptance_criteria"] = ["only outside"]
        self.assertIn("REV021-003", codes(m))
        m = good()
        m["claims"][0]["acceptance_criteria"] = ["only outside"]
        m["claims"][0]["task_contract"] = {
            "task_type": "analysis",
            "required_outputs": [{"name": "x"}]}
        self.assertIn("REV021-003", codes(m))
        m = good()
        m["acceptance_criteria"] = ["manifest-level outside"]
        self.assertIn("REV021-003", codes(m))
        # positive: criteria inside contract, mirror equal
        m = good()
        m["claims"][0]["acceptance_criteria"] = ["done means x"]
        m["claims"][0]["task_contract"] = {
            "task_type": "analysis",
            "acceptance_criteria": ["done means x"]}
        self.assertNotIn("REV021-003", codes(m))
        # unrecognised type in gate contract
        m = good()
        m["claims"][0]["task_contract"] = {
            "task_type": "quickcheck",
            "acceptance_criteria": ["x"]}
        self.assertIn("REV021-003", codes(m))

    def test_builder_no_substantive_unknown_deps(self):
        for kw in (dict(task_type="analysis"),
                   dict(task_contract={
                       "task_type": "quickcheck",
                       "acceptance_criteria": ["x"]}),
                   dict(task_contract={
                       "task_type": "analysis",
                       "acceptance_criteria": ["x"],
                       "deps": ["analysis"]}, deps=()),
                   dict(task_contract={
                       "task_type": "analysis",
                       "acceptance_criteria": ["x"],
                       "deps": []}, deps=["a"])):
            with self.assertRaises(InvariantError, msg=repr(kw)):
                _build_task_contract(**kw)
        # positive controls
        c = _build_task_contract(
            task_type="analysis", acceptance_criteria=["x"])
        self.assertEqual(c["acceptance_criteria"], ["x"])
        c = _build_task_contract(
            task_contract={"task_type": "analysis",
                           "acceptance_criteria": ["x"],
                           "deps": ["a"]}, deps=["a"])
        self.assertEqual(c["deps"], ["a"])

    def test_engine_spec_outside_criteria(self):
        with tempfile.TemporaryDirectory() as d:
            e = Engine(f"{d}/s.json", f"{d}/ev.jsonl")
            with self.assertRaises(EngineError):
                e.submit_workflow("w", [{
                    "id": "a", "title": "A", "role": "dev",
                    "criteria": ["outside"]}])
            with self.assertRaises(EngineError):
                e.submit_workflow("w", [{
                    "id": "a", "title": "A", "role": "dev",
                    "task_type": "quickcheck",
                    "acceptance_criteria": ["x"]}])


def sha(p):
    return hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()


class Rev021004CrossTaskContamination(unittest.TestCase):
    def _gate(self, d, producer, tasks=None, deps=("analysis",),
              source_task="analysis"):
        p = pathlib.Path(d)
        a = p / "a.json"; a.write_text('{"functions": 1}')
        b = p / "b.json"; b.write_text('{"functions": 1, "x": 2}')
        out = p / "out.json"; out.write_text('{"functions": 1}')
        m = good()
        m["claims"][0].update(
            kind="measurement", deps=list(deps),
            measurement={"metric": "functions",
                         "source_task": source_task},
            task_contract={
                "task_type": "measurement", "deps": list(deps),
                "measurement": {"metric": "functions",
                                "source_task": source_task},
                "required_outputs": [
                    {"name": "functions",
                     "fields": ["functions"]}]})
        m["tasks"] = tasks or [
            {"id": "analysis", "status": "verified",
             "output": {"artifact_path": str(a),
                        "artifact_sha256": sha(a)}},
            {"id": "other", "status": "verified",
             "output": {"artifact_path": str(b),
                        "artifact_sha256": sha(b)}}]
        m["output"] = {"artifact_path": str(out),
                       "artifact_sha256": sha(out)}
        m["output"].update(producer(sha(a), sha(b)))
        return codes(m, base_dir=d)

    def test_gate_pooled_and_positive(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertNotIn(
                "REV021-004",
                self._gate(d, lambda A, B: {"source_sha256": A}))
            self.assertIn(
                "REV021-004",
                self._gate(d, lambda A, B: {
                    "source_sha256": A, "upstream_sha256": B}))

    def test_gate_same_short_id_and_unrelated_digest(self):
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d)
            a = p / "a.json"; a.write_text('{"functions": 1}')
            b = p / "b.json"
            b.write_text('{"functions": 1, "x": 2}')
            tasks = [
                {"id": "w1:analysis", "status": "verified",
                 "output": {"artifact_path": str(a),
                            "artifact_sha256": sha(a)}},
                {"id": "w2:analysis", "status": "verified",
                 "output": {"artifact_path": str(b),
                            "artifact_sha256": sha(b)}}]
            # ambiguous short id, B digest
            self.assertIn("REV021-004", self._gate(
                d, lambda A, B: {"source_sha256": B},
                tasks=tasks, deps=("w1:analysis",)))
            # fully qualified positive
            self.assertNotIn("REV021-004", self._gate(
                d, lambda A, B: {"source_sha256": A},
                tasks=tasks, deps=("w1:analysis",),
                source_task="w1:analysis"))
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d)
            a = p / "a.json"; a.write_text('{"functions": 1}')
            unrelated = "c" * 64
            tasks = [{"id": "analysis", "status": "verified",
                      "output": {
                          "artifact_path": str(a),
                          "artifact_sha256": sha(a),
                          "note_sha256": unrelated}}]
            self.assertIn("REV021-004", self._gate(
                d, lambda A, B: {"source_sha256": unrelated},
                tasks=tasks))

    def test_invariants_pooled_and_ambiguous(self):
        with self.assertRaises(InvariantError) as cm:
            _build_task_contract(
                task_type="measurement",
                deps=["w1:analysis", "w2:analysis"],
                measurement={"metric": "functions",
                             "source_task": "analysis"})
        self.assertEqual(cm.exception.reason,
                         "measurement_source_ambiguous")
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d)
            analysis = p / "analysis.json"
            analysis.write_text('{"functions": 1}')
            other = p / "other.json"
            other.write_text('{"functions": 1, "x": 2}')
            art = p / "a.json"
            art.write_text('{"functions": 1, "note": "work"}')
            e = Engine(f"{d}/s.json", f"{d}/ev.jsonl")
            e.register_agent("ver", role="verifier",
                             authority="admin")
            e.register_agent("maker", role="dev")
            e.submit_workflow("w", [
                {"id": "analysis", "title": "A", "role": "dev"},
                {"id": "other", "title": "O", "role": "dev"},
                {"id": "work", "title": "W", "role": "dev",
                 "deps": ["analysis", "other"],
                 "measurement": {"metric": "functions",
                                 "source_task": "analysis"}}])
            for tid, path in (("w:analysis", analysis),
                              ("w:other", other)):
                c = e.claim(tid, "maker", "dev")
                out = e.complete(
                    tid, "maker",
                    {"artifact_path": str(path),
                     "artifact_sha256": sha(path)},
                    evidence=EV,
                    lease_generation=c["lease_generation"])
                # verify via Engine acceptance binding helper
                t = e.status()["tasks"][tid]
                e.verify(
                    tid, "ver", True,
                    expected_task_id=tid,
                    expected_contract_id=t["contract_id"],
                    expected_output_hash=t["output_hash"],
                    expected_attempt=t["attempts"],
                    expected_lease_generation=t[
                        "completed_lease_generation"],
                    expected_criteria_hash=e.state[
                        "criteria_hash"],
                    expected_criteria_version=e.state[
                        "criteria_version"],
                    expected_evidence_generation=t[
                        "evidence_generation"],
                    decision_id=f"dec-{tid}")
            c = e.claim("w:work", "maker", "dev")
            with self.assertRaises(EngineError) as cm:
                e.complete(
                    "w:work", "maker",
                    {"artifact_path": str(art),
                     "artifact_sha256": sha(art),
                     "source_sha256": sha(analysis),
                     "upstream_sha256": sha(other)},
                    evidence=EV,
                    lease_generation=c["lease_generation"])
            self.assertEqual(cm.exception.reason,
                             "measurement_source_substituted")
            # positive: correct A only
            out = e.complete(
                "w:work", "maker",
                {"artifact_path": str(art),
                 "artifact_sha256": sha(art),
                 "source_sha256": sha(analysis)},
                evidence=EV,
                lease_generation=c["lease_generation"])
            self.assertEqual(out["status"], "done")


if __name__ == "__main__":
    unittest.main()

# Exact findings: REV017-001 REV017-002 REV017-003
"""GOV-EVIDENCE-017 exact REV017 regressions (GOV-REV-017, 80/100).

REV017-001 (P0) correct measurement of a substituted source
qualifies the wrong task: requested src.py (1 function), producer
declared other.py (2 functions) with artifact reporting 2 and the
Engine recomputed the substitute and PASSed. Related partials
REV015-001/REV016-003: without the optional source declaration the
workflow PASSed functions=42/9999999/{"x":1}/generic output, and
undeclared/substitute sources still qualified. Fix: intended source
identity bound in an immutable pre-execution task contract
(path+digest or source_task); omission/substitution/digest-only
fail closed with exact reasons.
REV017-002 (P0) equivalent deliverable requirements receive
different enforcement based on task vocabulary ("summary" vs
"synopsis"): authoritative pre-declared task-type/outcome contract;
vocabulary is only a hint that a contract is required.
REV017-003 (P1) negative-probe snapshot omits protected global
criteria state: probe snapshot now covers ALL protected state
(criteria version/hash, registry/anchor files, principals/roles,
evidence chain anchor/generation, task states); any mutation
during a rejected operation is STATE-MUTATED-FAIL.
Each defect case has a positive control. Registry files are
coordinator-owned and not edited here. REV018 definitions do not
exist yet; nothing here claims REV018 closure.
"""
import hashlib, json, os, pathlib, subprocess, sys, tempfile
import unittest, uuid
ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tools/engineering"))
sys.path.insert(0, str(ROOT / "tests/engineering"))
from aura.invariants import InvariantMachine, InvariantError, new_state
from aura.engine import Engine, EngineError, acceptance_binding
from quality_gate import validate
from test_quality_gate import good

EV = [{"result": "PASS", "dependency_mode": "real", "command": "make test",
       "exit_code": 0, "success": True}]


def sha(p):
    return hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()


def machine():
    m = InvariantMachine(new_state(criteria=["c"]))
    m.register_agent("ver", role="verifier", authority="admin")
    m.register_agent("maker", role="dev")
    return m


def bind(m, t):
    return dict(expected_task_id=t["id"],
                expected_contract_id=t["contract_id"],
                expected_output_hash=t["output_hash"],
                expected_attempt=t["attempts"],
                expected_lease_generation=t["completed_lease_generation"],
                expected_criteria_hash=m.state["criteria_hash"],
                expected_criteria_version=m.state["criteria_version"],
                expected_evidence_generation=t["evidence_generation"],
                decision_id=uuid.uuid4().hex)


def engine(d, specs):
    e = Engine(f"{d}/s.json", f"{d}/ev.jsonl")
    e.register_agent("ver", role="verifier", authority="admin")
    e.register_agent("maker", role="dev")
    e.submit_workflow("w", specs)
    return e


def sources(d):
    p = pathlib.Path(d)
    src = p / "src.py"; src.write_text("def f():\n    return 1\n")
    other = p / "other.py"
    other.write_text("def f():\n    return 1\n\ndef g():\n    return 2\n")
    return p, src, other


class Rev017001SubstitutedSource(unittest.TestCase):
    def _attempt(self, d, output, spec_extra=None, content='{"functions": 1}'):
        p, src, other = sources(d)
        art = p / "a.json"; art.write_text(content)
        spec = {"id": "work", "title": "Count functions in src.py",
                "role": "dev",
                "measurement": {"metric": "functions",
                                "source_path": str(src)}}
        if spec_extra:
            spec.update(spec_extra)
        e = engine(d, [spec])
        # contract binds the source digest server-side at submit
        task = e.status()["tasks"]["w:work"]
        self.assertEqual(
            task["task_contract"]["measurement"]["source_sha256"],
            sha(src))
        c = e.claim("w:work", "maker", "dev")
        out = e.complete("w:work", "maker", output(art, src, other),
                         evidence=EV,
                         lease_generation=c["lease_generation"])
        e.verify("w:work", "ver", True, **acceptance_binding(out))
        return e

    def test_rev017_001_substitute_omission_digest_only(self):
        cases = [
            # exact defect: correct measurement of substitute other.py
            ('{"functions": 2}',
             lambda a, s, o: {"artifact_path": str(a),
                              "artifact_sha256": sha(a),
                              "source_path": str(o),
                              "source_sha256": sha(o)},
             "measurement_source_substituted"),
            # producer omission: no source declaration at all
            ('{"functions": 42}',
             lambda a, s, o: {"artifact_path": str(a),
                              "artifact_sha256": sha(a)},
             "measurement_source_omitted"),
            ('{"functions": 9999999}',
             lambda a, s, o: {"artifact_path": str(a),
                              "artifact_sha256": sha(a)},
             "measurement_source_omitted"),
            # generic output, no measurement
            ('{"x": 1}',
             lambda a, s, o: {"artifact_path": str(a),
                              "artifact_sha256": sha(a),
                              "source_path": str(s),
                              "source_sha256": sha(s)},
             "measurement_missing"),
            # digest-only declaration of the contract source
            ('{"functions": 1}',
             lambda a, s, o: {"artifact_path": str(a),
                              "artifact_sha256": sha(a),
                              "source_sha256": sha(s)},
             "measurement_source_digest_only"),
            # plain path only, no digest
            ('{"functions": 1}',
             lambda a, s, o: {"artifact_path": str(a),
                              "artifact_sha256": sha(a),
                              "source": str(s)},
             "measurement_source_omitted"),
            # correct source plus an extra substitute source
            ('{"functions": 1}',
             lambda a, s, o: {"artifact_path": str(a),
                              "artifact_sha256": sha(a),
                              "source_path": str(s),
                              "source_sha256": sha(s),
                              "input_path": str(o),
                              "input_sha256": sha(o)},
             "measurement_source_substituted"),
            # wrong count for the contract source
            ('{"functions": 42}',
             lambda a, s, o: {"artifact_path": str(a),
                              "artifact_sha256": sha(a),
                              "source_path": str(s),
                              "source_sha256": sha(s)},
             "measurement_mismatch"),
            # contract invented in the output after completion
            ('{"functions": 2}',
             lambda a, s, o: {"artifact_path": str(a),
                              "artifact_sha256": sha(a),
                              "kind": "measurement",
                              "task_contract": {
                                  "measurement": {
                                      "metric": "functions",
                                      "source_path": str(o),
                                      "source_sha256": sha(o)}},
                              "source_path": str(o),
                              "source_sha256": sha(o)},
             "measurement_source_substituted"),
        ]
        for content, output, reason in cases:
            with tempfile.TemporaryDirectory() as d:
                with self.assertRaises(EngineError, msg=content) as cm:
                    self._attempt(d, output, content=content)
                self.assertEqual(cm.exception.reason, reason, content)
        # positive control: correct source + correct count verifies
        with tempfile.TemporaryDirectory() as d:
            e = self._attempt(
                d, lambda a, s, o: {"artifact_path": str(a),
                                    "artifact_sha256": sha(a),
                                    "source_path": str(s),
                                    "source_sha256": sha(s)})
            self.assertEqual(e.status()["tasks"]["w:work"]["status"],
                             "verified")
        # positive control: alias (symlink + ..) to the SAME source
        # file is the same identity, not a substitution
        with tempfile.TemporaryDirectory() as d:
            p, src, other = sources(d)
            link = p / "link.py"
            try:
                link.symlink_to(src)
            except OSError:
                self.skipTest("symlinks unavailable")
            e = self._attempt(
                d, lambda a, s, o: {
                    "artifact_path": str(a),
                    "artifact_sha256": sha(a),
                    "source_path": str(p / ".." / p.name / "link.py"),
                    "source_sha256": sha(s)})
            self.assertEqual(e.status()["tasks"]["w:work"]["status"],
                             "verified")

    def test_rev017_001_contract_required_at_submit(self):
        # measurement spec without source identity: fail closed
        with tempfile.TemporaryDirectory() as d:
            p, src, other = sources(d)
            with self.assertRaises(EngineError) as cm:
                engine(d, [{"id": "work", "title": "Count functions",
                            "role": "dev",
                            "measurement": {"metric": "functions"}}])
            self.assertEqual(
                cm.exception.reason,
                "measurement_source_contract_omitted")
            # digest without path does not bind identity
            with self.assertRaises(EngineError) as cm:
                engine(d, [{"id": "work", "title": "Count functions",
                            "role": "dev",
                            "measurement": {"metric": "functions",
                                            "source_sha256": sha(src)}}])
            self.assertEqual(
                cm.exception.reason,
                "measurement_source_contract_omitted")
            # measurement title with no contract at all
            with self.assertRaises(EngineError) as cm:
                engine(d, [{"id": "work",
                            "title": "Count functions in src.py",
                            "role": "dev"}])
            self.assertEqual(cm.exception.reason,
                             "measurement_contract_omitted")
            # unreadable source path cannot bind a digest
            with self.assertRaises(EngineError) as cm:
                engine(d, [{"id": "work", "title": "Count functions",
                            "role": "dev",
                            "measurement": {
                                "metric": "functions",
                                "source_path": str(p / "missing.py")}}])
            self.assertEqual(cm.exception.reason,
                             "measurement_source_unbound")
        # in-memory machine path: same contract discipline
        with tempfile.TemporaryDirectory() as d:
            p, src, other = sources(d)
            m = machine(); m.artifact_base = d
            with self.assertRaises(InvariantError) as cm:
                m.submit("work", "dev", title="Count functions",
                         measurement={"metric": "functions"})
            self.assertEqual(
                cm.exception.reason,
                "measurement_source_contract_omitted")
            # positive: source-bound contract, correct measurement
            art = p / "a.json"; art.write_text('{"functions": 1}')
            m.submit("work", "dev", title="Count functions in src.py",
                     measurement={"metric": "functions",
                                  "source_path": str(src),
                                  "source_sha256": sha(src)})
            c = m.claim("work", "maker", "dev")
            m.complete("work", "maker",
                       {"artifact_path": str(art),
                        "artifact_sha256": sha(art),
                        "source_path": str(src),
                        "source_sha256": sha(src)},
                       evidence=EV,
                       lease_generation=c["lease_generation"])
            m.verify("work", "ver", True,
                     **bind(m, m.state["tasks"]["work"]))
            self.assertEqual(m.state["tasks"]["work"]["status"],
                             "verified")

    def test_rev017_001_source_task_and_contract_tamper(self):
        # source_task: intended source is the dependency artifact
        with tempfile.TemporaryDirectory() as d:
            p, src, other = sources(d)
            analysis = p / "analysis.json"
            analysis.write_text('{"functions": 1, "findings": []}')
            art = p / "a.json"; art.write_text('{"functions": 1}')
            e = engine(d, [
                {"id": "analysis", "title": "A", "role": "dev"},
                {"id": "work", "title": "W", "role": "dev",
                 "deps": ["analysis"],
                 "measurement": {"metric": "functions",
                                 "source_task": "analysis"}}])
            c = e.claim("w:analysis", "maker", "dev")
            out = e.complete(
                "w:analysis", "maker",
                {"artifact_path": str(analysis),
                 "artifact_sha256": sha(analysis)},
                evidence=EV, lease_generation=c["lease_generation"])
            e.verify("w:analysis", "ver", True,
                     **acceptance_binding(out))
            c = e.claim("w:work", "maker", "dev")
            with self.assertRaises(EngineError) as cm:
                e.complete("w:work", "maker",
                           {"artifact_path": str(art),
                            "artifact_sha256": sha(art),
                            "source_path": str(other),
                            "source_sha256": sha(other)},
                           evidence=EV,
                           lease_generation=c["lease_generation"])
            self.assertEqual(cm.exception.reason,
                             "measurement_source_substituted")
            out = e.complete("w:work", "maker",
                             {"artifact_path": str(art),
                              "artifact_sha256": sha(art),
                              "source_sha256": sha(analysis)},
                             evidence=EV,
                             lease_generation=c["lease_generation"])
            e.verify("w:work", "ver", True, **acceptance_binding(out))
            self.assertEqual(e.status()["tasks"]["w:work"]["status"],
                             "verified")  # positive control
        # contract mutated post-hoc (hash not updated): tamper
        with tempfile.TemporaryDirectory() as d:
            p, src, other = sources(d)
            art = p / "a.json"; art.write_text('{"functions": 2}')
            m = machine(); m.artifact_base = d
            m.submit("work", "dev", title="Count functions in src.py",
                     measurement={"metric": "functions",
                                  "source_path": str(src),
                                  "source_sha256": sha(src)})
            c = m.claim("work", "maker", "dev")
            task = m.state["tasks"]["work"]
            task["task_contract"]["measurement"]["source_path"] = \
                str(other)
            task["task_contract"]["measurement"]["source_sha256"] = \
                sha(other)
            with self.assertRaises(InvariantError) as cm:
                m.complete("work", "maker",
                           {"artifact_path": str(art),
                            "artifact_sha256": sha(art),
                            "source_path": str(other),
                            "source_sha256": sha(other)},
                           evidence=EV,
                           lease_generation=c["lease_generation"])
            self.assertEqual(cm.exception.reason,
                             "task_contract_tampered")
        # contract + hash + mirrors forged in persisted Engine state:
        # chain-anchored contract hash detects it on load
        with tempfile.TemporaryDirectory() as d:
            p, src, other = sources(d)
            e = engine(d, [{"id": "work",
                            "title": "Count functions in src.py",
                            "role": "dev",
                            "measurement": {"metric": "functions",
                                            "source_path": str(src)}}])
            state = json.loads(pathlib.Path(f"{d}/s.json").read_text())
            task = state["tasks"]["w:work"]
            task["task_contract"]["measurement"]["source_path"] = \
                str(other)
            task["task_contract"]["measurement"]["source_sha256"] = \
                sha(other)
            task["measurement"] = task["task_contract"]["measurement"]
            from aura.invariants import _hash
            task["task_contract_hash"] = _hash(task["task_contract"])
            pathlib.Path(f"{d}/s.json").write_text(json.dumps(state))
            with self.assertRaises(EngineError) as cm:
                Engine(f"{d}/s.json", f"{d}/ev.jsonl")
            self.assertIn("contract hash", str(cm.exception))

    def test_rev017_001_gate(self):
        with tempfile.TemporaryDirectory() as d:
            p, src, other = sources(d)
            art = p / "a.json"; art.write_text('{"functions": 2}')
            g = good()
            g["claims"][0].update(
                kind="measurement", title="Count functions in src.py",
                measurement={"metric": "functions",
                             "source_path": str(src),
                             "source_sha256": sha(src)})
            g["output"] = {"artifact_path": str(art),
                           "artifact_sha256": sha(art),
                           "source_path": str(other),
                           "source_sha256": sha(other)}
            self.assertIn("REV017-001",
                          {c for c, _ in validate(g, base_dir=d)})
            # positive: contract source, correct count
            art.write_text('{"functions": 1}')
            g["output"].update(artifact_sha256=sha(art),
                               source_path=str(src),
                               source_sha256=sha(src))
            self.assertNotIn("REV017-001",
                             {c for c, _ in validate(g, base_dir=d)})
            # metric-only contract / omission / analysis no-source
            g["claims"][0]["measurement"] = {"metric": "functions"}
            self.assertIn("REV017-001",
                          {c for c, _ in validate(g, base_dir=d)})
            g = good(); g["claims"][0].update(kind="analysis")
            art.write_text('{"functions": 42}')
            g["output"] = {"artifact_path": str(art),
                           "artifact_sha256": sha(art)}
            codes = {c for c, _ in validate(g, base_dir=d)}
            self.assertIn("REV017-001", codes)
            self.assertIn("REV015-001", codes)


class Rev017002DeliverableVocabulary(unittest.TestCase):
    def _workflow(self, d, spec, content, output_extra=None):
        p = pathlib.Path(d)
        analysis = p / "analysis.json"
        analysis.write_text('{"findings": ["f1"]}')
        art = p / "out.json"; art.write_text(content)
        e = engine(d, [{"id": "analysis", "title": "A", "role": "dev"},
                       spec])
        c = e.claim("w:analysis", "maker", "dev")
        out = e.complete("w:analysis", "maker",
                         {"artifact_path": str(analysis),
                          "artifact_sha256": sha(analysis)},
                         evidence=EV,
                         lease_generation=c["lease_generation"])
        e.verify("w:analysis", "ver", True, **acceptance_binding(out))
        tid = f"w:{spec['id']}"
        c = e.claim(tid, "maker", "dev")
        output = {"artifact_path": str(art),
                  "artifact_sha256": sha(art),
                  "source_sha256": sha(analysis)}
        if output_extra:
            output.update(output_extra)
        out = e.complete(tid, "maker", output, evidence=EV,
                         lease_generation=c["lease_generation"])
        e.verify(tid, "ver", True, **acceptance_binding(out))
        return e

    def test_rev017_002_synonyms_equivalent_without_contract(self):
        for word in ("summary", "synopsis", "abstract", "overview",
                     "recap"):
            with tempfile.TemporaryDirectory() as d:
                with self.assertRaises(EngineError, msg=word) as cm:
                    engine(d, [
                        {"id": "analysis", "title": "A", "role": "dev"},
                        {"id": "work",
                         "title": f"Prepare a {word} of findings",
                         "role": "dev", "deps": ["analysis"]}])
                self.assertIn(
                    cm.exception.reason,
                    ("summary_output_contract_omitted",
                     "deliverable_contract_omitted"), word)

    def test_rev017_002_contract_enforced_regardless_of_wording(self):
        contract = [{"name": "synopsis", "fields": ["synopsis"]}]
        spec = {"id": "work", "title": "Prepare findings output",
                "role": "dev", "deps": ["analysis"],
                "task_type": "synopsis",
                "required_outputs": contract}
        # generic artifact never satisfies the contract
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(EngineError) as cm:
                self._workflow(d, spec, '{"x": 1}')
            self.assertEqual(cm.exception.reason,
                             "required_output_fields_missing")
        # positive control: contract field present, neutral title
        with tempfile.TemporaryDirectory() as d:
            e = self._workflow(d, spec, '{"synopsis": "ok"}')
            self.assertEqual(e.status()["tasks"]["w:work"]["status"],
                             "verified")
        # entry with no explicit fields: named field is required
        spec2 = dict(spec, required_outputs=[{"name": "synopsis"}])
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(EngineError) as cm:
                self._workflow(d, spec2, '{"x": 1}')
            self.assertEqual(cm.exception.reason,
                             "required_output_fields_missing")
        with tempfile.TemporaryDirectory() as d:
            e = self._workflow(d, spec2, '{"synopsis": "ok"}')
            self.assertEqual(e.status()["tasks"]["w:work"]["status"],
                             "verified")
        # empty contract / empty required_outputs / deliverable
        # type without required outputs all fail closed at submit
        for extra, reason in (
                ({"task_contract": {}}, "task_contract_malformed"),
                ({"required_outputs": []}, "output_contract_malformed"),
                ({"task_type": "deliverable"},
                 "deliverable_contract_omitted"),
                ({"task_contract": {"task_type": "synopsis"}},
                 "deliverable_contract_omitted")):
            with tempfile.TemporaryDirectory() as d:
                spec3 = {"id": "work", "title": "Prepare output",
                         "role": "dev", "deps": ["analysis"]}
                spec3.update(extra)
                with self.assertRaises(EngineError, msg=str(extra)) \
                        as cm:
                    engine(d, [{"id": "analysis", "title": "A",
                                "role": "dev"}, spec3])
                self.assertEqual(cm.exception.reason, reason, extra)
        # deliverable claimed only in the output kind, no contract
        with tempfile.TemporaryDirectory() as d:
            spec4 = {"id": "work", "title": "Prepare output",
                     "role": "dev", "deps": ["analysis"]}
            with self.assertRaises(EngineError) as cm:
                self._workflow(d, spec4, '{"x": 1}',
                               output_extra={"kind": "synopsis"})
            self.assertEqual(cm.exception.reason,
                             "deliverable_contract_omitted")

    def test_rev017_002_gate(self):
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d)
            analysis = p / "analysis.json"
            analysis.write_text('{"findings": ["f1"]}')
            art = p / "out.json"; art.write_text('{"x": 1}')
            for word in ("summary", "synopsis", "abstract",
                         "overview", "recap"):
                g = good()
                g["claims"][0].update(
                    kind=word, title=f"Prepare a {word} of findings")
                g["tasks"] = [{"id": "analysis", "status": "verified",
                               "output": {
                                   "artifact_path": str(analysis),
                                   "artifact_sha256": sha(analysis)}}]
                g["output"] = {"artifact_path": str(art),
                               "artifact_sha256": sha(art),
                               "source_sha256": sha(analysis)}
                self.assertIn("REV017-002",
                              {c for c, _ in validate(g, base_dir=d)},
                              word)
            # contract-declaring synopsis, generic artifact
            g["claims"][0].update(
                kind="synopsis",
                task_contract={
                    "task_type": "synopsis",
                    "required_outputs": [
                        {"name": "synopsis",
                         "fields": ["synopsis"]}]})
            self.assertIn("REV017-002",
                          {c for c, _ in validate(g, base_dir=d)})
            # positive control
            art.write_text('{"synopsis": "ok"}')
            g["output"]["artifact_sha256"] = sha(art)
            codes = {c for c, _ in validate(g, base_dir=d)}
            self.assertNotIn("REV017-002", codes)
            self.assertNotIn("REV015-003", codes)


class Rev017003ProbeSnapshot(unittest.TestCase):
    def _probe(self, env_extra=None):
        probe = ROOT / "reviews/independent/probe_rev010.py"
        env = dict(os.environ, **(env_extra or {}))
        return subprocess.run([sys.executable, str(probe)],
                              capture_output=True, text=True,
                              timeout=120, env=env)

    def test_rev017_003_global_state_mutation_during_rejection(self):
        for var, key in (
                ("AURA_PROBE_SELFTEST_CRITERIA_MUTATED",
                 "state.criteria_version"),
                ("AURA_PROBE_SELFTEST_ROLE_MUTATED", "state.agents"),
                ("AURA_PROBE_SELFTEST_CHAIN_ANCHOR_MUTATED",
                 "evidence_anchor"),
                ("AURA_PROBE_SELFTEST_STATE_MUTATED", "state.tasks")):
            r = self._probe({var: "1"})
            self.assertNotEqual(r.returncode, 0, (var, r.stdout))
            self.assertIn("STATE-MUTATED-FAIL", r.stdout, var)
            self.assertIn(key, r.stdout, var)
            self.assertNotIn("ALL BLOCKED AS EXPECTED", r.stdout, var)
        # positive control: clean rejections still qualify as blocked
        r = self._probe()
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("ALL BLOCKED AS EXPECTED", r.stdout)


if __name__ == "__main__":
    unittest.main()

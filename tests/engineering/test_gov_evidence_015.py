# Exact findings: REV015-001 REV015-002 REV015-003 REV015-004 REV015-005
"""GOV-EVIDENCE-015 exact REV015 regressions (GOV-REV-015, 78/100).

REV015-001 plausible incorrect measurement passes on matching digest
(source 1 function, artifact {"functions": 42} / 9999999 / {"x": 1}):
trusted verifier independently recomputes from source bytes.
REV015-002 kernel-build dry run "make -n vmlinux" qualifies as
completed compilation: trusted execution provenance (kernel
revision/config/arch/toolchain/argv/output artifact) required;
dry-run/no-op/config-only rejected.
REV015-003 summary output contract omitted (upstream digest only as
artifact_sha256, generic {"v": 1}, {"x": 1} no lineage): mandatory
pre-declared required outputs distinct from inputs with lineage.
REV015-004 artifact invalidation temporary (restore bytes restores
verified without fresh review): persisted invalidation
event/generation requiring fresh review.
REV015-005 matching invariant family conceals unrelated rejection
reason: exact reason-code/operation/exception/state-transition
attribution. Each defect case has a positive control. Registry
files are coordinator-owned and not edited here.
"""
import hashlib, json, os, pathlib, subprocess, sys, tempfile
import unittest, uuid
ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src")); sys.path.insert(0, str(ROOT / "tools/engineering"))
sys.path.insert(0, str(ROOT / "tests/engineering"))
from aura.invariants import InvariantMachine, InvariantError, new_state
from aura.engine import Engine, EngineError, acceptance_binding
from quality_gate import validate
from test_quality_gate import good

EV = [{"result": "PASS", "dependency_mode": "real", "command": "make test",
       "exit_code": 0, "success": True}]
SUMMARY_CONTRACT = [{"name": "summary", "fields": ["summary"]}]


def sha(p):
    return hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()


def machine():
    m = InvariantMachine(new_state(criteria=["c"]))
    m.register_agent("ver", role="verifier", authority="admin")
    m.register_agent("rev", role="reviewer", authority="admin")
    m.register_agent("maker", role="dev")
    return m


def bind(m, t):
    return dict(expected_task_id=t["id"], expected_contract_id=t["contract_id"],
                expected_output_hash=t["output_hash"],
                expected_attempt=t["attempts"],
                expected_lease_generation=t["completed_lease_generation"],
                expected_criteria_hash=m.state["criteria_hash"],
                expected_criteria_version=m.state["criteria_version"],
                expected_evidence_generation=t["evidence_generation"],
                decision_id=uuid.uuid4().hex)


def done(m, tid="t", output=None, evidence=None, **kw):
    m.submit(tid, "dev", **kw); c = m.claim(tid, "maker", "dev")
    m.complete(tid, "maker", {"v": 1} if output is None else output,
               evidence=EV if evidence is None else evidence,
               lease_generation=c["lease_generation"])
    return m.state["tasks"][tid]


def engine(d, specs):
    e = Engine(f"{d}/s.json", f"{d}/ev.jsonl")
    e.register_agent("ver", role="verifier", authority="admin")
    e.register_agent("rev", role="reviewer", authority="admin")
    e.register_agent("maker", role="dev")
    e.submit_workflow("w", specs)
    return e


def kernel_prov(d, argv=None):
    p = pathlib.Path(d)
    (p / "Image").write_bytes(b"kernel-image-bytes")
    (p / "config").write_text("CONFIG_ARM64=y\n")
    prov = {"kernel_revision": "abc1234def5678",
            "config_path": str(p / "config"),
            "config_sha256": sha(p / "config"), "arch": "arm64",
            "toolchain": "aarch64-linux-gnu-gcc",
            "output_artifact": {"path": str(p / "Image"),
                                "sha256": sha(p / "Image")}}
    if argv is not None:
        prov["argv"] = argv
    return prov


class Rev015001Measurement(unittest.TestCase):
    def _analysis(self, d, content, source_text="int f(void){return 1;}\n"):
        p = pathlib.Path(d)
        src = p / "src.c"; src.write_text(source_text)
        art = p / "a.json"; art.write_text(content)
        m = machine(); m.artifact_base = d
        t = done(m, "analysis",
                 output={"artifact_path": str(art),
                         "artifact_sha256": sha(art),
                         "source_path": str(src),
                         "source_sha256": sha(src)})
        m.verify("analysis", "ver", True, **bind(m, t))
        return m

    def test_rev015_001_incorrect_measurement_recomputed(self):
        for content in ('{"functions": 42}', '{"functions": 9999999}',
                        '{"x": 1}'):
            with tempfile.TemporaryDirectory() as d:
                with self.assertRaises(InvariantError, msg=content) as cm:
                    self._analysis(d, content)
                self.assertEqual(cm.exception.code, "I02", content)
                self.assertIn(cm.exception.reason,
                              ("measurement_mismatch",
                               "measurement_missing"), content)
        with tempfile.TemporaryDirectory() as d:  # positive: exact count
            m = self._analysis(d, '{"functions": 1, "summary": "ok"}')
            self.assertEqual(m.state["tasks"]["analysis"]["status"],
                             "verified")
        with tempfile.TemporaryDirectory() as d:  # positive: 2 functions
            m = self._analysis(
                d, '{"functions": 2}',
                "int f(void){return 1;}\nint g(void){return f();}\n")
            self.assertEqual(m.state["tasks"]["analysis"]["status"],
                             "verified")

    def test_rev015_001_dependency_source_and_gate(self):
        # source is the dependency artifact (1 function)
        for content in ('{"functions": 42}', '{"x": 1}'):
            with tempfile.TemporaryDirectory() as d:
                p = pathlib.Path(d)
                src = p / "src.c"; src.write_text("int f(void){return 1;}\n")
                art = p / "a.json"; art.write_text(content)
                m = machine(); m.artifact_base = d
                t = done(m, "source",
                         output={"artifact_path": str(src),
                                 "artifact_sha256": sha(src)})
                m.verify("source", "ver", True, **bind(m, t))
                m.submit("analysis", "dev", deps=["source"])
                c = m.claim("analysis", "maker", "dev")
                with self.assertRaises(InvariantError, msg=content):
                    m.complete("analysis", "maker",
                               {"artifact_path": str(art),
                                "artifact_sha256": sha(art),
                                "source_sha256": sha(src)},
                               evidence=EV,
                               lease_generation=c["lease_generation"])
        # upstream JSON measurement functions=1, summary claims 42
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d)
            analysis = p / "analysis.json"
            analysis.write_text('{"functions": 1, "findings": []}')
            summary = p / "summary.json"
            summary.write_text('{"summary": "ok", "functions": 42}')
            m = machine(); m.artifact_base = d
            t = done(m, "analysis",
                     output={"artifact_path": str(analysis),
                             "artifact_sha256": sha(analysis)})
            m.verify("analysis", "ver", True, **bind(m, t))
            m.submit("summary", "dev", deps=["analysis"],
                     required_outputs=SUMMARY_CONTRACT)
            c = m.claim("summary", "maker", "dev")
            with self.assertRaises(InvariantError) as cm:
                m.complete("summary", "maker",
                           {"artifact_path": str(summary),
                            "artifact_sha256": sha(summary),
                            "source_sha256": sha(analysis)},
                           evidence=EV,
                           lease_generation=c["lease_generation"])
            self.assertEqual(cm.exception.reason, "measurement_mismatch")
        # gate: same construction in a manifest
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d)
            src = p / "src.c"; src.write_text("int f(void){return 1;}\n")
            art = p / "a.json"; art.write_text('{"functions": 42}')
            g = good(); g["claims"][0].update(kind="analysis")
            g["output"] = {"artifact_path": str(art),
                           "artifact_sha256": sha(art),
                           "source_path": str(src),
                           "source_sha256": sha(src)}
            self.assertIn("REV015-001",
                          {c for c, _ in validate(g, base_dir=d)})
            art.write_text('{"functions": 1}')
            g["output"]["artifact_sha256"] = sha(art)
            self.assertNotIn("REV015-001",
                             {c for c, _ in validate(g, base_dir=d)})


class Rev015002KernelProvenance(unittest.TestCase):
    def test_rev015_002_dry_run_config_only_no_provenance(self):
        cases = [("make -n vmlinux", "kernel_dry_run"),
                 ("make --dry-run ARCH=arm64 Image", "kernel_dry_run"),
                 ("make -jn8 vmlinux", "kernel_dry_run"),
                 ("MAKEFLAGS=-n make vmlinux", "kernel_dry_run"),
                 ("make ARCH=arm64 defconfig", "kernel_config_only"),
                 ("make -C linux-next oldconfig", "kernel_config_only"),
                 ("make vmlinux", "kernel_provenance_incomplete"),
                 ("make ARCH=arm64 Image",
                  "kernel_provenance_incomplete")]
        for cmd, reason in cases:
            m = machine()
            t = done(m, "kernel-build", requires_real=True,
                     evidence=[dict(EV[0], command=cmd,
                                    provider="ollama")])
            with self.assertRaises(InvariantError, msg=cmd) as cm:
                m.verify("kernel-build", "ver", True, **bind(m, t))
            self.assertEqual(cm.exception.code, "I10", cmd)
            self.assertEqual(cm.exception.reason, reason, cmd)
            self.assertEqual(cm.exception.operation, "verify", cmd)
            g = good(); g["claims"][0].update(kind="kernel-build",
                                              requires_real=True)
            for e in g["evidence"]:
                e["command"] = cmd
            self.assertIn("REV015-002",
                          {c for c, _ in validate(g)}, cmd)

    def test_rev015_002_provenance_positive_and_tamper(self):
        cmd = "make -C linux-next ARCH=arm64 defconfig Image"
        with tempfile.TemporaryDirectory() as d:  # positive control
            prov = kernel_prov(d, argv=cmd.split())
            m = machine(); m.artifact_base = d
            t = done(m, "kernel-build", requires_real=True,
                     evidence=[dict(EV[0], command=cmd,
                                    provider="ollama",
                                    kernel_provenance=prov)])
            m.verify("kernel-build", "ver", True, **bind(m, t))
            self.assertEqual(m.state["tasks"]["kernel-build"]["status"],
                             "verified")
            g = good(); g["claims"][0].update(kind="kernel-build",
                                              requires_real=True)
            for e in g["evidence"]:
                e["command"] = cmd
            g["evidence"][0]["kernel_provenance"] = prov
            self.assertNotIn("REV015-002",
                             {c for c, _ in validate(g, base_dir=d)})
        # each provenance element is mandatory; argv must match
        for mutate in (
                lambda prov: prov.pop("kernel_revision"),
                lambda prov: prov.pop("config_sha256"),
                lambda prov: prov.pop("arch"),
                lambda prov: prov.pop("toolchain"),
                lambda prov: prov.pop("output_artifact"),
                lambda prov: prov.update(argv=["make", "-n", "vmlinux"]),
                lambda prov: prov.update(kernel_revision="unknown"),
                lambda prov: prov["output_artifact"].update(
                    sha256="0" * 64)):
            with tempfile.TemporaryDirectory() as d:
                prov = kernel_prov(d, argv=cmd.split())
                # arch/toolchain also derive from command vars; use a
                # bare command so removal is not masked by derivation
                bare = "make -C linux-next Image"
                prov["argv"] = bare.split()
                mutate(prov)
                m = machine(); m.artifact_base = d
                with self.assertRaises(InvariantError, msg=str(prov)):
                    t = done(m, "kernel-build", requires_real=True,
                             evidence=[dict(EV[0], command=bare,
                                            provider="ollama",
                                            kernel_provenance=prov)])
                    m.verify("kernel-build", "ver", True, **bind(m, t))


class Rev015003SummaryContract(unittest.TestCase):
    def _workflow(self, d, contract, summary_output, summary_content):
        p = pathlib.Path(d)
        analysis = p / "analysis.json"
        analysis.write_text('{"findings": ["f1"], "functions": 1}')
        summary = p / "summary.json"; summary.write_text(summary_content)
        spec = {"id": "summary", "title": "S", "role": "dev",
                "deps": ["analysis"]}
        if contract is not None:
            spec["required_outputs"] = contract
        e = engine(d, [{"id": "analysis", "title": "A", "role": "dev"},
                       spec])
        c = e.claim("w:analysis", "maker", "dev")
        out = e.complete("w:analysis", "maker",
                         {"artifact_path": str(analysis),
                          "artifact_sha256": sha(analysis)},
                         evidence=EV, lease_generation=c["lease_generation"])
        e.verify("w:analysis", "ver", True, **acceptance_binding(out))
        c = e.claim("w:summary", "maker", "dev")
        out = e.complete("w:summary", "maker",
                         summary_output(analysis, summary),
                         evidence=EV, lease_generation=c["lease_generation"])
        e.verify("w:summary", "ver", True, **acceptance_binding(out))
        return e

    def test_rev015_003_contract_omitted_variants(self):
        cases = [
            # upstream digest only, re-labelled as artifact_sha256
            (None, lambda a, s: {"artifact_sha256": sha(a)}, '{"x": 1}'),
            # generic output, no declaration
            (None, lambda a, s: {"v": 1}, '{"x": 1}'),
            # distinct artifact, no lineage, no contract
            (None, lambda a, s: {"artifact_path": str(s),
                                 "artifact_sha256": sha(s)}, '{"x": 1}'),
            # contract declared but generic artifact lacks fields
            (SUMMARY_CONTRACT,
             lambda a, s: {"artifact_path": str(s),
                           "artifact_sha256": sha(s),
                           "source_sha256": sha(a)}, '{"x": 1}'),
            # contract declared but no lineage
            (SUMMARY_CONTRACT,
             lambda a, s: {"artifact_path": str(s),
                           "artifact_sha256": sha(s)},
             '{"summary": "ok"}'),
            # contract declared in output only (not pre-declared)
            (None,
             lambda a, s: {"artifact_path": str(s),
                           "artifact_sha256": sha(s),
                           "source_sha256": sha(a),
                           "required_outputs": SUMMARY_CONTRACT},
             '{"summary": "ok"}'),
            # contract satisfied by upstream artifact itself
            (SUMMARY_CONTRACT,
             lambda a, s: {"artifact_path": str(a),
                           "artifact_sha256": sha(a),
                           "source_sha256": sha(a)},
             '{"summary": "ok"}'),
        ]
        for contract, output, content in cases:
            with tempfile.TemporaryDirectory() as d:
                with self.assertRaises(EngineError, msg=content) as cm:
                    self._workflow(d, contract, output, content)
                self.assertTrue(
                    str(cm.exception.reason).startswith(
                        ("summary_output_contract", "required_output",
                         "measurement")), (content, cm.exception.reason))
        with tempfile.TemporaryDirectory() as d:  # positive control
            e = self._workflow(
                d, SUMMARY_CONTRACT,
                lambda a, s: {"artifact_path": str(s),
                              "artifact_sha256": sha(s),
                              "source_sha256": sha(a)},
                '{"summary": "ok"}')
            self.assertEqual(e.status()["tasks"]["w:summary"]["status"],
                             "verified")
        # gate: omitted contract / generic output
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d)
            analysis = p / "analysis.json"
            analysis.write_text('{"findings": ["f1"]}')
            summary = p / "summary.json"; summary.write_text('{"x": 1}')
            g = good(); g["claims"][0].update(kind="summary")
            g["tasks"] = [{"id": "analysis", "status": "verified",
                           "output": {"artifact_path": str(analysis),
                                      "artifact_sha256": sha(analysis)}}]
            g["output"] = {"artifact_path": str(summary),
                           "artifact_sha256": sha(summary),
                           "source_sha256": sha(analysis)}
            self.assertIn("REV015-003",
                          {c for c, _ in validate(g, base_dir=d)})
            summary.write_text('{"summary": "ok"}')
            g["output"]["artifact_sha256"] = sha(summary)
            g["claims"][0]["required_outputs"] = SUMMARY_CONTRACT
            self.assertNotIn("REV015-003",
                             {c for c, _ in validate(g, base_dir=d)})


class Rev015004PersistedInvalidation(unittest.TestCase):
    def test_rev015_004_restore_without_fresh_review(self):
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d)
            analysis = p / "analysis.json"
            orig = '{"findings": ["f1"], "functions": 1}'
            analysis.write_text(orig)
            summary = p / "summary.json"
            summary.write_text('{"summary": "ok"}')
            e = engine(d, [{"id": "analysis", "title": "A", "role": "dev"},
                           {"id": "summary", "title": "S", "role": "dev",
                            "deps": ["analysis"],
                            "required_outputs": SUMMARY_CONTRACT}])
            c = e.claim("w:analysis", "maker", "dev")
            out = e.complete("w:analysis", "maker",
                             {"artifact_path": str(analysis),
                              "artifact_sha256": sha(analysis)},
                             evidence=EV,
                             lease_generation=c["lease_generation"])
            e.verify("w:analysis", "ver", True, **acceptance_binding(out))
            c = e.claim("w:summary", "maker", "dev")
            out = e.complete("w:summary", "maker",
                             {"artifact_path": str(summary),
                              "artifact_sha256": sha(summary),
                              "source_sha256": sha(analysis)},
                             evidence=EV,
                             lease_generation=c["lease_generation"])
            old_binding = acceptance_binding(out)
            e.verify("w:summary", "ver", True, **old_binding)
            self.assertEqual(e.status()["tasks"]["w:summary"]["status"],
                             "verified")  # positive control
            # modify upstream: invalidation observed + persisted
            analysis.write_text('{"findings": ["tampered"], '
                                '"functions": 9}')
            shown = e.status()["tasks"]
            self.assertEqual(shown["w:analysis"]["status"], "invalidated")
            self.assertEqual(shown["w:summary"]["status"], "invalidated")
            gen = shown["w:summary"]["invalidation_generation"]
            self.assertGreaterEqual(gen, 1)
            # restoring original bytes does NOT restore verified
            analysis.write_text(orig)
            shown = e.status()["tasks"]
            self.assertEqual(shown["w:analysis"]["status"], "invalidated")
            self.assertEqual(shown["w:summary"]["status"], "invalidated")
            self.assertEqual(shown["w:summary"]
                             ["invalidation_generation"], gen)
            # persisted across restart, with a chain invalidation event
            e2 = Engine(f"{d}/s.json", f"{d}/ev.jsonl")
            shown = e2.status()["tasks"]
            self.assertEqual(shown["w:summary"]["status"], "invalidated")
            events = [json.loads(line) for line in
                      pathlib.Path(f"{d}/ev.jsonl").read_text().splitlines()
                      if line.strip()]
            self.assertTrue(any(ev["event"] == "artifact_invalidated"
                                for ev in events), events)
            # old binding is obsolete; fresh review restores verified
            with self.assertRaises(EngineError):
                e2.verify("w:summary", "ver", True,
                          **acceptance_binding(shown["w:summary"],
                                               decision_id=
                                               old_binding["decision_id"]))
            for tid in ("w:analysis", "w:summary"):
                snap = e2.status()["tasks"][tid]
                e2.verify(tid, "ver", True, **acceptance_binding(snap))
                self.assertEqual(e2.status()["tasks"][tid]["status"],
                                 "verified", tid)

    def test_rev015_004_tamper_while_closed_reopen(self):
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d)
            art = p / "a.json"; orig = '{"v": 1}'; art.write_text(orig)
            e = engine(d, [{"id": "a", "title": "A", "role": "dev"}])
            c = e.claim("w:a", "maker", "dev")
            out = e.complete("w:a", "maker",
                             {"artifact_path": str(art),
                              "artifact_sha256": sha(art)},
                             evidence=EV,
                             lease_generation=c["lease_generation"])
            e.verify("w:a", "ver", True, **acceptance_binding(out))
            art.write_text('{"v": 2}')  # tamper while closed
            e2 = Engine(f"{d}/s.json", f"{d}/ev.jsonl")
            self.assertEqual(e2.status()["tasks"]["w:a"]["status"],
                             "invalidated")
            art.write_text(orig)  # restore: still invalidated
            self.assertEqual(e2.status()["tasks"]["w:a"]["status"],
                             "invalidated")
            snap = e2.status()["tasks"]["w:a"]
            e2.verify("w:a", "ver", True, **acceptance_binding(snap))
            self.assertEqual(e2.status()["tasks"]["w:a"]["status"],
                             "verified")

    def test_rev015_004_gate_invalidation_generation(self):
        g = good()
        g["tasks"] = [{"id": "analysis", "status": "invalidated",
                       "stale_artifact": True,
                       "invalidation_generation": 2}]
        self.assertIn("REV015-004", {c for c, _ in validate(g)})
        g["tasks"] = [{"id": "analysis", "status": "verified",
                       "invalidation_generation": 2}]
        g["review"]["invalidation_generation"] = 2
        self.assertNotIn("REV015-004", {c for c, _ in validate(g)})


class Rev015005ExactAttribution(unittest.TestCase):
    def _probe(self, env_extra=None):
        probe = ROOT / "reviews/independent/probe_rev010.py"
        env = dict(os.environ, **(env_extra or {}))
        return subprocess.run([sys.executable, str(probe)],
                              capture_output=True, text=True, timeout=120,
                              env=env)

    def test_rev015_005_same_family_wrong_reason_not_blocked(self):
        for var in ("AURA_PROBE_SELFTEST_WRONG_REASON",
                    "AURA_PROBE_SELFTEST_WRONG_OPERATION",
                    "AURA_PROBE_SELFTEST_WRONG_EXCEPTION",
                    "AURA_PROBE_SELFTEST_STATE_MUTATED",
                    "AURA_PROBE_SELFTEST_WRONG_CODE",
                    "AURA_PROBE_SELFTEST_FORGED_CODE",
                    "AURA_PROBE_SELFTEST_SYSTEM_EXIT"):
            r = self._probe({var: "1"})
            self.assertNotEqual(r.returncode, 0, (var, r.stdout))
            self.assertNotIn("ALL BLOCKED AS EXPECTED", r.stdout, var)
        r = self._probe()  # positive control
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("ALL BLOCKED AS EXPECTED", r.stdout)
        self.assertIn("self_approval/verify", r.stdout)

    def test_rev015_005_exact_reason_operation_transition(self):
        # self-approval is attributed to self-approval, not role
        m = machine(); t = done(m)
        before = (m.state["tasks"]["t"]["status"],
                  m.state["tasks"]["t"]["attempts"])
        with self.assertRaises(InvariantError) as cm:
            m.verify("t", "maker", True, **bind(m, t))
        e = cm.exception
        self.assertEqual((e.code, e.reason, e.operation, e.task_id,
                          e.from_status, e.to_status),
                         ("I01", "self_approval", "verify", "t",
                          "done", "verified"))
        self.assertEqual((m.state["tasks"]["t"]["status"],
                          m.state["tasks"]["t"]["attempts"]), before)
        # distinct reasons within the same family (I02)
        reasons = set()
        for evidence in (
                [dict(EV[0], exit_code=None)],
                [dict(EV[0], exit_code=1, success=False)],
                [dict(EV[0], success=False)]):
            m = machine(); t = done(m, evidence=evidence)
            with self.assertRaises(InvariantError) as cm:
                m.verify("t", "ver", True, **bind(m, t))
            self.assertEqual(cm.exception.code, "I02")
            reasons.add(cm.exception.reason)
        self.assertEqual(reasons, {"exit_code_null", "exit_code_not_zero",
                                   "success_not_true"})
        # EngineError carries the same exact attribution
        with tempfile.TemporaryDirectory() as d:
            e = engine(d, [{"id": "a", "title": "A", "role": "dev"}])
            c = e.claim("w:a", "maker", "dev")
            out = e.complete("w:a", "maker", {"v": 1}, evidence=EV,
                             lease_generation=c["lease_generation"])
            with self.assertRaises(EngineError) as cm:
                e.verify("w:a", "maker", True, **acceptance_binding(out))
            self.assertEqual((cm.exception.code, cm.exception.reason,
                              cm.exception.operation),
                             ("I01", "self_approval", "verify"))


if __name__ == "__main__":
    unittest.main()

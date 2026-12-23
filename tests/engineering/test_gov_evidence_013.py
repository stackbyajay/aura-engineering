# Exact findings: REV013-001 REV013-002 REV013-003 REV013-004 REV013-005 REV014-001 REV014-002 REV014-003
"""GOV-EVIDENCE-013 exact REV013/014 regressions (score 75 NO-GO).

REV013-001 fresh helper binding after criteria revision; REV013-002 +
REV014-003 registry regeneration/migration idempotence; REV013-003
mutation trusted origin; REV013-004 probe exact invariant codes;
REV013-005 provider agreement + kernel-build command relevance;
REV014-001 + REV012-001 trusted artifact contract (strict JSON,
schema, status revalidation); REV014-002 + REV012-002 embedded
digest / distinct summary artifact. Each defect case has a positive
control. Registry files are coordinator-owned and not edited here.
"""
import hashlib, json, math, os, pathlib, subprocess, sys, tempfile
import unittest, uuid
ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src")); sys.path.insert(0, str(ROOT / "tools/engineering"))
sys.path.insert(0, str(ROOT / "tests/engineering"))
from aura.invariants import (InvariantMachine, InvariantError, new_state,
                             strict_json_loads)
from aura.engine import Engine, EngineError, acceptance_binding
import mutation_check, registry_sync
from quality_gate import validate, strict_json_loads as gate_strict_loads
from test_quality_gate import good

EV = [{"result": "PASS", "dependency_mode": "real", "command": "make test",
       "exit_code": 0, "success": True}]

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

def engine(d, specs=None):
    e = Engine(f"{d}/s.json", f"{d}/ev.jsonl")
    e.register_agent("ver", role="verifier", authority="admin")
    e.register_agent("rev", role="reviewer", authority="admin")
    e.register_agent("maker", role="dev")
    e.submit_workflow("w", specs or [{"id": "a", "title": "A", "role": "dev"}])
    return e


class Rev013001FreshHelper(unittest.TestCase):
    def test_rev013_001_fresh_helper_after_revision_evidence_restart(self):
        with tempfile.TemporaryDirectory() as d:
            e = engine(d); c = e.claim("w:a", "maker", "dev")
            out = e.complete("w:a", "maker", {"v": 1}, evidence=EV,
                             lease_generation=c["lease_generation"])
            stale = acceptance_binding(out)  # V1 binding, captured pre-revision
            five = {k: stale[k] for k in (
                "expected_task_id", "expected_contract_id",
                "expected_output_hash", "expected_attempt",
                "expected_lease_generation")}
            e.change_criteria(["c", "docs"], reviewed_by="rev")
            fresh = e.add_evidence("w:a", "maker",
                                   [dict(EV[0], command="make test v2")])
            self.assertEqual(fresh["criteria_version"], 2)
            e2 = Engine(f"{d}/s.json", f"{d}/ev.jsonl")  # restart
            snap = e2.status()["tasks"]["w:a"]
            self.assertEqual(snap["criteria_version"], 2)
            with self.assertRaises(EngineError):  # stale V1 still rejected
                e2.verify("w:a", "ver", True, **stale)
            with self.assertRaises(EngineError):  # five-field still rejected
                e2.verify("w:a", "ver", True, **five)
            # ordinary fresh helper, no manual correction: accepted
            e2.verify("w:a", "ver", True, **acceptance_binding(snap))
            self.assertEqual(e2.status()["tasks"]["w:a"]["status"], "verified")

    def test_rev013_001_compatibility_review_helper(self):
        with tempfile.TemporaryDirectory() as d:
            e = engine(d); c = e.claim("w:a", "maker", "dev")
            e.complete("w:a", "maker", {"v": 1}, evidence=EV,
                       lease_generation=c["lease_generation"])
            e.change_criteria(["c", "docs"], reviewed_by="rev")
            snap = e.compatibility_review("w:a", "rev", reason="compatible")
            self.assertEqual(snap["criteria_version"], 2)
            e.verify("w:a", "ver", True, **acceptance_binding(snap))
            self.assertEqual(e.status()["tasks"]["w:a"]["status"], "verified")


class Rev013002Rev014003RegistryIdempotence(unittest.TestCase):
    def test_rev013_002_rev014_003_generate_twice_identical(self):
        reg = {"registry_version": 2,
               "findings": [{"id": "X1", "definition": "d", "severity": "P1",
                             "status": "OPEN", "regression": "t"}],
               "superseded_history": [],
               "history_notes": ["GOV-EVIDENCE-012 note",
                                 "GOV-EVIDENCE-012 note", "other"]}
        note = "GOV-EVIDENCE-012 note"
        m1 = registry_sync.migrate_registry(reg, note=note)
        m2 = registry_sync.migrate_registry(m1, note=note)
        m3 = registry_sync.migrate_registry(m2, note="new note")
        m4 = registry_sync.migrate_registry(m3, note="new note")
        self.assertEqual(m1, m2)
        self.assertEqual(m3, m4)
        self.assertEqual(m1["history_notes"].count(note), 1)
        g1 = registry_sync.generate(m1, {})
        g2 = registry_sync.generate(m2, {})
        self.assertEqual(g1, g2)  # registry + anchor + md byte-identical
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d)
            (p / "registry.json").write_text(json.dumps(reg))
            (p / "registry_baseline.json").write_text("{}")
            changed, _ = registry_sync.sync_directory(d, note=note, write=True)
            self.assertTrue(changed)
            first = {f.name: f.read_bytes() for f in p.iterdir()}
            changed2, _ = registry_sync.sync_directory(d, note=note, write=True)
            self.assertEqual(changed2, [])  # second generation: no change
            self.assertEqual(first, {f.name: f.read_bytes() for f in p.iterdir()})


class Rev013003MutationOrigin(unittest.TestCase):
    def test_rev013_003_unrelated_assertion_not_killed(self):
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            (root / "mod.py").write_text("def f():\n    return True\n")
            cases = [
                # unrelated assertion inside mutated implementation,
                # carrying the expected marker: ERROR, never KILLED
                {"id": "mut1", "file": "mod.py", "old": "return True",
                 "new": "(_ for _ in ()).throw("
                        "AssertionError('PROBE_ASSERT:mut1'))",
                 "probe": 'from mod import f\nassert f(), "PROBE_ASSERT:mut1"\n'},
                # forged "<probe>" filename from the implementation
                {"id": "mut2", "file": "mod.py", "old": "return True",
                 "new": "exec(compile(\"raise AssertionError("
                        "'PROBE_ASSERT:mut2')\", '<probe>', 'exec'))",
                 "probe": 'from mod import f\nassert f(), "PROBE_ASSERT:mut2"\n'},
                # positive control: probe's own assertion kills
                {"id": "mut3", "file": "mod.py", "old": "return True",
                 "new": "False",
                 "probe": 'from mod import f\nassert f(), "PROBE_ASSERT:mut3"\n'},
            ]
            results = {r["id"]: r for r in mutation_check.run(root, cases)}
            self.assertEqual(results["mut1"]["status"], "ERROR", results)
            self.assertEqual(results["mut2"]["status"], "ERROR", results)
            self.assertEqual(results["mut3"]["status"], "KILLED", results)
            # probe assertion inside a probe-defined helper: trusted
            helper = [{"id": "mut4", "file": "mod.py", "old": "return True",
                       "new": "False",
                       "probe": 'from mod import f\n'
                                'def check():\n'
                                '    assert f(), "PROBE_ASSERT:mut4"\n'
                                'check()\n'}]
            self.assertEqual(mutation_check.run(root, helper)[0]["status"],
                             "KILLED")


class Rev013004ProbeExactCodes(unittest.TestCase):
    def test_rev013_004_i99_not_all_blocked(self):
        probe = ROOT / "reviews/independent/probe_rev010.py"
        env = dict(os.environ, AURA_PROBE_SELFTEST_WRONG_CODE="1")
        r = subprocess.run([sys.executable, str(probe)], capture_output=True,
                           text=True, timeout=120, env=env)
        self.assertNotEqual(r.returncode, 0, r.stdout)
        self.assertIn("WRONG-CODE-FAIL expected I09 got I99", r.stdout)
        self.assertNotIn("ALL BLOCKED AS EXPECTED", r.stdout)
        r = subprocess.run([sys.executable, str(probe)], capture_output=True,
                           text=True, timeout=120)  # positive control
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("ALL BLOCKED AS EXPECTED", r.stdout)
        self.assertIn("BLOCKED I09", r.stdout)


class Rev013005ProviderAndRelevance(unittest.TestCase):
    def test_rev013_005_contradictory_providers_rejected(self):
        for output, evidence in (
                ({"provider": "ollama", "execution": {"provider": "gemini"}},
                 [dict(EV[0], provider="ollama")]),
                ({"provider": "ollama"},
                 [dict(EV[0], provider="ollama",
                       execution={"command": "make test", "exit_code": 0,
                                  "success": True, "result": "PASS",
                                  "provider": "gemini"})]),
                ({"v": 1}, [dict(EV[0], provider="Ollama"),
                            dict(EV[0], provider="gemini",
                                 command="make test2")])):
            m = machine()
            t = done(m, requires_real=True, output=output, evidence=evidence)
            with self.assertRaises(InvariantError) as cm:
                m.verify("t", "ver", True, **bind(m, t))
            self.assertEqual(cm.exception.code, "I10")
        m = machine()  # positive: agreeing real provider everywhere
        t = done(m, requires_real=True, output={"provider": "ollama"},
                 evidence=[dict(EV[0], provider="Ollama")])
        m.verify("t", "ver", True, **bind(m, t))
        g = good(); g["claims"][0]["requires_real"] = True
        g["evidence"][0]["provider"] = "ollama"
        g["evidence"][1]["provider"] = "gemini"
        self.assertIn("REV013-005", {c for c, _ in validate(g)})
        g = good(); g["claims"][0]["requires_real"] = True
        for e in g["evidence"]:
            e["provider"] = "ollama"
        self.assertEqual(validate(g), [])  # gate positive

    def test_rev013_005_kernel_build_requires_relevant_command(self):
        for cmd in ("true", "echo ok", "make test", "make -j8", ":"):
            m = machine()
            t = done(m, "kernel-build", requires_real=True,
                     evidence=[dict(EV[0], command=cmd, provider="ollama")])
            with self.assertRaises(InvariantError, msg=cmd):
                m.verify("kernel-build", "ver", True, **bind(m, t))
        m = machine()  # kernel-build relevance even without requires_real
        t = done(m, "kernel-build",
                 evidence=[dict(EV[0], command="true")])
        with self.assertRaises(InvariantError):
            m.verify("kernel-build", "ver", True, **bind(m, t))
        for cmd in ("make -C linux-next ARCH=arm64 defconfig Image",
                    "make ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- Image",
                    "make -C kernel modules dtbs"):
            with tempfile.TemporaryDirectory() as d:
                # REV015-002/REV016-002 positive: trusted execution
                # provenance incl. mandatory argv matching the
                # executed command and the compiled target's artifact
                p = pathlib.Path(d)
                _out = "board.dtb" if "dtbs" in cmd else "Image"
                (p / _out).write_bytes(b"kernel-image-bytes")
                (p / "config").write_text("CONFIG_ARM64=y\n")
                _argv = cmd.split("&&")[-1].strip().split()
                prov = {"kernel_revision": "abc1234def5678",
                        "config_path": str(p / "config"),
                        "config_sha256": sha(p / "config"),
                        "arch": "arm64",
                        "toolchain": "aarch64-linux-gnu-gcc",
                        "argv": _argv,
                        "output_artifact": {
                            "path": str(p / _out),
                            "sha256": sha(p / _out)}}
                m = machine(); m.artifact_base = d
                t = done(m, "kernel-build", requires_real=True,
                         evidence=[dict(EV[0], command=cmd,
                                        provider="ollama",
                                        kernel_provenance=prov)])
                m.verify("kernel-build", "ver", True, **bind(m, t))
        g = good(); g["claims"][0].update(kind="kernel-build",
                                          requires_real=True)
        for e in g["evidence"]:
            e["command"] = "true"
        self.assertIn("REV013-005", {c for c, _ in validate(g)})
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d)
            (p / "Image").write_bytes(b"kernel-image-bytes")
            (p / "config").write_text("CONFIG_ARM64=y\n")
            g["evidence"][0]["command"] = \
                "make -C linux-next ARCH=arm64 defconfig Image"
            g["evidence"][0]["kernel_provenance"] = {
                "kernel_revision": "abc1234def5678",
                "config_path": str(p / "config"),
                "config_sha256": sha(p / "config"), "arch": "arm64",
                "toolchain": "aarch64-linux-gnu-gcc",
                "argv": ["make", "-C", "linux-next", "ARCH=arm64",
                         "defconfig", "Image"],
                "output_artifact": {"path": str(p / "Image"),
                                    "sha256": sha(p / "Image")}}
            self.assertNotIn("REV013-005", {c for c, _ in validate(g)})
            self.assertNotIn("REV015-002", {c for c, _ in validate(g)})


class Rev014001TrustedArtifact(unittest.TestCase):
    def test_rev014_001_strict_json_and_schema(self):
        for content in ('{"a": 1, "a": 2}', '{"a": NaN}', '{"a": Infinity}',
                        '{"a": -Infinity}', '{"functions": -1}',
                        '{"functions": 1.5}', '{"functions": "3"}',
                        '{}', '[]', 'null', '{"a": 1e999}', '{"a": {"b": 1, "b": 2}}'):
            with tempfile.TemporaryDirectory() as d:
                p = pathlib.Path(d) / "art.json"; p.write_text(content)
                m = machine(); m.artifact_base = d
                with self.assertRaises(InvariantError, msg=content):
                    done(m, output={"artifact_path": str(p),
                                    "artifact_sha256": sha(p)})
                g = good()
                g["evidence"][0].update(artifact_path=str(p),
                                        artifact_sha256=sha(p))
                self.assertIn("REV014-001",
                              {c for c, _ in validate(g, base_dir=d)}, content)
        with tempfile.TemporaryDirectory() as d:  # positive control
            p = pathlib.Path(d) / "art.json"
            p.write_text('{"functions": 3, "summary": "ok", "score": 1.5}')
            m = machine(); m.artifact_base = d
            t = done(m, output={"artifact_path": str(p),
                                "artifact_sha256": sha(p)})
            m.verify("t", "ver", True, **bind(m, t))
            g = good()
            g["evidence"][0].update(artifact_path=str(p),
                                    artifact_sha256=sha(p))
            self.assertEqual(validate(g, base_dir=d), [])
        # REV013-005 adjacent: provider embedded in artifact content
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d) / "art.json"
            p.write_text('{"provider": "gemini", "summary": "ok"}')
            m = machine(); m.artifact_base = d
            t = done(m, requires_real=True,
                     output={"artifact_path": str(p),
                             "artifact_sha256": sha(p),
                             "provider": "ollama"},
                     evidence=[dict(EV[0], provider="ollama")])
            with self.assertRaises(InvariantError):
                m.verify("t", "ver", True, **bind(m, t))
        for loader in (strict_json_loads, gate_strict_loads):
            with self.assertRaises(ValueError):
                loader('{"a": 1, "a": 2}')
            with self.assertRaises(ValueError):
                loader('{"a": NaN}')
            self.assertEqual(loader('{"a": 1}'), {"a": 1})

    def test_rev014_001_nonfinite_record_and_status_revalidation(self):
        m = machine()
        with self.assertRaises(InvariantError):
            done(m, output={"v": math.nan})
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d) / "art.json"
            p.write_text('{"functions": 3, "summary": "ok"}')
            e = engine(d); c = e.claim("w:a", "maker", "dev")
            out = e.complete("w:a", "maker",
                             {"artifact_path": str(p),
                              "artifact_sha256": sha(p)},
                             evidence=EV, lease_generation=c["lease_generation"])
            e.verify("w:a", "ver", True, **acceptance_binding(out))
            self.assertEqual(e.status()["tasks"]["w:a"]["status"], "verified")
            p.write_text('{"functions": 99, "summary": "tampered"}')
            shown = e.status()["tasks"]["w:a"]  # immediate, no reload
            self.assertEqual(shown["status"], "invalidated")
            self.assertEqual(shown["recorded_status"], "verified")
            self.assertIn("artifact_invalid", shown)
            # REV015-004: reload loads the persisted invalidation;
            # restoring bytes without fresh review stays invalidated
            e2 = Engine(f"{d}/s.json", f"{d}/ev.jsonl")
            self.assertEqual(e2.status()["tasks"]["w:a"]["status"],
                             "invalidated")
            p.write_text('{"functions": 3, "summary": "ok"}')
            self.assertEqual(e2.status()["tasks"]["w:a"]["status"],
                             "invalidated")


class Rev014002EmbeddedAndDistinct(unittest.TestCase):
    def _workflow(self, d, summary_content, summary_output):
        p = pathlib.Path(d); analysis = p / "analysis.json"
        analysis.write_text(json.dumps({"findings": ["f1"], "functions": 2}))
        summary = p / "summary.json"; summary.write_text(summary_content)
        e = engine(d, [{"id": "analysis", "title": "A", "role": "dev"},
                       {"id": "summary", "title": "S", "role": "dev",
                        "deps": ["analysis"],
                        "required_outputs": [{"name": "summary",
                                              "fields": ["summary"]}]}])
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

    def test_rev014_002_embedded_reuse_digest_only(self):
        cases = [
            # syntactically valid but incorrect embedded source digest
            (json.dumps({"summary": "ok", "source_sha256": "b" * 64}),
             lambda a, s: {"artifact_path": str(s), "artifact_sha256": sha(s),
                           "source_sha256": sha(a)}),
            # summary reuses upstream analysis file as its own artifact
            (json.dumps({"summary": "ok"}),
             lambda a, s: {"artifact_path": str(a), "artifact_sha256": sha(a),
                           "source_sha256": sha(a)}),
            # summary supplies only upstream digest, no output file
            (json.dumps({"summary": "ok"}),
             lambda a, s: {"source_sha256": sha(a)}),
            # embedded bare self digest != actual artifact digest
            (json.dumps({"summary": "ok", "artifact_sha256": "c" * 64}),
             lambda a, s: {"artifact_path": str(s), "artifact_sha256": sha(s),
                           "source_sha256": sha(a)}),
        ]
        for content, output in cases:
            with tempfile.TemporaryDirectory() as d:
                with self.assertRaises(EngineError, msg=content):
                    self._workflow(d, content, output)
        with tempfile.TemporaryDirectory() as d:  # positive control
            p = pathlib.Path(d); analysis = p / "analysis.json"
            analysis.write_text(json.dumps({"findings": ["f1"],
                                            "functions": 2}))
            content = json.dumps({"summary": "ok",
                                  "source_sha256": sha(analysis)})
            e = self._workflow(
                d, content,
                lambda a, s: {"artifact_path": str(s),
                              "artifact_sha256": sha(s),
                              "source_sha256": sha(a)})
            self.assertEqual(e.status()["tasks"]["w:summary"]["status"],
                             "verified")

    def test_rev014_002_gate_embedded_and_distinct(self):
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d)
            analysis = p / "analysis.json"
            analysis.write_text(json.dumps({"findings": ["f1"]}))
            summary = p / "summary.json"
            summary.write_text(json.dumps(
                {"summary": "ok", "source_sha256": "b" * 64}))
            g = good()
            g["claims"][0]["required_outputs"] = [
                {"name": "summary", "fields": ["summary"]}]
            g["tasks"] = [{"id": "analysis", "status": "verified",
                           "output": {"artifact_path": str(analysis),
                                      "artifact_sha256": sha(analysis)}}]
            g["output"] = {"artifact_path": str(summary),
                           "artifact_sha256": sha(summary),
                           "source_sha256": sha(analysis)}
            self.assertIn("REV014-002",
                          {c for c, _ in validate(g, base_dir=d)})
            # correct embedded digest: positive
            summary.write_text(json.dumps(
                {"summary": "ok", "source_sha256": sha(analysis)}))
            g["output"]["artifact_sha256"] = sha(summary)
            self.assertNotIn("REV014-002",
                             {c for c, _ in validate(g, base_dir=d)})
            # digest-only summary
            g["output"] = {"source_sha256": sha(analysis)}
            self.assertIn("REV014-002",
                          {c for c, _ in validate(g, base_dir=d)})


if __name__ == "__main__":
    unittest.main()

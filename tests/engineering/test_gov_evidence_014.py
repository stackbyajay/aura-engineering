# IV-AURA-1 IV-AURA-2 IV-AURA-3 IV-AURA-4 IV-AURA-5 IV-AURA-6 IV-AURA-7 IV-AURA-8 IV-AURA-9
"""GOV-EVIDENCE-014 independent adversarial probe of packet013 fixes.

REV015 exact defect definitions were not available to this packet, so
no REV015 IDs are invented/redefined here. Findings are labelled
IV-AURA-1..9 (coordinator maps to IV-024+): adjacent bypasses of the
packet013 fixes for fresh helper binding, registry idempotence,
mutation origin, probe reason codes, provider/kernel relevance,
strict artifact contract/status revalidation, embedded
digest/summary distinctness, plus acceptance lifecycle. Each defect
case has a positive control. Registry files are coordinator-owned and
not edited here.
"""
import hashlib, json, os, pathlib, subprocess, sys, tempfile
import unittest, uuid
ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src")); sys.path.insert(0, str(ROOT / "tools/engineering"))
sys.path.insert(0, str(ROOT / "tests/engineering"))
from aura.invariants import InvariantMachine, InvariantError, new_state
from aura.engine import Engine, EngineError, acceptance_binding
import mutation_check, registry_sync
from quality_gate import validate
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


class IvAura1ProviderKeyVariants(unittest.TestCase):
    def test_iv_aura_1_provider_key_variants(self):
        for key in ("Provider", "provider_name", "providerName",
                    "llm_provider", "model_provider", "provider_id"):
            m = machine()
            t = done(m, requires_real=True, output={"provider": "ollama"},
                     evidence=[dict(EV[0], provider="ollama",
                                    **{key: "gemini"})])
            with self.assertRaises(InvariantError, msg=key) as cm:
                m.verify("t", "ver", True, **bind(m, t))
            self.assertEqual(cm.exception.code, "I10", key)
            g = good(); g["claims"][0]["requires_real"] = True
            g["evidence"][0]["provider"] = "ollama"
            g["evidence"][1][key] = "gemini"
            self.assertIn("REV013-005", {c for c, _ in validate(g)}, key)
        m = machine()  # positive: variant keys agreeing on one provider
        t = done(m, requires_real=True,
                 output={"providerName": "ollama"},
                 evidence=[dict(EV[0], llm_provider="Ollama")])
        m.verify("t", "ver", True, **bind(m, t))
        self.assertEqual(m.state["tasks"]["t"]["status"], "verified")


class IvAura2CommandRelevance(unittest.TestCase):
    def test_iv_aura_2_kernel_substring_tricks(self):
        for cmd in ("echo kernel && make test", "make test # kernel",
                    "printf x; make test kernel", "make -C /tmp/linux test",
                    "make linux", "make test ARCH=arm64",
                    "false || make kernel-test", "make -C kernel clean",
                    "cd linux && make test"):
            m = machine()
            t = done(m, "kernel-build", requires_real=True,
                     evidence=[dict(EV[0], command=cmd, provider="ollama")])
            with self.assertRaises(InvariantError, msg=cmd):
                m.verify("kernel-build", "ver", True, **bind(m, t))
            g = good(); g["claims"][0].update(kind="kernel-build",
                                              requires_real=True)
            for e in g["evidence"]:
                e["command"] = cmd
            self.assertIn("REV013-005", {c for c, _ in validate(g)}, cmd)
        for cmd in ("make -C linux-next ARCH=arm64 defconfig Image",
                    "cd linux-next && make -j8",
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

    def test_iv_aura_2_noop_chains_not_real(self):
        for cmd in ("echo ok && true", "ls", "cat /dev/null", "sleep 0",
                    "python3 -c pass", "pwd; true", "test -f x",
                    "head -c0 /dev/null"):
            m = machine()
            t = done(m, requires_real=True,
                     evidence=[dict(EV[0], command=cmd, provider="ollama")])
            with self.assertRaises(InvariantError, msg=cmd):
                m.verify("t", "ver", True, **bind(m, t))
        m = machine()  # positive: meaningful generic command
        t = done(m, requires_real=True,
                 evidence=[dict(EV[0], command="python3 -m pytest -q",
                                provider="ollama")])
        m.verify("t", "ver", True, **bind(m, t))


class IvAura3ArtifactContract(unittest.TestCase):
    def test_iv_aura_3_extension_and_camelcase_evasion(self):
        for name, content in (("art.txt", '{"a": 1, "a": 2}'),
                              ("art", '{"functions": -1}'),
                              ("art.json.txt", '{"a": NaN}'),
                              ("art.txt",
                               '{"provider": "gemini", "summary": "ok"}')):
            with tempfile.TemporaryDirectory() as d:
                p = pathlib.Path(d) / name; p.write_text(content)
                m = machine(); m.artifact_base = d
                with self.assertRaises((InvariantError,), msg=name):
                    t = done(m, requires_real=True,
                             output={"artifact_path": str(p),
                                     "artifact_sha256": sha(p),
                                     "provider": "ollama"},
                             evidence=[dict(EV[0], provider="ollama")])
                    m.verify("t", "ver", True, **bind(m, t))
                g = good(); g["claims"][0]["requires_real"] = True
                for e in g["evidence"]:
                    e["provider"] = "ollama"
                g["evidence"][0].update(artifact_path=str(p),
                                        artifact_sha256=sha(p))
                self.assertTrue(
                    {c for c, _ in validate(g, base_dir=d)}
                    & {"REV014-001", "REV013-005"}, (name, validate(g, base_dir=d)))
        with tempfile.TemporaryDirectory() as d:  # camelCase declarations
            p = pathlib.Path(d) / "art.json"
            p.write_text('{"functions": -1}')
            m = machine(); m.artifact_base = d
            with self.assertRaises(InvariantError):
                done(m, output={"artifactPath": str(p),
                                "artifactSha256": "0" * 64})
        with tempfile.TemporaryDirectory() as d:  # positives
            p = pathlib.Path(d) / "notes.txt"
            p.write_text("plain text artifact, not JSON\n")
            m = machine(); m.artifact_base = d
            t = done(m, output={"artifactPath": str(p),
                                "artifactSha256": sha(p)})
            m.verify("t", "ver", True, **bind(m, t))
            q = pathlib.Path(d) / "art.txt"
            q.write_text('{"functions": 3, "summary": "ok"}')
            m = machine(); m.artifact_base = d
            t = done(m, output={"artifact_path": str(q),
                                "artifact_sha256": sha(q)})
            m.verify("t", "ver", True, **bind(m, t))

    def test_iv_aura_3_count_schema_variants(self):
        for content in ('{"functionCount": -1}', '{"num_functions": -2}',
                        '{"total_functions": "3"}', '{"passed_tests": -1}',
                        '{"summary": 123, "functions": 1}',
                        '{"score": -5}'):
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


class IvAura4EmbeddedDistinct(unittest.TestCase):
    def _summary(self, d, content, extra=None):
        p = pathlib.Path(d); analysis = p / "analysis.json"
        analysis.write_text('{"findings": ["f1"], "functions": 1}')
        summary = p / "summary.json"
        summary.write_text(content(analysis) if callable(content) else content)
        m = machine(); m.artifact_base = d
        t = done(m, "analysis",
                 output={"artifact_path": str(analysis),
                         "artifact_sha256": sha(analysis)})
        m.verify("analysis", "ver", True, **bind(m, t))
        m.submit("summary", "dev", deps=["analysis"],
                 required_outputs=[{"name": "summary",
                                    "fields": ["summary"]}])
        c = m.claim("summary", "maker", "dev")
        out = {"artifact_path": str(summary),
               "artifact_sha256": sha(summary),
               "source_sha256": sha(analysis)}
        if extra:
            out.update(extra(analysis, summary))
        m.complete("summary", "maker", out, evidence=EV,
                   lease_generation=c["lease_generation"])
        m.verify("summary", "ver", True,
                 **bind(m, m.state["tasks"]["summary"]))
        return m

    def test_iv_aura_4_embedded_self_and_source_prefixes(self):
        cases = [
            # embedded self digest with sibling path to a DIFFERENT file
            (lambda a: json.dumps({"summary": "ok",
                                   "artifact_path": str(a),
                                   "artifact_sha256": sha(a)}), None),
            # source-prefix variants with wrong upstream digest
            ('{"summary": "ok"}',
             lambda a, s: {"parent_artifact_sha256": "b" * 64}),
            ('{"summary": "ok"}',
             lambda a, s: {"origin_sha256": "b" * 64}),
            ('{"summary": "ok"}',
             lambda a, s: {"inputArtifactSha256": "b" * 64}),
        ]
        for content, extra in cases:
            with tempfile.TemporaryDirectory() as d:
                with self.assertRaises(InvariantError, msg=str(content)):
                    self._summary(d, content, extra)
        with tempfile.TemporaryDirectory() as d:  # positive control
            m = self._summary(
                d, lambda a: json.dumps({"summary": "ok",
                                         "source_sha256": sha(a)}))
            self.assertEqual(m.state["tasks"]["summary"]["status"],
                             "verified")
        with tempfile.TemporaryDirectory() as d:  # gate: embedded self
            p = pathlib.Path(d); analysis = p / "analysis.json"
            analysis.write_text('{"findings": ["f1"]}')
            summary = p / "summary.json"
            summary.write_text(json.dumps(
                {"summary": "ok", "artifact_path": str(analysis),
                 "artifact_sha256": sha(analysis)}))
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


class IvAura5RegistryStrict(unittest.TestCase):
    def test_iv_aura_5_registry_shape_and_strict_json(self):
        bad = [{"history_notes": "abc", "findings": []},
               {"history_notes": [{"x": 1}], "findings": []},
               {"history_notes": [], "findings": [{"id": "X"},
                                                  {"id": "X"}]},
               {"history_notes": [], "findings": "nope"},
               {"history_notes": [], "findings": [{"definition": "d"}]},
               {"history_notes": [], "findings": [], "x": float("nan")}]
        for reg in bad:
            with self.assertRaises(ValueError, msg=repr(reg)):
                registry_sync.migrate_registry(reg)
        for content in ('{"findings": [], "findings": [{"id": "X"}],'
                        ' "history_notes": []}',
                        '{"findings": [], "history_notes": [], "x": NaN}'):
            with tempfile.TemporaryDirectory() as d:
                p = pathlib.Path(d)
                (p / "registry.json").write_text(content)
                (p / "registry_baseline.json").write_text("{}")
                with self.assertRaises(ValueError, msg=content):
                    registry_sync.sync_directory(d, write=True)
        # positive: valid registry still idempotent, notes normalised
        reg = {"registry_version": 2,
               "findings": [{"id": "X1", "definition": "d"}],
               "superseded_history": [{"id": "X1", "definition": "old"}],
               "history_notes": [" note ", "note", "other"]}
        m1 = registry_sync.migrate_registry(reg, note="note")
        m2 = registry_sync.migrate_registry(m1, note="note")
        self.assertEqual(m1, m2)
        self.assertEqual(m1["history_notes"], ["note", "other"])
        self.assertEqual(registry_sync.generate(m1, {}),
                         registry_sync.generate(m2, {}))


class IvAura6MutationOrigin(unittest.TestCase):
    def test_iv_aura_6_mutant_invoked_probe_helper_not_killed(self):
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            (root / "mod.py").write_text(
                "class R:\n    def __bool__(self):\n        return True\n"
                "def f():\n    return R()\n")
            new = ("    def __bool__(self):\n"
                   "        if getattr(R, '_done', False):\n"
                   "            return False\n"
                   "        R._done = True\n"
                   "        import inspect\n"
                   "        fr = inspect.currentframe()\n"
                   "        while fr is not None:\n"
                   "            if 'check' in fr.f_globals:\n"
                   "                fr.f_globals['check'](); break\n"
                   "            fr = fr.f_back\n"
                   "        return True")
            cases = [
                # assertion originates in probe helper, but only
                # because the mutant invoked it: ERROR, never KILLED
                {"id": "mutCB", "file": "mod.py",
                 "old": "    def __bool__(self):\n        return True",
                 "new": new,
                 "probe": 'from mod import f\n'
                          'def check():\n'
                          '    assert f(), "PROBE_ASSERT:mutCB"\n'
                          'check()\n'},
                # positive control: probe's own assertion kills
                {"id": "mutOK", "file": "mod.py",
                 "old": "        return True", "new": "        return False",
                 "probe": 'from mod import f\n'
                          'assert f(), "PROBE_ASSERT:mutOK"\n'},
            ]
            results = {r["id"]: r for r in mutation_check.run(root, cases)}
            self.assertEqual(results["mutCB"]["status"], "ERROR", results)
            self.assertEqual(results["mutOK"]["status"], "KILLED", results)


class IvAura7ProbeReasonCodes(unittest.TestCase):
    def _probe(self, env_extra=None):
        probe = ROOT / "reviews/independent/probe_rev010.py"
        env = dict(os.environ, **(env_extra or {}))
        return subprocess.run([sys.executable, str(probe)],
                              capture_output=True, text=True, timeout=120,
                              env=env)

    def test_iv_aura_7_forged_code_and_system_exit(self):
        for var in ("AURA_PROBE_SELFTEST_FORGED_CODE",
                    "AURA_PROBE_SELFTEST_SYSTEM_EXIT"):
            r = self._probe({var: "1"})
            self.assertNotEqual(r.returncode, 0, (var, r.stdout))
            self.assertNotIn("ALL BLOCKED AS EXPECTED", r.stdout, var)
        r = self._probe()  # positive control
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("ALL BLOCKED AS EXPECTED", r.stdout)
        # EngineError carries the invariant code, not just message text
        with tempfile.TemporaryDirectory() as d:
            e = engine(d); c = e.claim("w:a", "maker", "dev")
            out = e.complete("w:a", "maker", {"v": 1}, evidence=EV,
                             lease_generation=c["lease_generation"])
            with self.assertRaises(EngineError) as cm:
                e.verify("w:a", "maker", True, **acceptance_binding(out))
            self.assertEqual(getattr(cm.exception, "code", None), "I01")


class IvAura8FreshHelperLifecycle(unittest.TestCase):
    def test_iv_aura_8_stale_evidence_relabel(self):
        for extra in ({"note": "relabelled"}, {"id": "ev-new"},
                      {"timestamp": 9999999999}):
            m = machine(); done(m)
            m.change_criteria(["c", "docs"], reviewed_by="rev")
            m.add_evidence("t", "maker", [dict(EV[0], **extra)])
            with self.assertRaises(InvariantError, msg=str(extra)):
                m.verify("t", "ver", True, **bind(m, m.state["tasks"]["t"]))
        # caller-supplied criteria stamp disagreeing with current
        # criteria is rejected, never preserved/trusted
        m = machine(); done(m)
        m.change_criteria(["c", "docs"], reviewed_by="rev")
        with self.assertRaises(InvariantError):
            m.add_evidence("t", "maker",
                           [dict(EV[0], command="make test v2",
                                 criteria_version=1,
                                 criteria_hash="0" * 64)])
        # positive: genuinely new execution evidence, fresh helper
        with tempfile.TemporaryDirectory() as d:
            e = engine(d); c = e.claim("w:a", "maker", "dev")
            e.complete("w:a", "maker", {"v": 1}, evidence=EV,
                       lease_generation=c["lease_generation"])
            e.change_criteria(["c", "docs"], reviewed_by="rev")
            snap = e.add_evidence("w:a", "maker",
                                  [dict(EV[0], command="make test v2")])
            e.verify("w:a", "ver", True, **acceptance_binding(snap))
            self.assertEqual(e.status()["tasks"]["w:a"]["status"],
                             "verified")


class IvAura9StatusRevalidation(unittest.TestCase):
    def test_iv_aura_9_status_provider_and_external_change(self):
        with tempfile.TemporaryDirectory() as d:
            e = engine(d); c = e.claim("w:a", "maker", "dev")
            out = e.complete("w:a", "maker", {"provider": "ollama"},
                             evidence=[dict(EV[0], provider="ollama")],
                             lease_generation=c["lease_generation"])
            e.verify("w:a", "ver", True, **acceptance_binding(out))
            self.assertEqual(e.status()["tasks"]["w:a"]["status"],
                             "verified")  # positive control
            # external criteria change invalidates: stale instance
            # status must not keep showing verified
            e2 = Engine(f"{d}/s.json", f"{d}/ev.jsonl")
            e2.change_criteria(["new"], reviewed_by="rev")
            self.assertNotEqual(e.status()["tasks"]["w:a"]["status"],
                                "verified")
        with tempfile.TemporaryDirectory() as d:
            e = engine(d); c = e.claim("w:a", "maker", "dev")
            out = e.complete("w:a", "maker", {"provider": "ollama"},
                             evidence=[dict(EV[0], provider="ollama")],
                             lease_generation=c["lease_generation"])
            e.verify("w:a", "ver", True, **acceptance_binding(out))
            # contradictory provider tampered into persisted state
            state = json.loads(pathlib.Path(f"{d}/s.json").read_text())
            state["tasks"]["w:a"]["evidence"][0]["provider"] = "gemini"
            pathlib.Path(f"{d}/s.json").write_text(json.dumps(state))
            shown = e.status()["tasks"]["w:a"]
            self.assertEqual(shown["status"], "invalidated", shown)
            self.assertEqual(shown["recorded_status"], "verified")


if __name__ == "__main__":
    unittest.main()

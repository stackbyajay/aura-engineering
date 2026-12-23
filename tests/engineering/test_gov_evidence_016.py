# Exact findings: REV016-001 REV016-002 REV016-003 REV016-004
"""GOV-EVIDENCE-016 exact REV016 regressions (GOV-REV-016, 78/100).

REV016-001 (P0) configuration/inspection commands (defconfig,
oldconfig, make -q, make -t, --dry-run Image, -n vmlinux) qualify
as completed compilation; declared "make vmlinux" without actual
compilation PASSes. Packet015 already rejected the plain forms;
residuals probed failing-before at 73990b2: `make -j -q Image` /
`make -l -t Image` (optional-arg flags swallowing -q/-t),
MAKEFLAGS=-q/-t with a clean declared argv, abbreviated long
options, --assume-old=<target>, alldefconfig/localyesconfig/
kernelversion, compilation-kind claims on inspection commands.
REV016-002 (P0) fabricated build provenance accepted without
independently established execution or resulting artifact:
residuals were optional argv, declared argv qualifying over a
dry-run/config/generic executed command, arch/toolchain/config
contradicting the command, config name + invented digest with no
config file, output artifact for a different target.
REV016-003 (P0) source change between completion and verification
does not invalidate analysis: residual was a plain (digest-less)
source path -- same-count source change verified PASS. Now a
server-stamped completion-time source snapshot is re-hashed at
verify/status/audit (Engine + validator); change invalidates and
requires fresh review.
REV016-004 (P1) repeated loss of mandatory independent-review
requirements: durable reviews/intake/ + executable checker
(stored report + digest + inventory matching registry REV ids);
gate fails if a REV finding lacks an intake record.
Each defect case has a positive control. Registry files are
coordinator-owned and not edited here.
"""
import hashlib, json, pathlib, subprocess, sys, tempfile
import unittest, uuid
ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tools/engineering"))
sys.path.insert(0, str(ROOT / "tests/engineering"))
from aura.invariants import InvariantMachine, InvariantError, new_state
from aura.engine import Engine, EngineError, acceptance_binding
from quality_gate import validate
import review_intake_check
from review_intake_check import check as intake_check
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


def done(m, tid="t", output=None, evidence=None, **kw):
    m.submit(tid, "dev", **kw)
    c = m.claim(tid, "maker", "dev")
    m.complete(tid, "maker", {"v": 1} if output is None else output,
               evidence=EV if evidence is None else evidence,
               lease_generation=c["lease_generation"])
    return m.state["tasks"][tid]


def kernel_prov(d, argv=None, out_name="Image"):
    p = pathlib.Path(d)
    (p / out_name).write_bytes(b"kernel-image-bytes")
    (p / "config").write_text("CONFIG_ARM64=y\n")
    prov = {"kernel_revision": "abc1234def5678",
            "config_path": str(p / "config"),
            "config_sha256": sha(p / "config"), "arch": "arm64",
            "toolchain": "aarch64-linux-gnu-gcc",
            "output_artifact": {"path": str(p / out_name),
                                "sha256": sha(p / out_name)}}
    if argv is not None:
        prov["argv"] = argv
    return prov


def kernel_attempt(cmd, argv="same", mutate=None, out_name="Image"):
    """(invariant outcome, gate codes) for a kernel-build claim with
    otherwise-complete provenance."""
    with tempfile.TemporaryDirectory() as d:
        prov = kernel_prov(
            d, argv=cmd.split() if argv == "same" else argv,
            out_name=out_name)
        if mutate:
            mutate(prov, d)
        m = machine(); m.artifact_base = d
        try:
            t = done(m, "kernel-build", requires_real=True,
                     evidence=[dict(EV[0], command=cmd,
                                    provider="ollama",
                                    kernel_provenance=prov)])
            m.verify("kernel-build", "ver", True, **bind(m, t))
            outcome = ("verified", None)
        except InvariantError as e:
            outcome = (e.code, e.reason)
        g = good()
        g["claims"][0].update(kind="kernel-build", requires_real=True)
        for e in g["evidence"]:
            e["command"] = cmd
        g["evidence"][0]["kernel_provenance"] = prov
        codes = {c for c, _ in validate(g, base_dir=d)}
        return outcome, codes


class Rev016001ConfigInspection(unittest.TestCase):
    def test_rev016_001_canonical_and_residual_variants(self):
        cases = [
            ("make ARCH=arm64 defconfig", "kernel_config_only"),
            ("make -C linux-next oldconfig", "kernel_config_only"),
            ("make -q Image", "kernel_dry_run"),
            ("make -t vmlinux", "kernel_dry_run"),
            ("make --dry-run Image", "kernel_dry_run"),
            ("make -n vmlinux", "kernel_dry_run"),
            ("make --question Image", "kernel_dry_run"),
            ("make --touch Image", "kernel_dry_run"),
            # residuals: optional-arg flags must not swallow -q/-t
            ("make -j -q Image", "kernel_dry_run"),
            ("make --jobs -q Image", "kernel_dry_run"),
            ("make -l -t Image", "kernel_dry_run"),
            ("make -jn8 vmlinux", "kernel_dry_run"),
            # abbreviated long options (GNU getopt_long)
            ("make --dry Image", "kernel_dry_run"),
            ("make --quest Image", "kernel_dry_run"),
            ("make --tou Image", "kernel_dry_run"),
            ("make -p Image", "kernel_dry_run"),
            ("make --assume-old=Image Image", "kernel_dry_run"),
            ("make -o Image Image", "kernel_dry_run"),
            ("make alldefconfig", "kernel_config_only"),
            ("make localyesconfig", "kernel_config_only"),
            ("make listnewconfig", "kernel_config_only"),
            ("make -C linux-next kernelversion", "kernel_config_only"),
            ("make config", "kernel_config_only"),
        ]
        for cmd, reason in cases:
            outcome, codes = kernel_attempt(cmd)
            self.assertEqual(outcome, ("I10", reason), cmd)
            self.assertIn("REV016-001", codes, cmd)
        # MAKEFLAGS dry-run with a clean fabricated argv
        for cmd in ("MAKEFLAGS=-q make Image", "MAKEFLAGS=-t make Image",
                    "MAKEFLAGS=-n make Image",
                    "env MAKEFLAGS=-q make Image",
                    "make MAKEFLAGS=-q Image"):
            outcome, codes = kernel_attempt(cmd, argv=["make", "Image"])
            self.assertEqual(outcome, ("I10", "kernel_dry_run"), cmd)
            self.assertIn("REV016-001", codes, cmd)
        # declared "make vmlinux" without compilation/provenance
        m = machine()
        t = done(m, "kernel-build", requires_real=True,
                 evidence=[dict(EV[0], command="make vmlinux",
                                provider="ollama")])
        with self.assertRaises(InvariantError) as cm:
            m.verify("kernel-build", "ver", True, **bind(m, t))
        self.assertEqual(cm.exception.reason,
                         "kernel_provenance_incomplete")
        # compilation-kind claim on an inspection command
        for cmd in ("make ARCH=arm64 defconfig", "make -q Image",
                    "gcc -fsyntax-only foo.c", "ninja -t targets"):
            m = machine()
            t = done(m, "compilation", requires_real=True,
                     evidence=[dict(EV[0], command=cmd,
                                    provider="ollama")])
            with self.assertRaises(InvariantError, msg=cmd):
                m.verify("compilation", "ver", True, **bind(m, t))
            g = good(); g["claims"][0].update(kind="compilation",
                                              requires_real=True)
            for e in g["evidence"]:
                e["command"] = cmd
            self.assertIn("REV016-001",
                          {c for c, _ in validate(g)}, cmd)

    def test_rev016_001_positive_controls(self):
        # real compilation target + full provenance verifies, and
        # -Clinux-next is a directory, not a -n dry run
        for cmd in ("make -C linux-next ARCH=arm64 defconfig Image",
                    "make -Clinux-next ARCH=arm64 Image",
                    "make -j8 ARCH=arm64 Image",
                    "make -Onone ARCH=arm64 Image"):
            outcome, codes = kernel_attempt(cmd)
            self.assertEqual(outcome, ("verified", None), cmd)
            self.assertNotIn("REV016-001", codes, cmd)
            self.assertNotIn("REV016-002", codes, cmd)


class Rev016002FabricatedProvenance(unittest.TestCase):
    def test_rev016_002_fabricated_provenance_rejected(self):
        # argv omitted: provenance is incomplete, never PASS
        outcome, codes = kernel_attempt("make vmlinux", argv=None,
                                        out_name="vmlinux")
        self.assertEqual(outcome,
                         ("I10", "kernel_provenance_incomplete"))
        self.assertIn("REV016-002", codes)
        # declared argv cannot qualify over a non-compiling command
        for cmd, argv in (("make -n vmlinux", ["make", "vmlinux"]),
                          ("make defconfig", ["make", "Image"]),
                          ("make test", ["make", "vmlinux"]),
                          ("true", ["make", "vmlinux"])):
            outcome, codes = kernel_attempt(cmd, argv=argv)
            self.assertNotEqual(outcome[0], "verified", cmd)
            self.assertTrue(codes & {"REV016-001", "REV016-002",
                                     "REV013-005"}, (cmd, codes))
        # argv contradicting the executed command
        outcome, codes = kernel_attempt(
            "make ARCH=arm64 Image",
            argv=["make", "ARCH=arm64", "vmlinux"])
        self.assertEqual(outcome[1], "kernel_argv_mismatch")
        self.assertIn("REV016-002", codes)
        # arch / toolchain contradicting the executed command
        outcome, codes = kernel_attempt(
            "make ARCH=x86_64 Image",
            argv=["make", "ARCH=x86_64", "Image"])
        self.assertEqual(outcome[1], "kernel_provenance_conflict")
        self.assertIn("REV016-002", codes)
        outcome, codes = kernel_attempt(
            "make ARCH=arm64 CROSS_COMPILE=x86_64-linux-gnu- Image",
            argv=["make", "ARCH=arm64",
                  "CROSS_COMPILE=x86_64-linux-gnu-", "Image"])
        self.assertEqual(outcome[1], "kernel_provenance_conflict")
        self.assertIn("REV016-002", codes)
        # config name + invented digest, no config file to re-hash
        def drop_config(prov, d):
            prov.pop("config_path")
            prov["config_name"] = "foo_defconfig"
            prov["config_sha256"] = "a" * 64
        outcome, codes = kernel_attempt(
            "make ARCH=arm64 Image", mutate=drop_config)
        self.assertEqual(outcome,
                         ("I10", "kernel_provenance_incomplete"))
        self.assertIn("REV016-002", codes)
        # output artifact for a different target than compiled
        outcome, codes = kernel_attempt("make vmlinux",
                                        argv=["make", "vmlinux"])
        self.assertEqual(outcome,
                         ("I10", "kernel_provenance_incomplete"))
        self.assertIn("REV016-002", codes)
        # output artifact missing / digest mismatch
        def bad_output(prov, d):
            prov["output_artifact"] = {
                "path": str(pathlib.Path(d) / "Image"),
                "sha256": "b" * 64}
        outcome, codes = kernel_attempt(
            "make ARCH=arm64 Image", mutate=bad_output)
        self.assertNotEqual(outcome[0], "verified")
        self.assertIn("REV016-002", codes)

    def test_rev016_002_positive_control(self):
        outcome, codes = kernel_attempt(
            "make ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- Image")
        self.assertEqual(outcome, ("verified", None))
        self.assertNotIn("REV016-002", codes)


class Rev016003SourceChange(unittest.TestCase):
    def _analysis(self, d, output_fn):
        p = pathlib.Path(d)
        src = p / "src.c"; src.write_text("int f(void){return 1;}\n")
        art = p / "a.json"
        art.write_text('{"functions": 1, "summary": "ok"}')
        m = machine(); m.artifact_base = d
        t = done(m, "analysis", output=output_fn(src, art))
        return m, t, src, art

    def test_rev016_003_plain_source_change_invalidates(self):
        # residual: plain source path, same-count change
        with tempfile.TemporaryDirectory() as d:
            m, t, src, art = self._analysis(
                d, lambda s, a: {"artifact_path": str(a),
                                 "artifact_sha256": sha(a),
                                 "source": str(s)})
            self.assertEqual(
                m.state["tasks"]["analysis"]["source_snapshot"],
                [{"path": str(src), "sha256": sha(src)}])
            src.write_text("int f(void){return 99;}\n")
            with self.assertRaises(InvariantError):
                m.verify("analysis", "ver", True, **bind(m, t))
            task = m.state["tasks"]["analysis"]
            self.assertTrue(task["stale_artifact"])
            self.assertGreaterEqual(task["invalidation_generation"], 1)
            self.assertIn("source changed", task["invalidated_reason"])
            # fresh review bound to the new generation decides
            m.verify("analysis", "ver", True, **bind(m, task))
            self.assertEqual(task["status"], "verified")
            self.assertEqual(task["source_snapshot"],
                             [{"path": str(src), "sha256": sha(src)}])
        # positive control: unchanged source verifies directly
        with tempfile.TemporaryDirectory() as d:
            m, t, src, art = self._analysis(
                d, lambda s, a: {"artifact_path": str(a),
                                 "artifact_sha256": sha(a),
                                 "source": str(s)})
            m.verify("analysis", "ver", True, **bind(m, t))
            self.assertEqual(m.state["tasks"]["analysis"]["status"],
                             "verified")
        # digest-bound source change also blocks (packet015 path)
        with tempfile.TemporaryDirectory() as d:
            m, t, src, art = self._analysis(
                d, lambda s, a: {"artifact_path": str(a),
                                 "artifact_sha256": sha(a),
                                 "source_path": str(s),
                                 "source_sha256": sha(s)})
            src.write_text("int f(void){return 99;}\n")
            with self.assertRaises(InvariantError):
                m.verify("analysis", "ver", True, **bind(m, t))

    def test_rev016_003_engine_and_validator(self):
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d)
            src = p / "src.c"; src.write_text("int f(void){return 1;}\n")
            art = p / "a.json"; art.write_text('{"functions": 1}')
            e = Engine(f"{d}/s.json", f"{d}/ev.jsonl")
            e.register_agent("ver", role="verifier", authority="admin")
            e.register_agent("maker", role="dev")
            e.submit_workflow("w", [{"id": "analysis", "title": "A",
                                     "role": "dev"}])
            c = e.claim("w:analysis", "maker", "dev")
            out = e.complete(
                "w:analysis", "maker",
                {"artifact_path": str(art), "artifact_sha256": sha(art),
                 "source": str(src)},
                evidence=EV, lease_generation=c["lease_generation"])
            src.write_text("int f(void){return 99;}\n")
            with self.assertRaises(EngineError):
                e.verify("w:analysis", "ver", True,
                         **acceptance_binding(out))
            shown = e.status()["tasks"]["w:analysis"]
            self.assertEqual(shown["status"], "invalidated")
            # persisted across restart; fresh review restores
            e2 = Engine(f"{d}/s.json", f"{d}/ev.jsonl")
            shown = e2.status()["tasks"]["w:analysis"]
            self.assertEqual(shown["status"], "invalidated")
            e2.verify("w:analysis", "ver", True,
                      **acceptance_binding(shown))
            self.assertEqual(
                e2.status()["tasks"]["w:analysis"]["status"],
                "verified")
            # changing the source again after verification
            # re-invalidates (snapshot re-bound at fresh review)
            src.write_text("int f(void){return 7;}\n")
            self.assertEqual(
                e2.status()["tasks"]["w:analysis"]["status"],
                "invalidated")
        # validator: plain source / changed digest-bound source
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d)
            src = p / "src.c"; src.write_text("int f(void){return 1;}\n")
            art = p / "a.json"; art.write_text('{"functions": 1}')
            g = good(); g["claims"][0].update(kind="analysis")
            g["output"] = {"artifact_path": str(art),
                           "artifact_sha256": sha(art),
                           "source": str(src)}
            self.assertIn("REV016-003",
                          {c for c, _ in validate(g, base_dir=d)})
            g["output"] = {"artifact_path": str(art),
                           "artifact_sha256": sha(art),
                           "source_path": str(src),
                           "source_sha256": sha(src)}
            self.assertNotIn("REV016-003",
                             {c for c, _ in validate(g, base_dir=d)})
            src.write_text("int f(void){return 99;}\n")
            self.assertIn("REV016-003",
                          {c for c, _ in validate(g, base_dir=d)})


class Rev016004ReviewIntake(unittest.TestCase):
    def test_rev016_004_intake_record_and_checker(self):
        # stored GOV-REV-016 intake with the four exact findings
        intake = json.loads(
            (ROOT / "reviews/intake/GOV-REV-016/intake.json")
            .read_text())
        self.assertEqual(intake["review_id"], "GOV-REV-016")
        self.assertEqual(
            [(f["id"], f["severity"]) for f in intake["findings"]],
            [("REV016-001", "P0"), ("REV016-002", "P0"),
             ("REV016-003", "P0"), ("REV016-004", "P1")])
        report = ROOT / "reviews/intake/GOV-REV-016/report.md"
        self.assertEqual(intake["report_sha256"], sha(report))
        self.assertEqual(intake_check(ROOT), [])
        # gate wiring: engineering-check runs the intake checker
        makefile = (ROOT / "Makefile").read_text()
        self.assertIn("review-intake-check", makefile)
        self.assertIn("engineering-check: dependency-check "
                      "review-intake-check", makefile)

    # REV018-001: synthetic roots must carry the canonical pinned
    # intake records (invented definitions are now rejected), so
    # the fixture copies the real reviews/intake tree.
    _EXACT = (["REV016-00%d" % i for i in range(1, 5)]
              + ["REV017-00%d" % i for i in range(1, 4)]
              + ["REV018-00%d" % i for i in range(1, 4)]
              + ["REV019-00%d" % i for i in range(1, 4)]
              + ["REV020-00%d" % i for i in range(1, 5)]
              + ["REV021-00%d" % i for i in range(1, 5)])

    def _root(self, d, registry_ids, intake_findings=None,
              report_text=None, digest=None, drop=()):
        import shutil
        p = pathlib.Path(d)
        (p / "reviews/findings").mkdir(parents=True)
        shutil.copytree(ROOT / "reviews/intake",
                        p / "reviews/intake")
        for rev in drop:
            shutil.rmtree(p / "reviews/intake" / rev)
        if intake_findings is not None or report_text is not None \
                or digest is not None:
            intake_path = (p / "reviews/intake/GOV-REV-016"
                           / "intake.json")
            intake = json.loads(intake_path.read_text())
            if intake_findings is not None:
                canon = {f["id"]: f for f in intake["findings"]}
                intake["findings"] = [
                    dict(canon[fid], severity=sev)
                    for fid, sev in intake_findings]
            if report_text is not None:
                (intake_path.parent / "report.md").write_text(
                    report_text)
                intake["report_sha256"] = hashlib.sha256(
                    report_text.encode()).hexdigest()
            if digest is not None:
                intake["report_sha256"] = digest
            intake_path.write_text(json.dumps(intake))
        # REV020-001/004: synthetic registry must be canonical
        # (severity/definition/status) and bound by baseline +
        # anchor, exactly as the coordinator-generated registry.
        real = {f["id"]: f for f in json.loads(
            (ROOT / "reviews/findings/registry.json")
            .read_text())["findings"]}
        findings = []
        for rid in registry_ids:
            if rid in real:
                findings.append(dict(real[rid]))
            else:  # aggregate placeholder pending exact sync
                findings.append({
                    "id": rid,
                    "definition": "aggregate placeholder pending "
                                  "exact sync",
                    "severity": "P0", "status": "OPEN",
                    "regression": "none - definition pending",
                    "source": f"GOV-{rid} (definition pending)"})
        # REV024-001: synthetic registry carries the real pinned
        # history notes and verified record hashes, so the only
        # failures are the canonical registry pin (REV022-001)
        # and the intake behaviour under test.
        real_reg = json.loads(
            (ROOT / "reviews/findings/registry.json").read_text())
        registry = {"registry_version": 2, "findings": findings,
                    "superseded_history": [],
                    "history_notes": real_reg["history_notes"]}
        baseline = {f["id"]: hashlib.sha256(
            f["definition"].encode()).hexdigest()
            for f in findings}
        baseline["__superseded_history__"] = {}
        baseline["__record_hashes__"] = {
            f["id"]: review_intake_check.record_digest(f)
            for f in findings}
        baseline["__history_record_hashes__"] = {}
        reg_bytes = (json.dumps(registry, indent=2,
                                sort_keys=True) + "\n").encode()
        base_bytes = (json.dumps(baseline, indent=2,
                                 sort_keys=True) + "\n").encode()
        (p / "reviews/findings/registry.json").write_bytes(reg_bytes)
        (p / "reviews/findings/registry_baseline.json") \
            .write_bytes(base_bytes)
        (p / "reviews/findings/registry_anchor.json").write_text(
            json.dumps({
                "anchor_version": 1,
                "baseline_sha256": hashlib.sha256(
                    base_bytes).hexdigest(),
                "note": "synthetic fixture anchor",
                "registry_sha256": hashlib.sha256(
                    reg_bytes).hexdigest()},
                indent=2, sort_keys=True) + "\n")
        return p

    def test_rev016_004_gate_fails_without_intake(self):
        # registry REV finding with no intake record
        with tempfile.TemporaryDirectory() as d:
            root = self._root(d, self._EXACT, drop=("GOV-REV-017",))
            failures = intake_check(root)
            self.assertTrue(any("REV017-001" in f and "lacks" in f
                                for f in failures), failures)
        # aggregate placeholder without intake
        with tempfile.TemporaryDirectory() as d:
            root = self._root(
                d, [r for r in self._EXACT
                    if not r.startswith("REV017")] + ["REV017"],
                drop=("GOV-REV-017",))
            self.assertTrue(any("REV017" in f
                                for f in intake_check(root)))
        # inventory does not match registry REV ids (partial sync)
        with tempfile.TemporaryDirectory() as d:
            root = self._root(
                d, ["REV016-001"] + [r for r in self._EXACT
                                     if not r.startswith("REV016")],
                intake_findings=[("REV016-001", "P0"),
                                 ("REV016-002", "P0")])
            self.assertTrue(any("does not match" in f
                                for f in intake_check(root)))
        # stored report digest mismatch / report missing finding
        with tempfile.TemporaryDirectory() as d:
            root = self._root(d, self._EXACT, digest="0" * 64)
            self.assertTrue(any("digest" in f
                                for f in intake_check(root)))
        with tempfile.TemporaryDirectory() as d:
            root = self._root(d, self._EXACT,
                              report_text="nothing here\n")
            self.assertTrue(any("does not carry" in f
                                for f in intake_check(root)))
        # positive control: the real registry/intake tree
        self.assertEqual(intake_check(ROOT), [])
        # REV022-001: a synthetic registry, however internally
        # consistent (baseline+anchor regenerated), cannot
        # authenticate itself -- exact-sync and aggregate-pending
        # synthetic roots fail only on the canonical registry
        # pin in checker code, proving the intake logic itself
        # is otherwise sound.
        for ids in (self._EXACT + ["REV015-001"],
                    ["REV016", "REV017", "REV018", "REV019"]
                    + ["REV020-00%d" % i for i in range(1, 5)]
                    + ["REV021-00%d" % i for i in range(1, 5)]):
            with tempfile.TemporaryDirectory() as d:
                root = self._root(d, ids)
                failures = intake_check(root)
                self.assertTrue(failures)
                self.assertTrue(all(
                    "REV022-001" in f for f in failures), failures)
        # CLI exit codes
        r = subprocess.run(
            [sys.executable,
             str(ROOT / "tools/engineering/review_intake_check.py")],
            capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("PASS", r.stdout)


if __name__ == "__main__":
    unittest.main()

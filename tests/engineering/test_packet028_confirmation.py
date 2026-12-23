"""Packet028 fixes.

REV028-001: PRACTICAL-021/024 C test sources (test_spsc_ring.c,
test_v1.c, test_v2.c) were missing from the packet because the
whole evidence trees were untracked. They are now tracked with
MANIFEST.sha256 files, compile/run under gcc -Werror, and
practical_evidence_check (in make engineering-check) fails closed
on missing/unlisted/hash-mismatched/untracked referenced sources.

REV029-001 "confirmation": exact definition pending intake, NOT
invented and closure NOT claimed. Adversarial probes of the old
convention (confirm dependency task + driver file-existence check)
found empty/forged/rejected confirmation text and confirmation
for a different contract hash authorised implementation and
persisted across restart. Already fail-closed before: implement
before confirm verified (dependency), engineer claiming the
confirm task / confirmer claiming implement (registered roles),
criteria change invalidating a verified confirm dependency, and
state-tampered confirm=verified on restart. The class fix is an
engine-level gate: a task whose immutable contract declares
confirmation_required can be claimed/completed/approved only
while a confirmation record exists, recorded by a registered
human/approver distinct from the maker, explicitly confirmed
with a non-empty statement, bound to the task contract hash and
the current criteria hash+version, anchored in the evidence
chain. Simulated approvers stay labelled simulated in statements;
identity remains caller-asserted as elsewhere in AURA.
"""
import hashlib
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tools" / "engineering"))
import practical_evidence_check  # noqa: E402
from aura.engine import Engine, EngineError, acceptance_binding  # noqa: E402
from aura.invariants import InvariantError, InvariantMachine  # noqa: E402

C_CASES = [
    ("evidence/practical-021/src/spsc_ring.c",
     "evidence/practical-021/src/test_spsc_ring.c",
     "RESULT PASS all tests"),
    ("evidence/practical-024/src/v1/audio_ring.c",
     "evidence/practical-024/src/test_v1.c", "10/10 PASS"),
    ("evidence/practical-024/src/v2/audio_ring.c",
     "evidence/practical-024/src/test_v2.c", "13/13 PASS"),
]


class PracticalEvidencePacket(unittest.TestCase):
    def test_checker_passes_on_repo(self):
        self.assertEqual(practical_evidence_check.check(ROOT), [])

    def test_manifests_include_named_c_tests(self):
        m021 = (ROOT / "evidence/practical-021/MANIFEST.sha256") \
            .read_text()
        m024 = (ROOT / "evidence/practical-024/MANIFEST.sha256") \
            .read_text()
        self.assertIn("./src/test_spsc_ring.c", m021)
        self.assertIn("./src/test_v1.c", m024)
        self.assertIn("./src/test_v2.c", m024)

    def test_c_tests_compile_and_run_werror(self):
        gcc = shutil.which("gcc")
        if not gcc:
            self.skipTest("gcc unavailable")
        with tempfile.TemporaryDirectory() as d:
            for i, (src, test, expect) in enumerate(C_CASES):
                with self.subTest(test=test):
                    exe = str(pathlib.Path(d) / f"t{i}")
                    build = subprocess.run(
                        [gcc, "-std=c11", "-Wall", "-Wextra",
                         "-Werror", "-O2", "-o", exe,
                         str(ROOT / src), str(ROOT / test)],
                        capture_output=True, text=True)
                    self.assertEqual(build.returncode, 0, build.stderr)
                    run = subprocess.run([exe], capture_output=True,
                                         text=True)
                    self.assertEqual(run.returncode, 0, run.stdout)
                    self.assertIn(expect, run.stdout)

    def _copy_evidence(self, d):
        root = pathlib.Path(d)
        (root / "evidence").mkdir()
        for name in ("PRACTICAL-021.md", "PRACTICAL-024.md",
                     "PRACTICAL-027.md"):
            shutil.copy(ROOT / "evidence" / name,
                        root / "evidence" / name)
        for name in ("practical-021", "practical-024",
                     "practical-027"):
            def ignore(dirpath, names):
                # compiled logs/test_* binaries + lock only; the
                # src/test_*.c sources must be copied
                return [n for n in names
                        if n in ("state.lock", "__pycache__")
                        or (pathlib.Path(dirpath).name == "logs"
                            and n.startswith("test_")
                            and "." not in n)]
            shutil.copytree(
                ROOT / "evidence" / name, root / "evidence" / name,
                ignore=ignore)
        return root

    def test_packet_omission_mutations_fail_closed(self):
        def remove_source(root):
            (root / "evidence/practical-024/src/test_v1.c").unlink()

        def unlist_source(root):
            m = root / "evidence/practical-021/MANIFEST.sha256"
            m.write_text("".join(
                line for line in m.read_text().splitlines(True)
                if "test_spsc_ring.c" not in line))

        def tamper_source(root):
            p = root / "evidence/practical-024/src/test_v2.c"
            p.write_text(p.read_text() + "\n/* tampered */\n")

        def extra_unlisted(root):
            (root / "evidence/practical-021/src/extra.c") \
                .write_text("int extra;\n")

        def remove_manifest(root):
            (root / "evidence/practical-024/MANIFEST.sha256") \
                .unlink()

        for name, mutate in (
                ("missing referenced source", remove_source),
                ("source unlisted in manifest", unlist_source),
                ("source hash mismatch", tamper_source),
                ("extra unlisted file", extra_unlisted),
                ("manifest missing", remove_manifest)):
            with self.subTest(mutation=name), \
                    tempfile.TemporaryDirectory() as d:
                root = self._copy_evidence(d)
                self.assertEqual(
                    practical_evidence_check.check(
                        root, tracked=None), [],
                    "positive control must pass")
                mutate(root)
                self.assertTrue(
                    practical_evidence_check.check(
                        root, tracked=None), name)

    def test_untracked_sources_fail_closed(self):
        # The original REV028-001 failure: files present locally
        # but untracked, so the packet omitted them.
        with tempfile.TemporaryDirectory() as d:
            root = self._copy_evidence(d)
            failures = practical_evidence_check.check(
                root, tracked=set())
            self.assertTrue(any(
                "test_spsc_ring.c" in f and "not tracked" in f
                for f in failures), failures)
            self.assertTrue(any(
                "test_v1.c" in f and "not tracked" in f
                for f in failures), failures)
            self.assertTrue(any(
                "test_v2.c" in f and "not tracked" in f
                for f in failures), failures)


def make_engine(d, specs=None, criteria=("AC v1",)):
    eng = Engine(f"{d}/state.json", f"{d}/evidence.jsonl")
    eng.register_agent("agent-engineer", role="engineering")
    eng.register_agent("agent-product", role="product")
    eng.register_agent("agent-verifier", role="verifier",
                       authority="admin")
    eng.register_agent("agent-reviewer", role="reviewer",
                       authority="admin")
    # SIMULATED approver: a registered human-role identity operated
    # by the test; statements label it simulated, never Ajay.
    eng.register_agent("simulated-approver", role="human",
                       authority="admin")
    if criteria:
        eng.change_criteria(list(criteria),
                            reviewed_by="agent-reviewer")
    if specs is not None:
        eng.submit_workflow("w", specs, agent_id="orchestrator")
    return eng


IMPL = [{"id": "implement", "title": "Implement ring buffer",
         "role": "engineering", "task_type": "implementation",
         "acceptance_criteria": ["tests pass"],
         "confirmation_required": True}]


def binding(eng, tid="w:implement"):
    st = eng.status()
    return {
        "expected_contract_hash":
            st["tasks"][tid]["task_contract_hash"],
        "expected_criteria_hash": st["criteria_hash"],
        "expected_criteria_version": st["criteria_version"],
    }


def confirm(eng, tid="w:implement", **over):
    kw = {"confirmed": True,
          **binding(eng, tid)}
    kw.update(over)
    return eng.record_confirmation(
        tid, kw.pop("approver", "simulated-approver"),
        kw.pop("statement",
               "CONFIRMED (SIMULATED approver, not Ajay)"), **kw)


class ConfirmationGate(unittest.TestCase):
    def test_claim_before_confirmation_blocked_then_allowed(self):
        with tempfile.TemporaryDirectory() as d:
            eng = make_engine(d, IMPL)
            with self.assertRaises(EngineError) as cm:
                eng.claim("w:implement", "agent-engineer",
                          "engineering")
            self.assertEqual(cm.exception.reason,
                             "confirmation_missing")
            confirm(eng)
            claim = eng.claim("w:implement", "agent-engineer",
                              "engineering")
            done = eng.complete(
                "w:implement", "agent-engineer", {"x": 1},
                lease_generation=claim["lease_generation"])
            eng.verify("w:implement", "agent-verifier", True, "ok",
                       **acceptance_binding(done))
            self.assertEqual(
                eng.status()["tasks"]["w:implement"]["status"],
                "verified")
            self.assertTrue(eng.chain_valid())

    def test_invalid_confirmations_never_authorise(self):
        cases = [
            ("absent confirmed flag", {"confirmed": None}),
            ("rejected confirmation", {"confirmed": False}),
            ("non-bool confirmed", {"confirmed": "yes"}),
            ("empty statement", {"statement": "  "}),
            ("different contract hash",
             {"expected_contract_hash": "0" * 64}),
            ("stale criteria hash",
             {"expected_criteria_hash": "0" * 64}),
            ("stale criteria version",
             {"expected_criteria_version": 99}),
            ("unregistered approver", {"approver": "ghost"}),
            ("engineer is not a human approver",
             {"approver": "agent-engineer"}),
            ("product is not a human approver",
             {"approver": "agent-product"}),
            ("verifier is not a human approver",
             {"approver": "agent-verifier"}),
        ]
        for name, over in cases:
            with self.subTest(case=name), \
                    tempfile.TemporaryDirectory() as d:
                eng = make_engine(d, IMPL)
                with self.assertRaises(EngineError):
                    confirm(eng, **over)
                with self.assertRaises(EngineError) as cm:
                    eng.claim("w:implement", "agent-engineer",
                              "engineering")
                self.assertEqual(cm.exception.reason,
                                 "confirmation_missing")

    def test_duplicate_confirmation_decision_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            eng = make_engine(d, IMPL)
            confirm(eng, decision_id="conf-1")
            with self.assertRaises(EngineError):
                confirm(eng, decision_id="CONF-1")

    def test_forged_confirm_task_output_does_not_authorise(self):
        # Regression for the probe: completing a confirm task with
        # forged/empty/rejected output used to authorise implement.
        specs = [
            {"id": "confirm", "title": "Confirm contract",
             "role": "product", "task_type": "review",
             "acceptance_criteria": ["confirmation recorded"]},
            {"id": "implement", "title": "Implement",
             "role": "engineering", "deps": ["confirm"],
             "task_type": "implementation",
             "acceptance_criteria": ["tests pass"],
             "confirmation_required": True},
        ]
        for output in ({}, {"confirmation": ""},
                       {"confirmation": "REJECTED"},
                       {"confirmation": "CONFIRMED by Ajay (forged)",
                        "contract_digest": "0" * 64}):
            with self.subTest(output=output), \
                    tempfile.TemporaryDirectory() as d:
                eng = make_engine(d, specs)
                c = eng.claim("w:confirm", "agent-product",
                              "product")
                done = eng.complete(
                    "w:confirm", "agent-product", output,
                    lease_generation=c["lease_generation"])
                eng.verify("w:confirm", "agent-verifier", True,
                           "ok", **acceptance_binding(done))
                with self.assertRaises(EngineError) as cm:
                    eng.claim("w:implement", "agent-engineer",
                              "engineering")
                self.assertEqual(cm.exception.reason,
                                 "confirmation_missing")
                confirm(eng)
                self.assertEqual(
                    eng.claim("w:implement", "agent-engineer",
                              "engineering")["status"], "running")

    def test_criteria_change_stales_confirmation(self):
        with tempfile.TemporaryDirectory() as d:
            eng = make_engine(d, IMPL)
            confirm(eng)
            eng.change_criteria(["AC v2 different"],
                                reviewed_by="agent-reviewer")
            with self.assertRaises(EngineError) as cm:
                eng.claim("w:implement", "agent-engineer",
                          "engineering")
            self.assertEqual(cm.exception.reason,
                             "confirmation_stale")
            confirm(eng)  # re-confirm under current criteria
            self.assertEqual(
                eng.claim("w:implement", "agent-engineer",
                          "engineering")["status"], "running")

    def test_criteria_change_while_running_blocks_complete(self):
        with tempfile.TemporaryDirectory() as d:
            eng = make_engine(d, IMPL)
            confirm(eng)
            claim = eng.claim("w:implement", "agent-engineer",
                              "engineering")
            eng.change_criteria(["AC v2 different"],
                                reviewed_by="agent-reviewer")
            with self.assertRaises(EngineError) as cm:
                eng.complete(
                    "w:implement", "agent-engineer", {"x": 1},
                    lease_generation=claim["lease_generation"])
            self.assertEqual(cm.exception.reason,
                             "confirmation_stale")
            confirm(eng)
            done = eng.complete(
                "w:implement", "agent-engineer", {"x": 1},
                lease_generation=claim["lease_generation"])
            self.assertEqual(done["status"], "done")

    def test_restart_persistence_and_forged_state(self):
        with tempfile.TemporaryDirectory() as d:
            eng = make_engine(d, IMPL)
            confirm(eng)
            eng2 = Engine(f"{d}/state.json", f"{d}/evidence.jsonl")
            self.assertEqual(
                eng2.claim("w:implement", "agent-engineer",
                           "engineering")["status"], "running")
            self.assertTrue(eng2.chain_valid())
        with tempfile.TemporaryDirectory() as d:
            eng = make_engine(d, IMPL)
            # Forge a confirmation record in state only (no chain
            # event): restart must fail closed, never authorise.
            path = pathlib.Path(d) / "state.json"
            state = json.loads(path.read_text())
            st = eng.status()
            statement = "CONFIRMED (forged state)"
            state["confirmations"] = {"forged": {
                "decision_id": "forged", "task_id": "w:implement",
                "contract_id": "w",
                "task_contract_hash":
                    st["tasks"]["w:implement"]
                    ["task_contract_hash"],
                "criteria_hash": st["criteria_hash"],
                "criteria_version": st["criteria_version"],
                "approver": "simulated-approver", "confirmed": True,
                "statement": statement,
                "statement_hash": hashlib.sha256(
                    json.dumps(statement).encode()).hexdigest()}}
            path.write_text(json.dumps(state))
            with self.assertRaises(EngineError):
                Engine(f"{d}/state.json", f"{d}/evidence.jsonl")

    def test_self_confirmation_by_maker_rejected(self):
        # Unit level: maker already assigned (e.g. re-confirmation
        # after a criteria change) cannot confirm own work.
        m = InvariantMachine()
        m.register_agent("eng", role="engineering")
        m.register_agent("rev", role="reviewer", authority="admin")
        m.register_agent("boss", role="human", authority="admin")
        m.change_criteria(["AC"], reviewed_by="rev")
        task = m.submit(
            "impl", "engineering", task_type="implementation",
            acceptance_criteria=["tests"],
            confirmation_required=True)
        m.state["tasks"]["impl"]["assignee"] = "boss"
        m.state["tasks"]["impl"]["maker_identities"] = ["boss"]
        with self.assertRaises(InvariantError) as cm:
            m.record_confirmation(
                "impl", "boss", "CONFIRMED (SIMULATED approver)",
                confirmed=True,
                expected_contract_hash=task["task_contract_hash"],
                expected_criteria_hash=m.state["criteria_hash"],
                expected_criteria_version=
                m.state["criteria_version"],
                decision_id="conf-self")
        self.assertEqual(cm.exception.reason, "confirmation_self")

    def test_invariant_machine_gate(self):
        m = InvariantMachine()
        m.register_agent("eng", role="engineering")
        m.register_agent("boss", role="human", authority="admin")
        task = m.submit(
            "impl", "engineering", task_type="implementation",
            acceptance_criteria=["tests"],
            confirmation_required=True)
        with self.assertRaises(InvariantError) as cm:
            m.claim("impl", "eng", "engineering")
        self.assertEqual(cm.exception.reason,
                         "confirmation_missing")
        m.record_confirmation(
            "impl", "boss", "CONFIRMED (SIMULATED approver)",
            confirmed=True,
            expected_contract_hash=task["task_contract_hash"],
            expected_criteria_hash=m.state["criteria_hash"],
            expected_criteria_version=m.state["criteria_version"],
            decision_id="conf-1")
        self.assertEqual(
            m.claim("impl", "eng", "engineering")["status"],
            "running")

    def test_declaration_forms_and_conflicts(self):
        # alias declaration in spec
        with tempfile.TemporaryDirectory() as d:
            specs = [dict(IMPL[0])]
            del specs[0]["confirmation_required"]
            specs[0]["mandatory_confirmation"] = True
            eng = make_engine(d, specs)
            with self.assertRaises(EngineError):
                eng.claim("w:implement", "agent-engineer",
                          "engineering")
        # declared inside task_contract
        with tempfile.TemporaryDirectory() as d:
            specs = [{"id": "implement", "title": "Implement",
                      "role": "engineering",
                      "task_contract": {
                          "task_type": "implementation",
                          "acceptance_criteria": ["tests"],
                          "confirmation_required": True}}]
            eng = make_engine(d, specs)
            with self.assertRaises(EngineError):
                eng.claim("w:implement", "agent-engineer",
                          "engineering")
        # contradictory aliases fail closed at submit
        with tempfile.TemporaryDirectory() as d:
            specs = [dict(IMPL[0], mandatory_confirmation=False)]
            eng = make_engine(d)
            with self.assertRaises(EngineError):
                eng.submit_workflow("w", specs,
                                    agent_id="orchestrator")
        # non-bool declaration fails closed
        with tempfile.TemporaryDirectory() as d:
            specs = [dict(IMPL[0], confirmation_required="yes")]
            eng = make_engine(d)
            with self.assertRaises(EngineError):
                eng.submit_workflow("w", specs,
                                    agent_id="orchestrator")

    def test_adjacent_confirmation_bypasses(self):
        # confirmation for one task never authorises another;
        # decision replay across tasks rejected; revoked approver
        # confirmation stops authorising; terminal task cannot be
        # confirmed.
        specs = [dict(IMPL[0]),
                 dict(IMPL[0], id="implement2",
                      title="Implement other")]
        with tempfile.TemporaryDirectory() as d:
            eng = make_engine(d, specs)
            confirm(eng, decision_id="conf-a")
            with self.assertRaises(EngineError) as cm:
                eng.claim("w:implement2", "agent-engineer",
                          "engineering")
            self.assertEqual(cm.exception.reason,
                             "confirmation_missing")
            with self.assertRaises(EngineError):
                confirm(eng, tid="w:implement2",
                        decision_id="conf-a")
            eng.revoke_agent("simulated-approver",
                             authority="admin")
            with self.assertRaises(EngineError) as cm:
                eng.claim("w:implement", "agent-engineer",
                          "engineering")
            self.assertEqual(cm.exception.reason,
                             "confirmation_missing")
        with tempfile.TemporaryDirectory() as d:
            eng = make_engine(d, IMPL)
            confirm(eng)
            claim = eng.claim("w:implement", "agent-engineer",
                              "engineering")
            done = eng.complete(
                "w:implement", "agent-engineer", {"x": 1},
                lease_generation=claim["lease_generation"])
            eng.verify("w:implement", "agent-verifier", True, "ok",
                       **acceptance_binding(done))
            with self.assertRaises(EngineError) as cm:
                confirm(eng)
            self.assertEqual(cm.exception.reason,
                             "confirmation_terminal")

    def test_undeclared_gate_is_explicit_opt_in(self):
        # Like human_approval_required: no declaration in the
        # immutable contract = no gate. The declaration (or its
        # absence) is hash-bound and audit-visible.
        with tempfile.TemporaryDirectory() as d:
            specs = [dict(IMPL[0])]
            del specs[0]["confirmation_required"]
            eng = make_engine(d, specs)
            self.assertEqual(
                eng.claim("w:implement", "agent-engineer",
                          "engineering")["status"], "running")
            with self.assertRaises(EngineError) as cm:
                confirm(eng)
            self.assertEqual(cm.exception.reason,
                             "confirmation_not_declared")


if __name__ == "__main__":
    unittest.main()

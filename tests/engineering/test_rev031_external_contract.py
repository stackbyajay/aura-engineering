"""REV031-001 exact: external contract freeze after confirmation.

Finding: modifying the referenced external contract document
after a valid structured confirmation still allowed the
implementation claim in PRACTICAL-021/027, restart + reclaim +
complete + verify in their finish phases, and the v2 claim/
complete/verify + restart in PRACTICAL-024 (failing-before:
evidence/rev031-external-contract-failing-before.txt, reproduced
in temp copies at HEAD 2679b4e; tracked evidence untouched).

Fix: aura.confirmation_file.revalidate_recorded_confirmation
compares the current contract file digest + criteria digest
against the recorded confirmation (engine record + confirm
task's anchored output, chain-anchored via evidence.jsonl) and
revalidates the confirmation file; every driver runs it before
claiming, completing, verifying and restarting -- before Engine
construction, so a blocked restart advances no state (no lease
recovery).  Modified/deleted contract, changed criteria, or a
confirmation rewritten to match a changed contract exits 3
BLOCKED with state bytes unchanged.

Human authentication is NOT established: the approver is a
simulated identity (simulated-approver, not Ajay), labelled as
such in every confirmation.
"""
import hashlib
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
from aura.confirmation_file import (  # noqa: E402
    ConfirmationBlocked, criteria_digest, load_confirmation,
    restatement_digest, revalidate_recorded_confirmation)


def canonical_hash(obj):
    return hashlib.sha256(
        json.dumps(obj, sort_keys=True).encode()).hexdigest()


class DriverHarness(unittest.TestCase):
    def setup_driver(self, name):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = pathlib.Path(tmp.name)
        (root / "evidence").mkdir()
        shutil.copytree(
            ROOT / "evidence" / name, root / "evidence" / name,
            ignore=shutil.ignore_patterns(
                "__pycache__", "state.lock"))
        shutil.copytree(ROOT / "src" / "aura", root / "src" / "aura",
                        ignore=shutil.ignore_patterns("__pycache__"))
        driver = root / "evidence" / name
        for path in (driver / "state").iterdir():
            path.unlink()
        for path in (driver / "logs").glob("test_*"):
            if "." not in path.name:
                path.unlink()
        return driver

    def run_phase(self, driver, phase):
        return subprocess.run(
            [sys.executable, "run_assignment.py", phase],
            cwd=driver, capture_output=True, text=True, timeout=120)

    def assert_ok(self, driver, phase):
        result = self.run_phase(driver, phase)
        self.assertEqual(result.returncode, 0,
                         f"{phase}: {result.stdout}{result.stderr}")
        return result

    def state_bytes(self, driver):
        return (driver / "state" / "state.json").read_bytes()

    def statuses(self, driver):
        state = json.loads(self.state_bytes(driver))
        return {k: v["status"] for k, v in state["tasks"].items()}

    def assert_blocked_no_advance(self, driver, phase):
        before = self.state_bytes(driver)
        result = self.run_phase(driver, phase)
        self.assertEqual(
            result.returncode, 3,
            f"{phase}: expected exit 3 BLOCKED, got "
            f"{result.returncode}\n{result.stdout}{result.stderr}")
        self.assertIn("BLOCKED", result.stdout)
        self.assertIn("REV031-001", result.stdout)
        self.assertEqual(self.state_bytes(driver), before,
                         f"{phase}: state advanced despite BLOCKED")
        return result

    def mutate(self, driver, name):
        path = driver / name
        original = path.read_bytes()
        path.write_bytes(original + b"\nMUTATED after confirmation\n")
        return original

    def rewrite_confirmation_for_mutated(self, driver, conf_name,
                                         contract_name):
        """Forge: update confirmation digest to the mutated
        contract -- must still block (anchored digest differs)."""
        conf = driver / conf_name
        original = conf.read_bytes()
        data = json.loads(original)
        data["contract_digest"] = hashlib.sha256(
            (driver / contract_name).read_bytes()).hexdigest()
        conf.write_text(json.dumps(data, indent=2))
        return original


class Practical021(DriverHarness):
    def test_contract_freeze_claim_and_finish(self):
        driver = self.setup_driver("practical-021")
        self.assert_ok(driver, "init")
        self.assert_ok(driver, "confirm")
        original = self.mutate(driver, "01-clarification.md")
        self.assert_blocked_no_advance(driver, "crash-claim")
        self.assertNotEqual(
            self.statuses(driver)["practical021:implement"],
            "running")
        conf_original = self.rewrite_confirmation_for_mutated(
            driver, "confirmation.txt", "01-clarification.md")
        self.assert_blocked_no_advance(driver, "crash-claim")
        (driver / "confirmation.txt").write_bytes(conf_original)
        (driver / "01-clarification.md").unlink()
        self.assert_blocked_no_advance(driver, "crash-claim")
        (driver / "01-clarification.md").write_bytes(original)
        # positive control: frozen contract claims (SIGKILL) ...
        crash = self.run_phase(driver, "crash-claim")
        self.assertEqual(crash.returncode, -9, crash.stdout)
        time.sleep(2.2)
        # ... but mutating before finish blocks the restart with
        # no lease-recovery state advance
        self.mutate(driver, "01-clarification.md")
        self.assert_blocked_no_advance(driver, "finish")
        self.assertEqual(
            self.statuses(driver)["practical021:implement"],
            "running")
        (driver / "01-clarification.md").write_bytes(original)
        if shutil.which("gcc"):
            self.assert_ok(driver, "finish")
            self.assertEqual(
                self.statuses(driver)["practical021:implement"],
                "verified")


class Practical027(DriverHarness):
    def crash_claim(self, driver):
        proc = subprocess.Popen(
            [sys.executable, "run_assignment.py", "crash-claim"],
            cwd=driver, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True)
        try:
            deadline = time.time() + 30
            while time.time() < deadline:
                if (driver / "state"
                        / "partial-marker.txt").exists():
                    break
                time.sleep(0.1)
            self.assertTrue(
                (driver / "state" / "partial-marker.txt").exists())
        finally:
            proc.kill()
            proc.communicate(timeout=30)

    def test_contract_freeze_claim_and_finish(self):
        driver = self.setup_driver("practical-027")
        self.assert_ok(driver, "init")
        self.assert_ok(driver, "confirm")
        original = self.mutate(driver, "02-contract.md")
        self.assert_blocked_no_advance(driver, "crash-claim")
        self.assertFalse(
            (driver / "state" / "partial-marker.txt").exists())
        conf_original = self.rewrite_confirmation_for_mutated(
            driver, "confirmation.txt", "02-contract.md")
        self.assert_blocked_no_advance(driver, "crash-claim")
        (driver / "confirmation.txt").write_bytes(conf_original)
        (driver / "02-contract.md").unlink()
        self.assert_blocked_no_advance(driver, "crash-claim")
        (driver / "02-contract.md").write_bytes(original)
        self.crash_claim(driver)
        time.sleep(2.2)
        self.mutate(driver, "02-contract.md")
        self.assert_blocked_no_advance(driver, "finish")
        self.assertEqual(
            self.statuses(driver)["practical027:implement"],
            "running")
        (driver / "02-contract.md").write_bytes(original)
        self.assert_ok(driver, "finish")
        self.assertEqual(
            self.statuses(driver)["practical027:implement"],
            "verified")


class Practical024(DriverHarness):
    def test_contract_freeze_v1_change_v2_finish_restart(self):
        driver = self.setup_driver("practical-024")
        self.assert_ok(driver, "init")
        original_v1 = self.mutate(driver, "01-contract-v1.md")
        self.assert_blocked_no_advance(driver, "change")
        (driver / "01-contract-v1.md").write_bytes(original_v1)
        self.assert_ok(driver, "change")
        self.assert_ok(driver, "reconfirm")
        original_v2 = self.mutate(driver, "03-contract-v2.md")
        self.assert_blocked_no_advance(driver, "finish")
        self.assert_blocked_no_advance(driver, "restart")
        self.assertNotEqual(
            self.statuses(driver)
            ["practical024v2:implement-v2"], "running")
        conf_original = self.rewrite_confirmation_for_mutated(
            driver, "confirmation-v2.txt", "03-contract-v2.md")
        self.assert_blocked_no_advance(driver, "finish")
        (driver / "confirmation-v2.txt").write_bytes(conf_original)
        (driver / "03-contract-v2.md").unlink()
        self.assert_blocked_no_advance(driver, "finish")
        self.assert_blocked_no_advance(driver, "restart")
        (driver / "03-contract-v2.md").write_bytes(original_v2)
        if shutil.which("gcc"):
            self.assert_ok(driver, "finish")
            self.assertEqual(
                self.statuses(driver)
                ["practical024v2:implement-v2"], "verified")
            self.assert_ok(driver, "restart")
            # mutating after completion still blocks restart
            self.mutate(driver, "03-contract-v2.md")
            self.assert_blocked_no_advance(driver, "restart")


class HelperUnit(unittest.TestCase):
    """Shared helper: criteria/record/anchor tampering."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = pathlib.Path(tmp.name)
        self.contract = self.dir / "contract.md"
        self.contract.write_text("approved contract\n")
        self.criteria = ["criterion one", "criterion two"]
        self.restatement = {
            "restated_goal": "approved goal",
            "acceptance_criteria": list(self.criteria),
            "contract_digest": hashlib.sha256(
                self.contract.read_bytes()).hexdigest(),
            "criteria_digest": criteria_digest(self.criteria),
        }
        self.confirmation = {
            "decision": "APPROVED",
            "approver": "simulated-approver",
            "simulated": True,
            "statement": "CONFIRMED (SIMULATED approver, not Ajay)",
            "task_id": "wf:implement",
            "contract_file": "contract.md",
            "contract_digest": hashlib.sha256(
                self.contract.read_bytes()).hexdigest(),
            "criteria_digest": criteria_digest(self.criteria),
            "restatement_digest":
                restatement_digest(self.restatement),
            "decision_id": "decision-1",
        }
        self.conf_path = self.dir / "confirmation.txt"
        self.conf_path.write_text(json.dumps(self.confirmation))
        output = {
            "confirmation": self.confirmation["statement"],
            "decision": "APPROVED",
            "approver": "simulated-approver",
            "simulated": True,
            "contract_digest":
                self.confirmation["contract_digest"],
            "criteria_digest":
                self.confirmation["criteria_digest"],
            "restatement_digest":
                self.confirmation["restatement_digest"],
            "decision_id": "decision-1",
        }
        self.record = {
            "decision_id": "decision-1",
            "task_id": "wf:implement",
            "contract_id": "wf",
            "task_contract_hash": "a" * 64,
            "criteria_hash": canonical_hash(self.criteria),
            "criteria_version": 2,
            "approver": "simulated-approver",
            "confirmed": True,
            "statement": self.confirmation["statement"],
            "statement_hash": canonical_hash(
                self.confirmation["statement"]),
        }
        self.state = {
            "criteria": list(self.criteria),
            "criteria_hash": canonical_hash(self.criteria),
            "criteria_version": 2,
            "confirmations": {"decision-1": dict(self.record)},
            "tasks": {
                "wf:implement": {
                    "task_contract_hash": "a" * 64,
                    "acceptance_criteria": list(self.criteria)},
                "wf:clarify": {
                    "status": "verified",
                    "output": self.restatement,
                    "output_hash":
                        restatement_digest(self.restatement)},
                "wf:confirm": {
                    "output": output,
                    "output_hash": canonical_hash(output)},
            },
        }
        self.evidence = self.dir / "evidence.jsonl"
        self.evidence.write_text("\n".join(json.dumps(e) for e in [
            {"event": "confirmation_recorded", "task_id": "wf:implement",
             "detail": {"confirmation_record": self.record}},
            {"event": "completed", "task_id": "wf:confirm",
             "detail": {"output_hash": canonical_hash(output)}},
            {"event": "completed", "task_id": "wf:clarify",
             "detail": {"output_hash":
                        restatement_digest(self.restatement)}},
        ]) + "\n")

    def revalidate(self, **over):
        kwargs = dict(
            task_id="wf:implement", confirm_task_id="wf:confirm",
            restatement_task_id="wf:clarify",
            contract_path=self.contract, criteria=self.criteria,
            decision_id="decision-1",
            maker_ids=("agent-engineer",),
            verifier_ids=("agent-verifier",),
            evidence_path=self.evidence)
        kwargs.update(over)
        return revalidate_recorded_confirmation(
            self.state, self.conf_path, **kwargs)

    def test_valid_revalidation_passes(self):
        data = self.revalidate()
        self.assertEqual(data["decision"], "APPROVED")

    def test_changed_criteria_blocked(self):
        with self.assertRaises(ConfirmationBlocked) as ctx:
            self.revalidate(criteria=["weakened criterion"])
        self.assertEqual(ctx.exception.reason, "contract_changed")

    def test_deleted_contract_blocked_everywhere(self):
        self.contract.unlink()
        with self.assertRaises(ConfirmationBlocked) as ctx:
            self.revalidate()
        self.assertEqual(ctx.exception.reason, "contract_missing")
        with self.assertRaises(ConfirmationBlocked) as ctx:
            load_confirmation(
                self.conf_path, task_id="wf:implement",
                contract_path=self.contract,
                criteria=self.criteria, decision_id="decision-1")
        self.assertEqual(ctx.exception.reason, "contract_missing")

    def test_missing_recorded_confirmation_blocked(self):
        self.state["confirmations"] = {}
        with self.assertRaises(ConfirmationBlocked):
            self.revalidate()

    def test_tampered_anchor_output_rehashed_blocked_by_chain(self):
        # Rewrite contract + confirmation + anchored output and
        # recompute output_hash: the chain anchor still blocks.
        self.contract.write_text("mutated contract\n")
        digest = hashlib.sha256(
            self.contract.read_bytes()).hexdigest()
        self.confirmation["contract_digest"] = digest
        self.conf_path.write_text(json.dumps(self.confirmation))
        output = self.state["tasks"]["wf:confirm"]["output"]
        output["contract_digest"] = digest
        self.state["tasks"]["wf:confirm"]["output_hash"] = \
            canonical_hash(output)
        with self.assertRaises(ConfirmationBlocked):
            self.revalidate()


if __name__ == "__main__":
    unittest.main()

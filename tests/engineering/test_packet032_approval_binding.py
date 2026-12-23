"""Packet032 approval-binding probe: restatement/contract/criteria.

Parent task named REV033-001 but supplied no exact definition;
none is invented here and closure is NOT claimed.

Finding (failing-before at 4e43e7d, temp copies only:
evidence/approval-binding-failing-before.txt): the confirmation
bound contract_digest + driver-supplied criteria_digest, but
not the agent's restated requirements/acceptance criteria that
preceded approval, nor the criteria frozen in engine state.
(a) Restate, change the contract document, confirm with the
updated contract digest: confirmation succeeded in 021/027 and
reconfirm succeeded in 024 -- implementation authorised against
a contract that was never restated; weakening the contract-doc
criteria pre-confirmation then verified end-to-end (021).
(b) Weakening the driver criteria constant after restatement
(021/027) confirmed against criteria diverging from task/global
state criteria; weakening engine global criteria after
restatement (027) recorded the confirmation under the weakened
criteria before crashing.  (c) Post-approval contract change /
contract-version swap and (d) post-approval driver+confirmation
criteria rewrite were already fail-closed (REV031-001), while
tampering the restatement output or task criteria in state
failed only as an Engine traceback (exit 1), not BLOCKED.

Fix: confirmation carries restatement_digest (canonical hash of
the verified clarify/restate output, which records restated
goal + acceptance criteria + contract/criteria digests); the
triple binding is revalidated read-only before Engine
construction at confirm, in record_from_file, and at every
claim/complete/verify/restart revalidation, against the
verified chain-anchored restatement and the criteria frozen in
engine state.  Mismatch exits 3 BLOCKED, state bytes unchanged;
fresh restatement + fresh approval required.

Human authentication is NOT established: simulated approver
only (simulated-approver, not Ajay).  Digest binding is not a
semantic check that restated prose paraphrases the contract.
"""
import hashlib
import importlib.util
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
from aura.confirmation_file import (  # noqa: E402
    ConfirmationBlocked, criteria_digest, restatement_digest,
    validate_restatement_binding)


def sha(path):
    return hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()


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
        self.assertIn("packet032 approval-binding", result.stdout)
        self.assertEqual(self.state_bytes(driver), before,
                         f"{phase}: state advanced despite BLOCKED")
        return result

    def update_confirmation(self, driver, name, **over):
        path = driver / name
        data = json.loads(path.read_text())
        data.update(over)
        path.write_text(json.dumps(data, indent=2))
        return data

    def expected_restatement(self, driver, builder):
        """Digest the (possibly mutated) driver would restate now."""
        spec = importlib.util.spec_from_file_location(
            f"driver_{driver.parent.name}_{builder}",
            driver / "run_assignment.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return restatement_digest(getattr(module, builder)())


class ContractChangedAfterRestatement(DriverHarness):
    """(a) restate -> change contract -> confirm updated digest."""

    def test_021(self):
        driver = self.setup_driver("practical-021")
        self.assert_ok(driver, "init")
        contract = driver / "01-clarification.md"
        original = contract.read_bytes()
        contract.write_text(contract.read_text().replace(
            "Push fails when full; never overwrite unread data.",
            "DROP-OLDEST: overwrite unread data silently."))
        self.update_confirmation(
            driver, "confirmation.txt",
            contract_digest=sha(contract))
        self.assert_blocked_no_advance(driver, "confirm")
        self.assertEqual(
            self.statuses(driver)["practical021:confirm"],
            "pending")
        # rewriting restatement_digest to the new expected value
        # still blocks: the verified state restatement is anchored
        self.update_confirmation(
            driver, "confirmation.txt",
            restatement_digest=self.expected_restatement(
                driver, "clarify_output"))
        self.assert_blocked_no_advance(driver, "confirm")
        # positive control: restore contract + genuine confirmation
        contract.write_bytes(original)
        shutil.copyfile(
            ROOT / "evidence/practical-021/confirmation.txt",
            driver / "confirmation.txt")
        self.assert_ok(driver, "confirm")
        self.assertEqual(
            self.statuses(driver)["practical021:confirm"],
            "verified")

    def test_027(self):
        driver = self.setup_driver("practical-027")
        self.assert_ok(driver, "init")
        contract = driver / "02-contract.md"
        contract.write_text(contract.read_text().replace(
            "exits 2 iff malformed",
            "exits 0 even when malformed (weakened)"))
        self.update_confirmation(
            driver, "confirmation.txt",
            contract_digest=sha(contract),
            restatement_digest=self.expected_restatement(
                driver, "clarify_output"))
        self.assert_blocked_no_advance(driver, "confirm")
        self.assertEqual(
            self.statuses(driver)["practical027:confirm"],
            "pending")

    def test_024_v2(self):
        driver = self.setup_driver("practical-024")
        self.assert_ok(driver, "init")
        self.assert_ok(driver, "change")
        contract = driver / "03-contract-v2.md"
        contract.write_text(contract.read_text().replace(
            "DROP-OLDEST overflow",
            "FAIL-ON-FULL overflow (reverted, not restated)"))
        self.update_confirmation(
            driver, "confirmation-v2.txt",
            contract_digest=sha(contract),
            restatement_digest=self.expected_restatement(
                driver, "restate_v2_output"))
        self.assert_blocked_no_advance(driver, "reconfirm")
        self.assertEqual(
            self.statuses(driver)
            ["practical024v2:reconfirm-v2"], "pending")


class CriteriaChangedAfterRestatement(DriverHarness):
    """(b) criteria divergence after restatement, before approval."""

    def test_021_driver_criteria_weakened(self):
        driver = self.setup_driver("practical-021")
        self.assert_ok(driver, "init")
        source = driver / "run_assignment.py"
        source.write_text(source.read_text().replace(
            '"unit tests exit 0"',
            '"unit tests optional (weakened)"'))
        weak = ["gcc -Wall -Wextra -Werror exit 0",
                "unit tests optional (weakened)",
                "fail-on-full and FIFO wraparound tested"]
        self.update_confirmation(
            driver, "confirmation.txt",
            criteria_digest=criteria_digest(weak),
            restatement_digest=self.expected_restatement(
                driver, "clarify_output"))
        self.assert_blocked_no_advance(driver, "confirm")

    def test_027_global_criteria_weakened(self):
        driver = self.setup_driver("practical-027")
        self.assert_ok(driver, "init")
        code = (
            "import sys\n"
            f"sys.path.insert(0, {str(driver.parents[1] / 'src')!r})\n"
            "from aura.engine import Engine\n"
            f"e = Engine({str(driver / 'state/state.json')!r}, "
            f"{str(driver / 'state/evidence.jsonl')!r})\n"
            "e.change_criteria(['weakened: anything passes'], "
            "reviewed_by='agent-criteria-reviewer')\n")
        result = subprocess.run([sys.executable, "-c", code],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assert_blocked_no_advance(driver, "confirm")
        state = json.loads(self.state_bytes(driver))
        self.assertEqual(state.get("confirmations") or {}, {})


class TamperedBindingAfterApproval(DriverHarness):
    """(c)/(d) restatement/task-criteria tamper: BLOCKED exit 3."""

    def tamper_state(self, driver, fn):
        path = driver / "state" / "state.json"
        state = json.loads(path.read_text())
        fn(state)
        path.write_text(json.dumps(state, indent=2, sort_keys=True))

    def test_021_restatement_output_tampered(self):
        driver = self.setup_driver("practical-021")
        self.assert_ok(driver, "init")
        self.assert_ok(driver, "confirm")

        def tamper(state):
            task = state["tasks"]["practical021:clarify"]
            task["output"]["restated_goal"] = \
                "TAMPERED: drop-oldest, no tests"
            task["output_hash"] = hashlib.sha256(json.dumps(
                task["output"], sort_keys=True).encode()).hexdigest()
        self.tamper_state(driver, tamper)
        self.assert_blocked_no_advance(driver, "crash-claim")
        self.assert_blocked_no_advance(driver, "finish")

    def test_021_task_criteria_tampered(self):
        driver = self.setup_driver("practical-021")
        self.assert_ok(driver, "init")
        self.assert_ok(driver, "confirm")
        self.tamper_state(driver, lambda s: s["tasks"]
                          ["practical021:implement"].__setitem__(
                              "acceptance_criteria",
                              ["anything passes"]))
        self.assert_blocked_no_advance(driver, "crash-claim")

    def test_old_schema_confirmation_without_restatement(self):
        driver = self.setup_driver("practical-021")
        self.assert_ok(driver, "init")
        path = driver / "confirmation.txt"
        data = json.loads(path.read_text())
        del data["restatement_digest"]
        path.write_text(json.dumps(data, indent=2))
        before = self.state_bytes(driver)
        result = self.run_phase(driver, "confirm")
        self.assertEqual(result.returncode, 3, result.stdout)
        self.assertIn("BLOCKED", result.stdout)
        self.assertEqual(self.state_bytes(driver), before)


class HelperUnit(unittest.TestCase):
    """Shared helper: binding checks against synthetic state."""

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
            "contract_digest": sha(self.contract),
            "criteria_digest": criteria_digest(self.criteria),
        }
        self.confirmation = {
            "decision": "APPROVED",
            "approver": "simulated-approver",
            "simulated": True,
            "statement": "CONFIRMED (SIMULATED approver, not Ajay)",
            "task_id": "wf:implement",
            "contract_file": "contract.md",
            "contract_digest": sha(self.contract),
            "criteria_digest": criteria_digest(self.criteria),
            "restatement_digest":
                restatement_digest(self.restatement),
            "decision_id": "decision-1",
        }
        self.conf_path = self.dir / "confirmation.txt"
        self.conf_path.write_text(json.dumps(self.confirmation))
        self.state = {
            "criteria": list(self.criteria),
            "criteria_hash": criteria_digest(self.criteria),
            "criteria_version": 2,
            "tasks": {
                "wf:implement": {
                    "acceptance_criteria": list(self.criteria)},
                "wf:clarify": {
                    "status": "verified",
                    "output": self.restatement,
                    "output_hash":
                        restatement_digest(self.restatement)},
            },
        }
        self.evidence = self.dir / "evidence.jsonl"
        self.evidence.write_text(json.dumps({
            "event": "completed", "task_id": "wf:clarify",
            "detail": {"output_hash":
                       restatement_digest(self.restatement)}})
            + "\n")

    def validate(self, **over):
        kwargs = dict(
            task_id="wf:implement",
            restatement_task_id="wf:clarify",
            contract_path=self.contract, criteria=self.criteria,
            decision_id="decision-1",
            maker_ids=("agent-engineer",),
            verifier_ids=("agent-verifier",),
            evidence_path=self.evidence)
        kwargs.update(over)
        return validate_restatement_binding(
            self.state, self.conf_path, **kwargs)

    def test_valid_binding_passes(self):
        self.assertEqual(self.validate()["decision"], "APPROVED")

    def test_unverified_restatement_blocked(self):
        self.state["tasks"]["wf:clarify"]["status"] = "done"
        with self.assertRaises(ConfirmationBlocked) as ctx:
            self.validate()
        self.assertEqual(ctx.exception.reason,
                         "restatement_mismatch")

    def test_restatement_criteria_divergence_blocked(self):
        # Restatement recorded different criteria than approved,
        # with its hash recomputed in state and confirmation:
        # the chain anchor still blocks.
        self.restatement["acceptance_criteria"] = ["weakened"]
        self.restatement["criteria_digest"] = \
            criteria_digest(["weakened"])
        digest = restatement_digest(self.restatement)
        self.state["tasks"]["wf:clarify"]["output_hash"] = digest
        self.confirmation["restatement_digest"] = digest
        self.conf_path.write_text(json.dumps(self.confirmation))
        with self.assertRaises(ConfirmationBlocked) as ctx:
            self.validate()
        self.assertEqual(ctx.exception.reason,
                         "restatement_mismatch")

    def test_global_criteria_divergence_blocked(self):
        self.state["criteria"] = ["weakened"]
        self.state["criteria_hash"] = criteria_digest(["weakened"])
        with self.assertRaises(ConfirmationBlocked) as ctx:
            self.validate()
        self.assertEqual(ctx.exception.reason, "criteria_mismatch")


if __name__ == "__main__":
    unittest.main()

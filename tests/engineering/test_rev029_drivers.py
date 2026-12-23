"""REV029-001: practical drivers must not accept explicit rejection.

Finding: the supplied assignment drivers checked confirmation-file
existence without validating affirmative consent; a missing file
blocked, but an empty confirmation proceeded and a file containing
"REJECTED -- do not implement" resulted in verified implementation
succeeding (failing-before evidence:
evidence/rev029-drivers-failing-before.txt, reproduced in temp
copies on the pre-fix drivers).

Fix: every driver (practical-021 confirm, practical-024
confirm-v1 + reconfirm-v2, practical-027 confirm) requires a
structured JSON confirmation -- decision exactly APPROVED,
approver exactly the registered simulated approver distinct from
maker/verifier, simulated=true with a SIMULATED/not-Ajay
statement, task/contract/criteria digests matching the current
contract, expected decision_id -- validated by
aura.confirmation_file before any state advance, then recorded
through Engine.record_confirmation with confirmation_required on
the implement task.  Empty/negative/stale/unauthorised/malformed
exits 3 BLOCKED with no state advance.

Human authentication is NOT established: the approver is a
simulated identity operated by the driver/test, labelled as such.
"""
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
from aura.confirmation_file import load_confirmation  # noqa: E402


def mutations(valid):
    """(name, raw_text_or_None_for_missing) rejection cases."""
    def variant(**over):
        data = dict(valid)
        data.update(over)
        return json.dumps(data)

    def without(key):
        data = dict(valid)
        del data[key]
        return json.dumps(data)

    return [
        ("missing file", None),
        ("empty file", ""),
        ("whitespace only", "  \n"),
        ("explicit rejection text",
         "REJECTED — do not implement\n"),
        ("free-text approval", "CONFIRMED, proceed\n"),
        ("malformed JSON", "{not json"),
        ("JSON list not object", "[]"),
        ("extra key", variant(extra="smuggled")),
        ("missing decision", without("decision")),
        ("decision REJECTED", variant(decision="REJECTED")),
        ("decision lowercase", variant(decision="approved")),
        ("decision trailing space", variant(decision="APPROVED ")),
        ("decision boolean", variant(decision=True)),
        ("approver is maker", variant(approver="agent-engineer")),
        ("approver is verifier", variant(approver="agent-verifier")),
        ("approver is product", variant(approver="agent-product")),
        ("approver unregistered", variant(approver="ghost")),
        ("simulated false", variant(simulated=False)),
        ("simulated string", variant(simulated="true")),
        ("statement empty", variant(statement="  ")),
        ("statement unlabelled",
         variant(statement="Approved by Ajay")),
        ("wrong task", variant(task_id="other:implement")),
        ("wrong contract file",
         variant(contract_file="superseded-contract.md")),
        ("stale contract digest",
         variant(contract_digest="0" * 64)),
        ("stale criteria digest",
         variant(criteria_digest="0" * 64)),
        ("missing restatement digest",
         without("restatement_digest")),
        ("wrong restatement digest",
         variant(restatement_digest="0" * 64)),
        ("malformed restatement digest",
         variant(restatement_digest="not-a-digest")),
        ("wrong decision_id", variant(decision_id="replayed-1")),
        ("duplicate keys",
         '{"decision": "REJECTED", "decision": "APPROVED"}'),
    ]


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

    def state(self, driver):
        return json.loads(
            (driver / "state" / "state.json").read_text())

    def statuses(self, driver):
        return {k: v["status"]
                for k, v in self.state(driver)["tasks"].items()}

    def assert_blocked(self, driver, phase, conf_name, valid,
                       before_statuses, extra_cases=()):
        before_confirmations = (
            {} if before_statuses is None else
            dict(self.state(driver).get("confirmations") or {}))
        for name, raw in list(mutations(valid)) + list(extra_cases):
            with self.subTest(case=name):
                conf = driver / conf_name
                if raw is None:
                    conf.unlink(missing_ok=True)
                else:
                    conf.write_text(raw)
                result = self.run_phase(driver, phase)
                self.assertEqual(
                    result.returncode, 3,
                    f"{name}: expected exit 3 BLOCKED, got "
                    f"{result.returncode}\n{result.stdout}"
                    f"{result.stderr}")
                self.assertIn("BLOCKED", result.stdout)
                if before_statuses is None:
                    # init gate: no state may be created at all
                    self.assertFalse(
                        (driver / "state" / "state.json").exists(),
                        f"{name}: state created despite BLOCKED")
                else:
                    self.assertEqual(
                        self.statuses(driver), before_statuses,
                        f"{name}: state advanced despite BLOCKED")
                    self.assertEqual(
                        self.state(driver).get("confirmations") or
                        {}, before_confirmations,
                        f"{name}: confirmation recorded despite "
                        "BLOCKED")
        # restore the valid fixture for the positive control
        (driver / conf_name).write_text(json.dumps(valid, indent=2))


class Practical021(DriverHarness):
    def test_rejections_block_then_positive_control_verifies(self):
        driver = self.setup_driver("practical-021")
        valid = json.loads(
            (driver / "confirmation.txt").read_text())
        self.assertEqual(self.run_phase(driver, "init").returncode, 0)
        before = self.statuses(driver)
        self.assertEqual(before["practical021:confirm"], "pending")
        self.assert_blocked(driver, "confirm", "confirmation.txt",
                            valid, before)
        result = self.run_phase(driver, "confirm")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(
            self.statuses(driver)["practical021:confirm"],
            "verified")
        records = self.state(driver)["confirmations"]
        self.assertEqual(list(records), [valid["decision_id"]])
        record = records[valid["decision_id"]]
        self.assertEqual(record["approver"], "simulated-approver")
        self.assertIs(record["confirmed"], True)
        self.assertEqual(record["task_id"],
                         "practical021:implement")
        # replaying the same confirmation cannot re-authorise:
        # duplicate decision_id blocks, state does not advance
        after = self.statuses(driver)
        replay = self.run_phase(driver, "confirm")
        self.assertEqual(replay.returncode, 3, replay.stdout)
        self.assertIn("BLOCKED", replay.stdout)
        self.assertEqual(self.statuses(driver), after)
        if shutil.which("gcc"):
            crash = self.run_phase(driver, "crash-claim")
            self.assertEqual(crash.returncode, -9, crash.stdout)
            time.sleep(2.2)
            finish = self.run_phase(driver, "finish")
            self.assertEqual(finish.returncode, 0, finish.stdout)
            self.assertEqual(
                self.statuses(driver)["practical021:implement"],
                "verified")


class Practical027(DriverHarness):
    def test_rejections_block_then_positive_control_verifies(self):
        driver = self.setup_driver("practical-027")
        valid = json.loads(
            (driver / "confirmation.txt").read_text())
        self.assertEqual(self.run_phase(driver, "init").returncode, 0)
        before = self.statuses(driver)
        self.assert_blocked(driver, "confirm", "confirmation.txt",
                            valid, before)
        result = self.run_phase(driver, "confirm")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(
            self.statuses(driver)["practical027:confirm"],
            "verified")
        records = self.state(driver)["confirmations"]
        self.assertEqual(list(records), [valid["decision_id"]])
        self.assertEqual(
            records[valid["decision_id"]]["approver"],
            "simulated-approver")
        # interruption + finish: verified implementation only after
        # the valid structured confirmation above
        proc = subprocess.Popen(
            [sys.executable, "run_assignment.py", "crash-claim"],
            cwd=driver, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True)
        try:
            deadline = time.time() + 30
            while time.time() < deadline:
                if (driver / "state" / "partial-marker.txt").exists():
                    break
                time.sleep(0.1)
            self.assertTrue(
                (driver / "state" / "partial-marker.txt").exists())
        finally:
            proc.kill()
            proc.communicate(timeout=30)
        time.sleep(2.2)
        finish = self.run_phase(driver, "finish")
        self.assertEqual(finish.returncode, 0, finish.stdout)
        self.assertEqual(
            self.statuses(driver)["practical027:implement"],
            "verified")


class Practical024(DriverHarness):
    def test_v1_and_v2_rejections_block_then_positive(self):
        driver = self.setup_driver("practical-024")
        valid_v1 = json.loads(
            (driver / "confirmation-v1.txt").read_text())
        valid_v2 = json.loads(
            (driver / "confirmation-v2.txt").read_text())
        # v1 gate is inside init: blocked => no state created
        self.assert_blocked(driver, "init", "confirmation-v1.txt",
                            valid_v1, None)
        result = self.run_phase(driver, "init")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(
            self.statuses(driver)["practical024:implement"],
            "running")
        self.assertIn(valid_v1["decision_id"],
                      self.state(driver)["confirmations"])
        self.assertEqual(
            self.run_phase(driver, "change").returncode, 0)
        before = self.statuses(driver)
        v1_records = dict(self.state(driver)["confirmations"])
        # stale case: the genuine v1 confirmation replayed as v2
        self.assert_blocked(
            driver, "reconfirm", "confirmation-v2.txt", valid_v2,
            before,
            extra_cases=[("stale v1 confirmation replayed",
                          json.dumps(valid_v1))])
        self.assertEqual(self.state(driver)["confirmations"],
                         v1_records)
        result = self.run_phase(driver, "reconfirm")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(
            self.statuses(driver)
            ["practical024v2:reconfirm-v2"], "verified")
        self.assertIn(valid_v2["decision_id"],
                      self.state(driver)["confirmations"])
        if shutil.which("gcc"):
            finish = self.run_phase(driver, "finish")
            self.assertEqual(finish.returncode, 0, finish.stdout)
            self.assertEqual(
                self.statuses(driver)
                ["practical024v2:implement-v2"], "verified")
            restart = self.run_phase(driver, "restart")
            self.assertEqual(restart.returncode, 0, restart.stdout)


class TrackedFixtures(unittest.TestCase):
    """Tracked fixtures must validate against the current
    contracts/criteria the drivers declare (drift fails closed)."""

    def test_fixtures_are_valid_structured_confirmations(self):
        cases = [
            ("evidence/practical-021/confirmation.txt",
             "practical021:implement",
             "evidence/practical-021/01-clarification.md",
             ["gcc -Wall -Wextra -Werror exit 0",
              "unit tests exit 0",
              "fail-on-full and FIFO wraparound tested"],
             "practical021-confirmation-1"),
            ("evidence/practical-024/confirmation-v1.txt",
             "practical024:implement",
             "evidence/practical-024/01-contract-v1.md",
             ["gcc -std=c11 -Wall -Wextra -Werror compiles v1 "
              "with exit 0",
              "v1 unit tests exit 0: fail-on-full, oldest "
              "preserved, FIFO wraparound",
              "implement claimable only after confirm-v1 verified"],
             "practical024-confirmation-v1"),
            ("evidence/practical-024/confirmation-v2.txt",
             "practical024v2:implement-v2",
             "evidence/practical-024/03-contract-v2.md",
             ["gcc -std=c11 -Wall -Wextra -Werror compiles v2 "
              "with exit 0",
              "v2 unit tests exit 0: drop-oldest, surviving FIFO, "
              "dropped counter",
              "implement-v2 claimable only after reconfirm-v2 "
              "verified",
              "completion verified against v2 criteria only"],
             "practical024-confirmation-v2"),
            ("evidence/practical-027/confirmation.txt",
             "practical027:implement",
             "evidence/practical-027/02-contract.md",
             ["AC1 maker unit tests exit 0 (quarantine reasons, "
              "empty lines, min-level, 10% threshold boundary)",
              "AC2 verifier held-out acceptance exit 0 (exact "
              "summary, quarantine, exit codes via CLI subprocess)",
              "AC3 implement claimable only after confirm "
              "verified; confirmation gate blocks without "
              "confirmation file",
              "AC4 SIGKILL interruption under 2s lease recovered "
              "by fresh Engine process; reclaim completes; chain "
              "valid",
              "AC5 maker self-verify rejected; distinct verifier "
              "verifies; baseline fails held-out acceptance"],
             "practical027-confirmation-1"),
        ]
        for conf, task_id, contract, criteria, decision_id in cases:
            with self.subTest(fixture=conf):
                data = load_confirmation(
                    ROOT / conf, task_id=task_id,
                    contract_path=ROOT / contract,
                    criteria=criteria, decision_id=decision_id,
                    maker_ids=("agent-engineer", "agent-product"),
                    verifier_ids=("agent-verifier",))
                self.assertEqual(data["decision"], "APPROVED")
                self.assertEqual(data["approver"],
                                 "simulated-approver")
                self.assertIs(data["simulated"], True)
                self.assertRegex(data["restatement_digest"],
                                 r"^[0-9a-f]{64}$")


if __name__ == "__main__":
    unittest.main()

import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "engineering"))
import dependency_check
import mutation_check


class TestDependencyCheck(unittest.TestCase):
    def test_real_tree_passes(self):
        self.assertEqual(dependency_check.check(ROOT), [])

    def test_negative_fixture_fails(self):
        fixture = ROOT / "tests" / "engineering" / "fixtures" / "bad_deps"
        violations = dependency_check.check(fixture)
        messages = " | ".join(m for _, m in violations)
        self.assertIn("non-stdlib requests", messages)
        self.assertIn("must not import aura.llm", messages)
        self.assertIn("must be pure", messages)
        self.assertIn("import cycle", messages)

    def test_cli_exit_codes(self):
        tool = ROOT / "tools" / "engineering" / "dependency_check.py"
        ok = subprocess.run([sys.executable, str(tool), str(ROOT)],
                            capture_output=True, text=True)
        self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
        bad = subprocess.run(
            [sys.executable, str(tool),
             str(ROOT / "tests" / "engineering" / "fixtures" / "bad_deps")],
            capture_output=True, text=True)
        self.assertEqual(bad.returncode, 1, bad.stdout + bad.stderr)


class TestMutationCheck(unittest.TestCase):
    def test_at_least_five_mutants_all_killed(self):
        results = mutation_check.run(ROOT)
        self.assertGreaterEqual(len(results), 5)
        survivors = [r for r in results if r["status"] != "KILLED"]
        self.assertEqual(survivors, [], f"surviving/error mutants: {survivors}")


if __name__ == "__main__":
    unittest.main()

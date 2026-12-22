import json, pathlib, shutil, subprocess, sys, tempfile, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "benchmarks/audio-pipeline/defect_injection.py"

@unittest.skipUnless(shutil.which("gcc"), "gcc required for C defect injection")
class DefectInjectionTests(unittest.TestCase):
    def test_seeded_defects_caught_and_perf_gate_trips(self):
        with tempfile.TemporaryDirectory() as d:
            out = pathlib.Path(d) / "evidence.json"
            r = subprocess.run([sys.executable, str(SCRIPT), "--quick",
                                "--json-out", str(out)],
                               capture_output=True, text=True, timeout=300)
            assert r.returncode == 0, r.stdout + r.stderr
            ev = json.loads(out.read_text())
            verdicts = {c["name"]: c["verdict"] for c in ev["defects"]}
            assert verdicts["control-normal"] == "PASS"
            assert verdicts["control-overload"] == "PASS"
            assert verdicts["control-asan-ubsan"] == "PASS"
            # Every seeded defect must be caught; a SURVIVED mutant means
            # the corresponding gate no longer detects that bug class.
            for name in ("D1-sequence-corruption", "D2-drop-accounting",
                         "D3-heap-oob-write"):
                assert verdicts[name] == "CAUGHT", (name, verdicts)
            perf = ev["performance"]
            assert perf["clean_passes_gate"], perf
            assert perf["slowed_trips_gate"], perf
            assert perf["slowed_ratio_vs_clean"] < 0.5, perf
            assert ev["overall"] == "PASS"

if __name__ == "__main__":
    unittest.main()

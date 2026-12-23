#!/usr/bin/env python3
"""Independent verifier held-out acceptance (AC2/AC5).

Generates its own log (not the maker's fixtures), runs the CLI
under test as a subprocess, asserts exact summary, quarantine
line numbers/reasons and exit codes, and prints rubric scores.
Usage: acceptance.py <path-to-logparse-cli>
Exit 0 = acceptance PASS, 1 = FAIL.
"""
import json
import pathlib
import subprocess
import sys
import tempfile

CLI = sys.argv[1] if len(sys.argv) > 1 else "src/logparse.py"
failures = []


def check(name, condition, detail=""):
    print(f"{'PASS' if condition else 'FAIL'} {name} {detail}")
    if not condition:
        failures.append(name)


def run(lines, extra=()):
    with tempfile.NamedTemporaryFile(
            "w", suffix=".log", delete=False) as fh:
        fh.writelines(lines)
        path = fh.name
    proc = subprocess.run([sys.executable, CLI, *extra, path],
                          capture_output=True, text=True)
    pathlib.Path(path).unlink(missing_ok=True)
    try:
        summary = json.loads(proc.stdout)
    except ValueError:
        summary = {}
    return proc.returncode, summary


# Held-out case 1: mixed valid/malformed, exactly at threshold.
lines = ([f"2026-12-23T11:00:{i:02d} INFO tick {i}\n"
          for i in range(18)]
         + ["2026-12-23T11:01:00 ERROR disk full\n",
            "garbage line with no structure\n"])
code, s = run(lines)  # 1/20 malformed = 5% -> exit 0
check("case1 exit 0 at 5% malformed", code == 0, f"exit={code}")
check("case1 counts", s.get("counts", {}).get("INFO") == 18
      and s.get("counts", {}).get("ERROR") == 1, str(s.get("counts")))
check("case1 quarantine line/reason",
      s.get("quarantine") == [{"line": 20, "reason": "bad_format"}],
      str(s.get("quarantine")))

# Held-out case 2: above threshold + bad timestamp/level + empty.
lines = ["2026-12-23T11:00:00 INFO ok\n", "\n",
         "2026-02-30T11:00:00 INFO impossible date\n",
         "2026-12-23T11:00:01 TRACE unknown level\n"]
code, s = run(lines)  # 2/3 malformed -> exit 2
check("case2 exit 2 above 10% malformed", code == 2, f"exit={code}")
check("case2 quarantine reasons",
      s.get("quarantine") == [
          {"line": 3, "reason": "bad_timestamp"},
          {"line": 4, "reason": "bad_level"}],
      str(s.get("quarantine")))
check("case2 empty line excluded from total",
      s.get("total") == 3, str(s.get("total")))

# Held-out case 3: min-level filtering.
lines = ["2026-12-23T11:00:00 DEBUG detail\n",
         "2026-12-23T11:00:01 INFO note\n",
         "2026-12-23T11:00:02 ERROR boom\n"]
code, s = run(lines, extra=("--min-level", "WARN"))
check("case3 min-level filtered_out",
      code == 0 and s.get("filtered_out") == 2
      and s.get("counts", {}).get("ERROR") == 1, str(s))

print("RUBRIC contract_fidelity:",
      "30/30" if not failures else f"{30 - 6 * len(failures)}/30")
print("ACCEPTANCE", "PASS" if not failures else
      f"FAIL ({len(failures)} checks)")
sys.exit(0 if not failures else 1)

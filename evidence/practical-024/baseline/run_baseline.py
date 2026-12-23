#!/usr/bin/env python3
"""Single-agent baseline (SIMULATED / single-operator, labelled).

Same task and same mid-task change file path are given, but this
baseline has NO clarification, confirmation, criteria-versioning or
invalidation gate and NO distinct verifier: it builds the v1
implementation, runs the v1 tests, and self-approves. By construction
it never reads the change request (the path argument is accepted and
ignored) -- that absence is the behaviour being compared, and it is
visible in this source. This is a scripted naive flow operated by the
same operator as the AURA run, not an independent agent or LLM, and
not evidence about agents in general.
"""
import pathlib, subprocess, sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent

def run(argv):
    r = subprocess.run(argv, cwd=ROOT, capture_output=True, text=True)
    print(f"$ {' '.join(argv)}\nexit_code={r.returncode}")
    print(r.stdout, end=""); print(r.stderr, end="", file=sys.stderr)
    return r

def main():
    change_path = sys.argv[1] if len(sys.argv) > 1 else "(none)"
    print(f"baseline: single agent, no gates; change file offered: "
          f"{change_path} (not read: no change-detection step exists)")
    gcc = run(["gcc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2",
               "-o", "logs/test_baseline",
               "src/v1/audio_ring.c", "src/test_v1.c"])
    if gcc.returncode != 0:
        return 1
    test = run(["./logs/test_baseline"])
    if test.returncode != 0:
        return 1
    print("baseline: SELF-APPROVED and DONE under original (v1) "
          "requirement; no re-confirmation, no criteria invalidation, "
          "no distinct verifier")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())

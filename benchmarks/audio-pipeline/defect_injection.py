#!/usr/bin/env python3
"""Defect-injection + performance-regression evidence for the audio pipeline.

Proves the existing gates actually catch bugs, instead of only passing on
clean code. Each seeded defect is applied to a *temporary copy* of
audio_pipeline.c (the production sources are never modified), built, and run
against the same checks used by `make test` / `make asan`:

  D1 sequence corruption  pop advances head by 2 -> consumer frame check fails
  D2 drop accounting      dropped counter not incremented -> overload
                          accounting (produced + dropped >= frames) fails
  D3 heap OOB write       blocking push writes buf[tail + cap] -> ASan report
  P1 perf regression      busy-spin per popped block -> fps gate trips

A clean control run must PASS first; if it does not, the evidence is invalid
and the script exits non-zero. A mutant that passes its gate is a SURVIVED
mutant and also exits non-zero.

Performance gate: median fps over N runs of the clean binary must stay at or
above `min_ratio` x the recorded baseline in perf_baseline.json (or an
absolute floor of 20x realtime when no baseline exists). The slowed mutant
must fall below that same threshold and below 50% of the clean median, which
shows the gate fires on a real regression on this machine, whatever the
baseline was recorded on.

Usage:
    python3 defect_injection.py [--quick] [--defects-only] [--perf-only]
                                [--frames N] [--repeats N]
                                [--update-baseline] [--json-out PATH]
Exit code 0 only if control passes, every mutant is caught, and the perf
gate passes clean code while tripping on the slowed mutant.
"""
import argparse
import json
import os
import pathlib
import re
import shutil
import statistics
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
BASELINE = HERE / "perf_baseline.json"
SAMPLE_RATE = 48000
ABS_FLOOR_FPS = 20 * SAMPLE_RATE  # 20x realtime, used only without a baseline
CC = os.environ.get("CC", "gcc")
CFLAGS = ["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-pthread"]

# (name, kind, anchor, replacement, run_args, build_flags, expect_substring)
# Anchors must occur exactly once in audio_pipeline.c; the script fails loudly
# if the source drifts, rather than silently testing unmutated code.
DEFECTS = [
    ("D1-sequence-corruption", "functional",
     "out[i]=r->buf[r->head];r->head=(r->head+1)%r->cap;",
     "out[i]=r->buf[r->head];r->head=(r->head+2)%r->cap;",
     ["--frames", "200000"], [], "FAIL"),
    ("D2-drop-accounting", "functional",
     "r->tel.dropped+=(n-acc);",
     "r->tel.dropped+=0;",
     ["--frames", "200000", "--capacity", "512", "--overload"], [], "FAIL"),
    ("D3-heap-oob-write", "sanitizer",
     "r->buf[r->tail]=in[off+i];",
     "r->buf[r->tail+r->cap]=in[off+i];",
     ["--frames", "200000"], ["-g", "-fsanitize=address,undefined"],
     "heap-buffer-overflow"),
]
PERF_MUTANT = ("P1-perf-regression", "performance",
               "size_t take=n<r->count?n:r->count;",
               "size_t take=n<r->count?n:r->count;"
               "for(volatile long s=0;s<60000;s++);")


def build(workdir, mutant=None, extra_flags=()):
    """Copy sources to workdir, optionally mutate, build, return exe path."""
    src = (HERE / "audio_pipeline.c").read_text()
    if mutant is not None:
        name, _kind, anchor, replacement = mutant[:4]
        count = src.count(anchor)
        if count != 1:
            raise SystemExit(
                f"anchor for {name} occurs {count} times (expected 1); "
                "source has drifted, update the mutant")
        src = src.replace(anchor, replacement)
    (workdir / "audio_pipeline.c").write_text(src)
    shutil.copy(HERE / "audio_pipeline.h", workdir)
    shutil.copy(HERE / "main.c", workdir)
    exe = workdir / "audio_pipeline"
    cmd = [CC, *CFLAGS, *extra_flags, "-o", str(exe),
           str(workdir / "main.c"), str(workdir / "audio_pipeline.c")]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    if r.returncode != 0:
        raise SystemExit(f"build failed ({' '.join(cmd)}):\n{r.stderr}")
    return exe


def run(exe, args, timeout=60):
    env = {**os.environ, "ASAN_OPTIONS": "halt_on_error=1",
           "UBSAN_OPTIONS": "halt_on_error=1:print_stacktrace=1"}
    r = subprocess.run([str(exe), *args], capture_output=True, text=True,
                       timeout=timeout, env=env)
    return r.returncode, (r.stdout + r.stderr).strip()


def excerpt(output, needle=None):
    lines = [ln for ln in output.splitlines() if ln.strip()]
    metrics = [ln for ln in lines if ln.startswith("frames=")]
    if needle and needle != "FAIL":
        hits = [ln for ln in lines if needle in ln]
        if hits:
            return hits[0][:200]
    if metrics:
        return metrics[0][:200]
    if needle:
        hits = [ln for ln in lines if needle in ln]
        if hits:
            return hits[0][:200]
    return (lines[0][:200] if lines else "")


def parse_fps(output):
    m = re.search(r"\bfps=([0-9.]+)", output)
    return float(m.group(1)) if m else None


def defect_cases(tmp):
    cases = []
    # Control: clean code must pass both gates the mutants are judged by.
    clean_dir = tmp / "clean"; clean_dir.mkdir()
    clean = build(clean_dir)
    for label, args in [("normal", ["--frames", "200000"]),
                        ("overload", ["--frames", "200000", "--capacity",
                                      "512", "--overload"])]:
        rc, out = run(clean, args)
        cases.append({"name": f"control-{label}", "kind": "control",
                      "exit": rc, "verdict": "PASS" if rc == 0 else "FAIL",
                      "evidence": excerpt(out)})
    asan_dir = tmp / "clean-asan"; asan_dir.mkdir()
    clean_asan = build(asan_dir, extra_flags=["-g", "-fsanitize=address,undefined"])
    rc, out = run(clean_asan, ["--frames", "200000"])
    cases.append({"name": "control-asan-ubsan", "kind": "control", "exit": rc,
                  "verdict": "PASS" if rc == 0 else "FAIL",
                  "evidence": excerpt(out)})
    for mutant in DEFECTS:
        name, kind, _a, _r, args, flags, needle = mutant
        d = tmp / name; d.mkdir()
        exe = build(d, mutant=mutant, extra_flags=flags)
        rc, out = run(exe, args)
        caught = rc != 0 and needle in out
        cases.append({"name": name, "kind": kind, "exit": rc,
                      "verdict": "CAUGHT" if caught else "SURVIVED",
                      "evidence": excerpt(out, needle)})
    return cases


def perf_case(tmp, frames, repeats, update_baseline):
    clean_dir = tmp / "perf-clean"; clean_dir.mkdir()
    clean = build(clean_dir)
    fps_runs = []
    for _ in range(repeats):
        rc, out = run(clean, ["--frames", str(frames)], timeout=120)
        if rc != 0:
            raise SystemExit(f"clean perf run failed:\n{out}")
        fps_runs.append(parse_fps(out))
    median = statistics.median(fps_runs)

    if update_baseline:
        BASELINE.write_text(json.dumps({
            "frames": frames, "median_fps": median, "min_ratio": 0.5,
            "note": "Recorded by defect_injection.py --update-baseline. "
                    "Machine-dependent: re-record on the target machine; "
                    "the gate allows a 50% drop before failing."},
            indent=2) + "\n")
    baseline = json.loads(BASELINE.read_text()) if BASELINE.exists() else None
    if baseline:
        threshold = baseline["median_fps"] * baseline.get("min_ratio", 0.5)
        basis = (f"{baseline.get('min_ratio', 0.5)} x baseline "
                 f"{baseline['median_fps']:.0f} fps")
    else:
        threshold, basis = ABS_FLOOR_FPS, "absolute floor 20x realtime (no baseline)"

    slow_dir = tmp / "perf-slowed"; slow_dir.mkdir()
    slowed = build(slow_dir, mutant=PERF_MUTANT)
    rc, out = run(slowed, ["--frames", str(frames)], timeout=180)
    slowed_fps = parse_fps(out)
    gate = {
        "frames": frames, "repeats": repeats,
        "clean_fps_runs": fps_runs, "clean_median_fps": median,
        "clean_realtime_x": round(median / SAMPLE_RATE, 1),
        "threshold_fps": threshold, "threshold_basis": basis,
        "clean_passes_gate": median >= threshold,
        "slowed_fps": slowed_fps, "slowed_exit": rc,
        "slowed_ratio_vs_clean": (round(slowed_fps / median, 3)
                                  if slowed_fps else None),
        "slowed_trips_gate": bool(slowed_fps and slowed_fps < threshold
                                  and slowed_fps < 0.5 * median),
    }
    gate["verdict"] = ("PASS" if gate["clean_passes_gate"]
                       and gate["slowed_trips_gate"] else "FAIL")
    return gate


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--quick", action="store_true",
                    help="smaller perf workload (1M frames, 3 repeats)")
    ap.add_argument("--defects-only", action="store_true")
    ap.add_argument("--perf-only", action="store_true")
    ap.add_argument("--frames", type=int, default=None)
    ap.add_argument("--repeats", type=int, default=None)
    ap.add_argument("--update-baseline", action="store_true")
    ap.add_argument("--json-out", type=pathlib.Path, default=None)
    a = ap.parse_args()
    frames = a.frames or (1_000_000 if a.quick else 2_000_000)
    repeats = a.repeats or (3 if a.quick else 5)
    if shutil.which(CC) is None:
        print(f"FAIL: compiler {CC!r} not found"); return 2

    result = {"tool": "defect_injection.py", "compiler": CC}
    ok = True
    with tempfile.TemporaryDirectory(prefix="aura-defect-") as td:
        tmp = pathlib.Path(td)
        if not a.perf_only:
            result["defects"] = defect_cases(tmp)
            for c in result["defects"]:
                print(f"{c['verdict']:8s} {c['name']:26s} exit={c['exit']}  "
                      f"{c['evidence']}")
                ok &= c["verdict"] in ("PASS", "CAUGHT")
        if not a.defects_only:
            result["performance"] = perf_case(tmp, frames, repeats,
                                              a.update_baseline)
            p = result["performance"]
            print(f"{p['verdict']:8s} {'P1-perf-regression':26s} "
                  f"clean_median={p['clean_median_fps']:.0f} fps "
                  f"({p['clean_realtime_x']}x realtime, {repeats} runs x "
                  f"{frames} frames) threshold={p['threshold_fps']:.0f} fps "
                  f"[{p['threshold_basis']}] slowed={p['slowed_fps']:.0f} fps "
                  f"({p['slowed_ratio_vs_clean']}x clean)")
            ok &= p["verdict"] == "PASS"
    result["overall"] = "PASS" if ok else "FAIL"
    print(result["overall"])
    if a.json_out:
        a.json_out.write_text(json.dumps(result, indent=2) + "\n")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

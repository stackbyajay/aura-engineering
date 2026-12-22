# Embedded Audio Pipeline (Assignment 2)

C11, stereo int16, 48 kHz, 256-frame blocks. Bounded configurable ring buffer
(mutex+condvars, no allocation after init), producer/consumer threads,
telemetry (produced/consumed/dropped/underruns/peak/checksum), deterministic
synthetic source verified frame-by-frame by consumer, graceful close+drain.

Drop policy: non-blocking push drops newest excess, counted in `dropped`;
blocking push waits for space (normal path, zero drops). Shutdown: close
wakes consumer, drains remaining, then exits.

    make test    # 1,000,000 frames + overload accounting
    make asan    # ASan+UBSan
    make tsan    # TSan (environment-dependent)
    ./audio_pipeline [--frames N] [--capacity N] [--overload]

Distinct workers: architect spec + independent verifier checklist (subagents),
implementation by coordinator. See docs/validation/assignment2.md.

## Defect injection + perf regression gate

`make defect-test` (or `python3 defect_injection.py`) seeds bugs into a
temporary copy of `audio_pipeline.c` — production sources are never touched —
and proves the existing gates catch them: D1 pop head-advance-by-2 (consumer
sequence check), D2 dropped-counter not incremented (overload accounting),
D3 heap out-of-bounds write in blocking push (ASan). A clean control must
pass first; a mutant that passes is reported SURVIVED and fails the run.

`make perf-check` runs the clean binary 5x2M frames, takes median fps, and
requires it to stay >= 50% of `perf_baseline.json` (re-record per machine
with `--update-baseline`; without a baseline the floor is 20x realtime).
It also builds a busy-spin mutant (P1) and requires the same gate to trip
on it, so the check is proven to fire, not just to pass. Results recorded
in `docs/validation/defect-perf-evidence.md`.

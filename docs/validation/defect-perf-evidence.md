# Embedded C defect-injection + perf-regression evidence

Date: 2026-12-22. Environment: Linux VM, gcc 13.3.0, Python 3.12.3.
Tool: `benchmarks/audio-pipeline/defect_injection.py`
(`make -C benchmarks/audio-pipeline defect-test`, ~4 s). Mutants are seeded
into a temporary copy of `audio_pipeline.c`; production sources are not
modified. Anchors must match exactly once or the script fails loudly.
Wrapped by `tests/test_defect_injection.py` (`--quick` mode).

## Results (run 2026-12-22)

| Case | Seeded defect | Gate that must catch it | Result |
| --- | --- | --- | --- |
| control-normal | none | sequence check, 200k frames | PASS, errors=0, dropped=0 |
| control-overload | none | produced+dropped accounting, cap 512 | PASS, produced=768 dropped=199232 |
| control-asan-ubsan | none | ASan+UBSan, 200k frames | PASS, no sanitizer report |
| D1-sequence-corruption | pop advances `head` by 2 instead of 1 | consumer frame-by-frame check | CAUGHT, exit 1, errors=199975/200000 |
| D2-drop-accounting | `dropped += (n-acc)` replaced with `dropped += 0` | overload accounting | CAUGHT, exit 1, produced=768 dropped=0 (768+0 < 200000) |
| D3-heap-oob-write | blocking push writes `buf[tail+cap]` | ASan+UBSan build | CAUGHT, exit 1, `AddressSanitizer: heap-buffer-overflow` |
| P1-perf-regression | 60k-iteration busy-spin per popped block | fps gate (below) | CAUGHT, gate tripped |

A mutant that passed its gate would be reported SURVIVED and fail the run;
none survived. The clean control passing first is what makes the mutant
failures meaningful (same binary, same checks, only the seeded line differs).

## Performance regression gate

- Clean: median of 5 runs x 2,000,000 frames = 27.5M fps in the recorded run
  (30.4M fps in the baseline-recording run; ~570-630x realtime at 48 kHz).
  Run-to-run median varies ~10% on this shared VM, hence the wide threshold.
- Baseline: `benchmarks/audio-pipeline/perf_baseline.json`, median
  30,443,837 fps, `min_ratio` 0.5 -> gate threshold 15,221,918 fps.
  Machine-dependent: re-record with `--update-baseline` on target hardware.
  With no baseline file the floor is 20x realtime (960,000 fps).
- Slowed mutant (P1): 5.13M fps = 0.187x clean median, below both the
  baseline threshold and 50% of clean -> gate trips, as required. The
  script fails if clean code misses the gate *or* the slowed mutant does
  not trip it, so a gate that silently stops firing is itself caught.

## Limits / NOT TESTED

- Three mutant classes only (sequence, accounting, memory safety) plus one
  perf mutant; this is gate-effectiveness evidence, not mutation coverage.
- No TSan mutant (TSan does not run in this VM, see assignment2.md), no
  hardware/ALSA timing, no jitter/latency distribution — fps is throughput
  of a synthetic in-process pipeline, not audio-device performance.
- Perf numbers are this VM only and must not be quoted as target figures.

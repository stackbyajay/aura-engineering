# Assignment 2 — Embedded audio pipeline
Plan: architect worker spec -> implement -> verifier checklist -> sanitizers/perf.
Built: benchmarks/audio-pipeline (C11 ring, producer/consumer, telemetry CLI).
Results 2026-12-22: 1M frames PASS errors=0 dropped=0, ~0.03-0.05s (~437-690x realtime, 5 runs);
overload 200k cap512: produced+consumed=768 dropped=199232 accounting exact;
ASan+UBSan 200k PASS; shutdown drain <2s PASS.
NOT TESTED: TSan (gcc TSan FATAL memory mapping in VM, clang tsan runtime missing);
hardware/ALSA, kernel, single-agent baseline paired trials, incompatible-handoff
rejection in this workload, 100 shutdown cycles.

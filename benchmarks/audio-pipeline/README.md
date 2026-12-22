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

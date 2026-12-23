# Mid-task requirement change — SIMULATED approver, not Ajay

Injected by the operator at the `change` phase, after implement (v1)
was claimed and v1 code/tests were already passing, before v1 was
completed or verified. This file was pre-authored by the operator to
simulate the arrival; the driver only reads it at that phase. It is
not a real user message.

Change: this buffer feeds a live monitor, so stale audio is worse
than dropped audio. Overflow policy changes from fail-on-full to
DROP-OLDEST: push always succeeds for a valid buffer, overwriting the
oldest unread sample, and the number of dropped samples must be
reported via a dropped counter. Everything else (int16 mono,
power-of-two capacity, caller-serialised, no allocation after init,
C11, gcc/unit-test evidence) is unchanged.

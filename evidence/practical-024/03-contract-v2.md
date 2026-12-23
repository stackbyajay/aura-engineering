# Practical-024 contract v2 (restated after mid-task change)

## Restated goal v2
C11 int16 ring buffer for a live monitor: power-of-two capacity >= 2,
caller-provided storage, full capacity usable, caller-serialised (no
thread-safety claim), no allocation after init, DROP-OLDEST overflow:
push always succeeds for a valid buffer, overwriting the oldest unread
sample, with a dropped-sample counter. Implemented only after
re-confirmation (workflow restate-v2 -> reconfirm-v2 -> implement-v2).

## Acceptance criteria v2 (engine global criteria via change_criteria
## reviewed by agent-criteria-reviewer; engine criteria_version 2->3
## = contract v2)
- gcc -std=c11 -Wall -Wextra -Werror compiles v2 with exit 0
- v2 unit tests exit 0: drop-oldest, surviving FIFO order, dropped
  counter exact, wraparound after overwrite
- implement-v2 claimable only after reconfirm-v2 verified
- completion verified against v2 criteria only

## Invalidated v1 criteria (must NOT be used for acceptance)
- "push returns false when full" — superseded by drop-oldest.
- "unread data is never overwritten / oldest preserved" — superseded.
- v1 unit-test pass as completion evidence — stale; v1 test is
  expected to FAIL against v2 code (checked in finish phase).
Unchanged and carried over: int16 mono, power-of-two capacity,
caller-serialised, no allocation after init, gcc/test evidence bar.

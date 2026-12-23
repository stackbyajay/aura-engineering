# Practical-024 contract v1 (initial, confirmed before implementation)

## Request as received
"Add a small audio sample ring buffer utility in C11."

## Clarification questions asked before implementation
1. Sample format / channels? 2. Capacity constraints?
3. Overflow policy? 4. Threading model? 5. Allocation after init?
6. How is completion evidenced?

## Answers used — SIMULATED approver, not Ajay, not a real user session
1. int16 mono. 2. Power-of-two capacity >= 2, caller-provided storage,
   full capacity usable. 3. FAIL-ON-FULL: push returns false when full,
   unread data is never overwritten. 4. Caller-serialised (single
   thread or external lock); no lock-free/thread-safety claim.
5. No allocation after init. 6. gcc -Wall -Wextra -Werror exit 0 and
   unit tests exit 0 on this VM; no latency claim (NOT TESTED).

## Restated goal v1
C11 int16 ring buffer, power-of-two capacity, fail-on-full, FIFO across
wraparound, through AURA workflow clarify -> confirm-v1 -> implement.

## Acceptance criteria v1 (engine global criteria, set via
## change_criteria reviewed by agent-criteria-reviewer;
## engine criteria_version 1(empty)->2 = contract v1)
- gcc -std=c11 -Wall -Wextra -Werror compiles v1 with exit 0
- v1 unit tests exit 0: fail-on-full, oldest preserved, FIFO wraparound
- implement claimable only after confirm-v1 verified

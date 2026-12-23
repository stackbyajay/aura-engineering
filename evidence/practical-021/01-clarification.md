# Practical-021 clarification record

## Ambiguous request as received (intentionally underspecified)
"Make a low-latency audio ring buffer."

## Clarification questions asked before any implementation
1. Producer/consumer model: single or multiple producers/consumers?
2. Sample format and channel count?
3. Capacity, and must all of it be usable?
4. Overflow policy: drop newest, drop oldest/overwrite, or fail the push?
5. Allocation/locking constraints (ISR/callback context)?
6. Language, target, and how is "low-latency" to be evidenced?

## Answers used — SIMULATED approver, not Ajay, not a real user session
1. Single producer, single consumer (SPSC).
2. int16 mono samples.
3. Power-of-two capacity, caller-provided storage, full capacity usable.
4. Push fails when full; never overwrite unread data.
5. No allocation after init, no locks; C11 atomics acquire/release.
6. C11, compiled gcc -Wall -Wextra -Werror on this VM. No latency
   number is claimed: no timing measurement was taken (NOT TESTED).

## Restated goal
Implement and unit-test an SPSC int16 ring buffer (power-of-two
capacity, fail-on-full, FIFO across wraparound) through the AURA
engine workflow clarify -> confirm -> implement, with the confirm
task verified before implement is claimable, interruption/restart
recovery of a claimed implement task, and verification by a distinct
verifier identity. Real Ollama inference is NOT TESTED if unavailable;
agent identities are operated by one operator process (simulated
distinct agents), which is not independent human/LLM review.

## Acceptance criteria
- gcc -Wall -Wextra -Werror -std=c11 compiles with exit 0, no warnings.
- Unit tests exit 0: empty/full edges, no overwrite, FIFO, wraparound.
- Early claim of implement (before confirm verified) is rejected by AURA.
- Claimed-then-killed implement task recovers to ready after lease
  expiry on Engine restart and is then completed.
- Evidence chain_valid true at end; maker != verifier identity.

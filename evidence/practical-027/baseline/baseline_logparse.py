#!/usr/bin/env python3
"""Single-agent baseline (SIMULATED naive flow, labelled): no
clarification, no confirmation gate, no distinct verifier.
Guesses the ambiguous requirement: silently skip bad lines,
count levels, always exit 0. By construction it never reads
01-clarification.md / 02-contract.md (visible in source)."""
import json
import sys
from collections import Counter

counts = Counter()
with open(sys.argv[-1], encoding="utf-8", errors="replace") as fh:
    for line in fh:
        parts = line.split()
        if len(parts) >= 3 and parts[1] in (
                "DEBUG", "INFO", "WARN", "ERROR"):
            counts[parts[1]] += 1
        # bad lines silently skipped: the guessed policy
print(json.dumps({"counts": dict(counts)}, indent=2, sort_keys=True))
print("SELF-APPROVED DONE (baseline, no verifier)", file=sys.stderr)

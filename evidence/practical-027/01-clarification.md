# Clarification questions + answers (SIMULATED approver)

Answers supplied by a SIMULATED approver operated by the operator
(labelled; not Ajay, not a real user session).

1. Q: Exact line format? A: `YYYY-MM-DDTHH:MM:SS LEVEL message`,
   LEVEL in {DEBUG, INFO, WARN, ERROR}; timestamp must be a real
   calendar date/time.
2. Q: Malformed lines — skip, count, or fail? A: Never silently
   skip and never crash: count them and quarantine each with its
   1-based line number and a reason (bad_format / bad_timestamp /
   bad_level). Valid lines still summarised.
3. Q: When is the run a failure? A: Exit code 2 when malformed
   lines are strictly more than 10% of non-empty lines; exit 0
   otherwise; summary JSON printed either way.
4. Q: Empty/whitespace-only lines? A: Ignored; not malformed and
   excluded from the percentage denominator.
5. Q: Summary contents? A: total non-empty, valid, malformed,
   malformed_percent, per-level counts, quarantine list.
6. Q: Level filtering? A: Optional --min-level; valid lines below
   it are counted as filtered_out, excluded from per-level
   counts, and are not malformed.
7. Q: Big files / memory? A: Stream line by line; never load the
   whole file. (Verified by code inspection + generator input
   test, not by a large-file benchmark — NOT TESTED at scale.)
8. Q: Interface? A: Python module + CLI
   `logparse.py [--min-level LEVEL] FILE`, JSON to stdout.

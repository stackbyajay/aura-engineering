#!/usr/bin/env python3
"""Streaming log parser (PRACTICAL-027 contract 02-contract.md).

Line format: YYYY-MM-DDTHH:MM:SS LEVEL message,
LEVEL in {DEBUG, INFO, WARN, ERROR}. Malformed lines are
quarantined with 1-based line number + reason, never silently
skipped and never crash the run. Empty lines are ignored.
Exit 2 iff malformed > 10% of non-empty lines, else 0.
"""
import argparse
import datetime
import json
import re
import sys

LEVELS = ("DEBUG", "INFO", "WARN", "ERROR")
_LINE_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})\s+(\S+)\s+(.*)$")


def parse_lines(lines, min_level=None):
    """Summarise an iterable of lines (streaming; lines may be a
    generator/file object, never materialised)."""
    min_idx = LEVELS.index(min_level) if min_level else 0
    counts = {level: 0 for level in LEVELS}
    quarantine = []
    total = valid = filtered = 0
    for lineno, raw in enumerate(lines, start=1):
        line = raw.strip()
        if not line:
            continue  # empty: ignored, not in denominator
        total += 1
        match = _LINE_RE.match(line)
        if not match or not match.group(3).strip():
            quarantine.append({"line": lineno,
                               "reason": "bad_format"})
            continue
        stamp, level, _message = match.groups()
        try:
            datetime.datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%S")
        except ValueError:
            quarantine.append({"line": lineno,
                               "reason": "bad_timestamp"})
            continue
        if level not in LEVELS:
            quarantine.append({"line": lineno,
                               "reason": "bad_level"})
            continue
        valid += 1
        if LEVELS.index(level) < min_idx:
            filtered += 1
            continue
        counts[level] += 1
    malformed = len(quarantine)
    percent = round(100.0 * malformed / total, 2) if total else 0.0
    return {"total": total, "valid": valid, "malformed": malformed,
            "malformed_percent": percent, "filtered_out": filtered,
            "counts": counts, "quarantine": quarantine}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file")
    parser.add_argument("--min-level", choices=LEVELS, default=None)
    args = parser.parse_args(argv)
    with open(args.file, encoding="utf-8", errors="replace") as fh:
        summary = parse_lines(fh, min_level=args.min_level)
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 2 if summary["malformed_percent"] > 10.0 else 0


if __name__ == "__main__":
    sys.exit(main())

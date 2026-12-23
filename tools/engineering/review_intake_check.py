#!/usr/bin/env python3
"""REV016-004 durable independent-review intake checker.

Mandatory independent-review requirements were repeatedly lost
between packets. From GOV-REV-016 onward every independent review
must be stored in-repo under reviews/intake/GOV-REV-<nnn>/ with
the reviewer report, its sha256 digest and the exact finding
inventory, and that inventory must match the registry REV ids.
This checker is part of `make engineering-check`: the gate fails
if a REV finding (GOV-REV-016 onward) lacks an intake record, if
a stored report is missing/digest-mismatched, or if inventory and
registry disagree. Registry files are read-only here
(coordinator-owned); a lone aggregate REV<nnn> placeholder is
accepted only while exact-id sync is pending -- a partial exact
sync fails, so definitions cannot silently drift or vanish.
Exit 0 = PASS, 1 = FAIL, 2 = ERROR (malformed input).
"""
import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
INTAKE_REQUIRED_FROM = 16  # GOV-REV-016: first intaken review
_FINDING_RE = re.compile(r"^REV(\d{3})-(\d{3})$")
_AGGREGATE_RE = re.compile(r"^REV(\d{3})$")
_REVIEW_RE = re.compile(r"^GOV-REV-(\d{3})$")


def check(root=ROOT):
    """Return list of failure strings; empty means intake is sound."""
    root = Path(root)
    failures = []
    registry_path = root / "reviews/findings/registry.json"
    try:
        registry = json.loads(registry_path.read_text())
        registry_ids = [f["id"] for f in registry["findings"]]
        pending_aggregates = {f["id"] for f in registry["findings"]
            if str(f.get("definition","")).startswith(
                "DEFINITION_PENDING") and f.get("status")=="OPEN"}
    except Exception as e:
        return [f"cannot read registry {registry_path}: {e}"]
    registry_set = set(registry_ids)
    if len(registry_set) != len(registry_ids):
        failures.append("registry contains duplicate finding ids")

    intake_root = root / "reviews/intake"
    intake_files = sorted(intake_root.glob("*/intake.json")) \
        if intake_root.is_dir() else []
    if not intake_files:
        failures.append(
            "no review intake records under reviews/intake/ "
            "(REV016-004: stored reviewer report + digest + finding "
            "inventory are mandatory)")
        intake_files = []

    covered = {}       # finding id -> review_id
    intake_by_review = {}  # review number -> {finding ids}
    for intake_path in intake_files:
        try:
            intake = json.loads(intake_path.read_text())
        except Exception as e:
            failures.append(f"{intake_path}: malformed intake.json: {e}")
            continue
        if not isinstance(intake, dict):
            failures.append(f"{intake_path}: intake must be an object")
            continue
        review_id = intake.get("review_id")
        match = _REVIEW_RE.match(review_id or "")
        if not match:
            failures.append(
                f"{intake_path}: review_id {review_id!r} is not "
                "GOV-REV-<nnn>")
            continue
        review_num = int(match.group(1))
        if intake_path.parent.name != review_id:
            failures.append(
                f"{intake_path}: directory must be named {review_id}")
        if review_num in intake_by_review:
            failures.append(f"duplicate intake for {review_id}")
        # stored reviewer report, digest-bound, inside the intake dir
        report_name = intake.get("report")
        report_path = intake_path.parent / str(report_name or "")
        report_text = None
        if not isinstance(report_name, str) or not report_name \
                or Path(report_name).name != report_name:
            failures.append(
                f"{review_id}: report must be a plain filename in "
                "the intake directory")
        elif not report_path.is_file():
            failures.append(
                f"{review_id}: stored reviewer report "
                f"{report_name!r} is missing")
        else:
            data = report_path.read_bytes()
            digest = hashlib.sha256(data).hexdigest()
            if intake.get("report_sha256") != digest:
                failures.append(
                    f"{review_id}: report_sha256 "
                    f"{intake.get('report_sha256')!r} != actual "
                    f"stored report digest {digest} "
                    "(report changed without re-intake)")
            report_text = data.decode("utf-8", "replace")
        findings = intake.get("findings")
        if not isinstance(findings, list) or not findings:
            failures.append(
                f"{review_id}: findings inventory must be a "
                "non-empty list")
            findings = []
        ids = set()
        for finding in findings:
            if not isinstance(finding, dict):
                failures.append(
                    f"{review_id}: finding inventory entries must "
                    "be objects")
                continue
            fid = finding.get("id")
            fmatch = _FINDING_RE.match(fid or "")
            if not fmatch or int(fmatch.group(1)) != review_num:
                failures.append(
                    f"{review_id}: finding id {fid!r} does not "
                    f"belong to this review (REV{review_num:03d}-nnn)")
                continue
            if fid in covered:
                failures.append(
                    f"finding {fid} intaken twice "
                    f"({covered[fid]} and {review_id})")
            covered[fid] = review_id
            ids.add(fid)
            if finding.get("severity") not in ("P0", "P1", "P2", "P3"):
                failures.append(
                    f"{fid}: severity {finding.get('severity')!r} "
                    "is not P0-P3")
            if not (isinstance(finding.get("definition"), str)
                    and finding["definition"].strip()):
                failures.append(f"{fid}: definition is missing")
            if report_text is not None and (
                    fid not in report_text
                    or str(finding.get("severity")) not in report_text):
                failures.append(
                    f"{fid}: stored reviewer report does not carry "
                    "this finding id/severity; inventory and report "
                    "disagree")
        intake_by_review[review_num] = ids

    # inventory <-> registry matching per review
    for review_num, ids in sorted(intake_by_review.items()):
        exact = {rid for rid in registry_set
                 if _FINDING_RE.match(rid)
                 and int(_FINDING_RE.match(rid).group(1)) == review_num}
        aggregate = f"REV{review_num:03d}"
        if exact:
            if exact != ids:
                failures.append(
                    f"GOV-REV-{review_num:03d}: intake inventory "
                    f"{sorted(ids)} does not match registry REV ids "
                    f"{sorted(exact)}")
        elif aggregate not in registry_set:
            failures.append(
                f"GOV-REV-{review_num:03d}: intake findings "
                f"{sorted(ids)} have no registry REV ids and no "
                f"aggregate {aggregate} placeholder pending sync")

    # gate: every registry REV finding from the intake epoch onward
    # must be covered by an intake record.
    for rid in sorted(registry_set):
        exact = _FINDING_RE.match(rid)
        aggregate = _AGGREGATE_RE.match(rid)
        if exact and int(exact.group(1)) >= INTAKE_REQUIRED_FROM:
            if rid not in covered:
                failures.append(
                    f"registry finding {rid} lacks a review intake "
                    "record (REV016-004)")
        elif aggregate and int(aggregate.group(1)) \
                >= INTAKE_REQUIRED_FROM:
            if rid in pending_aggregates:
                pass  # OPEN, no definitions exist to intake yet
            elif int(aggregate.group(1)) not in intake_by_review:
                failures.append(
                    f"registry finding {rid} lacks a review intake "
                    "record (REV016-004)")
    return failures


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Independent-review intake check (REV016-004)")
    parser.add_argument("--root", default=str(ROOT))
    args = parser.parse_args(argv)
    failures = check(Path(args.root))
    if failures:
        print("review-intake-check: FAIL")
        for failure in failures:
            print(f"  [REV016-004] {failure}")
        return 1
    print("review-intake-check: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())

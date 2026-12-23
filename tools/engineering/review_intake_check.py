#!/usr/bin/env python3
"""REV016-004 durable independent-review intake checker,
hardened for REV018-001..003 (GOV-REV-018, 77/100).

REV018-001 authenticity: an intake record cannot authenticate
itself. The canonical score, stored-report sha256, and every
finding's severity (floor) and definition sha256 are pinned in
CANONICAL_INTAKE_PINS in this checker code. Coordinated
substitution of report + definitions + digests inside
reviews/intake/ therefore fails: accepting a new or changed
review requires a deliberate, separately reviewed edit of the
pin constant here, never just new intake files. An intake for a
review with no pin fails closed. (Trust boundary, stated
honestly: a change that also rewrites the pin constant in the
same commit is visible in that diff and is a code-review trust
decision; no in-repo checker can authenticate its own code.)

REV018-002 mandatory independent-review requirements: the
canonical minimum set MIR-001..MIR-005 is pinned below. Every
intake record must carry all of them structurally
(mandatory_independent_review_requirements: [{id, mandatory,
enabled}]) with mandatory/enabled exactly True. Disabling,
emptying, omitting or weakening them -- or smuggling an unknown
field such as independent_review_required=false (unknown fields
fail closed) -- fails the gate.

REV018-003 containment + malformed records: intake paths must
resolve inside reviews/intake/<GOV-REV-nnn>/ with no symlink
components below the repo root, no extra files, and the report
is exactly report.md. Records are strict JSON (duplicate keys
and non-finite constants rejected), exact key sets, exact types;
malformed input yields failures, never a crash and never a pass.

Registry files are read-only here (coordinator-owned); a lone
aggregate REV<nnn> placeholder is accepted only while exact-id
sync is pending -- a partial exact sync fails. Exit 0 = PASS,
1 = FAIL, 2 = ERROR (malformed input).
"""
import argparse
import hashlib
import json
import math
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
INTAKE_REQUIRED_FROM = 16  # GOV-REV-016: first intaken review
_FINDING_RE = re.compile(r"^REV(\d{3})-(\d{3})$")
_AGGREGATE_RE = re.compile(r"^REV(\d{3})$")
_REVIEW_RE = re.compile(r"^GOV-REV-(\d{3})$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_SEVERITIES = ("P0", "P1", "P2", "P3")

# REV018-002 canonical minimum mandatory independent-review
# requirements (structural ids; prose in reviews/intake/README.md
# and each stored report). Intake records may add requirements
# but may never disable, empty or drop any of these.
CANONICAL_MANDATORY_REQUIREMENTS = (
    "MIR-001",  # independent adversarial review mandatory at
                # significant checkpoints; implementer != reviewer
    "MIR-002",  # exact finding definitions stored at intake,
                # never redefined / reconstructed from context
    "MIR-003",  # remediation claim requires stored report +
                # digest + inventory matching registry REV ids,
                # checked by this checker in engineering-check
    "MIR-004",  # evidence before claims; NOT_TESTED/UNVERIFIED/
                # BLOCKED never PASS; failing-before recorded
    "MIR-005",  # registry sync is coordinator-owned; packets do
                # not edit registry files to close own findings
)

# REV018-001 canonical pins: review_id -> score, stored-report
# sha256, finding id -> (severity floor, definition sha256).
# Updated only deliberately, in a separately reviewed change,
# when a new independent review is intaken.
CANONICAL_INTAKE_PINS = {
    "GOV-REV-016": {"score": 78,
        "report_sha256": "a16324a52d66bfc09b496e478e6016d1553c0dc342bc0cb2671f316fe8714050",
        "findings": {
            "REV016-001": ("P0", "24ccd7e9f6c083b57e77b7f998e86aa36196291a7c0f50d689537206c19d1f23"),
            "REV016-002": ("P0", "a054392d48144e037773d6eedca567bcbc138ffd1fcd01832960bae5cd42a353"),
            "REV016-003": ("P0", "2b4be982661934ef008bfa85952469fc2afd09f31d0bcece820451d22c7934ea"),
            "REV016-004": ("P1", "b0bdfe2dd308f0e7817f899ea1d43e04d2aa32e0bdadcd7a22414384c1048bbd"),
        }},
    "GOV-REV-017": {"score": 80,
        "report_sha256": "c5ddad713e8104f4c4741d8067b126e6f115ea34d248cb880508cf035cc05ef8",
        "findings": {
            "REV017-001": ("P0", "942f9c7769bdc20d0c60db4a7d4b1d059bb57ecca11adcfc9c1166fcc4a9df52"),
            "REV017-002": ("P0", "38eb8621b8e1614c515688e1644690bef08b34903121b8b9d2ad075f6863e4d0"),
            "REV017-003": ("P1", "0689c8302d837124063ffc671c1e99953bf8347b56a209ee8332afca56d02bc2"),
        }},
    "GOV-REV-018": {"score": 77,
        "report_sha256": "453cc6816240289369d4fd7fc100a3e4a29fb3ea63bdd6b015b655e77d4e5353",
        "findings": {
            "REV018-001": ("P0", "ba30cb75174d2947eae80698e6eda847c0aff00fceaa69c1589fb642a9b50ab4"),
            "REV018-002": ("P0", "e9d32c4a707be56e4aa2ad43bbc506abe6a1bf429020a30001555370368e6aaa"),
            "REV018-003": ("P1", "0d476d77338433f727fb0332a76b3ab6fc2f55a91ad1db87c7f5fdafbcb1e9bf"),
        }},
    "GOV-REV-019": {"score": 79,
        "report_sha256": "39bfe1df663a336397078c57c61d625cec991d7b82eefa37eef6683194677a01",
        "findings": {
            "REV019-001": ("P1", "f20742bc0357b201cd33e3f1b578f632d1f64d2c4c9b2324fd2abba4d19ad629"),
            "REV019-002": ("P0", "74a52d898d1ba057a6b00a56b0f52cb0d2c533cde4db0616f39f82838e7fd218"),
            "REV019-003": ("P0", "478afa1eeaf9ecde30fc9e75e86cb9380c1a77f624328a7f5685aaec7382be13"),
        }},
}

_INTAKE_KEYS = {"review_id", "score", "report", "report_sha256",
                "findings", "mandatory_independent_review_requirements"}
_FINDING_KEYS = {"id", "severity", "definition"}
_REQUIREMENT_KEYS = {"id", "mandatory", "enabled"}


def _strict_json_loads(text):
    """Strict JSON (REV018-003): duplicate keys, NaN/Infinity and
    non-finite floats are rejected, never silently collapsed."""
    def _pairs(pairs):
        out = {}
        for key, val in pairs:
            if key in out:
                raise ValueError(f"duplicate JSON key {key!r}")
            out[key] = val
        return out
    def _constant(name):
        raise ValueError(f"non-finite JSON constant {name}")
    def _float(raw):
        val = float(raw)
        if not math.isfinite(val):
            raise ValueError(f"non-finite JSON number {raw}")
        return val
    return json.loads(text, object_pairs_hook=_pairs,
                      parse_constant=_constant, parse_float=_float)


def _contained(path, parent_resolved):
    """True iff path is not a symlink and resolves directly
    inside parent_resolved (REV018-003 path containment)."""
    return (not path.is_symlink()
            and path.resolve().parent == parent_resolved)


def _check_mandatory_requirements(review_id, value, failures):
    """REV018-002: canonical minimum present, mandatory, enabled."""
    if not isinstance(value, list) or not value:
        failures.append(
            f"{review_id}: mandatory independent-review requirements "
            "must be a non-empty list; disabling/emptying them is "
            "not accepted (REV018-002)")
        return
    seen = {}
    for entry in value:
        if not isinstance(entry, dict) \
                or set(entry) != _REQUIREMENT_KEYS:
            failures.append(
                f"{review_id}: mandatory requirement entries must be "
                "objects with exactly id/mandatory/enabled "
                "(REV018-002)")
            continue
        rid = entry.get("id")
        if not isinstance(rid, str) or not rid.strip():
            failures.append(
                f"{review_id}: mandatory requirement id must be a "
                "non-empty string (REV018-002)")
            continue
        if rid in seen:
            failures.append(
                f"{review_id}: duplicate mandatory requirement {rid}")
        seen[rid] = entry
        if entry.get("mandatory") is not True \
                or entry.get("enabled") is not True:
            failures.append(
                f"{review_id}: mandatory independent-review "
                f"requirement {rid} is disabled/weakened "
                f"(mandatory={entry.get('mandatory')!r}, "
                f"enabled={entry.get('enabled')!r}); explicit "
                "disabling is not accepted (REV018-002)")
    missing = [r for r in CANONICAL_MANDATORY_REQUIREMENTS
               if r not in seen]
    if missing:
        failures.append(
            f"{review_id}: mandatory independent-review requirements "
            f"{missing} missing; the canonical minimum "
            f"{list(CANONICAL_MANDATORY_REQUIREMENTS)} cannot be "
            "emptied or weakened (REV018-002)")


def check(root=ROOT):
    """Return list of failure strings; empty means intake is sound.
    Malformed input fails closed: failures, never an exception."""
    try:
        return _check(Path(root))
    except Exception as e:  # REV018-003: never crash, never pass
        return [f"malformed intake/registry input: "
                f"{type(e).__name__}: {e} (REV018-003)"]


def _check(root):
    failures = []
    root = root.resolve()

    # ---- registry (read-only, coordinator-owned) ----
    registry_path = root / "reviews/findings/registry.json"
    registry_severity = {}
    try:
        if registry_path.is_symlink() or not registry_path.is_file():
            return [f"registry {registry_path} missing or a symlink "
                    "(REV018-003 path containment)"]
        registry = _strict_json_loads(registry_path.read_text())
        if not isinstance(registry, dict) \
                or not isinstance(registry.get("findings"), list):
            return ["registry must be an object with a findings list "
                    "(REV018-003 malformed record)"]
        registry_ids = []
        pending_aggregates = set()
        for entry in registry["findings"]:
            if not isinstance(entry, dict) \
                    or not isinstance(entry.get("id"), str):
                failures.append(
                    "registry finding entries must be objects with a "
                    "string id (REV018-003 malformed record)")
                continue
            registry_ids.append(entry["id"])
            if entry.get("severity") in _SEVERITIES:
                registry_severity[entry["id"]] = entry["severity"]
            if str(entry.get("definition", "")).startswith(
                    "DEFINITION_PENDING") \
                    and entry.get("status") == "OPEN":
                pending_aggregates.add(entry["id"])
    except Exception as e:
        return [f"cannot read registry {registry_path}: {e}"]
    registry_set = set(registry_ids)
    if len(registry_set) != len(registry_ids):
        failures.append("registry contains duplicate finding ids")

    # ---- intake tree containment (REV018-003) ----
    intake_root = root / "reviews/intake"
    if intake_root.is_symlink() or not intake_root.is_dir() \
            or intake_root.resolve() != root / "reviews/intake":
        return failures + [
            "reviews/intake/ missing or escapes the repo via "
            "symlink (REV018-003 path containment); stored reviewer "
            "report + digest + finding inventory are mandatory "
            "(REV016-004)"]
    intake_dirs = []
    for entry in sorted(intake_root.iterdir()):
        if entry.name == "README.md" and entry.is_file() \
                and not entry.is_symlink():
            continue
        if entry.is_symlink() or not entry.is_dir() \
                or not _contained(entry, intake_root.resolve()) \
                or not _REVIEW_RE.match(entry.name):
            failures.append(
                f"reviews/intake/{entry.name}: unexpected or "
                "escaping intake entry; only GOV-REV-<nnn>/ "
                "directories and README.md are allowed "
                "(REV018-003 path containment)")
            continue
        intake_dirs.append(entry)
    if not intake_dirs:
        failures.append(
            "no review intake records under reviews/intake/ "
            "(REV016-004: stored reviewer report + digest + finding "
            "inventory are mandatory)")

    covered = {}           # finding id -> review_id
    intake_by_review = {}  # review number -> {finding ids}
    for review_dir in intake_dirs:
        review_id = review_dir.name
        review_num = int(_REVIEW_RE.match(review_id).group(1))
        if review_num < INTAKE_REQUIRED_FROM:
            failures.append(
                f"{review_id}: intake epoch starts at "
                f"GOV-REV-{INTAKE_REQUIRED_FROM:03d}")
        # exact file set, no symlinks, contained (REV018-003)
        names = sorted(p.name for p in review_dir.iterdir())
        if names != ["intake.json", "report.md"]:
            failures.append(
                f"{review_id}: intake directory must contain exactly "
                f"intake.json and report.md, found {names} "
                "(REV018-003)")
        intake_path = review_dir / "intake.json"
        report_path = review_dir / "report.md"
        for path in (intake_path, report_path):
            if path.is_symlink() or not path.is_file() \
                    or not _contained(path, review_dir.resolve()):
                failures.append(
                    f"{review_id}: {path.name} missing, not a regular "
                    "file, or escapes the intake directory via "
                    "symlink/traversal (REV018-003 path containment)")
        if failures and (not intake_path.is_file()
                         or intake_path.is_symlink()):
            intake_by_review[review_num] = set()
            continue
        try:
            intake = _strict_json_loads(intake_path.read_text())
        except Exception as e:
            failures.append(
                f"{intake_path}: malformed intake.json: {e} "
                "(REV018-003)")
            intake_by_review[review_num] = set()
            continue
        if not isinstance(intake, dict):
            failures.append(f"{intake_path}: intake must be an object")
            intake_by_review[review_num] = set()
            continue
        if set(intake) != _INTAKE_KEYS:
            failures.append(
                f"{review_id}: intake fields must be exactly "
                f"{sorted(_INTAKE_KEYS)}, found {sorted(intake)}; "
                "unknown/missing fields fail closed (REV018-002/"
                "REV018-003)")
        if intake.get("review_id") != review_id:
            failures.append(
                f"{review_id}: review_id {intake.get('review_id')!r} "
                "does not match its intake directory")
        if review_num in intake_by_review:
            failures.append(f"duplicate intake for {review_id}")
        score = intake.get("score")
        if not isinstance(score, int) or isinstance(score, bool) \
                or not 0 <= score <= 100:
            failures.append(
                f"{review_id}: score {score!r} must be an integer "
                "0-100 (REV018-003 malformed record)")
        _check_mandatory_requirements(
            review_id,
            intake.get("mandatory_independent_review_requirements"),
            failures)

        # stored reviewer report: exactly report.md, contained,
        # digest-bound (REV018-003 containment, REV016-004 digest)
        report_text = None
        digest = None
        if intake.get("report") != "report.md":
            failures.append(
                f"{review_id}: report {intake.get('report')!r} must "
                "be exactly 'report.md' inside the intake directory; "
                "traversal/absolute/alternate paths are rejected "
                "(REV018-003 path containment)")
        elif report_path.is_file() and not report_path.is_symlink():
            data = report_path.read_bytes()
            digest = hashlib.sha256(data).hexdigest()
            declared = intake.get("report_sha256")
            if not isinstance(declared, str) \
                    or not _SHA256_RE.match(declared):
                failures.append(
                    f"{review_id}: report_sha256 {declared!r} must be "
                    "a lowercase sha256 hex digest (REV018-003)")
            elif declared != digest:
                failures.append(
                    f"{review_id}: report_sha256 {declared!r} != "
                    f"actual stored report digest {digest} "
                    "(report changed without re-intake)")
            try:
                report_text = data.decode("utf-8")
            except UnicodeDecodeError as e:
                failures.append(
                    f"{review_id}: stored report is not valid UTF-8: "
                    f"{e} (REV018-003 malformed record)")

        findings = intake.get("findings")
        if not isinstance(findings, list) or not findings:
            failures.append(
                f"{review_id}: findings inventory must be a "
                "non-empty list")
            findings = []
        ids = set()
        for finding in findings:
            if not isinstance(finding, dict) \
                    or set(finding) != _FINDING_KEYS:
                failures.append(
                    f"{review_id}: finding inventory entries must be "
                    "objects with exactly id/severity/definition "
                    "(REV018-003 malformed record)")
                continue
            fid = finding.get("id")
            fmatch = _FINDING_RE.match(fid) \
                if isinstance(fid, str) else None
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
            if finding.get("severity") not in _SEVERITIES:
                failures.append(
                    f"{fid}: severity {finding.get('severity')!r} "
                    "is not P0-P3")
            definition = finding.get("definition")
            if not isinstance(definition, str) \
                    or not definition.strip() \
                    or definition != definition.strip():
                failures.append(
                    f"{fid}: definition must be a non-empty string "
                    "without surrounding whitespace (REV018-003)")
            if report_text is not None and (
                    fid not in report_text
                    or str(finding.get("severity")) not in report_text):
                failures.append(
                    f"{fid}: stored reviewer report does not carry "
                    "this finding id/severity; inventory and report "
                    "disagree")
            # registry severity is coordinator-owned: an intake
            # downgrade that disagrees with it fails (REV018-001)
            reg_sev = registry_severity.get(fid)
            if reg_sev is not None \
                    and finding.get("severity") != reg_sev:
                failures.append(
                    f"{fid}: intake severity "
                    f"{finding.get('severity')!r} != registry "
                    f"severity {reg_sev!r}; severity downgrade "
                    "rejected (REV018-001)")
        intake_by_review[review_num] = ids

        # ---- REV018-001 canonical pin authenticity ----
        pin = CANONICAL_INTAKE_PINS.get(review_id)
        if pin is None:
            failures.append(
                f"{review_id}: no canonical pin in "
                "review_intake_check.CANONICAL_INTAKE_PINS; an "
                "unpinned intake cannot authenticate itself -- "
                "pinning a new review is a deliberate, separately "
                "reviewed checker change (REV018-001)")
            continue
        if score != pin["score"]:
            failures.append(
                f"{review_id}: score {score!r} != canonical pinned "
                f"score {pin['score']} (REV018-001 substitution)")
        if digest is not None and digest != pin["report_sha256"]:
            failures.append(
                f"{review_id}: stored report digest {digest} != "
                "canonical pinned report digest "
                f"{pin['report_sha256']}; coordinated report+digest "
                "substitution rejected (REV018-001)")
        if ids != set(pin["findings"]):
            failures.append(
                f"{review_id}: finding inventory {sorted(ids)} != "
                f"canonical pinned findings "
                f"{sorted(pin['findings'])} (REV018-001)")
        for finding in findings:
            if not isinstance(finding, dict):
                continue
            fid = finding.get("id")
            if fid not in pin["findings"]:
                continue
            pin_sev, pin_def = pin["findings"][fid]
            if finding.get("severity") != pin_sev:
                failures.append(
                    f"{fid}: severity {finding.get('severity')!r} "
                    f"!= canonical pinned severity {pin_sev!r}; "
                    "downgrading a pinned finding is rejected "
                    "(REV018-001)")
            definition = finding.get("definition")
            if isinstance(definition, str) and hashlib.sha256(
                    definition.encode()).hexdigest() != pin_def:
                failures.append(
                    f"{fid}: definition does not match the canonical "
                    "pinned definition digest; arbitrary replacement "
                    "definitions are rejected (REV018-001)")

    # every pinned review must still be present (deleting a pinned
    # intake is substitution by omission, REV018-001)
    for pinned_id in sorted(CANONICAL_INTAKE_PINS):
        num = int(_REVIEW_RE.match(pinned_id).group(1))
        if num not in intake_by_review:
            failures.append(
                f"{pinned_id}: canonical pinned intake record is "
                "missing (REV018-001)")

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
        description="Independent-review intake check "
                    "(REV016-004, REV018-001..003)")
    parser.add_argument("--root", default=str(ROOT))
    args = parser.parse_args(argv)
    failures = check(Path(args.root))
    if failures:
        print("review-intake-check: FAIL")
        for failure in failures:
            print(f"  [REV018] {failure}")
        return 1
    print("review-intake-check: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())

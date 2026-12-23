#!/usr/bin/env python3
"""Idempotent finding-registry regeneration/migration (REV013-002 /
REV014-003).

Root cause fixed: regeneration/migration used to append the packet
history note unconditionally, so a second generation changed
registry.json and the anchor, and repeated migration appended
duplicate history entries. Here migration is a pure, idempotent
function: history notes are de-duplicated (first occurrence wins,
order preserved) and a note is appended only when absent.
Generation is deterministic: generate(migrate(x)) applied any
number of times yields byte-identical registry.json, REGISTRY.md
and registry_anchor.json.

The registry files themselves are coordinator-owned; this tool only
writes when explicitly invoked with --write and a directory.
Exit 0 ok / identical, 1 differs (--check), 2 error.
"""
import argparse
import copy
import hashlib
import json
import math
import os
import sys
import tempfile
from pathlib import Path

ANCHOR_NOTE = ("Pins registry+baseline; KRI test pins sha256 of this "
               "anchor file as a separate constant, so coordinated "
               "substitution must also edit that test.")


def strict_json_loads(text):
    """IV-AURA-5: registry JSON is trusted input -- duplicate keys
    and NaN/Infinity are rejected, never silently collapsed into a
    regenerated registry/anchor."""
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


def _validate_finite(obj, path="registry"):
    if isinstance(obj, float) and not math.isfinite(obj):
        raise ValueError(f"{path} contains a non-finite value")
    if isinstance(obj, dict):
        for k, v in obj.items():
            if not isinstance(k, str):
                raise ValueError(f"{path} has a non-string key {k!r}")
            _validate_finite(v, f"{path}.{k}")
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            _validate_finite(v, f"{path}[{i}]")


def _validate_records(records, name):
    if not isinstance(records, list):
        raise ValueError(f"{name} must be a list of records")
    seen = set()
    for rec in records:
        if not isinstance(rec, dict):
            raise ValueError(f"{name} records must be objects")
        rid = rec.get("id")
        if not isinstance(rid, str) or not rid.strip():
            raise ValueError(f"{name} record id must be a non-empty string")
        if rid in seen:
            raise ValueError(f"duplicate {name} id {rid!r}: finding IDs "
                             "are unique and never redefined")
        seen.add(rid)


def _dedupe_notes(notes):
    # IV-AURA-5: notes are a list of strings; a bare string is type
    # confusion (never iterated into characters) and unhashable
    # notes are a clean ValueError, not a crash. Whitespace variants
    # of the same note de-duplicate to the stripped note.
    if notes is None:
        notes = []
    if not isinstance(notes, list) or any(
            not isinstance(n, str) for n in notes):
        raise ValueError("history_notes must be a list of strings")
    out, seen = [], set()
    for note in notes:
        canon = note.strip()
        if canon and canon not in seen:
            seen.add(canon)
            out.append(canon)
    return out


def migrate_registry(registry, note=None):
    """Pure idempotent migration: de-duplicate history notes and
    append `note` only if absent. migrate(migrate(x)) == migrate(x)
    for any note, including a note already present (possibly
    duplicated by a previous non-idempotent migration)."""
    reg = copy.deepcopy(registry)
    if not isinstance(reg, dict):
        raise ValueError("registry must be a JSON object")
    _validate_finite(reg)
    reg.setdefault("registry_version", 2)
    if not isinstance(reg["registry_version"], int) or isinstance(
            reg["registry_version"], bool) or reg["registry_version"] < 1:
        raise ValueError("registry_version must be a positive integer")
    reg.setdefault("findings", [])
    reg.setdefault("superseded_history", [])
    _validate_records(reg["findings"], "findings")
    _validate_records(reg["superseded_history"], "superseded_history")
    notes = _dedupe_notes(reg.get("history_notes"))
    if note is not None:
        if not isinstance(note, str) or not note.strip():
            raise ValueError("history note must be a non-empty string")
        if note.strip() not in notes:
            notes.append(note.strip())
    reg["history_notes"] = notes
    return reg


def _canonical_json(obj):
    _validate_finite(obj)
    return (json.dumps(obj, indent=2, sort_keys=True,
                       ensure_ascii=False, allow_nan=False)
            + "\n").encode("utf-8")


def _render_markdown(reg):
    lines = ["# Finding Registry — canonical (identical in KRI and "
             "AURA; IDs never redefined)",
             "| ID | Definition (exact) | Severity | Status | Regression |",
             "|---|---|---|---|---|"]
    for f in reg.get("findings", []):
        if not isinstance(f, dict):
            continue
        cells = [str(f.get(k, "")).replace("|", "\\|")
                 .replace("\r", " ").replace("\n", " ")
                 for k in ("id", "definition", "severity", "status",
                           "regression")]
        lines.append("| " + " | ".join(cells) + " |")
    if reg.get("superseded_history"):
        lines += ["", "## Superseded history (preserved verbatim)", ""]
        for f in reg["superseded_history"]:
            if isinstance(f, dict):
                lines.append(f"- {f.get('id')}: {f.get('definition')}")
    lines += ["", "## Registry history (append-only)", ""]
    for note in _dedupe_notes(reg.get("history_notes")):
        lines.append(f"- {note}")
    return ("\n".join(lines) + "\n").encode("utf-8")


def generate(registry, baseline, anchor_note=ANCHOR_NOTE):
    """Deterministic {filename: bytes} for registry.json,
    registry_baseline.json, registry_anchor.json, REGISTRY.md.
    Generating twice from the same (migrated) registry is
    byte-identical, anchor included (REV013-002)."""
    if baseline is not None and not isinstance(baseline, dict):
        raise ValueError("registry baseline must be a JSON object")
    if not isinstance(anchor_note, str) or not anchor_note.strip():
        raise ValueError("anchor note must be a non-empty string")
    reg = migrate_registry(registry)
    registry_bytes = _canonical_json(reg)
    baseline_bytes = _canonical_json(baseline or {})
    anchor = {"anchor_version": 1,
              "baseline_sha256": hashlib.sha256(baseline_bytes).hexdigest(),
              "note": anchor_note,
              "registry_sha256": hashlib.sha256(registry_bytes).hexdigest()}
    return {"registry.json": registry_bytes,
            "registry_baseline.json": baseline_bytes,
            "registry_anchor.json": _canonical_json(anchor),
            "REGISTRY.md": _render_markdown(reg)}


def sync_directory(directory, note=None, write=False):
    """Regenerate a registry directory. Returns (changed, files):
    changed lists filenames whose on-disk bytes differ from the
    generated bytes. With write=True the generated bytes are
    written; running sync again then reports no changes."""
    directory = Path(directory)
    registry = strict_json_loads((directory / "registry.json").read_text())
    baseline_path = directory / "registry_baseline.json"
    baseline = strict_json_loads(baseline_path.read_text()) \
        if baseline_path.exists() else {}
    anchor_path = directory / "registry_anchor.json"
    anchor_note = ANCHOR_NOTE
    if anchor_path.exists():
        # IV-AURA-5: a corrupt anchor fails closed; it is never
        # silently regenerated with a default note (tamper masking).
        anchor = strict_json_loads(anchor_path.read_text())
        if not isinstance(anchor, dict):
            raise ValueError("registry anchor must be a JSON object")
        anchor_note = anchor.get("note") or ANCHOR_NOTE
    files = generate(migrate_registry(registry, note=note), baseline,
                     anchor_note=anchor_note)
    changed = []
    for name, data in files.items():
        path = directory / name
        if not path.exists() or path.read_bytes() != data:
            changed.append(name)
            if write:
                fd, tmp = tempfile.mkstemp(dir=directory, suffix=".tmp")
                try:
                    with os.fdopen(fd, "wb") as f:
                        f.write(data); f.flush(); os.fsync(f.fileno())
                    os.replace(tmp, path)
                except BaseException:
                    Path(tmp).unlink(missing_ok=True)
                    raise
    return changed, files


def main(argv=None):
    p = argparse.ArgumentParser(
        description="Idempotent registry regeneration/migration "
                    "(REV013-002/REV014-003)")
    p.add_argument("directory", help="registry directory")
    p.add_argument("--note", default=None,
                   help="history note to append once (idempotent)")
    p.add_argument("--write", action="store_true",
                   help="write generated files (default: check only)")
    a = p.parse_args(argv)
    try:
        changed, _files = sync_directory(a.directory, note=a.note,
                                         write=a.write)
    except (OSError, ValueError) as e:
        print(f"ERROR: {e}")
        return 2
    if changed:
        print(("wrote: " if a.write else "differs: ") + ", ".join(changed))
        return 0 if a.write else 1
    print("registry generation idempotent: no changes")
    return 0


if __name__ == "__main__":
    sys.exit(main())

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
and registry_anchor.json. REV026-003: generation reproduces the
canonical committed format byte-for-byte (indent-1 JSON,
registry key order preserved, baseline/anchor sorted, MD Source
line + rich superseded/legacy history sections from the pinned
template constants below), so a no-change sync of the committed
registry directory is a no-op.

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

# REV026-003 canonical REGISTRY.md template: the committed MD is
# not a pure function of registry.json -- the Source line, the
# superseded-history heading/prose and the legacy history block
# (pre-GOV-EVIDENCE-024 bullets + aggregate placeholder rows) are
# frozen historical prose. They are pinned here as template
# constants so regeneration reproduces the canonical committed
# bytes instead of dropping them (the packet026 sync had to be
# surgical for exactly this reason). A coordinator sync that
# changes that prose must update these constants deliberately in
# the same change; the byte-identical regeneration test fails
# closed on drift. Findings rows, self-canonical superseded
# lines and MD-visible history notes are rendered from data.
CANONICAL_MD_SOURCE_LINE = (
    'Source: GOV-REV-003/004, canonical REV010 per GOV-REV-011/012, '
    'REV012 GOV-EVIDENCE-011, IV-017..IV-023 GOV-EVIDENCE-012, exact '
    'REV013/014 GOV-EVIDENCE-013, IV-024..IV-032 GOV-EVIDENCE-014, '
    'exact REV015 GOV-EVIDENCE-015, exact REV016 GOV-EVIDENCE-016, '
    'exact REV017 GOV-EVIDENCE-017, exact REV018 GOV-EVIDENCE-018, '
    'exact REV019 GOV-EVIDENCE-019, exact REV020/021 '
    'GOV-EVIDENCE-020, exact REV022 GOV-EVIDENCE-022, REV023 '
    'DEFINITION_PENDING GOV-EVIDENCE-024, label-only REV024-001/002 + '
    'REV025-001 + REV026-001/002/003 GOV-EVIDENCE-026, canonical '
    'coordinator sync GOV-EVIDENCE-025 (131 findings) + '
    'GOV-EVIDENCE-026 adjacent-bypass fixes and REV027/OBS027 '
    'DEFINITION_PENDING (132 findings) + GOV-EVIDENCE-027 label-only '
    'REV028-001/002 missing-tests/registry-prose and REV026-003 '
    'regeneration (134 findings) + GOV-EVIDENCE-029 exact REV029-001 '
    'confirmation-rejection and label-only REV030-001 dependency '
    'detection (136 findings, byte-identical KRI/AURA, durable intake '
    'pending, REV030 exact definition pending, closure not claimed) + '
    'GOV-EVIDENCE-030 exact REV030-001 prerequisite-prose detection and '
    'label-only REV031-001 contract freeze (137 findings, byte-identical '
    'KRI/AURA, durable intake pending, REV031 exact definition pending, '
    'closure not claimed) + GOV-EVIDENCE-031 exact REV031-001 '
    'external-contract continuity and REV030-001 adjacent-prose '
    'residuals (137 findings, byte-identical KRI/AURA, durable '
    'intake pending, closure not claimed) + GOV-EVIDENCE-032 '
    'label-only REV033-001 approval binding and REV030-001 '
    'structured-dependency/Sashiko integration (138 findings, '
    'byte-identical KRI/AURA, REV033 exact definition pending, '
    'closure not claimed) + GOV-EVIDENCE-033 exact REV034-001 '
    'Sashiko patch-identity missing/null/ambiguous/duplicate '
    'rejection (139 findings, byte-identical KRI/AURA, durable '
    'intake pending, closure not claimed) + GOV-EVIDENCE-034 '
    'label-only REV035-001 broken framework and REV034-001 '
    'residuals and kernel-build 1/16 PASS note (140 findings, '
    'byte-identical KRI/AURA, REV035 exact definition pending, '
    'closure not claimed). '
    'Status FIXED_PENDING_VERIFICATION until independent re-score; '
    'OPEN = fix not yet present/verified or definition pending.')
CANONICAL_MD_SUPERSEDED_HEADING = (
    '## Superseded history (erroneous submitted REV010 mapping, '
    'preserved verbatim — REV012-003)')
CANONICAL_MD_SUPERSEDED_PROSE = (
    'The GOV-EVIDENCE-010 packet wrongly mapped '
    'REV010-001/005/006/007 and expanded REV010-002; canonical '
    'restoration was then claimed despite the unchanged rejected '
    'registry (REV012-003). The erroneous entries below are '
    'preserved, not deleted; the table above carries the canonical '
    'definitions.')
CANONICAL_MD_LEGACY_HISTORY_LINES = (
    ('- NEW001 original definition (packet003, af38278/9f3ad2c): '
     '"review not bound project/task/criteria" (P1); NEW002 '
     'original: "PASS evidence without command"; NEW003 original: '
     '"criteria change self-review"; NEW004 original: '
     '"VERIFIED_CLOSED without bound PASS evidence". These were '
     'rewritten in c432af6/86e2d5f to the canonical GOV-REV-004 '
     'definitions now in the table, and the originals demoted to '
     'ALT001-ALT004. That rewrite is recorded here permanently; '
     'definitions must never be rewritten again -- corrections '
     'append a new ID and a history entry.'),
    ('- DEF001/DEF003 definitions were expanded and DEF005 '
     'reworded in the same commit.'),
    ('- IV-010/IV-015: OPEN_DESIGN — canonical definitions are '
     'unavailable in this repo (held in a verifier packet) and are '
     'not invented here; awaiting reviewer-issued text.'),
    ('- registry_baseline.json pins sha256(definition) per ID plus '
     'per-record hashes '
     '(definition/severity/regression/fixture_refs) and '
     'superseded-history hashes; registry_anchor.json pins sha256 '
     'of registry.json and registry_baseline.json; the KRI '
     'registry test pins sha256 of the anchor as a separate '
     'constant. Deletion of a finding or history record, '
     'coordinated definition+baseline substitution, and '
     'nonexistent-fixture substitution all fail validation. New '
     'findings append rows + baseline entries + anchor update '
     'only.'),
    ('| REV013 | aggregate DEFINITION_PENDING placeholder '
     '(GOV-EVIDENCE-012), superseded by exact REV013-001..005 in '
     'GOV-EVIDENCE-013 | P0 | SUPERSEDED | none |'),
    ('| REV015 | DEFINITION_PENDING: GOV-REV-015 reviewer '
     'definitions (78/100) unavailable in parent brief, repos and '
     'runtime record at packet014 build; not invented; adjacent '
     'IV-024..IV-032 bypasses fixed pending exact definitions | P0 '
     '| OPEN | none - definition pending |'),
    ('| REV016 | DEFINITION_PENDING: GOV-REV-016 reviewer '
     'definitions unavailable in parent brief, repos and runtime '
     'record at packet015 build; not invented | P0 | OPEN | none - '
     'definition pending |'),
    ('| REV017 | DEFINITION_PENDING: no GOV-REV-017 '
     'report/definitions exist in parent brief, repos, or runtime '
     'DB search (0 rows for REV017) at packet016 build; not '
     'invented | P0 | OPEN | none - definition pending |'),
    ('| REV018 | DEFINITION_PENDING: no GOV-REV-018 '
     'report/definitions exist in parent brief, repos, or runtime '
     'DB search (0 rows for REV018) at packet017 build; not '
     'invented | P0 | OPEN | none - definition pending |'),
    ('| REV019 | DEFINITION_PENDING: no GOV-REV-019 '
     'report/definitions exist yet (packet017/018 re-score '
     'pending) at packet018 build; not invented | P0 | OPEN | none '
     '- definition pending |'),
    ('| REV020 | DEFINITION_PENDING: no GOV-REV-020 '
     'report/definitions exist yet (packet019 re-score pending) at '
     'packet019 build; not invented | P0 | OPEN | none - '
     'definition pending |'),
    ('| REV024 | aggregate DEFINITION_PENDING placeholder '
     '(GOV-EVIDENCE-024), superseded by label-only REV024-001..002 '
     'in GOV-EVIDENCE-026, preserved in canonical sync '
     'GOV-EVIDENCE-025 | P0 | SUPERSEDED | none |'),
    ('| REV025 | aggregate DEFINITION_PENDING placeholder '
     '(GOV-EVIDENCE-024), superseded by label-only REV025-001 in '
     'GOV-EVIDENCE-026, preserved in canonical sync '
     'GOV-EVIDENCE-025 | P0 | SUPERSEDED | none |'),
    ('| REV022 | DEFINITION_PENDING: no GOV-REV-022 '
     'report/definitions exist yet (packet020 re-score pending) at '
     'packet020 build; not invented | P0 | OPEN | none - '
     'definition pending |'),
)

# History notes rendered as MD bullets: the canonical MD carries
# only notes from GOV-EVIDENCE-024 onward (earlier notes live in
# registry.json history_notes only). Notes after the last
# MD-visible note (appended by a later sync) render too; a
# registry with none of these notes renders all its notes.
CANONICAL_MD_VISIBLE_HISTORY_NOTES = (
    ('GOV-EVIDENCE-024: REV024 + REV025 recorded '
     'DEFINITION_PENDING/OPEN (exact definitions not found in '
     'workspace/repos/intake/runtime DB, not invented; REV023 '
     'remains DEFINITION_PENDING). Practical: KRI ground-truth '
     'labelling 0/8 definitive + Phase2 UI test-isolation defect '
     'found; AURA mid-task requirement-change + baseline, '
     'criteria-change restart defect found.'),
    ('GOV-EVIDENCE-024/025/026 (KRI side): REV024-001 history pin, '
     'REV024-002 malformed IDs, REV025-001 evidence '
     'pseudo-contract, REV026-002 quota isolation (branch '
     'fix/gemini-quota-isolation), REV026-003 registry sync '
     'registered individually FIXED_PENDING_VERIFICATION from '
     'parent labels only (exact GOV-REV-024/025/026 definitions '
     'unavailable, not invented; durable intake and coordinator '
     'cross-repo sync pending); REV024/REV025 aggregates preserved '
     'in superseded_history.'),
    ('GOV-EVIDENCE-026 (AURA side): REV024-001/002 + REV025-001 + '
     'REV026-001/003 registered individually '
     'FIXED_PENDING_VERIFICATION from labels only (exact reviewer '
     'definitions unavailable, not invented; label definitions '
     'pinned in review_intake_check '
     'LABEL_REGISTERED_PENDING_INTAKE pending reviewer intake; '
     'aggregate REV024/REV025 placeholders preserved in '
     'superseded_history; REV023 remains DEFINITION_PENDING/OPEN). '
     'History notes digest-pinned append-only and baseline record '
     'hashes verified (REV024-001). Coordinator cross-repo (KRI) '
     'sync pending.'),
    ('GOV-EVIDENCE-025 coordinator registry sync (REV026-003): '
     'diverged KRI/AURA registries (130 findings each; KRI-only '
     'REV026-002, AURA-only REV026-001) merged into one canonical '
     'byte-identical registry, 131 findings; REV024-001/002, '
     'REV025-001, REV026-003 union definitions preserving both '
     'reproduced behaviours, severity the higher of the two '
     'provisional severities; exact GOV-REV-024/025/026 '
     'definitions unavailable, labels only, not invented, closure '
     'not claimed, REVIEW PENDING; history_notes keep shared '
     'prefix plus both KRI-side and AURA-side notes plus this sync '
     'note, append-only pins updated deliberately in both '
     'checkers; REV024/REV025 aggregates preserved in '
     'superseded_history (union).'),
    ('GOV-EVIDENCE-026 coordinator registry sync: REV027 aggregate '
     'registered OPEN/DEFINITION_PENDING from parent label OBS027 '
     '(exact definitions unavailable in any accessible source, not '
     'invented, closure not claimed); adjacent-bypass fixes to '
     'packet025 label fixes landed KRI 4151b55 and AURA 5030f3d '
     'with permanent regression tests; AURA label pin expanded to '
     'full-record digest; canonical registry 132 findings '
     'byte-identical KRI/AURA; REVIEW PENDING'),
)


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
    # Canonical top-level key order (REV026-003): the committed
    # registry.json is registry_version/findings/
    # superseded_history/history_notes; record key order inside
    # findings is preserved exactly as registered. Unknown extra
    # keys keep their input order after the canonical keys.
    ordered = {k: reg[k] for k in ("registry_version", "findings",
                                   "superseded_history",
                                   "history_notes") if k in reg}
    ordered.update({k: v for k, v in reg.items() if k not in ordered})
    return ordered


def _canonical_json(obj, sort_keys=False):
    """Canonical committed JSON bytes (REV026-003): indent 1,
    ensure_ascii (the committed files escape non-ASCII), trailing
    newline. registry.json preserves registered key order;
    baseline/anchor are key-sorted."""
    _validate_finite(obj)
    return (json.dumps(obj, indent=1, sort_keys=sort_keys,
                       ensure_ascii=True, allow_nan=False)
            + "\n").encode("utf-8")


def _md_cell(value):
    return (str(value).replace("|", "\\|")
            .replace("\r", " ").replace("\n", " "))


def _render_markdown(reg):
    """Canonical REGISTRY.md (REV026-003): title + pinned Source
    line, findings table rendered from data, rich superseded
    section (pinned heading/prose + self-canonical superseded
    lines rendered from data), registry history (pinned legacy
    block when the canonical notes are present + MD-visible
    history-note bullets rendered from data)."""
    lines = ["# Finding Registry \u2014 canonical (identical in KRI and "
             "AURA; IDs never redefined)",
             CANONICAL_MD_SOURCE_LINE,
             "| ID | Definition (exact) | Severity | Status | Regression |",
             "|---|---|---|---|---|"]
    for f in reg.get("findings", []):
        if not isinstance(f, dict):
            continue
        cells = [_md_cell(f.get(k, ""))
                 for k in ("id", "definition", "severity", "status",
                           "regression")]
        lines.append("| " + " | ".join(cells) + " |")
    superseded = [f for f in reg.get("superseded_history", [])
                  if isinstance(f, dict)]
    if superseded:
        lines += [CANONICAL_MD_SUPERSEDED_HEADING,
                  CANONICAL_MD_SUPERSEDED_PROSE]
        for f in superseded:
            # Self-canonical supersession (REV010-*): the prior
            # definition of a live finding, preserved verbatim.
            # Aggregate placeholders are in the pinned legacy
            # history block below, exactly as committed.
            if f.get("superseded_by") == f"{f.get('id')} (canonical)":
                lines.append(
                    f"- SUPERSEDED {f.get('id')}: "
                    f'"{f.get("definition")}" ({f.get("severity")}, '
                    f"was {f.get('status')}, regression: "
                    f"{f.get('regression')}) \u2014 "
                    f"{f.get('superseded_reason')}")
    lines += ["", "## Registry history (append-only)"]
    notes = _dedupe_notes(reg.get("history_notes"))
    visible = [n for n in CANONICAL_MD_VISIBLE_HISTORY_NOTES
               if n in notes]
    if visible:
        lines += list(CANONICAL_MD_LEGACY_HISTORY_LINES)
        start = notes.index(visible[-1]) + 1
        render = visible + notes[start:]
    else:
        render = notes
    for note in render:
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
    baseline_bytes = _canonical_json(baseline or {},
                                     sort_keys=True)
    anchor = {"anchor_version": 1,
              "baseline_sha256": hashlib.sha256(baseline_bytes).hexdigest(),
              "note": anchor_note,
              "registry_sha256": hashlib.sha256(registry_bytes).hexdigest()}
    return {"registry.json": registry_bytes,
            "registry_baseline.json": baseline_bytes,
            "registry_anchor.json": _canonical_json(
                anchor, sort_keys=True),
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

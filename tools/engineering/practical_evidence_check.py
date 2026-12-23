#!/usr/bin/env python3
"""Practical-evidence packet completeness check (REV028-001).

ChatGPT's packet028 reproduction failed because the C test sources
referenced by PRACTICAL-021/024 (test_spsc_ring.c, test_v1.c,
test_v2.c) were absent from the packet: the whole
evidence/practical-021/ and evidence/practical-024/ trees were
untracked, so a branch/archive packet silently omitted them while
the reports claiming gcc/test PASS were present.

This checker makes that class fail closed. For every
evidence/practical-*/ directory it requires:
- MANIFEST.sha256 present, well-formed, no duplicates, every
  listed file exists and its sha256 matches;
- manifest completeness: every file in the tree is listed,
  except compiled test binaries (logs/test_* with no extension),
  state/state.lock and __pycache__ -- and no listed file is an
  ELF binary (binaries are rebuilt, never packet evidence);
- every source path referenced by the packet report
  (evidence/PRACTICAL-*.md), driver and logs (src/...,
  baseline/..., verifier/... .c/.h/.py) exists in the tree AND
  is listed in the manifest;
- when run in a git worktree, every manifest-listed file and
  report is tracked by git (an untracked file is exactly what a
  packet/archive omits). In an extracted packet without .git the
  existence+manifest checks still apply.

Exit 0 PASS, 1 violations.
"""
import hashlib
import pathlib
import re
import subprocess
import sys

_REF = re.compile(
    r"(?:practical-\d+/)?((?:src|baseline|verifier)/"
    r"[A-Za-z0-9_./-]+\.(?:c|h|py))")
_MANIFEST_LINE = re.compile(r"^([0-9a-f]{64})  \./(.+)$")


def _excluded(rel):
    parts = rel.parts
    if "__pycache__" in parts:
        return True
    if rel.as_posix() == "state/state.lock":
        return True
    # compiled test binaries: logs/test_* with no extension
    if len(parts) == 2 and parts[0] == "logs" \
            and parts[1].startswith("test_") and "." not in parts[1]:
        return True
    return False


def _is_elf(path):
    try:
        with open(path, "rb") as fh:
            return fh.read(4) == b"\x7fELF"
    except OSError:
        return False


def _tracked_files(root):
    if not (root / ".git").exists():
        return None
    try:
        out = subprocess.run(
            ["git", "-C", str(root), "ls-files", "evidence"],
            capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return None
    if out.returncode != 0:
        return None
    return set(out.stdout.splitlines())


def check(root, tracked="auto"):
    """Return a list of failure strings ([] = PASS).
    tracked: "auto" (git ls-files when .git exists), None (skip
    tracked check, extracted packet), or an explicit set of
    repo-relative tracked paths (tests simulating omission)."""
    root = pathlib.Path(root)
    evidence = root / "evidence"
    failures = []
    if tracked == "auto":
        tracked = _tracked_files(root)
    dirs = sorted(p for p in evidence.glob("practical-*")
                  if p.is_dir()) if evidence.is_dir() else []
    if not dirs:
        return ["no evidence/practical-*/ directories found"]
    for pdir in dirs:
        rel_dir = pdir.relative_to(root).as_posix()
        manifest_path = pdir / "MANIFEST.sha256"
        listed = {}
        if not manifest_path.is_file():
            failures.append(
                f"{rel_dir}: MANIFEST.sha256 missing; referenced "
                "practical sources cannot be proven present in "
                "the packet (REV028-001)")
        else:
            for line in manifest_path.read_text().splitlines():
                if not line.strip():
                    continue
                m = _MANIFEST_LINE.match(line)
                if not m:
                    failures.append(
                        f"{rel_dir}/MANIFEST.sha256: malformed "
                        f"line {line!r}")
                    continue
                digest, rel = m.groups()
                if rel in listed:
                    failures.append(
                        f"{rel_dir}/MANIFEST.sha256: duplicate "
                        f"entry {rel}")
                listed[rel] = digest
                target = pdir / rel
                if not target.is_file():
                    failures.append(
                        f"{rel_dir}: manifest lists missing file "
                        f"{rel} (packet omission, REV028-001)")
                    continue
                actual = hashlib.sha256(
                    target.read_bytes()).hexdigest()
                if actual != digest:
                    failures.append(
                        f"{rel_dir}: manifest sha256 mismatch "
                        f"for {rel}")
                if _is_elf(target):
                    failures.append(
                        f"{rel_dir}: manifest lists ELF binary "
                        f"{rel}; binaries are rebuilt from source, "
                        "never packet evidence")
        # completeness: nothing in the tree is silently unlisted
        for path in sorted(pdir.rglob("*")):
            if not path.is_file():
                continue
            rel = path.relative_to(pdir)
            if rel.as_posix() == "MANIFEST.sha256":
                continue  # a manifest cannot hash itself
            if _excluded(rel):
                if rel.as_posix() in listed:
                    failures.append(
                        f"{rel_dir}: excluded artefact {rel} must "
                        "not be in MANIFEST.sha256")
                continue
            if rel.as_posix() not in listed:
                failures.append(
                    f"{rel_dir}: file {rel.as_posix()} not in "
                    "MANIFEST.sha256 (packet completeness, "
                    "REV028-001)")
        # referenced sources: report + every text file in tree
        refs = set()
        report = evidence / (
            "PRACTICAL-" + pdir.name.split("-", 1)[1] + ".md")
        scan = [report] if report.is_file() else []
        if not report.is_file():
            failures.append(
                f"{rel_dir}: report {report.name} missing")
        scan += [p for p in sorted(pdir.rglob("*"))
                 if p.is_file() and not _excluded(
                     p.relative_to(pdir))
                 and p.suffix in (".md", ".py", ".txt", ".log",
                                  ".json", ".jsonl")]
        for path in scan:
            try:
                text = path.read_text(errors="replace")
            except OSError:
                continue
            # src/aura/... is repo source, not a practical source
            refs.update(r for r in _REF.findall(text)
                        if not r.startswith("src/aura/"))
        for ref in sorted(refs):
            if not (pdir / ref).is_file():
                failures.append(
                    f"{rel_dir}: referenced practical source "
                    f"{ref} missing from packet (REV028-001)")
            elif ref not in listed:
                failures.append(
                    f"{rel_dir}: referenced practical source "
                    f"{ref} not in MANIFEST.sha256 "
                    "(REV028-001)")
        # tracked: untracked == omitted from branch/archive packet
        if tracked is not None:
            want = [f"{rel_dir}/{rel}" for rel in sorted(listed)]
            want.append(f"{rel_dir}/MANIFEST.sha256")
            if report.is_file():
                want.append(report.relative_to(root).as_posix())
            for rel in want:
                if rel not in tracked:
                    failures.append(
                        f"{rel}: not tracked by git; a packet/"
                        "archive would omit it (REV028-001)")
    return failures


def main(argv=None):
    root = pathlib.Path(argv[1]) if argv and len(argv) > 1 \
        else pathlib.Path(__file__).resolve().parents[2]
    failures = check(root)
    for failure in failures:
        print(f"FAIL {failure}")
    if failures:
        print(f"practical-evidence-check: {len(failures)} "
              "failure(s)")
        return 1
    print("practical-evidence-check: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

#!/usr/bin/env python3
"""AI Engineering Operating Framework v1.1.0 - executable quality gate.
Validates an evidence manifest; rejects false completion (F01-F30).
Manifest schema: see docs/engineering/ENGINEERING_FRAMEWORK.md
Exit 0 = PASS, 1 = FAIL (gate violations), 2 = ERROR (malformed input).
"""
import argparse, hashlib, json, math, os, re, shlex, sys, unicodedata
from pathlib import Path

_ZW_KEYS = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff\u00ad"), None)

def _canon_key(k):
    """Canonical declaration key (IV-017/IV-AURA-1/3): NFKC, zero-width
    stripped, camelCase split, non-alphanumeric folded to '_'."""
    if not isinstance(k, str):
        return None
    f = unicodedata.normalize("NFKC", k).translate(_ZW_KEYS)
    spaced = []
    for i, c in enumerate(f):
        if c.isupper() and i and (f[i - 1].islower() or f[i - 1].isdigit()
                                  or (f[i - 1].isupper()
                                      and i + 1 < len(f)
                                      and f[i + 1].islower())):
            spaced.append(" ")
        spaced.append(c)
    return "_".join("".join(c if c.isalnum() else " "
                            for c in "".join(spaced)).lower().split())

def strict_json_loads(text):
    """Trusted JSON load (REV014-001): duplicate keys (exact or
    canonical), NaN/Infinity constants and non-finite floats are
    rejected, never silently collapsed/accepted."""
    _zw = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff\u00ad"), None)
    def _canon(k):
        return _canon_key(k)
    def _pairs(pairs):
        out, seen = {}, set()
        for key, val in pairs:
            if key in out or _canon(key) in seen:
                raise ValueError(f"duplicate JSON key {key!r} (REV014-001)")
            seen.add(_canon(key)); out[key] = val
        return out
    def _constant(name):
        raise ValueError(f"non-finite JSON constant {name} (REV014-001)")
    def _float(raw):
        val = float(raw)
        if not math.isfinite(val):
            raise ValueError(f"non-finite JSON number {raw} (REV014-001)")
        return val
    return json.loads(text, object_pairs_hook=_pairs,
                      parse_constant=_constant, parse_float=_float)

_COUNT_KEYS = {"functions","function_count","count","total","executed",
               "passed","failed","findings_count","lines","line_count",
               "size","size_bytes","bytes","errors","error_count",
               "warnings","warning_count","tests","test_count","files",
               "file_count"}

def _artifact_content_failure(parsed, _depth=0):
    """Trusted artifact schema (REV014-001): non-empty JSON object;
    count-like fields are non-negative integers; no non-finite
    values. {}, [], null, {"functions": -1} never qualify."""
    if _depth == 0 and (not isinstance(parsed, dict) or not parsed):
        return f"artifact JSON must be a non-empty object (REV014-001)"
    if _depth > 100:
        return "artifact JSON nesting too deep (REV014-001)"
    if isinstance(parsed, float) and not math.isfinite(parsed):
        return "artifact contains a non-finite value (REV014-001)"
    if isinstance(parsed, dict):
        for key, val in parsed.items():
            canon = _canon_key(key)
            _is_count = canon in _COUNT_KEYS or (
                canon is not None and (
                    canon.endswith(("_count", "_tests", "_files",
                                    "_lines", "_errors", "_warnings",
                                    "_functions"))
                    or canon.startswith(("num_", "number_of_", "total_",
                                         "count_of_"))))
            if _is_count and not (
                    isinstance(val, int) and not isinstance(val, bool)
                    and val >= 0):
                return (f"artifact field {key!r}={val!r} must be a "
                        "non-negative integer (REV014-001)")
            if canon == "summary" and not (
                    isinstance(val, str) and val.strip()):
                return (f"artifact field {key!r}={val!r} must be a "
                        "non-empty string (REV014-001/IV-AURA-3)")
            if canon == "score" and not (
                    isinstance(val, (int, float))
                    and not isinstance(val, bool)
                    and math.isfinite(val) and val >= 0):
                return (f"artifact field {key!r}={val!r} must be a "
                        "non-negative finite number (IV-AURA-3)")
            if canon == "findings" and not isinstance(val, list):
                return f"artifact field {key!r} must be a list (IV-AURA-3)"
            failure = _artifact_content_failure(val, _depth + 1)
            if failure:
                return failure
    elif isinstance(parsed, list):
        for item in parsed:
            failure = _artifact_content_failure(item, _depth + 1)
            if failure:
                return failure
    return None

STATUSES = {"PASS","FAIL","ERROR","BLOCKED","SKIPPED","NOT_TESTED","TIMED_OUT","CANCELLED","UNVERIFIED","NOT_APPLICABLE"}
FRAMEWORK_VERSION = "1.1.0"
GO_VERDICTS = ("GO", "PASS", "COMPLETE")
# REV018-002 canonical minimum mandatory independent-review
# requirements; must stay identical to
# review_intake_check.CANONICAL_MANDATORY_REQUIREMENTS (sync is
# asserted by test_gov_evidence_018; the gate may not import the
# intake checker -- dependency_check gate independence).
CANONICAL_MANDATORY_REQUIREMENTS = (
    "MIR-001", "MIR-002", "MIR-003", "MIR-004", "MIR-005")
# REV022-006: canonical requirement content is bound, not just
# the ids -- a canonical id carrying a substituted description
# (e.g. "review unnecessary") fails. A description/text/
# requirement field, when present on a canonical entry, must
# equal this exact text.
CANONICAL_MANDATORY_DESCRIPTIONS = {
    "MIR-001": "independent adversarial review mandatory at "
               "significant checkpoints; implementer != reviewer",
    "MIR-002": "exact finding definitions stored at intake, "
               "never redefined / reconstructed from context",
    "MIR-003": "remediation claim requires stored report + "
               "digest + inventory matching registry REV ids, "
               "checked by this checker in engineering-check",
    "MIR-004": "evidence before claims; NOT_TESTED/UNVERIFIED/"
               "BLOCKED never PASS; failing-before recorded",
    "MIR-005": "registry sync is coordinator-owned; packets do "
               "not edit registry files to close own findings",
}
# REV022-002 canonical intake pins, identical to
# review_intake_check.CANONICAL_INTAKE_PINS (sync asserted by
# test_gov_evidence_022; the gate may not import the intake
# checker -- dependency_check gate independence). A durable
# review receipt cannot authenticate itself: fabricated
# finding/severity/score with self-generated hashes, with or
# without a registry, fails against these pins.
CANONICAL_INTAKE_PINS = {'GOV-REV-016': {'findings': {'REV016-001': ('P0',
                                             '24ccd7e9f6c083b57e77b7f998e86aa36196291a7c0f50d689537206c19d1f23'),
                              'REV016-002': ('P0',
                                             'a054392d48144e037773d6eedca567bcbc138ffd1fcd01832960bae5cd42a353'),
                              'REV016-003': ('P0',
                                             '2b4be982661934ef008bfa85952469fc2afd09f31d0bcece820451d22c7934ea'),
                              'REV016-004': ('P1',
                                             'b0bdfe2dd308f0e7817f899ea1d43e04d2aa32e0bdadcd7a22414384c1048bbd')},
                 'report_sha256': 'a16324a52d66bfc09b496e478e6016d1553c0dc342bc0cb2671f316fe8714050',
                 'score': 78},
 'GOV-REV-017': {'findings': {'REV017-001': ('P0',
                                             '942f9c7769bdc20d0c60db4a7d4b1d059bb57ecca11adcfc9c1166fcc4a9df52'),
                              'REV017-002': ('P0',
                                             '38eb8621b8e1614c515688e1644690bef08b34903121b8b9d2ad075f6863e4d0'),
                              'REV017-003': ('P1',
                                             '0689c8302d837124063ffc671c1e99953bf8347b56a209ee8332afca56d02bc2')},
                 'report_sha256': 'c5ddad713e8104f4c4741d8067b126e6f115ea34d248cb880508cf035cc05ef8',
                 'score': 80},
 'GOV-REV-018': {'findings': {'REV018-001': ('P0',
                                             'ba30cb75174d2947eae80698e6eda847c0aff00fceaa69c1589fb642a9b50ab4'),
                              'REV018-002': ('P0',
                                             'e9d32c4a707be56e4aa2ad43bbc506abe6a1bf429020a30001555370368e6aaa'),
                              'REV018-003': ('P1',
                                             '0d476d77338433f727fb0332a76b3ab6fc2f55a91ad1db87c7f5fdafbcb1e9bf')},
                 'report_sha256': '453cc6816240289369d4fd7fc100a3e4a29fb3ea63bdd6b015b655e77d4e5353',
                 'score': 77},
 'GOV-REV-019': {'findings': {'REV019-001': ('P1',
                                             'f20742bc0357b201cd33e3f1b578f632d1f64d2c4c9b2324fd2abba4d19ad629'),
                              'REV019-002': ('P0',
                                             '74a52d898d1ba057a6b00a56b0f52cb0d2c533cde4db0616f39f82838e7fd218'),
                              'REV019-003': ('P0',
                                             '478afa1eeaf9ecde30fc9e75e86cb9380c1a77f624328a7f5685aaec7382be13')},
                 'report_sha256': '39bfe1df663a336397078c57c61d625cec991d7b82eefa37eef6683194677a01',
                 'score': 79},
 'GOV-REV-020': {'findings': {'REV020-001': ('P0',
                                             'fe5f05676b91a88b246814d9b9a2df52e1e3ff084b99748a3edf4c53f85885ce'),
                              'REV020-002': ('P0',
                                             '4a59bb0d6504207d12d1d1c8f8bb566216d71e83845862dd6ba433c2c528692a'),
                              'REV020-003': ('P1',
                                             '35c0ce0cf61e0ca8445fa27a4cc630bf5a220cb2c9580c2368f13379b63bd816'),
                              'REV020-004': ('P1',
                                             'df078616a3360f403043b71056b9bdf0f7df95f64f65119a9811506f2a0a7134')},
                 'report_sha256': '9d5125702af5b5ee6bd286709531ad403d4d74096439f5f0b34d22227e4d3e20',
                 'score': 81},
 'GOV-REV-021': {'findings': {'REV021-001': ('P1',
                                             'e9dfef25f371001afe5a54d3dd2af9e09e8f2f3f03719f437dea636c0aa756ad'),
                              'REV021-002': ('P1',
                                             '1751258a8836ff6e6d42a84f112c4a1334cbc1d4166437a5305f467bbabb0b42'),
                              'REV021-003': ('P0',
                                             '63515845032da5ee4d2d03e0d7da784ff657d789a1a1a0e0eae935a5d0860a4a'),
                              'REV021-004': ('P0',
                                             '648813b0d87d10de18b3e5146876ca84a0bc7ad9ccaf0d59346ef4dd08d13ac8')},
                 'report_sha256': '72c22168b29f491715b813872b7763fb490c08fda6ba856d01d3d648a5e3d986',
                 'score': 82},
 'GOV-REV-022': {'findings': {'REV022-001': ('P0',
                                             '4d44921d0d1164bec5d4fa739a37b15a3c699bff5773279b48a5f9215ccc0490'),
                              'REV022-002': ('P0',
                                             'f07f0920a09fe46f515dc521b3ad3ee87e62ae655cbfe4f9e1d87d2ec900cb51'),
                              'REV022-003': ('P1',
                                             'bf0fc1268ad7f14d4bfa7a88003b4df1920c1e12af1d45308828f52b7e211a5a'),
                              'REV022-004': ('P0',
                                             '1b7132929e2e2b5afdbbc9d10c53f281d2107764c5d646a4a0b51d1c7d105c58'),
                              'REV022-005': ('P0',
                                             '838710982df94d595819d4372c4f76bc5209c2be5bddd6d3b5987dbf448d63ac'),
                              'REV022-006': ('P1',
                                             'e1426ff5ee3f618221df34add975b26e7909fc22cca8067530e407be31a7f065')},
                 'report_sha256': 'c4bda9c03b462601ab178c9963c1d1efb69c3a13839762b27672a48ebe6d0c1c',
                 'score': 83}}

# ---- Dependency-detection hardening (class probe; exact
# REV030-001 definition unavailable, not invented, no closure
# claimed): a dependency declaration must be DETECTED wherever it
# is declared (task/claim/manifest, alias keys, nested execution/
# contract containers) and must resolve to exactly one task whose
# verification is current. Previously (KRI) no task-graph check
# existed at all and (AURA) F28 saw only exact `deps` on tasks with
# exact lowercase active statuses, last-duplicate-wins resolution:
# self/circular deps, alias-key deps, claim/manifest deps,
# superseded/stale-flagged or old-criteria verified deps, and
# status-case variants all passed a GO manifest undetected.
_DEP_ALIAS_KEYS = {"deps", "dependencies", "depends_on",
                   "dependency", "prerequisites", "prerequisite"}


def _dep_canon_key(k):
    if not isinstance(k, str):
        return ""
    import unicodedata as _ud
    _zw = dict.fromkeys(
        map(ord, "​‌‍⁠﻿­"), None)
    s = _ud.normalize("NFKC", k).translate(_zw)
    s = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", s)
    return re.sub(r"[^a-z0-9]+", "_", s.lower()).strip("_")


def _dependency_graph_violations(m, code):
    """Detect malformed/unresolved/unverified dependency
    declarations in tasks, PASS claims and the manifest itself."""
    out = []

    def flag(msg):
        out.append((code, msg))

    tasks_raw = m.get("tasks")
    if tasks_raw is not None and not isinstance(tasks_raw, list):
        flag("tasks must be a list; dependency graph cannot be "
             "established")
        tasks_raw = []
    tasks = [t for t in (tasks_raw or []) if isinstance(t, dict)]
    claims = [c for c in (m.get("claims") or [])
              if isinstance(c, dict)] \
        if isinstance(m.get("claims"), list) else []
    claim_ids = {c.get("id") for c in claims
                 if isinstance(c.get("id"), str)}

    def declarations(rec, nested=False):
        """[(key, value)] dep declarations on a record; alias keys
        are the same declaration, never silently dropped. Nested
        execution/contract containers count for tasks."""
        found = []
        for k, val in rec.items():
            if _dep_canon_key(k) in _DEP_ALIAS_KEYS:
                found.append((k, val))
            elif nested and _dep_canon_key(k) in (
                    "execution", "contract", "task_contract") \
                    and isinstance(val, dict):
                for k2, val2 in val.items():
                    if _dep_canon_key(k2) in _DEP_ALIAS_KEYS:
                        found.append((f"{k}.{k2}", val2))
        return found

    def resolve(dep):
        """Exactly-one task for dep, else (None, reason). Exact id,
        or qualified workflow:id matching workflow + short id.
        Suffix-only matches never resolve; duplicate short ids
        across workflows are ambiguous, never last-wins."""
        cands = [t for t in tasks if t.get("id") == dep]
        if not cands and ":" in dep:
            wf, _, short = dep.partition(":")
            cands = [t for t in tasks if t.get("id") == short and
                     (t.get("workflow_id") or t.get("workflow"))
                     == wf]
        if len(cands) == 1:
            return cands[0], None
        if not cands:
            return None, "does not resolve to any manifest task"
        return None, (f"is ambiguous: {len(cands)} manifest tasks "
                      "share that identity")

    def dep_qualified(dep_task):
        """Verified means exact status and current: superseded /
        stale-flagged / old-criteria verification never qualifies
        new work, nor does verification borrowed from another
        project/commit/claim."""
        if dep_task.get("status") != "verified":
            return f"status {dep_task.get('status')!r} is not verified"
        for f in ("superseded", "stale_criteria", "stale_artifact",
                  "invalidated"):
            if dep_task.get(f):
                return f"verified but {f} is set"
        if isinstance(dep_task.get("criteria_version"), int) and \
                isinstance(m.get("criteria_version"), int) and \
                dep_task["criteria_version"] != \
                m["criteria_version"]:
            return ("verified under criteria_version "
                    f"{dep_task['criteria_version']} != manifest "
                    f"{m['criteria_version']}")
        for f in ("project", "commit"):
            if dep_task.get(f) is not None and \
                    m.get(f) is not None and \
                    dep_task[f] != m[f]:
                return (f"verified for {f} {dep_task[f]!r} != "
                        f"manifest {m[f]!r}")
        if dep_task.get("claim_id") is not None and \
                dep_task["claim_id"] not in claim_ids:
            return (f"verified for claim "
                    f"{dep_task['claim_id']!r}, not a manifest claim")
        return None

    def check(owner_label, owner_id, rec, active, nested=False):
        """Validate one owner's dep declarations; return resolved
        dep tasks (for cycle detection)."""
        resolved = []
        seen_lists = []
        for key, val in declarations(rec, nested=nested):
            if not isinstance(val, list) or any(
                    not isinstance(d, str) or not d or
                    d != d.strip() for d in val):
                flag(f"{owner_label} {key} must be a list of exact "
                     f"task-id strings, got {val!r}; malformed "
                     "dependency declarations fail closed")
                continue
            if len(val) != len(set(val)):
                flag(f"{owner_label} {key} contains duplicate "
                     f"dependencies {val!r}")
            seen_lists.append(set(val))
            for dep in val:
                if owner_id is not None and dep == owner_id:
                    flag(f"{owner_label} depends on itself "
                         f"({dep!r}); self-dependency never "
                         "qualifies")
                    continue
                dep_task, err = resolve(dep)
                if err:
                    if active:
                        flag(f"{owner_label} dependency {dep!r} "
                             f"{err}; an undeclared/non-existent "
                             "dependency never qualifies")
                    continue
                resolved.append(dep_task)
                if active:
                    why = dep_qualified(dep_task)
                    if why:
                        flag(f"{owner_label} dependency {dep!r} "
                             f"not qualified: {why}")
        if len(seen_lists) > 1 and \
                any(s != seen_lists[0] for s in seen_lists[1:]):
            flag(f"{owner_label} dependency aliases disagree "
                 f"{[sorted(s) for s in seen_lists]}; ambiguous "
                 "dependency identity fails closed")
        return resolved

    # Task graph: active = running/done/verified in any case or
    # padding (a case variant must not hide an active dependent),
    # while qualification above requires exact "verified".
    graph = {}
    for t in tasks:
        status = t.get("status")
        active = isinstance(status, str) and \
            status.strip().lower() in ("running", "done",
                                       "verified", "complete",
                                       "completed", "pass")
        tid = t.get("id") if isinstance(t.get("id"), str) else None
        graph[id(t)] = check(f"task {tid!r}", tid, t, active,
                             nested=True)
    # Circular dependencies can never complete, whatever the
    # declared statuses (a verified cycle is forged order).
    state, stack = {}, []

    def visit(t):
        state[id(t)] = 1
        stack.append(t)
        for dep_task in graph.get(id(t), []):
            if state.get(id(dep_task)) == 1:
                cyc = stack[stack.index(dep_task):] + [dep_task]
                flag("circular dependency: " + " -> ".join(
                    str(x.get("id")) for x in cyc))
            elif state.get(id(dep_task), 0) == 0:
                visit(dep_task)
        stack.pop()
        state[id(t)] = 2

    for t in tasks:
        if state.get(id(t), 0) == 0:
            visit(t)
    # PASS claims and a GO manifest qualify only on verified deps.
    for c in claims:
        status = c.get("status")
        active = isinstance(status, str) and \
            status.strip().upper() == "PASS"
        check(f"claim {c.get('id')!r}", c.get("id"), c, active)
    verdict = m.get("verdict")
    check("manifest", m.get("task_id"), m,
          isinstance(verdict, str) and
          verdict.strip().upper() in ("GO", "PASS", "COMPLETE",
                                      "CONDITIONAL GO"))
    return out


def validate(m, base_dir=None):
    """Return list of (code, message) violations."""
    v = []
    if not isinstance(m, dict):
        return [("ERROR","manifest must be a JSON object")]
    _dep_v = _dependency_graph_violations(m, "F28")
    commit = m.get("commit"); claims = m.get("claims") or []
    evidence = m.get("evidence") or []; findings = m.get("findings") or []
    review = m.get("review") or {}; approvals = m.get("approvals") or {}
    metrics = m.get("metrics") or {}; execution = m.get("execution") or {}

    # ---- DEF001-005 hardening (validator bypass fixes) ----
    # DEF002: type confusion must be a violation, never a crash
    for key, typ in (("claims",list),("evidence",list),("findings",list),
                     ("review",dict),("approvals",dict),("metrics",dict),
                     ("execution",dict),("acceptance_criteria",dict),("progress",dict),
                     ("tasks",list),("submissions",list)):
        if m.get(key) is not None and not isinstance(m[key], typ):
            v.append(("DEF002", f"{key} must be a {typ.__name__}"))
            if key == "acceptance_criteria" and m[key]:
                # REV021-003: criteria list/string at manifest
                # level exists outside any immutable contract
                v.append(("REV021-003", "manifest acceptance "
                          "criteria exist outside the immutable "
                          "contract; criteria outside the "
                          "contract never qualify"))
    for key in ("claims","evidence","findings","tasks","submissions"):
        if isinstance(m.get(key), list):
            for i,it in enumerate(m[key]):
                if not isinstance(it, dict):
                    v.append(("DEF002", f"{key}[{i}] must be an object"))
    if v: return v
    v.extend(_dep_v)

    # ---- REV024-002 malformed IDs + REV025-001 evidence
    # pseudo-contract. IDs are canonical or they fail closed:
    # a string equal to its stripped, NFKC-normalised,
    # zero-width-free form (whitespace-padded, fullwidth and
    # zero-width variant ids are malformed, never silently
    # normalised into a different identity). Duplicate ids under
    # canonical equivalence (case/whitespace/zero-width/fullwidth
    # variants of one id) are ambiguous binding and fail, as do
    # duplicate evidence_id references. Wrong-type ids are
    # already DEF002/NEW002 below; they are flagged here too
    # wherever an id is present.
    def _canon_id(x):
        if not isinstance(x, str):
            return None
        folded = unicodedata.normalize("NFKC", x).translate(
            _ZW_KEYS).strip().casefold()
        # Adjacent probe: punctuation-separator variants
        # (E-1 / E_1 / E.1 / E:1) are one canonical identity;
        # duplicate binding under separator folding fails.
        return re.sub(r"[-_./:]+", "-", folded)
    def _id_canonical(x):
        # Adjacent probe: internal whitespace/control characters
        # and non-ASCII (homoglyph) ids are malformed, not merely
        # padded/fullwidth/zero-width variants. Canonical ids are
        # ASCII alphanumerics plus . _ : / - separators, starting
        # alphanumeric (E1, decision-1, w1:analysis, MIR-001).
        return isinstance(x, str) and bool(
            re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/-]*", x))
    def _check_ids(label, items):
        seen = {}
        for it in items:
            if not isinstance(it, dict) or "id" not in it:
                continue
            iid = it.get("id")
            if not _id_canonical(iid):
                v.append(("REV024-002",
                          f"{label} id {iid!r} is not canonical "
                          "(non-string, empty, whitespace-padded, "
                          "fullwidth or zero-width variant ids "
                          "fail closed, REV024-002)"))
                continue
            key = _canon_id(iid)
            if key in seen:
                v.append(("REV024-002",
                          f"duplicate {label} id {iid!r} "
                          f"(canonical duplicate of "
                          f"{seen[key]!r}); case/whitespace/"
                          "zero-width/fullwidth duplicate ids "
                          "are ambiguous binding (REV024-002)"))
            seen.setdefault(key, iid)
    _check_ids("claim", claims)
    _check_ids("evidence", evidence)
    _check_ids("finding", findings)
    _check_ids("task", [t for t in (m.get("tasks") or [])
                        if isinstance(t, dict)])
    # Adjacent probe: id-variant keys (ID/Id/...) on claim/
    # evidence/finding/task items are malformed identities, never
    # a silently ignored second id field.
    for _label, _items in (("claim", claims), ("evidence", evidence),
                           ("finding", findings),
                           ("task", [t for t in (m.get("tasks") or [])
                                     if isinstance(t, dict)])):
        for _it in _items:
            if isinstance(_it, dict):
                for _k in _it:
                    if _canon_key(_k) == "id" and _k != "id":
                        v.append(("REV024-002",
                                  f"{_label} id declared under "
                                  f"variant key {_k!r}; canonical "
                                  "id key only (REV024-002)"))
    # Adjacent probe: every id-reference list anywhere in the
    # manifest (evidence_ids / resolution_evidence_ids /
    # finding_ids / deps / dependencies, any container) carries
    # canonical, duplicate-free references; a bare string is a
    # malformed reference list, and a reference that matches a
    # known id only under canonical folding (case/separator
    # variant) is a malformed variant reference, never silently
    # resolved to that id. Negative-probe snapshots are exact
    # state records, handled by their own lossless rules.
    _known_ids = {
        "evidence": {e.get("id") for e in evidence
                     if isinstance(e, dict)
                     and isinstance(e.get("id"), str)},
        "task": {t.get("id") for t in (m.get("tasks") or [])
                 if isinstance(t, dict)
                 and isinstance(t.get("id"), str)}}
    _ref_list_kinds = {"evidence_ids": "evidence",
                       "resolution_evidence_ids": "evidence",
                       "finding_ids": None, "deps": "task",
                       "dependencies": "task"}
    _ref_stack = [(m, "manifest")]; _ref_seen = set()
    while _ref_stack:
        _node, _path = _ref_stack.pop()
        if isinstance(_node, (dict, list)):
            if id(_node) in _ref_seen:
                continue
            _ref_seen.add(id(_node))
        if isinstance(_node, dict):
            for _k, _val in _node.items():
                _ck = _canon_key(_k)
                if _path == "manifest" and _ck == "negative_probes":
                    continue
                if _ck in _ref_list_kinds:
                    if not isinstance(_val, list):
                        v.append(("REV024-002",
                                  f"{_path}.{_k} must be a list of "
                                  "canonical id references "
                                  "(REV024-002)"))
                        continue
                    _seen_refs = {}
                    _known = _known_ids.get(_ref_list_kinds[_ck]) \
                        or set()
                    _known_canon = {_canon_id(x): x for x in _known}
                    for _ref in _val:
                        if not _id_canonical(_ref):
                            v.append(("REV024-002",
                                      f"{_path}.{_k} reference "
                                      f"{_ref!r} is not canonical "
                                      "(REV024-002)"))
                            continue
                        _key = _canon_id(_ref)
                        if _key in _seen_refs:
                            v.append(("REV024-002",
                                      f"{_path}.{_k} duplicate "
                                      f"reference {_ref!r} "
                                      "(REV024-002)"))
                        _seen_refs.setdefault(_key, _ref)
                        if _known and _ref not in _known \
                                and _key in _known_canon:
                            v.append(("REV024-002",
                                      f"{_path}.{_k} reference "
                                      f"{_ref!r} is a canonical "
                                      "variant of known id "
                                      f"{_known_canon[_key]!r}; exact "
                                      "id reference required "
                                      "(REV024-002)"))
                    continue
                _ref_stack.append((_val, f"{_path}.{_k}"))
        elif isinstance(_node, list):
            for _i, _item in enumerate(_node):
                _ref_stack.append((_item, f"{_path}[{_i}]"))
    # Adjacent probe: decision identity is canonical wherever it
    # is declared (claim/evidence/task/finding/review/approvals),
    # not only in review/approvals sections.
    _dec_stack = [(m, "manifest")]; _dec_seen = set()
    while _dec_stack:
        _node, _path = _dec_stack.pop()
        if isinstance(_node, (dict, list)):
            if id(_node) in _dec_seen:
                continue
            _dec_seen.add(id(_node))
        if isinstance(_node, dict):
            for _k, _val in _node.items():
                _ck = _canon_key(_k)
                if _path == "manifest" and _ck == "negative_probes":
                    continue
                if _ck in ("decision_id", "human_decision_id") \
                        and _val is not None \
                        and not _id_canonical(_val):
                    v.append(("REV024-002",
                              f"{_path}.{_k} {_val!r} is not a "
                              "canonical id (REV024-002)"))
                _dec_stack.append((_val, f"{_path}.{_k}"))
        elif isinstance(_node, list):
            for _i, _item in enumerate(_node):
                _dec_stack.append((_item, f"{_path}[{_i}]"))
    for sect_name, sect in (("review", review),
                            ("approvals", approvals)):
        if isinstance(sect, dict) and "id" in sect \
                and sect["id"] is not None \
                and not _id_canonical(sect["id"]):
            v.append(("REV024-002",
                      f"{sect_name} id {sect['id']!r} is not a "
                      "canonical id (REV024-002)"))
    # REV025-001: evidence must never declare the contract it is
    # judged against. A contract declaration (task_contract /
    # contract aliases, required_outputs/output_contract,
    # acceptance_criteria, or a measurement spec) inside any
    # evidence record -- top-level, or nested under an "evidence"
    # key in a claim/task/manifest, at any depth -- is a
    # pseudo-contract: not pre-declared, never satisfying any
    # contract requirement, and no longer silently accepted.
    # Contract requirements are satisfiable only by the
    # pre-declared manifest/claim/task contract (REV019-002/
    # REV021-003 blocks below).
    # Adjacent probe: the same declaration under criteria
    # aliases (criteria/acceptance/criteria_list/...), spec
    # aliases (measurement_spec/contract_spec/...), or in
    # non-evidence locations (review/approvals/execution/
    # metrics/output/evidence_records/findings) was silently
    # accepted. Declaration keys are therefore recognised by
    # class -- any *_contract key, every criteria alias the
    # gate/engine recognise elsewhere, output-requirement and
    # measurement-spec aliases -- and scanned manifest-wide.
    # Legitimate locations stay legitimate: contract keys and
    # criteria/output/measurement mirrors at the top level of
    # the manifest/claim/task containers, the inside of a
    # legitimate container contract, and negative-probe
    # snapshots (exact state records, own lossless rules).
    _contract_keys = {"task_contract", "pre_execution_contract",
                      "execution_contract", "outcome_contract",
                      "deliverable_contract", "contract"}
    _criteria_decl_keys = {
        "acceptance_criteria", "criteria", "acceptance",
        "criteria_list", "acceptance_criteria_list",
        "acceptance_requirements",
        "acceptance_criteria_requirements"}
    _output_decl_keys = {"required_outputs", "required_output",
                         "output_contract", "output_requirements",
                         "deliverable_requirements"}
    _spec_decl_keys = {"measurement_spec",
                       "measurement_specification",
                       "contract_spec", "contract_specification",
                       "task_specification", "output_spec"}
    def _is_contract_decl(ck, val, in_evidence):
        if ck is None:
            return False
        if ck in _contract_keys or ck in _criteria_decl_keys \
                or ck in _output_decl_keys \
                or ck in _spec_decl_keys:
            return True
        _tokens = ck.split("_")
        if "contract" in _tokens and not ck.endswith(
                ("_hash", "_digest", "_id")):
            return True
        if ck == "measurement":
            # a measurement spec (object/list/text declaration),
            # not a scalar measured result
            return isinstance(val, (dict, list, str))
        if in_evidence and ck in ("requirements", "deliverables",
                                  "spec"):
            return True
        return False
    _containers = {id(m)} | {id(c) for c in claims
                             if isinstance(c, dict)} \
        | {id(t) for t in (m.get("tasks") or [])
           if isinstance(t, dict)}
    _pseudo_stack = [(m, "manifest", False)]
    _pseudo_seen = set()
    while _pseudo_stack:
        _node, _path, _in_ev = _pseudo_stack.pop()
        if isinstance(_node, (dict, list)):
            if id(_node) in _pseudo_seen:
                continue
            _pseudo_seen.add(id(_node))
        if isinstance(_node, dict):
            _is_container = id(_node) in _containers
            for _k, _val in _node.items():
                _ck = _canon_key(_k)
                if _path == "manifest" and _ck == "negative_probes":
                    continue
                _child_ev = _in_ev or _ck in (
                    "evidence", "evidence_records", "output")
                if _is_container and _ck in _contract_keys:
                    continue  # legitimate pre-declared contract
                if _is_container and _is_contract_decl(
                        _ck, _val, False):
                    # container mirror (criteria/output/
                    # measurement): judged by REV019-002/
                    # REV021-003/REV022-004 below, not pseudo;
                    # still scan inside for nested declarations
                    _pseudo_stack.append(
                        (_val, f"{_path}.{_k}", _child_ev))
                    continue
                if _is_contract_decl(_ck, _val, _in_ev):
                    v.append(("REV025-001",
                              f"{_path}.{_k} declares a contract "
                              "outside the pre-declared "
                              "manifest/claim/task contract; a "
                              "pseudo-contract is not "
                              "pre-declared, satisfies no contract "
                              "requirement and fails closed "
                              "(REV025-001)"))
                _pseudo_stack.append(
                    (_val, f"{_path}.{_k}", _child_ev))
        elif isinstance(_node, list):
            for _i, _item in enumerate(_node):
                _pseudo_stack.append(
                    (_item, f"{_path}[{_i}]", _in_ev))

    # ---- REV018-002 / REV020-003 mandatory independent review
    # cannot be neutralised, including adjacent bypasses:
    # explicitly disabling it (review_required=false or any
    # canonical-key variant, non-bool included, at ANY nesting
    # depth) is a violation whatever the verdict/review state;
    # waived/exempt/skip/optional variants set true likewise.
    # A GO/PASS/COMPLETE manifest, a completed review, a
    # review_required declaration, or a declared review-policy
    # section must carry the canonical minimum MIR-001..MIR-005
    # structurally -- omitting the mandatory-requirements list
    # is not accepted. Every occurrence of the list (snake_case,
    # camelCase or any canonical variant, at any depth) must
    # carry the full canonical minimum, each entry mandatory and
    # enabled and not waived; an empty camelCase variant beside
    # a valid snake_case list still fails.
    # REV022-006 scope/content: presence counts only in scope --
    # at the manifest root or in a root review-policy section.
    # A requirements list inside an unrelated evidence/claim/
    # nested object grants no presence. Canonical ids with
    # substituted descriptions, and a policy section carrying
    # required/mandatory/enabled != true, fail.
    _disable_keys = {"review_required", "independent_review_required",
                     "mandatory_independent_review",
                     "independent_review_mandatory",
                     "mandatory_review", "review_mandatory",
                     "review_is_required",
                     "requires_independent_review",
                     "requires_review"}
    _waive_keys = {"waived", "waiver", "review_waived",
                   "independent_review_waived",
                   "mandatory_review_waived", "review_waiver",
                   "exempt", "exemption", "review_exempt",
                   "independent_review_exempt", "skip_review",
                   "review_skipped", "review_optional",
                   "optional_review", "bypass_review",
                   "review_bypassed", "review_disabled",
                   "independent_review_disabled"}
    _policy_keys = {"review_policy", "independent_review_policy",
                    "mandatory_review_policy",
                    "mandatory_independent_review_policy"}
    _req_list_keys = {"mandatory_independent_review_requirements",
                      "mandatory_review_requirements",
                      "independent_review_requirements"}
    _policy_occurrences = []   # (where, value, in_scope)
    _policy_sections = []      # where strings lacking a list
    _review_required_declared = []
    def _scan_disable(root_node, where):
        # iterative, no depth cap (REV020-003 deeply nested
        # disabling field); visited-set guards cyclic structures
        # (node, where, is_in_scope_container, is_policy_section)
        _stack = [(root_node, where, True, False)]
        _seen_ids = set()
        while _stack:
            _node, _where, _in_scope, _is_policy = _stack.pop()
            if isinstance(_node, (dict, list)):
                # REV022-006: scope is part of identity -- the
                # same object referenced in and out of scope
                # must record both occurrences
                _seen_key = (id(_node), _in_scope, _is_policy)
                if _seen_key in _seen_ids:
                    continue
                _seen_ids.add(_seen_key)
            if isinstance(_node, dict):
                if _is_policy:
                    for _k, _val in _node.items():
                        if _canon_key(_k) in {
                                "required", "mandatory", "enabled"} \
                                and _val is not True:
                            v.append(("REV022-006",
                                      f"{_where} policy section "
                                      f"{_k}={_val!r} disables "
                                      "mandatory independent "
                                      "review; a required=false "
                                      "policy section is not "
                                      "accepted (REV022-006)"))
                            v.append(("REV020-003",
                                      f"{_where} policy section "
                                      f"{_k}={_val!r} disables "
                                      "mandatory independent "
                                      "review (REV020-003)"))
                _canon_keys = {_canon_key(_k) for _k in _node}
                if _canon_keys & _policy_keys:
                    for _k, _val in _node.items():
                        if _canon_key(_k) in _policy_keys and not (
                                isinstance(_val, dict) and (
                                    {_canon_key(_k2)
                                     for _k2 in _val}
                                    & _req_list_keys)):
                            _policy_sections.append(
                                f"{_where}.{_k}")
                for _k, _val in _node.items():
                    _ck = _canon_key(_k)
                    if _ck in _disable_keys:
                        if _val is True:
                            _review_required_declared.append(_where)
                        else:
                            v.append(("REV018-002",
                                      f"{_where} {_k}={_val!r} "
                                      "explicitly disables "
                                      "mandatory independent "
                                      "review; not accepted"))
                            v.append(("REV020-003",
                                      f"{_where} {_k}={_val!r} "
                                      "explicitly disables "
                                      "mandatory independent "
                                      "review at any nesting depth; "
                                      "not accepted (REV020-003)"))
                    if _ck in _waive_keys and _val is not False:
                        v.append(("REV020-003",
                                  f"{_where} {_k}={_val!r} waives/"
                                  "exempts mandatory independent "
                                  "review; not accepted "
                                  "(REV020-003)"))
                    if _ck in _req_list_keys:
                        _policy_occurrences.append(
                            (f"{_where}.{_k}", _val, _in_scope))
                    _stack.append((
                        _val, f"{_where}.{_k}",
                        _in_scope and _where == "manifest"
                        and _ck in _policy_keys,
                        _ck in _policy_keys))
            elif isinstance(_node, list):
                for _i, _item in enumerate(_node):
                    _stack.append((_item, f"{_where}[{_i}]",
                                   False, False))
    _scan_disable(m, "manifest")
    for _k, _val in review.items():
        if _canon_key(_k) in {"required", "mandatory", "enabled"} \
                and _val is not True:
            v.append(("REV018-002",
                      f"review {_k}={_val!r} explicitly disables "
                      "mandatory independent review; not accepted"))
            v.append(("REV020-003",
                      f"review {_k}={_val!r} explicitly disables "
                      "mandatory independent review; not accepted "
                      "(REV020-003)"))
    def _check_req_list(where, reqs):
        if not isinstance(reqs, list) or not reqs:
            v.append(("REV018-002",
                      f"{where} mandatory independent-review "
                      "requirements emptied/disabled; canonical "
                      "minimum "
                      f"{list(CANONICAL_MANDATORY_REQUIREMENTS)} "
                      "cannot be neutralised"))
            v.append(("REV020-003",
                      f"{where} mandatory-requirements list is "
                      "empty/malformed (including camelCase "
                      "variants); canonical minimum "
                      f"{list(CANONICAL_MANDATORY_REQUIREMENTS)} "
                      "is mandatory (REV020-003)"))
            return
        _seen = {}
        for _e in reqs:
            if not isinstance(_e, dict) \
                    or not isinstance(_e.get("id"), str) \
                    or not _e["id"].strip():
                v.append(("REV018-002",
                          "mandatory requirement entries must be "
                          "objects with a string id"))
                continue
            if _e["id"] in _seen:
                v.append(("REV018-002",
                          f"duplicate mandatory requirement "
                          f"{_e['id']}"))
            _seen[_e["id"]] = _e
            _extra = {_canon_key(_k) for _k in _e} - {
                "id", "mandatory", "enabled", "description",
                "text", "requirement"}
            _waived_extra = {_k for _k in _extra
                             if _k in _waive_keys}
            if _extra - _waive_keys:
                v.append(("REV020-003",
                          f"mandatory requirement {_e['id']} "
                          f"carries unknown field(s) "
                          f"{sorted(_extra - _waive_keys)}; "
                          "unknown weakening fields fail closed "
                          "(REV020-003)"))
            if _e.get("mandatory") is not True \
                    or _e.get("enabled") is not True:
                v.append(("REV018-002",
                          f"mandatory independent-review "
                          f"requirement {_e['id']} disabled/"
                          "weakened; not accepted"))
            # waived=true (any variant) on a mandatory
            # requirement is caught by the waive scan above;
            # entry-level check keeps the exact id in the
            # violation even if the scan shape changes.
            for _k, _val in _e.items():
                if _canon_key(_k) in _waive_keys \
                        and _val is not False:
                    v.append(("REV020-003",
                              f"mandatory requirement {_e['id']} "
                              f"is waived ({_k}={_val!r}); a "
                              "mandatory requirement cannot be "
                              "waived (REV020-003)"))
            # REV022-006: canonical content bound by id
            _descs = [_val for _k, _val in _e.items()
                      if _canon_key(_k) in (
                          "description", "text", "requirement")]
            if _descs and (len(set(map(repr, _descs))) != 1
                           or not isinstance(_descs[0], str)
                           or (_e["id"] in
                               CANONICAL_MANDATORY_DESCRIPTIONS
                               and _descs[0] !=
                               CANONICAL_MANDATORY_DESCRIPTIONS[
                                   _e["id"]])):
                v.append(("REV022-006",
                          f"mandatory requirement {_e['id']} "
                          f"description {_descs!r} does not match "
                          "the canonical requirement content; "
                          "canonical ids with substituted "
                          "descriptions are rejected "
                          "(REV022-006)"))
        _missing = [r for r in CANONICAL_MANDATORY_REQUIREMENTS
                    if r not in _seen]
        if _missing:
            v.append(("REV018-002",
                      f"mandatory independent-review "
                      f"requirements {_missing} missing; "
                      "canonical minimum cannot be weakened"))
            v.append(("REV020-003",
                      f"{where} mandatory-requirements list "
                      f"omits {_missing}; canonical minimum "
                      "cannot be weakened (REV020-003)"))
    for _where, _reqs, _in_scope in _policy_occurrences:
        _check_req_list(_where, _reqs)
    _verdict_norm = str(m.get("verdict") or "").strip().upper()
    _review_status_norm = str(review.get("status") or "") \
        .strip().upper()
    _policy_required = (
        _verdict_norm in ("GO", "PASS", "COMPLETE")
        or _review_status_norm == "COMPLETED"
        or bool(_review_required_declared)
        or bool(_policy_sections)
        or bool(_policy_occurrences))
    # REV022-006: only an in-scope occurrence (manifest root or
    # root review-policy section) counts for presence; every
    # occurrence is still validated full-canonical above, so an
    # out-of-scope list cannot smuggle a weakened one either.
    if _policy_required and not any(
            _in_scope for _w, _r, _in_scope
            in _policy_occurrences):
        v.append(("REV020-003",
                  "mandatory independent-review requirements "
                  "list omitted; a GO/completed-review manifest "
                  "must carry the canonical minimum "
                  f"{list(CANONICAL_MANDATORY_REQUIREMENTS)} "
                  "structurally (REV020-003)"))
        v.append(("REV022-006",
                  "mandatory independent-review requirements "
                  "list is absent in scope (manifest root or "
                  "root review-policy section); a list inside "
                  "an unrelated evidence/claim/nested object "
                  "grants no presence (REV022-006)"))
    for _where in _policy_sections:
        v.append(("REV020-003",
                  f"{_where} review-policy section omits the "
                  "mandatory-requirements list; canonical "
                  "minimum "
                  f"{list(CANONICAL_MANDATORY_REQUIREMENTS)} "
                  "is mandatory (REV020-003)"))

    # ---- REV020-002 manifest intake reference must establish
    # durable receipt: supplying the correct publicly available
    # pinned reference (review id / report path / report sha256)
    # grants no coverage by itself. Any manifest declaration
    # claiming review-intake coverage must resolve, relative to
    # the manifest base directory (or an ancestor repo root), to
    # the actual stored reviews/intake/<GOV-REV-nnn>/intake.json
    # + report.md, non-symlink, digest-bound and inventory-
    # matching. With the actual report removed, the reference
    # fails closed. No base_dir means receipt cannot be
    # established and also fails closed.
    # REV022-002: the stored receipt itself cannot authenticate
    # itself -- score, report digest and every finding's
    # severity/definition must match CANONICAL_INTAKE_PINS in
    # gate code. Invented finding/severity/score=100 with
    # self-generated hashes and no registry, including via an
    # absolute path, fails; absolute/non-canonical report paths
    # are rejected outright.
    _intake_ref_keys = {
        "intake", "review_intake", "intake_reference",
        "review_intake_reference", "intake_record",
        "review_intake_record", "intake_coverage",
        "review_coverage", "durable_receipt", "review_receipt",
        "intake_receipt", "review_intake_receipt"}
    _intake_decls = []
    def _collect_intake(node, where):
        _stack = [(node, where)]; _seen_ids = set()
        while _stack:
            _node, _where = _stack.pop()
            if isinstance(_node, (dict, list)):
                if id(_node) in _seen_ids:
                    continue
                _seen_ids.add(id(_node))
            if isinstance(_node, dict):
                _grouped = {}
                for _k, _val in _node.items():
                    _ck = _canon_key(_k)
                    if _ck in _intake_ref_keys:
                        for _item in (_val if isinstance(
                                _val, list) else [_val]):
                            _intake_decls.append(
                                (f"{_where}.{_k}", _item))
                    elif _ck and (_ck.startswith("intake_")
                                  or _ck.startswith(
                                      "review_intake_")):
                        _grouped[_ck] = _val
                    _stack.append((_val, f"{_where}.{_k}"))
                if _grouped:
                    _intake_decls.append((_where, {
                        "review_id": _grouped.get(
                            "intake_review_id",
                            _grouped.get("review_intake_id",
                                         _grouped.get(
                                             "intake_id"))),
                        "report": _grouped.get(
                            "intake_report",
                            _grouped.get("intake_report_path",
                                         _grouped.get(
                                             "review_intake_path"))),
                        "report_sha256": _grouped.get(
                            "intake_report_sha256",
                            _grouped.get(
                                "review_intake_report_sha256",
                                _grouped.get("intake_sha256"))),
                        "findings": _grouped.get(
                            "intake_findings",
                            _grouped.get("intake_finding_ids"))}))
            elif isinstance(_node, list):
                for _i, _item in enumerate(_node):
                    _stack.append((_item, f"{_where}[{_i}]"))
    _collect_intake(m, "manifest")
    def _intake_fail(where, msg):
        v.append(("REV020-002",
                  f"{where} intake reference {msg}; a pinned "
                  "reference alone grants no coverage -- durable "
                  "receipt (actual stored intake.json + report.md, "
                  "digest-bound) is mandatory (REV020-002)"))
    def _intake_fail22(where, msg):
        _intake_fail(where, msg)
        v.append(("REV022-002",
                  f"{where} intake reference {msg}; a durable "
                  "review receipt cannot authenticate itself -- "
                  "fabricated finding/severity/score with "
                  "self-generated hashes is rejected against "
                  "the canonical intake pins (REV022-002)"))
    for _where, _decl in _intake_decls:
        _decl_dict = _decl if isinstance(_decl, dict) else {}
        _decl_str = _decl if isinstance(_decl, str) else None
        if not isinstance(_decl, (dict, str)) or (
                isinstance(_decl, str) and not _decl.strip()):
            _intake_fail(_where, f"{_decl!r} is malformed")
            continue
        def _dget(*names):
            for _k, _val in _decl_dict.items():
                if _canon_key(_k) in names and _val is not None:
                    return _val
            return None
        _report_decl = _dget("report", "report_path", "path",
                             "intake_path", "reference", "ref",
                             "location") or _decl_str
        _review_id = _dget("review_id", "id", "review",
                           "intake_review_id")
        if isinstance(_review_id, str) and _review_id.strip() \
                and not re.fullmatch(r"GOV-REV-\d{3}", _review_id):
            # REV024-002: a declared review id must be canonical
            # exactly; whitespace/case variants are malformed,
            # never strip-normalised into a pinned review.
            v.append(("REV024-002",
                      f"{_where} intake review_id "
                      f"{_review_id!r} is not a canonical "
                      "GOV-REV-<nnn> id (REV024-002)"))
            _review_id = None
        elif not (isinstance(_review_id, str) and re.fullmatch(
                r"GOV-REV-\d{3}", _review_id)):
            _m_id = re.search(r"GOV-REV-\d{3}",
                              str(_report_decl or ""))
            _review_id = _m_id.group(0) if _m_id else None
        if _review_id is None:
            _intake_fail(_where,
                         "does not identify a GOV-REV-<nnn> review")
            continue
        _pin = CANONICAL_INTAKE_PINS.get(_review_id)
        if _pin is None:
            _intake_fail22(
                _where,
                f"for {_review_id} has no canonical intake pin; "
                "an unpinned receipt cannot authenticate itself")
            continue
        if isinstance(_report_decl, str) and (
                os.path.isabs(_report_decl.strip())
                or "/" in _report_decl.strip()
                or "\\" in _report_decl.strip()) and \
                _report_decl.strip() != (
                    f"reviews/intake/{_review_id}/report.md"):
            _intake_fail22(
                _where,
                f"for {_review_id} report path "
                f"{_report_decl!r} is not the canonical relative "
                f"reviews/intake/{_review_id}/report.md; "
                "absolute/traversal/alternate paths are rejected")
            continue
        _declared_digest = _dget("report_sha256", "sha256",
                                 "digest", "intake_report_sha256")
        if _declared_digest is not None and not (
                isinstance(_declared_digest, str)
                and re.fullmatch(r"[0-9a-fA-F]{64}",
                                 _declared_digest)):
            _intake_fail(_where,
                         f"report digest {_declared_digest!r} "
                         "is not a sha256 digest")
            continue
        # locate the actual stored receipt
        _receipt_dir = None
        _candidates = []
        if base_dir:
            _base = Path(base_dir)
            for _root in [_base] + list(_base.parents):
                _candidates.append(
                    _root / "reviews" / "intake" / _review_id)
        for _cand in _candidates:
            if _cand.is_dir() and not _cand.is_symlink():
                _receipt_dir = _cand
                break
        if _receipt_dir is None:
            _intake_fail(
                _where,
                f"for {_review_id} has no actual stored report "
                "under reviews/intake/"
                f"{_review_id}/ relative to the manifest base")
            continue
        # containment: reviews/intake/<id> components, no symlinks
        _parts_ok = True
        _cur = _receipt_dir.parent.parent.parent
        for _part in ("reviews", "intake", _review_id):
            _cur = _cur / _part
            if _cur.is_symlink() or not _cur.is_dir():
                _parts_ok = False
        _intake_path = _receipt_dir / "intake.json"
        _report_path = _receipt_dir / "report.md"
        if not _parts_ok or _intake_path.is_symlink() \
                or _report_path.is_symlink() \
                or not _intake_path.is_file() \
                or not _report_path.is_file():
            _intake_fail(
                _where,
                f"for {_review_id} stored intake.json/report.md "
                "missing or escaping via symlink")
            continue
        try:
            _stored = strict_json_loads(
                _intake_path.read_text(encoding="utf-8"))
            _report_bytes = _report_path.read_bytes()
        except Exception as _e:
            _intake_fail(_where,
                         f"for {_review_id} stored receipt is "
                         f"malformed: {_e}")
            continue
        _actual_digest = hashlib.sha256(_report_bytes).hexdigest()
        if not isinstance(_stored, dict) \
                or _stored.get("review_id") != _review_id \
                or _stored.get("report") != "report.md" \
                or _stored.get("report_sha256") != _actual_digest:
            _intake_fail(
                _where,
                f"for {_review_id} stored intake record does "
                "not bind the actual report digest")
            continue
        # REV022-002 pin binding of the stored receipt itself
        _stored_findings = _stored.get("findings") \
            if isinstance(_stored, dict) else None
        _pin_ok = (
            isinstance(_stored, dict)
            and set(_stored) == {
                "review_id", "score", "report", "report_sha256",
                "findings",
                "mandatory_independent_review_requirements"}
            and sorted(x.name for x in _receipt_dir.iterdir())
            == ["intake.json", "report.md"]
            and _stored.get("score") == _pin["score"]
            and _actual_digest == _pin["report_sha256"]
            and isinstance(_stored_findings, list)
            and len(_stored_findings) == len(_pin["findings"])
            and all(
                isinstance(_f, dict)
                and set(_f) == {"id", "severity", "definition"}
                and _f.get("id") in _pin["findings"]
                and _f.get("severity")
                == _pin["findings"][_f["id"]][0]
                and isinstance(_f.get("definition"), str)
                and hashlib.sha256(
                    _f["definition"].encode()).hexdigest()
                == _pin["findings"][_f["id"]][1]
                for _f in _stored_findings)
            and {_f.get("id") for _f in _stored_findings
                 if isinstance(_f, dict)}
            == set(_pin["findings"]))
        _mir = _stored.get(
            "mandatory_independent_review_requirements") \
            if isinstance(_stored, dict) else None
        if not isinstance(_mir, list) or not _mir or any(
                not isinstance(_e, dict)
                or set(_e) != {"id", "mandatory", "enabled"}
                or _e.get("mandatory") is not True
                or _e.get("enabled") is not True
                for _e in _mir) or not set(
                    CANONICAL_MANDATORY_REQUIREMENTS) <= {
                        _e.get("id") for _e in _mir
                        if isinstance(_e, dict)}:
            _pin_ok = False
        if not _pin_ok:
            _intake_fail22(
                _where,
                f"for {_review_id} stored receipt does not "
                "match the canonical pinned score/report/"
                "finding severity+definition inventory")
            continue
        if _declared_digest is not None and \
                _declared_digest.lower() != _actual_digest:
            _intake_fail22(
                _where,
                f"for {_review_id} declared digest does not "
                "match the actual stored report")
            continue
        _declared_score = _dget("score")
        if _declared_score is not None and \
                _declared_score != _stored.get("score"):
            _intake_fail22(_where,
                         f"for {_review_id} declared score "
                         "does not match the stored intake record")
            continue
        _declared_findings = _dget("findings", "finding_ids",
                                   "covered_findings",
                                   "intake_findings")
        if _declared_findings is not None:
            _stored_ids = {
                _f.get("id") for _f in
                (_stored.get("findings") or [])
                if isinstance(_f, dict)}
            _want_ids = set()
            _malformed = False; _pin_mismatch = False
            if not isinstance(_declared_findings, list):
                _malformed = True
            else:
                for _f in _declared_findings:
                    if isinstance(_f, str):
                        # REV024-002: declared finding ids must
                        # be canonical and unique; whitespace/
                        # case/duplicate variants fail closed.
                        if not re.fullmatch(
                                r"REV\d{3}-\d{3}", _f) \
                                or _f in _want_ids:
                            _malformed = True
                            v.append(("REV024-002",
                                      f"{_where} declared "
                                      f"finding id {_f!r} is "
                                      "malformed or duplicate "
                                      "(REV024-002)"))
                        _want_ids.add(_f)
                    elif isinstance(_f, dict) and isinstance(
                            _f.get("id"), str):
                        if not re.fullmatch(
                                r"REV\d{3}-\d{3}", _f["id"]) \
                                or _f["id"] in _want_ids:
                            _malformed = True
                            v.append(("REV024-002",
                                      f"{_where} declared "
                                      f"finding id "
                                      f"{_f['id']!r} is malformed "
                                      "or duplicate "
                                      "(REV024-002)"))
                        _want_ids.add(_f["id"])
                        _pf = _pin["findings"].get(_f["id"])
                        if _pf is None or (
                                "severity" in _f
                                and _f["severity"] != _pf[0]) or (
                                "definition" in _f and (
                                    not isinstance(
                                        _f["definition"], str)
                                    or hashlib.sha256(
                                        _f["definition"].encode()
                                    ).hexdigest() != _pf[1])):
                            _malformed = True; _pin_mismatch = True
                    else:
                        _malformed = True
            if _malformed or not _want_ids \
                    or not _want_ids <= _stored_ids:
                (_intake_fail22 if _pin_mismatch
                 else _intake_fail)(
                    _where,
                    f"for {_review_id} declared finding "
                    f"coverage {sorted(_want_ids)} is not in "
                    "the stored intake inventory "
                    f"{sorted(x for x in _stored_ids if x)}")

    # ---- REV009/IV hardening: unicode identity + type confusion ----
    # IV-001: NFKC + zero-width stripping for every identity field, so a
    # fullwidth / zero-width maker cannot pose as an independent reviewer.
    import unicodedata as _ud
    _ZW = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff\u00ad"), None)
    def _idn(x):
        return _ud.normalize("NFKC", x).translate(_ZW).strip().lower() if isinstance(x, str) else x
    if isinstance(m.get("implementer"), str): m["implementer"] = _idn(m["implementer"])
    if isinstance(m.get("implementer_aliases"), list):
        m["implementer_aliases"] = [_idn(a) if isinstance(a, str) else a
                                    for a in m["implementer_aliases"]]
    for _sect in (review, approvals):
        for _k in ("verifier", "reviewer", "approver", "human", "human_approver"):
            if isinstance(_sect.get(_k), str): _sect[_k] = _idn(_sect[_k])
    for _f in findings:
        for _k in ("accepted_by", "closed_by"):
            if isinstance(_f.get(_k), str): _f[_k] = _idn(_f[_k])
    _ac_early = m.get("acceptance_criteria") if isinstance(m.get("acceptance_criteria"), dict) else {}
    if isinstance(_ac_early.get("change_reviewed_by"), str):
        _ac_early["change_reviewed_by"] = _idn(_ac_early["change_reviewed_by"])
    # IV-014: malformed typed fields are violations, never TypeError crashes
    for _c in claims:
        for _k in ("status", "kind"):
            if _k in _c and not isinstance(_c[_k], str):
                v.append(("NEW010", "malformed typed field")); v.append(("DEF002", f"claim {_c.get('id')} {_k} must be a string")); _c[_k] = ""
        if isinstance(_c.get("required_levels"), list):
            if any(not isinstance(x, str) for x in _c["required_levels"]):
                v.append(("NEW010", "malformed typed field")); v.append(("DEF002", f"claim {_c.get('id')} required_levels must be list of strings"))
            _c["required_levels"] = [x for x in _c["required_levels"] if isinstance(x, str)]
    for _e in evidence:
        for _k in ("result", "level", "integration_level", "dependency_mode",
                   "status", "execution_status", "provider"):
            if _k in _e and _e[_k] is not None and not isinstance(_e[_k], str):
                v.append(("NEW010", "malformed typed field")); v.append(("DEF002", f"evidence {_e.get('id')} {_k} must be a string")); _e[_k] = ""
        for _k in ("criteria_hash", "criteria_revision", "contract_id",
                   "project", "task_id", "commit"):
            if _k in _e and _e[_k] is not None and not isinstance(_e[_k], str):
                v.append(("NEW010", "malformed typed field")); v.append(("DEF002", f"evidence {_e.get('id')} {_k} must be a string")); _e[_k] = None
    for _f in findings:
        for _k in ("severity", "status"):
            if _k in _f and not isinstance(_f[_k], str):
                v.append(("NEW010", "malformed typed field")); v.append(("DEF002", f"finding {_f.get('id')} {_k} must be a string")); _f[_k] = ""
    for _k in ("hash", "current_hash", "revision", "baseline_hash"):
        if _k in _ac_early and _ac_early[_k] is not None and not isinstance(_ac_early[_k], str):
            v.append(("NEW010", "malformed typed field")); v.append(("DEF002", f"acceptance_criteria.{_k} must be a string")); _ac_early[_k] = None
    for _sect in (review,):
        for _k in ("criteria_hash", "criteria_revision", "contract_id",
                   "project", "task_id", "commit"):
            if _k in _sect and _sect[_k] is not None and not isinstance(_sect[_k], str):
                v.append(("NEW010", "malformed typed field")); v.append(("DEF002", f"review {_k} must be a string")); _sect[_k] = None
    for _sect in (metrics, execution, m.get("progress") or {}):
        if isinstance(_sect, dict):
            for _k, _val in list(_sect.items()):
                if _val is not None and _val != "N/A" and _k in (
                        "executed", "passed", "failed", "builds_executed",
                        "success_rate_percent", "build_success_rate_percent",
                        "budget_used", "budget_limit", "previous_budget_used",
                        "consecutive_failed_corrections", "max_failed_corrections",
                        "numerator", "denominator", "percent") and (
                        isinstance(_val, bool)
                        or not isinstance(_val, (int, float))
                        or not math.isfinite(_val)):
                    v.append(("DEF004", f"{_k} must be a finite number")); v.append(("NEW010", f"{_k} malformed numeric type")); _sect[_k] = None
    # DEF003: normalize case/whitespace so verdict/severity/mode/identity
    # checks cannot be evaded (" go ", "p0", " Mock ", " Muse ")
    def _norm(x): return x.strip().upper() if isinstance(x,str) else x
    def _low(x): return x.strip().lower() if isinstance(x,str) else x
    # REV010-001: spaced/hyphenated statuses normalise to underscored
    # form so "NOT TESTED" / "IN PROGRESS" cannot evade failure checks.
    def _norm_status(x):
        # IV-020 canonical: NFKC, zero-width stripped, punctuation folds
        if not isinstance(x,str): return x
        _f=_ud.normalize("NFKC",x).translate(_ZW)
        _n="_".join("".join(c if c.isalnum() else " " for c in _f).upper().split())
        return {"NOTTESTED":"NOT_TESTED","INPROGRESS":"IN_PROGRESS","TIMEDOUT":"TIMED_OUT","NOTRUN":"NOT_RUN","NOGO":"NO_GO"}.get(_n.replace("_",""),_n)
    def _mocklike(prov):
        # IV-020 token-canonical mock provider identity
        if not isinstance(prov,str): return False
        _f=_ud.normalize("NFKC",prov).translate(_ZW)
        _t="".join(c if c.isalnum() else " " for c in _f).lower().split()
        return bool(set(_t)&{"mock","synthetic","fake","stub","simulated","simulation","dummy","testdouble","double"}) or "".join(_t) in {"mock","synthetic","fake","stub","simulated","simulation","dummy","testdouble","double"}
    def _providers(rec,_d=0):
        # IV-AURA-1: canonical provider key variants count
        if _d>50: return
        if isinstance(rec,dict):
            for _k,_val in rec.items():
                _ck=_canon_key(_k)
                if _ck in ("provider","provider_name","provider_id",
                           "provider_type","llm_provider","model_provider",
                           "ai_provider","service_provider") or (
                        _ck and _ck.endswith("_provider")):
                    yield _val
                yield from _providers(_val,_d+1)
        elif isinstance(rec,list):
            for _i in rec: yield from _providers(_i,_d+1)
    if isinstance(m.get("verdict"),str): m["verdict"]=_norm(m["verdict"])
    for c in claims:
        if isinstance(c.get("status"),str): c["status"]=_norm_status(c["status"])
        if isinstance(c.get("kind"),str): c["kind"]=_low(c["kind"])
        if isinstance(c.get("required_levels"),list):
            c["required_levels"]=[_norm(x) for x in c["required_levels"]]
    for e in evidence:
        for k in ("level","integration_level"):
            if isinstance(e.get(k),str): e[k]=_norm(e[k])
        if isinstance(e.get("result"),str): e["result"]=_norm_status(e["result"])
        for k in ("status","execution_status","state"):
            if isinstance(e.get(k),str): e[k]=_norm_status(e[k])
        if isinstance(e.get("dependency_mode"),str): e["dependency_mode"]=_low(e["dependency_mode"])
    for f in findings:
        if isinstance(f.get("severity"),str): f["severity"]=_norm(f["severity"])
        if isinstance(f.get("status"),str): f["status"]=_norm_status(f["status"])
    if isinstance(review.get("status"),str): review["status"]=_norm_status(review["status"])
    if isinstance(execution.get("state"),str): execution["state"]=_norm_status(execution["state"])
    # ---- GOV-REV-005 remaining-hole hardening (existing registry IDs) ----
    # DEF004: mandatory is True unless explicitly False; null/0/""/[]/non-bool
    # is mandatory (and a type violation), never a silent opt-out.
    def _mandatory(c):
        return c.get("mandatory", True) is not False
    def _requires_real(c):
        return c.get("requires_real", False) is not False and "requires_real" in c
    def _blank_str(x): return not (isinstance(x,str) and x.strip())
    for c in claims:
        if "mandatory" in c and not isinstance(c["mandatory"],bool):
            v.append(("DEF002", f"claim {c.get('id')} mandatory must be a boolean"))
        if "requires_real" in c and not isinstance(c["requires_real"],bool):
            v.append(("DEF002", f"claim {c.get('id')} requires_real must be a boolean"))
        if c.get("required_levels") is not None and (
                not isinstance(c["required_levels"],list)
                or any(not isinstance(x,str) for x in c["required_levels"])):
            v.append(("DEF002", f"claim {c.get('id')} required_levels must be list of strings"))
            c["required_levels"]=[]
        if "status" in c and not isinstance(c["status"],str):
            v.append(("DEF002", f"claim {c.get('id')} status must be a string")); c["status"]=""
    for e in evidence:
        if "result" in e and not isinstance(e["result"],str):
            v.append(("DEF002", f"evidence {e.get('id')} result must be a string")); e["result"]=""
        for k in ("started","completed"):
            if e.get(k) is not None and not (isinstance(e[k],(int,float)) and not isinstance(e[k],bool) and math.isfinite(e[k])):
                v.append(("DEF002", f"evidence {e.get('id')} {k} must be a finite number")); e[k]=None
    for f in findings:
        for k in ("severity","status"):
            if k in f and not isinstance(f[k],str):
                v.append(("DEF002", f"finding {f.get('id')} {k} must be a string")); f[k]=""
        for k in ("closed_by","accepted_by","verification_evidence_id"):
            if k in f and f[k] is not None and _blank_str(f[k]):
                v.append(("DEF002", f"finding {f.get('id')} {k} must be a non-empty string"))
        rid=f.get("resolution_evidence_ids")
        if rid is not None and (not isinstance(rid,list) or any(_blank_str(x) for x in rid)):
            v.append(("DEF002", f"finding {f.get('id')} resolution_evidence_ids must be list of non-empty strings"))
            f["resolution_evidence_ids"]=[]
    # identity fields: list/dict/number identities are not identities
    if "implementer" in m and _blank_str(m.get("implementer")):
        v.append(("DEF002","implementer must be a non-empty string")); m["implementer"]=""
    if m.get("implementer_aliases") is not None:
        al=m["implementer_aliases"]
        if not isinstance(al,list) or any(_blank_str(a) for a in al):
            v.append(("DEF002","implementer_aliases must be list of non-empty strings"))
            m["implementer_aliases"]=[a for a in al if isinstance(a,str)] if isinstance(al,list) else []
    for role in ("verifier","reviewer","approver"):
        for sect in (approvals,review):
            if role in sect and sect[role] is not None and _blank_str(sect[role]):
                v.append(("DEF002", f"{role} identity must be a non-empty string"))
    _ac=m.get("acceptance_criteria") or {}
    if "change_reviewed_by" in _ac and _ac["change_reviewed_by"] is not None and _blank_str(_ac["change_reviewed_by"]):
        v.append(("DEF002","change_reviewed_by must be a non-empty string"))
    if "weakened_during_implementation" in _ac and not isinstance(_ac["weakened_during_implementation"],bool):
        v.append(("DEF002","weakened_during_implementation must be a boolean"))
    # binding identifiers must be non-empty strings when present
    for k in ("commit","project","task_id","contract_id"):
        if k in m and m[k] is not None and _blank_str(m[k]):
            v.append(("DEF002", f"manifest {k} must be a non-empty string"))
    for k in ("hash","current_hash","revision","baseline_hash"):
        if k in _ac and _ac[k] is not None and _blank_str(_ac[k]):
            v.append(("DEF002", f"acceptance_criteria.{k} must be a non-empty string"))
    for sect,keys in ((metrics,("passed","failed")),
                      (execution,("consecutive_failed_corrections","max_failed_corrections",
                                  "budget_used","budget_limit","previous_budget_used"))):
        for k in keys:
            val=sect.get(k)
            if val is not None and not (isinstance(val,(int,float)) and not isinstance(val,bool) and math.isfinite(val)):
                v.append(("DEF004", f"{k} must be a finite number")); sect[k]=None
    if m.get("overall_score") is not None and not (
            isinstance(m["overall_score"],(int,float)) and not isinstance(m["overall_score"],bool)
            and math.isfinite(m["overall_score"]) and 0<=m["overall_score"]<=100):
        v.append(("DEF002","overall_score must be a number 0-100")); m["overall_score"]=None
    if m.get("generated_at") is not None and not (
            isinstance(m["generated_at"],(int,float)) and not isinstance(m["generated_at"],bool)):
        v.append(("DEF002","generated_at must be a number")); m["generated_at"]=None
    for t in (m.get("tasks") or []):
        if isinstance(t,dict):
            if t.get("deps") is not None and (not isinstance(t["deps"],list) or any(not isinstance(d,str) for d in t["deps"])):
                v.append(("DEF002", f"task {t.get('id')} deps must be list of strings")); t["deps"]=[]
            if t.get("lease_expires") is not None and not (
                    isinstance(t["lease_expires"],(int,float)) and not isinstance(t["lease_expires"],bool)):
                v.append(("DEF002", f"task {t.get('id')} lease_expires must be a number")); t["lease_expires"]=None
    for sub in (m.get("submissions") or []):
        if isinstance(sub,dict) and sub.get("idempotency_key") is not None and not isinstance(sub["idempotency_key"],str):
            v.append(("DEF002","idempotency_key must be a string")); sub["idempotency_key"]=repr(sub["idempotency_key"])
    # DEF001: empty / claim-free manifest cannot PASS; verdict must be known
    if not commit: v.append(("DEF001","manifest missing commit"))
    if m.get("verdict") not in ("GO","CONDITIONAL GO","NO-GO","PASS","COMPLETE","FAIL","BLOCKED"):
        v.append(("DEF001", f"missing/unknown verdict {m.get('verdict')!r}"))
    if not claims: v.append(("DEF001","manifest has no claims"))
    # DEF004: numeric sanity - bool/NaN/inf/negative/string counts rejected
    def _num(x): return isinstance(x,(int,float)) and not isinstance(x,bool) and math.isfinite(x)
    for sect in (metrics, execution, m.get("progress") or {}):
        for k,val in sect.items():
            if k in ("success", "human_approved", "human_approval_required",
                     "interrupted"):
                continue
            if isinstance(val,bool) or (isinstance(val,(int,float)) and not math.isfinite(val)):
                v.append(("DEF004", f"non-finite/bool numeric {k}={val!r}"))
    for k in ("executed","passed","failed","builds_executed"):
        val=metrics.get(k)
        if val is not None and (not _num(val) or val<0):
            v.append(("DEF004", f"metrics.{k} must be a non-negative number"))
    for k in ("success_rate_percent","build_success_rate_percent"):
        val=metrics.get(k)
        if val is not None and val!="N/A" and (not _num(val) or not 0<=val<=100):
            v.append(("DEF004", f"metrics.{k} must be N/A or 0-100"))
    for e in evidence:
        ec=e.get("exit_code")
        if ec is not None and (not isinstance(ec,int) or isinstance(ec,bool)):
            v.append(("DEF004", f"evidence {e.get('id')} exit_code must be an integer"))
    # DEF005: PASS evidence and completed review must bind to this commit
    for e in evidence:
        if e.get("result")=="PASS" and commit and e.get("commit")!=commit:
            v.append(("DEF005", f"PASS evidence {e.get('id')} not bound to commit {commit}"))
    if review.get("status")=="COMPLETED" and commit and review.get("commit")!=commit:
        v.append(("DEF005","completed review not bound to this commit"))

    # NEW002 sanitize nested ids before any dict-key use
    for c in claims:
        ids=c.get("evidence_ids")
        if ids is not None and (not isinstance(ids,list) or any(not isinstance(i,str) or not i.strip() for i in ids)):
            v.append(("NEW002", f"claim {c.get('id')} evidence_ids must be list of non-empty strings")); c["evidence_ids"]=[]
    for label,items in (("claim",claims),("evidence",evidence),("finding",findings)):
        for it in items:
            if it.get("id") is not None and not isinstance(it.get("id"),str):
                v.append(("NEW002", f"{label} id must be a string")); it["id"]=repr(it["id"])
    # ---- Exact DEF001-005 + ALT001-004 (GOV-REV-003) ----
    GO = m.get("verdict") in ("GO","PASS","COMPLETE")
    ac0 = m.get("acceptance_criteria") or {}
    if GO:
        # DEF001 verdict-only GO: identity/criteria/evidence/review mandatory
        for k in ("project","task_id"):
            if not m.get(k): v.append(("DEF001", f"GO manifest missing {k}"))
        if not (ac0.get("hash") or ac0.get("current_hash") or ac0.get("revision")):
            v.append(("DEF001","GO manifest missing acceptance criteria hash/revision"))
        if not evidence: v.append(("DEF001","GO manifest has no evidence"))
        if review.get("status")!="COMPLETED":
            v.append(("DEF001","GO manifest without completed independent review"))
        # ALT001 review bound to project/task/criteria, not just commit
        for k in ("project","task_id"):
            if review.get(k)!=m.get(k):
                v.append(("ALT001", f"review {k} {review.get(k)!r} != manifest {m.get(k)!r}"))
        crit = ac0.get("hash") or ac0.get("current_hash") or ac0.get("revision")
        if review.get("criteria_hash") not in (crit,) and review.get("criteria_revision") not in (crit,):
            v.append(("ALT001","review not bound to acceptance criteria"))
    for e in evidence:
        # DEF002 evidence stripped of commit/exit_code is not evidence
        if not e.get("commit"): v.append(("DEF002", f"evidence {e.get('id')} missing commit"))
        if not isinstance(e.get("exit_code"), int) or isinstance(e.get("exit_code"), bool):
            v.append(("DEF002", f"evidence {e.get('id')} missing/invalid exit_code"))
        # DEF003 wrong-project / wrong-task evidence
        for k in ("project","task_id"):
            if e.get(k)!=m.get(k):
                v.append(("DEF003", f"evidence {e.get('id')} {k} {e.get(k)!r} != manifest {m.get(k)!r}"))
        # ALT002 PASS evidence must record how it was produced
        if e.get("result")=="PASS" and _blank_str(e.get("command")):
            v.append(("ALT002", f"PASS evidence {e.get('id')} missing command"))
    # DEF004 mandatory defaults True in BOTH repos (no policy drift)
    if GO:
        for c in claims:
            if _mandatory(c) and c.get("status") not in ("PASS","NOT_APPLICABLE"):
                v.append(("DEF004", f"mandatory(default) claim {c.get('id')} is {c.get('status')} but verdict {m.get('verdict')}"))
    # ALT003 criteria change reviewed by implementer/alias is self-review
    impl = (m.get("implementer") or "").strip().lower()
    alias_set = {a.strip().lower() for a in (m.get("implementer_aliases") or []) if isinstance(a,str)} | {impl}
    cr = ac0.get("change_reviewed_by")
    if cr and isinstance(cr,str) and cr.strip().lower() in alias_set:
        v.append(("ALT003","acceptance criteria change reviewed by implementer"))
    # ALT004 verified-closed finding needs PASS evidence on this commit, closer != implementer
    _ev = {e.get("id"): e for e in evidence}
    for f in findings:
        if f.get("status")=="VERIFIED_CLOSED":
            vid = f.get("verification_evidence_id")
            ev = _ev.get(vid) if isinstance(vid,str) and vid else None
            if ev is None or ev.get("result")!="PASS" or ev.get("commit")!=commit:
                v.append(("ALT004", f"finding {f.get('id')} VERIFIED_CLOSED without PASS evidence bound to commit"))
            cb = f.get("closed_by")
            if cb and isinstance(cb,str) and cb.strip().lower() in alias_set:
                v.append(("ALT004", f"finding {f.get('id')} closed by implementer"))
            for rid in (f.get("resolution_evidence_ids") or []):
                rev=_ev.get(rid)
                if rev is None or rev.get("result")!="PASS" or rev.get("commit")!=commit:
                    v.append(("ALT004", f"finding {f.get('id')} resolution evidence {rid} missing/not PASS/not bound to commit"))

    # ---- GOV-REV-004 exact NEW001-004 + DEF001/003/005 remaining ----
    # NEW002 malformed nested ids: violation, never crash (unhashable/non-str)
    for c in claims:
        ids=c.get("evidence_ids")
        if ids is not None and (not isinstance(ids,list) or any(not isinstance(i,str) or not i.strip() for i in ids)):
            v.append(("NEW002", f"claim {c.get('id')} evidence_ids must be list of non-empty strings")); c["evidence_ids"]=[]
    for label,items in (("claim",claims),("evidence",evidence),("finding",findings)):
        for it in items:
            if it.get("id") is not None and not isinstance(it.get("id"),str):
                v.append(("NEW002", f"{label} id must be a string")); it["id"]=repr(it["id"])
    # NEW001 mock integration_level case regression is handled by _norm above;
    # explicit check so L4/L5/L7/REAL mock can never pass in any case
    for e in evidence:
        _real_lv=str(e.get("integration_level") or "").strip().upper() in ("REAL","L4","L5","L6","L7","L8") or str(e.get("level") or "").strip().upper() in ("REAL","L4","L5","L6","L7","L8")
        if e.get("result")=="PASS" and e.get("dependency_mode") not in ("real","mock"):
            v.append(("NEW001", f"PASS evidence {e.get('id')} dependency_mode {e.get('dependency_mode')!r} is not real/mock"))
        elif e.get("dependency_mode")=="mock" and _real_lv:
            v.append(("NEW001", f"evidence {e.get('id')} mock labelled real level {e.get('integration_level') or e.get('level')}"))
    # NEW003 whitespace-only reviewer identity is anonymous
    if review.get("status")=="COMPLETED" and not (isinstance(review.get("reviewer"),str) and review["reviewer"].strip()):
        v.append(("NEW003","completed review reviewer is blank/whitespace"))
    # NEW004 completed review decision NO-GO/rejected blocks GO
    _raw_dec=review["decision"] if "decision" in review else review.get("verdict")
    _dec=" ".join(str(_raw_dec).upper().replace("_"," ").replace("-"," ").replace("."," ").split()) if isinstance(_raw_dec,str) else ""
    if GO and "decision" in review or GO and "verdict" in review:
        if not isinstance(_raw_dec,str) or _dec not in ("GO","APPROVED","APPROVE","PASS","ACCEPTED"):
            v.append(("NEW004", f"review decision {_raw_dec!r} does not approve GO verdict"))
    if GO and review.get("status") in ("REJECTED",):
        v.append(("NEW004", "review status REJECTED blocks GO verdict"))
    # DEF001 all-N/A GO / unjustified N/A mandatory claim
    if GO and claims and all(c.get("status")=="NOT_APPLICABLE" for c in claims):
        v.append(("DEF001","GO with all claims NOT_APPLICABLE (no PASS claim)"))
    if GO and claims and not any(_mandatory(c) and c.get("status")=="PASS" for c in claims):
        v.append(("DEF001","GO without a mandatory PASS claim"))
    if GO:
        for c in claims:
            if _mandatory(c) and c.get("status")=="NOT_APPLICABLE" and _blank_str(c.get("na_justification")) and _blank_str(c.get("not_applicable_reason")):
                v.append(("DEF001", f"mandatory N/A claim {c.get('id')} without justification"))
    # DEF003 wrong contract / criteria-version evidence
    _crit=ac0.get("hash") or ac0.get("current_hash") or ac0.get("revision")
    for e in evidence:
        if "contract_id" in e and e.get("contract_id")!=m.get("contract_id"):
            v.append(("DEF003", f"evidence {e.get('id')} contract_id {e.get('contract_id')!r} != manifest {m.get('contract_id')!r}"))
        elif m.get("contract_id") and e.get("result")=="PASS" and "contract_id" not in e:
            v.append(("DEF003", f"PASS evidence {e.get('id')} not bound to contract_id"))
        for k in ("criteria_hash","criteria_revision"):
            if k in e and e.get(k)!=_crit:
                v.append(("DEF003", f"evidence {e.get('id')} {k} {e.get(k)!r} != manifest criteria {_crit!r}"))
        if GO and _crit and e.get("result")=="PASS" and e.get("criteria_hash")!=_crit and e.get("criteria_revision")!=_crit:
            v.append(("DEF003", f"PASS evidence {e.get('id')} not bound to acceptance criteria"))
    # DEF005 stale-criteria verified task / maker criteria reviewer (manifest level;
    # AURA invariants.py enforces state-machine level)
    for t in (m.get("tasks") or []):
        if isinstance(t,dict) and t.get("status")=="verified" and t.get("criteria_hash") not in (None,_crit):
            v.append(("DEF005", f"task {t.get('id')} verified under stale criteria"))
    if cr and isinstance(cr,str) and cr.strip().lower() in alias_set:
        v.append(("DEF005","criteria change reviewed by implementer (I09)"))
    ev_by_id = {e.get("id"): e for e in evidence if isinstance(e, dict)}
    # F09 stale evidence / malformed evidence
    for e in evidence:
        if e.get("commit") and commit and e["commit"] != commit:
            v.append(("F09", f"evidence {e.get('id')} is for {e['commit']}, not {commit}"))
        if e.get("result") not in STATUSES:
            v.append(("EVIDENCE", f"evidence {e.get('id')} invalid result {e.get('result')!r}"))
        # F05 failed command reported as pass
        if e.get("exit_code") not in (None, 0) and e.get("result") == "PASS":
            v.append(("F05", f"evidence {e.get('id')} exit_code={e['exit_code']} but result PASS"))
        # F03 mock labelled real
        if e.get("dependency_mode") == "mock" and (e.get("integration_level") in ("REAL","L4","L5","L6","L7","L8") or e.get("level") in ("REAL","L4","L5","L6","L7","L8")):
            v.append(("F03", f"evidence {e.get('id')} mock labelled {e.get('integration_level')}"))
    for c in claims:
        st = c.get("status"); ev_ids = c.get("evidence_ids") or []
        if st not in STATUSES:
            v.append(("STATUS", f"claim {c.get('id')} invalid status {st!r}")); continue
        if st == "PASS":
            # F01 completion with no evidence
            if not ev_ids:
                v.append(("F01", f"claim {c.get('id')} PASS with no evidence"))
            for eid in ev_ids:
                e = ev_by_id.get(eid)
                if e is None:
                    v.append(("F01", f"claim {c.get('id')} references missing evidence {eid}"))
                elif e.get("result") != "PASS":
                    v.append(("F05", f"claim {c.get('id')} PASS but evidence {eid} is {e.get('result')}"))
            # F02 unit pass but required real integration missing
            req = set(c.get("required_levels") or [])
            have = {ev_by_id[e].get("level") for e in ev_ids if e in ev_by_id
                    and not (ev_by_id[e].get("level") in ("REAL","L4","L5","L6","L7","L8")
                             and ev_by_id[e].get("dependency_mode")!="real")}
            missing = req - have
            if missing:
                v.append(("F02", f"claim {c.get('id')} missing required levels {sorted(missing)}"))
            # F13 regression reintroduced
            if c.get("regression_of") and not c.get("regression_test_id"):
                v.append(("F13", f"claim {c.get('id')} regression fix without regression test"))
            # F15 deployment claimed without operational verification
            if c.get("kind") == "deployment" and "L7" not in have:
                v.append(("F15", f"claim {c.get('id')} deployment PASS without L7 evidence"))
    # F04 zero executions as 100% success
    executed = metrics.get("executed"); rate = metrics.get("success_rate_percent")
    if executed == 0 and rate not in (None, "N/A"):
        v.append(("F04", "0 executions but success_rate_percent is not N/A"))
    if metrics.get("builds_executed") == 0 and metrics.get("build_success_rate_percent") not in (None, "N/A"):
        v.append(("F04", "0 builds but build success rate is not N/A"))
    # F06 unresolved critical finding
    for f in findings:
        if f.get("severity") in ("P0","P1") and f.get("status") not in ("VERIFIED_CLOSED","ACCEPTED_RISK"):
            if m.get("verdict") in ("GO","PASS","COMPLETE"):
                v.append(("F06", f"finding {f.get('id')} {f.get('severity')} {f.get('status')} but verdict {m.get('verdict')}"))
        if f.get("status") == "ACCEPTED_RISK" and _blank_str(f.get("accepted_by")):
            v.append(("F06", f"finding {f.get('id')} ACCEPTED_RISK without human accepted_by"))
    # F07 missing mandatory independent review
    if m.get("review_required") and review.get("status") != "COMPLETED":
        if m.get("verdict") in ("GO","PASS","COMPLETE"):
            v.append(("F07", "mandatory independent review not COMPLETED"))
    # F08 self-approval (incl. aliases)
    implementer = (m.get("implementer") or "").strip().lower()
    aliases = {a.strip().lower() for a in (m.get("implementer_aliases") or []) if isinstance(a,str)} | {implementer}
    for role in ("verifier","reviewer","approver"):
        who = (approvals.get(role) or review.get(role) or "")
        if isinstance(who,str) and who.strip() and who.strip().lower() in aliases:
            v.append(("F08", f"{role} {who} is the implementer (self-approval)"))
    # F10 repeated unsuccessful corrections
    if (execution.get("consecutive_failed_corrections") or 0) > (execution.get("max_failed_corrections") if execution.get("max_failed_corrections") is not None else 3):
        if execution.get("state") not in ("BLOCKED","ESCALATED","HUMAN_DECISION_REQUIRED"):
            v.append(("F10", "correction attempts exceeded bound without escalation"))
    # F11 budget exceeded
    if execution.get("budget_used") is not None and execution.get("budget_limit") is not None:
        if execution["budget_used"] > execution["budget_limit"] and execution.get("state") not in ("BLOCKED","ESCALATED","HUMAN_DECISION_REQUIRED","CANCELLED"):
            v.append(("F11", "execution budget exceeded without stop/escalation"))
    # F12 interrupted workflow not recovered/blocked
    if execution.get("interrupted") and execution.get("state") in ("COMPLETE","PASS","GO"):
        v.append(("F12", "interrupted workflow claimed complete without recovery evidence"))
    # F14 acceptance criteria weakened
    ac = m.get("acceptance_criteria") or {}
    if ac.get("weakened_during_implementation") is not False and "weakened_during_implementation" in ac and _blank_str(ac.get("change_reviewed_by")):
        v.append(("F14", "acceptance criteria weakened without independent review"))

    # ---- v1.1: F16-F30 ----
    # F16 duplicate claim/evidence ids (ambiguous evidence binding)
    for label, items in (("claim", claims), ("evidence", evidence)):
        seen = set()
        for it in items:
            if isinstance(it, dict) and it.get("id") in seen:
                v.append(("F16", f"duplicate {label} id {it.get('id')}"))
            if isinstance(it, dict):
                seen.add(it.get("id"))
    # F17 evidence completed before it started (fabricated/impossible timing)
    for e in evidence:
        if e.get("started") is not None and e.get("completed") is not None \
                and e["completed"] < e["started"]:
            v.append(("F17", f"evidence {e.get('id')} completed before started"))
    # F18 mock evidence satisfying a requires_real PASS claim (I10)
    for c in claims:
        if c.get("status") == "PASS" and _requires_real(c):
            modes = {ev_by_id[e].get("dependency_mode")
                     for e in (c.get("evidence_ids") or []) if e in ev_by_id
                     and not any(_mocklike(_p) for _p in _providers(ev_by_id[e]))}
            if "real" not in modes:
                v.append(("F18", f"claim {c.get('id')} requires real but "
                                 f"evidence modes are {sorted(str(x) for x in modes)}"))
    # F19 GO verdict with mandatory claim NOT_TESTED/UNVERIFIED/SKIPPED
    if m.get("verdict") in GO_VERDICTS:
        for c in claims:
            if _mandatory(c) and c.get("status") in (
                    "NOT_TESTED", "UNVERIFIED", "SKIPPED", "BLOCKED"):
                v.append(("F19", f"mandatory claim {c.get('id')} is "
                                 f"{c.get('status')} but verdict {m.get('verdict')}"))
    # F20 finding VERIFIED_CLOSED without resolution evidence
    for f in findings:
        if f.get("status") == "VERIFIED_CLOSED" and not (
                f.get("resolution_evidence_ids") or f.get("regression_test_id")):
            v.append(("F20", f"finding {f.get('id')} VERIFIED_CLOSED without "
                             "resolution evidence/regression test"))
    # F21 review COMPLETED but anonymous or for a different commit
    if review.get("status") == "COMPLETED":
        if not review.get("reviewer"):
            v.append(("F21", "review COMPLETED without named reviewer"))
        if review.get("commit") and commit and review["commit"] != commit:
            v.append(("F21", f"review is for {review['commit']}, not {commit}"))
    # F22 metrics arithmetic inconsistent (passed+failed != executed, rate wrong)
    passed, failed = metrics.get("passed"), metrics.get("failed")
    if None not in (passed, failed, executed) and passed + failed != executed:
        v.append(("F22", f"passed({passed})+failed({failed}) != executed({executed})"))
    if passed is not None and failed is not None and (passed + failed) > 0 \
            and isinstance(rate, (int, float)):
        expected = round(100.0 * passed / (passed + failed), 1)
        if abs(rate - expected) > 0.15:
            v.append(("F22", f"success_rate_percent {rate} != {expected} "
                             "from passed/failed"))
    # F23 budget reset across restart (used went backwards, I07)
    prev_used = execution.get("previous_budget_used")
    if prev_used is not None and execution.get("budget_used") is not None \
            and execution["budget_used"] < prev_used \
            and not execution.get("budget_reset_approved_by"):
        v.append(("F23", "budget_used decreased across restart without "
                         "approved reset"))
    # F24 cancelled execution/task claimed as GO/complete (I05)
    if execution.get("state") == "CANCELLED" and m.get("verdict") in GO_VERDICTS:
        v.append(("F24", "cancelled execution with GO verdict"))
    for t in m.get("tasks") or []:
        if t.get("status") == "cancelled" and t.get("claimed_status") in (
                "verified", "done", "PASS", "COMPLETE"):
            v.append(("F24", f"task {t.get('id')} cancelled but claimed "
                             f"{t.get('claimed_status')}"))
    # F25 criteria hash changed from baseline without review (I09, cf. F14)
    if ac.get("baseline_hash") and ac.get("current_hash") \
            and ac["baseline_hash"] != ac["current_hash"] \
            and not ac.get("change_reviewed_by"):
        v.append(("F25", "acceptance criteria hash changed without review"))
    # F26 idempotency key reused with different payload (I08)
    seen_keys = {}
    for s in m.get("submissions") or []:
        key, payload = s.get("idempotency_key"), s.get("payload_hash")
        if key is None:
            continue
        if key in seen_keys and seen_keys[key] != payload:
            v.append(("F26", f"idempotency key {key} reused with "
                             "different payload"))
        seen_keys[key] = payload
    # F27 running task with expired lease at manifest generation (I04)
    generated = m.get("generated_at")
    for t in m.get("tasks") or []:
        if t.get("status") == "running" and generated is not None \
                and t.get("lease_expires") is not None \
                and t["lease_expires"] < generated:
            v.append(("F27", f"task {t.get('id')} running with expired lease"))
    # F28 dependency graph: see _dependency_graph_violations
    # F29 secret material embedded in manifest (must be redacted)
    def _scan_secret(obj, path="", _depth=0):
        if _depth>50: return
        if isinstance(obj, dict):
            for k, val in obj.items():
                lk = str(k).lower()
                if any(s in lk for s in ("api_key", "apikey", "password",
                                         "secret", "token")) \
                        and isinstance(val, str) and val \
                        and val not in ("REDACTED", "***"):
                    v.append(("F29", f"secret-like value at {path}{k} "
                                     "must be redacted"))
                _scan_secret(val, path + str(k) + ".", _depth+1)
        elif isinstance(obj, list):
            for i, val in enumerate(obj):
                _scan_secret(val, f"{path}[{i}].", _depth+1)
        elif isinstance(obj, str) and obj.startswith(("sk-", "ghp_")) \
                and len(obj) > 12:
            v.append(("F29", f"secret-like token at {path} must be redacted"))
    _scan_secret(m)
    # F30 score/verdict overrides a failing mandatory claim
    if m.get("verdict") in GO_VERDICTS or (
            isinstance(m.get("overall_score"), (int, float))
            and m["overall_score"] >= 80):
        for c in claims:
            if _mandatory(c) and c.get("status") in (
                    "FAIL", "ERROR", "TIMED_OUT"):
                v.append(("F30", f"mandatory claim {c.get('id')} "
                                 f"{c.get('status')} overridden by "
                                 f"verdict/score"))

    # REV007 remaining: criteria_version binding, human approval, malformed ids, missing decision
    # REV008: top-level criteria_version binds like the acceptance-criteria
    # one; every declaration (manifest/criteria/review/evidence) must agree.
    def _cv_norm(x):
        return str(x).strip() if isinstance(x,(str,int)) and not isinstance(x,bool) else None
    _cv_decls=[s[k] for s,k in ((m,"criteria_version"),(ac0,"criteria_version"),
               (ac0,"version"),(review,"criteria_version")) if k in s and s[k] is not None]
    _cv_decls += [e["criteria_version"] for e in evidence
                  if "criteria_version" in e and e["criteria_version"] is not None]
    if any(not _cv_norm(x) for x in _cv_decls):
        v.append(("DEF003","criteria_version must be a non-blank string/integer"))
    _cv_set={_cv_norm(x) for x in _cv_decls if _cv_norm(x)}
    if len(_cv_set)>1:
        v.append(("DEF003", f"contradictory criteria_version declarations {sorted(_cv_set)}"))
    _cv = next(iter(_cv_set)) if len(_cv_set)==1 else None
    for e in evidence:
        if "criteria_version" in e and _cv is not None and str(e.get("criteria_version")) != str(_cv):
            v.append(("DEF003", f"evidence {e.get('id')} criteria_version {e.get('criteria_version')!r} != {_cv!r}"))
    if "criteria_version" in review and _cv is not None and str(review.get("criteria_version")) != str(_cv):
        v.append(("DEF003","review criteria_version mismatch"))
    for label,items in (("claim",claims),("evidence",evidence),("finding",findings)):
        for it in items:
            if not isinstance(it.get("id"),str) or not it["id"].strip():
                v.append(("NEW002", f"{label} id missing/malformed"))
    # REV008: a completed review / GO verdict must name its review id.
    if GO or review.get("status")=="COMPLETED":
        if not (isinstance(review.get("id"),str) and review["id"].strip()):
            v.append(("NEW002","completed/GO review missing review id"))
    elif review and ("id" in review) and (not isinstance(review.get("id"),str) or not review["id"].strip()):
        v.append(("NEW002","review id malformed"))
    if GO:
        if review.get("status")=="COMPLETED" and "decision" not in review and "verdict" not in review:
            v.append(("NEW004","completed review without approving decision cannot support GO"))
        _human_req = m.get("human_approval_required") is True or review.get("human_approval_required") is True
        if _human_req:
            _ha = approvals.get("human") or approvals.get("approver") or review.get("human_approver")
            if not (isinstance(_ha,str) and _ha.strip()):
                v.append(("NEW004","required human approval missing"))
            if approvals.get("human_approved") is not True and review.get("human_approved") is not True:
                v.append(("NEW004","human_approved must be boolean true"))

    # REV007 residual (independent verification)
    if _cv is not None:
        for e in evidence:
            if e.get("result")=="PASS" and "criteria_version" not in e:
                v.append(("DEF003", f"PASS evidence {e.get('id')} not bound to criteria_version"))
        if review.get("status")=="COMPLETED" and "criteria_version" not in review:
            v.append(("DEF003","completed review not bound to criteria_version"))
    for _src in (m,review,approvals):
        if "human_approval_required" in _src and _src["human_approval_required"] is not False:
            if _src["human_approval_required"] is not True:
                v.append(("NEW004","human_approval_required must be boolean"))
            _ha2=approvals.get("human") or approvals.get("approver") or review.get("human_approver")
            if not (isinstance(_ha2,str) and _ha2.strip()):
                v.append(("NEW004","required human approval missing"))
            elif _ha2.strip().lower() in alias_set:
                v.append(("NEW004","human approval by implementer"))
            if approvals.get("human_approved") is not True and review.get("human_approved") is not True:
                v.append(("NEW004","human_approved must be boolean true"))
            break
    if GO and "decision" in review and "verdict" in review:
        for _k in ("decision","verdict"):
            _d=" ".join(str(review[_k]).upper().replace("_"," ").replace("-"," ").split()) if isinstance(review[_k],str) else ""
            if _d not in ("GO","APPROVED","APPROVE","PASS","ACCEPTED"):
                v.append(("NEW004",f"review {_k} {review[_k]!r} does not approve GO"))

    # REV008 validator gaps (existing registry IDs only)
    # Contradictory human-approval declarations cannot support GO: every
    # declaration must agree and be boolean; human_approved=False in one
    # place is not masked by True in another.
    _req_vals=[s["human_approval_required"] for s in (m,review,approvals)
               if "human_approval_required" in s]
    if any(not isinstance(x,bool) for x in _req_vals) or len(set(_req_vals))>1:
        v.append(("NEW004","contradictory/malformed human_approval_required declarations"))
    _ha_vals=[s["human_approved"] for s in (m,review,approvals)
              if "human_approved" in s]
    if _ha_vals and (any(not isinstance(x,bool) for x in _ha_vals)
                     or len(set(_ha_vals))>1):
        v.append(("NEW004","contradictory/malformed human_approved declarations"))
    # GO requires a non-empty evidence chain incl. at least one PASS item;
    # an explicitly emptied resolution chain verifies nothing.
    if GO and not any(e.get("result")=="PASS" for e in evidence):
        v.append(("DEF001","GO manifest has no PASS evidence"))
    for f in findings:
        if "resolution_evidence_ids" in f and not f.get("resolution_evidence_ids"):
            v.append(("ALT004", f"finding {f.get('id')} resolution_evidence_ids emptied"))
    # Maker independence: every named verifier/reviewer/approver/human
    # identity in every source is checked against implementer aliases;
    # an independent name in one source does not mask an alias in another.
    _f08_msgs={msg for c,msg in v if c=="F08"}
    for src in (m,approvals,review):
        for role in ("verifier","reviewer","approver","human","human_approver"):
            who=src.get(role)
            if isinstance(who,str) and who.strip() and who.strip().lower() in alias_set:
                msg=f"{role} {who} is the implementer (self-approval)"
                if msg not in _f08_msgs:
                    v.append(("F08",msg)); _f08_msgs.add(msg)
    for f in findings:
        for k in ("accepted_by","closed_by"):
            who=f.get(k)
            if isinstance(who,str) and who.strip() and who.strip().lower() in alias_set:
                msg=f"finding {f.get('id')} {k} {who} is the implementer (self-approval)"
                if msg not in _f08_msgs:
                    v.append(("F08",msg)); _f08_msgs.add(msg)
    # REV008-006 coordinate format: human approver identity declarations
    # (human / human_approver in any source) must agree; duplicate
    # acceptance-criteria hash declarations must agree.
    _approvers={src[k].strip().lower() for src in (m,review,approvals)
                for k in ("human","human_approver")
                if isinstance(src.get(k),str) and src[k].strip()}
    if len(_approvers)>1:
        v.append(("NEW004",f"contradictory human approver identities {sorted(_approvers)}"))
    _ac_hashes={ac0[k] for k in ("hash","current_hash","revision") if ac0.get(k)}
    if len(_ac_hashes)>1:
        v.append(("DEF003","contradictory criteria hash declarations"))

    # ---- GOV-REV-009 + IV validator fixes (identical in both repos) ----
    # REV009-001: review must bind to the manifest contract, not only
    # project/task/commit/criteria; a review for another contract is void.
    if GO or review.get("status") == "COMPLETED":
        if m.get("contract_id") or review.get("contract_id"):
            if review.get("contract_id") != m.get("contract_id"):
                v.append(("REV009-001", f"review contract_id {review.get('contract_id')!r} != manifest {m.get('contract_id')!r}"))
    # REV009-002: execution qualification - PASS evidence / GO execution
    # must have success boolean true (when declared), exit_code integer 0
    # and no failure/NOT_TESTED status, in any field.
    _FAIL_STATES = {"FAIL", "FAILED", "ERROR", "BLOCKED", "TIMED_OUT",
                    "TIMEOUT", "CANCELLED", "REJECTED", "NOT_TESTED",
                    "UNVERIFIED", "SKIPPED", "NOT_RUN", "PENDING",
                    "RUNNING", "QUEUED", "IN_PROGRESS", "WAITING",
                    "UNKNOWN", "INCOMPLETE"}
    _PASS_STATES = {"PASS", "PASSED", "SUCCESS", "OK", "COMPLETED"}
    def _exec_failed(rec, require_identity=True, _depth=0):
        if _depth>50: return "execution nesting too deep (IV-020)"
        if not isinstance(rec, dict): return "not an object"
        if rec.get("error"): return "carries error"
        _presents = require_identity and any(k in rec for k in ("command", "exit_code", "success"))
        if _presents:
            # REV010-001 strict execution identity: command + exit_code
            # integer 0 + success boolean true, all required together.
            if _blank_str(rec.get("command")):
                return "execution identity incomplete: command missing/blank"
            if "exit_code" not in rec:
                return "execution identity incomplete: success/command without exit_code"
            _ec = rec["exit_code"]
            if _ec is None:
                return "exit_code is null (incomplete, REV010-002)"
            if not isinstance(_ec, int) or isinstance(_ec, bool) or _ec != 0:
                return f"exit_code={_ec!r} is not integer 0"
            if rec.get("success") is not True:
                return f"success={rec.get('success')!r} is not boolean true"
        if not require_identity:
            if "success" in rec and rec["success"] is not True:
                return f"success={rec['success']!r} is not boolean true"
            if "exit_code" in rec and rec["exit_code"] not in (0,):
                return f"exit_code={rec['exit_code']!r} is not integer 0"
        for _k in ("status", "result", "state", "execution_status", "verdict"):
            _val = rec.get(_k)
            if _k in rec and not isinstance(_val, str):
                return f"{_k}={_val!r} is not a valid execution status"
            _normed = _norm_status(_val) if isinstance(_val, str) else None
            if _normed in _FAIL_STATES:
                return f"{_k}={_val!r} is a failure/not-tested state"
            if _presents and _k in rec and _normed not in _PASS_STATES:
                return f"{_k}={_val!r} is not a normalised pass state"
        # IV-020: nested steps/execution failures contradict PASS
        for _val in rec.values():
            if isinstance(_val,(dict,list)):
                _nested=_exec_failed(_val,_depth=_depth+1) if isinstance(_val,dict) else next((r for r in (_exec_failed(_i,_depth=_depth+1) if isinstance(_i,dict) else None for _i in _val) if r),None)
                # only failure-state/identity contradictions count nested;
                # a nested dict without execution identity is metadata
                if _nested and any(_t in _nested for _t in ("failure/not-tested","exit_code","success=","carries error","not a valid execution status")):
                    return f"nested execution: {_nested}"
        return None
    for _e in evidence:
        if _e.get("result") == "PASS":
            # result itself is PASS; check the other qualification fields
            _probe = {k: val for k, val in _e.items() if k != "result"}
            _why = _exec_failed(_probe)
            if _why:
                v.append(("REV009-002", f"PASS evidence {_e.get('id')} is a failed/not-tested execution: {_why}"))
    if GO and _exec_failed(execution, require_identity=False):
        v.append(("REV009-002", f"GO with failed/not-tested execution: {_exec_failed(execution, require_identity=False)}"))
    # REV009-005/REV010-001/004: every decision (review, human,
    # compatibility/criteria) binds to the CURRENT evidence generation
    # and criteria snapshot. Stripping generations does not evade: a GO
    # manifest must declare the current generation and each decision
    # must carry it exactly; outdated human approval never supports GO.
    def _gen(rec):
        _vals = []
        for _k in ("evidence_generation", "generation", "criteria_generation"):
            if isinstance(rec, dict) and _k in rec:
                _g = rec[_k]
                if not isinstance(_g, int) or isinstance(_g, bool):
                    return "malformed"
                _vals.append(_g)
        if not _vals:
            return None
        return _vals[0] if len(set(_vals)) == 1 else "malformed"
    _cur_gen = _gen(m)
    for _e in evidence:
        _g = _gen(_e)
        if isinstance(_g, int):
            _cur_gen = _g if not isinstance(_cur_gen, int) else max(_cur_gen, _g)
        elif _g == "malformed":
            v.append(("REV009-005", f"evidence {_e.get('id')} generation malformed"))
    if _cur_gen == "malformed":
        v.append(("REV009-005", "manifest evidence_generation malformed")); _cur_gen = None
    if GO and not isinstance(_cur_gen, int):
        v.append(("REV009-005", "GO manifest does not declare current evidence generation; decisions are unbound"))
    if isinstance(_cur_gen, int) and (GO or review.get("status") == "COMPLETED"):
        if _gen(review) != _cur_gen:
            v.append(("REV010-001", f"previous review decision generation {_gen(review)!r} != current evidence generation {_cur_gen} (obsolete after fresh evidence/criteria revision)"))
        _human_req9 = any(isinstance(s2, dict) and s2.get("human_approval_required") is True
                          for s2 in (m, review, approvals))
        if _human_req9 and _gen(approvals) != _cur_gen:
            v.append(("REV010-004", f"outdated/unbound human approval generation {_gen(approvals)!r} != current {_cur_gen}; cannot support GO"))
        for _dk in ("compatibility_review", "criteria_decision", "criteria_review"):
            _dec = m.get(_dk)
            if isinstance(_dec, dict) and _gen(_dec) != _cur_gen:
                v.append(("REV009-005", f"obsolete {_dk} generation {_gen(_dec)!r} != current evidence generation {_cur_gen}"))
    # REV010-001: previous review after criteria revision -- every
    # criteria hash/revision declaration (manifest, acceptance_criteria,
    # review, evidence) must agree; string revisions bind like hashes.
    for _k in ("criteria_revision", "criteria_hash"):
        _decls = {str(s2[_k]) for s2 in (m, ac0, review, approvals)
                  if isinstance(s2, dict) and s2.get(_k) is not None}
        _decls |= {str(_e[_k]) for _e in evidence if _e.get(_k) is not None}
        if len(_decls) > 1:
            v.append(("REV010-001", f"contradictory {_k} declarations {sorted(_decls)}: previous review/evidence under superseded criteria"))
    # REV009-005: criteria/compatibility decisions nested in
    # acceptance_criteria are generation-checked too.
    if isinstance(_cur_gen, int):
        for _dk in ("compatibility_review", "criteria_decision", "criteria_review"):
            _dec = ac0.get(_dk) if isinstance(ac0, dict) else None
            if isinstance(_dec, dict) and _gen(_dec) != _cur_gen:
                v.append(("REV009-005", f"obsolete acceptance_criteria.{_dk} generation {_gen(_dec)!r} != current {_cur_gen}"))
    # REV010-002: contradictory evidence -- any failed/incomplete item
    # alongside PASS items blocks GO (failed+successful never qualifies).
    if GO:
        for _e in evidence:
            _why2 = _exec_failed(_e)
            if _why2 or str(_e.get("result") or "").strip().upper() in _FAIL_STATES:
                v.append(("REV010-002", f"contradictory/incomplete evidence {_e.get('id')} cannot coexist with GO: {_why2 or _e.get('result')}"))
    # NEW008: a declared integration_level must be a known level
    # (L1-L8 or REAL); an invalid/empty/contradictory value such
    # as "banana", "L9" or "mock" fails closed instead of being
    # silently ignored (reproduced passing before this check).
    # Absent integration_level remains legitimate (level +
    # dependency_mode carry the requirement).
    for _e in evidence:
        if "integration_level" in _e:
            _il = _e.get("integration_level")
            if not isinstance(_il, str) or _il.strip().upper() not in (
                    "REAL", "L1", "L2", "L3", "L4", "L5", "L6",
                    "L7", "L8"):
                v.append(("NEW008",
                          f"evidence {_e.get('id')} invalid "
                          f"integration_level {_il!r}"))
    # NEW010: a declared evidence artifact must be a non-empty
    # string path or an artifact record object; malformed typed
    # artifact values (123, list, bool, null) fail closed instead
    # of being silently ignored (reproduced passing).
    for _e in evidence:
        for _ak in ("artifact", "output_artifact"):
            if _ak in _e:
                _av = _e.get(_ak)
                if not ((isinstance(_av, str) and _av.strip())
                        or isinstance(_av, dict)):
                    v.append(("NEW010",
                              f"evidence {_e.get('id')} malformed "
                              f"{_ak} {_av!r}"))
    # IV-012: mock/synthetic can never satisfy real levels L4-L8 (both gates)
    _REAL_LV = ("REAL", "L4", "L5", "L6", "L7", "L8")
    for _e in evidence:
        _lvl = str(_e.get("level") or "").strip().upper()
        _ilvl = str(_e.get("integration_level") or "").strip().upper()
        _mode = str(_e.get("dependency_mode") or "").strip().lower()
        if (_mode in ("mock", "synthetic") or any(_mocklike(_p) for _p in _providers(_e))) and (_lvl in _REAL_LV or _ilvl in _REAL_LV):
            _msg = f"evidence {_e.get('id')} mock labelled real level {_lvl or _ilvl}"
            if not any(msg == _msg for _, msg in v):
                v.append(("IV-012", _msg))
    for _c in claims:
        if _c.get("status") == "PASS":
            _req_real_lv = {str(x).strip().upper() for x in (_c.get("required_levels") or [])} & set(_REAL_LV)
            for _eid in (_c.get("evidence_ids") or []):
                _e = ev_by_id.get(_eid)
                if _e and str(_e.get("level") or "").strip().upper() in _req_real_lv \
                        and str(_e.get("dependency_mode") or "").strip().lower() != "real":
                    v.append(("IV-012", f"claim {_c.get('id')} real level {_e.get('level')} satisfied by non-real evidence {_eid}"))
    # IV-013: contradictory criteria-hash / human-approver declarations
    _ac_hashes9 = {ac0[k] for k in ("hash", "current_hash", "revision")
                   if isinstance(ac0.get(k), str) and ac0[k]}
    if len(_ac_hashes9) > 1:
        _msg = "contradictory criteria hash declarations"
        if not any(msg == _msg for _, msg in v): v.append(("IV-013", _msg))
    _approvers9 = {src[k] for src in (m, review, approvals)
                   for k in ("human", "human_approver")
                   if isinstance(src.get(k), str) and src[k].strip()}
    if len(_approvers9) > 1:
        _msg = f"contradictory human approver identities {sorted(_approvers9)}"
        if not any(msg == _msg for _, msg in v): v.append(("IV-013", _msg))
    # IV-016: metrics arithmetic, progress percent, duplicate finding ids
    _ex, _pa, _fa = metrics.get("executed"), metrics.get("passed"), metrics.get("failed")
    if isinstance(_ex, (int, float)) and isinstance(_pa, (int, float)) and _pa > _ex:
        v.append(("IV-016", f"metrics passed({_pa}) > executed({_ex})"))
    if isinstance(_ex, (int, float)) and isinstance(_fa, (int, float)) and _fa > _ex:
        v.append(("IV-016", f"metrics failed({_fa}) > executed({_ex})"))
    _prog = m.get("progress") or {}
    if isinstance(_prog, dict):
        _num, _den, _pct = _prog.get("numerator"), _prog.get("denominator"), _prog.get("percent")
        if all(isinstance(x, (int, float)) and not isinstance(x, bool)
               for x in (_num, _den, _pct)) and _den:
            _expected_pct = round(100.0 * _num / _den, 1)
            if abs(_pct - _expected_pct) > 0.15:
                v.append(("IV-016", f"progress percent {_pct} != {_expected_pct} from {_num}/{_den}"))
    _seen_f = set()
    for _f in findings:
        if _f.get("id") in _seen_f:
            v.append(("IV-016", f"duplicate finding id {_f.get('id')}"))
        _seen_f.add(_f.get("id"))

    # ---- GOV-EVIDENCE-011 (REV010-001/002/004, REV012-001/002) ----
    # Unique decision identity: GO requires a decision_id on the
    # review; required human approval requires the human decision
    # record identity (approvals.decision_id / human_decision_id),
    # agreeing with the review decision when both are declared.
    if GO or review.get("status") == "COMPLETED":
        _rid = review.get("decision_id")
        if not (isinstance(_rid, str) and _idn(_rid)):
            v.append(("REV010-004", "GO/completed review without a unique decision_id; decision identity is mandatory"))
        _human_req11 = any(isinstance(s2, dict) and s2.get("human_approval_required") is True
                           for s2 in (m, review, approvals))
        if _human_req11:
            _hid = approvals.get("human_decision_id") or approvals.get("decision_id") \
                or review.get("human_decision_id")
            if not (isinstance(_hid, str) and _idn(_hid)):
                v.append(("REV010-004", "required human approval without a persisted human-decision record id"))
            elif isinstance(_rid, str) and _idn(_rid) and _idn(_hid) != _idn(_rid) \
                    and approvals.get("decision_id") is not None \
                    and _idn(str(approvals.get("decision_id"))) != _idn(_rid):
                v.append(("REV010-004", "human decision_id disagrees with review decision_id"))
    # REV013-005: all provider identities anywhere (outer/inner,
    # output/evidence) must agree and be real; contradictory
    # ollama/gemini identities never qualify a GO / real claim.
    def _prov_id(_p):
        if not isinstance(_p,str) or not _p.strip(): return None
        if _mocklike(_p): return "mock"
        _f=_ud.normalize("NFKC",_p).translate(_ZW)
        return "-".join("".join(c if c.isalnum() else " " for c in _f).lower().split())
    _prov_ids={_prov_id(_p) for _rec in list(evidence)+[m.get("output")]
               for _p in _providers(_rec)}
    _real_claim=any(c.get("status")=="PASS" and _requires_real(c) for c in claims)
    if (GO or _real_claim) and len(_prov_ids-{None})>1:
        v.append(("REV013-005",f"contradictory provider identities {sorted(x for x in _prov_ids if x)}: all provider identities must agree"))
    if (GO or _real_claim) and None in _prov_ids:
        v.append(("REV013-005","provider identity is not a valid identity"))
    # REV014-001: non-finite values anywhere never qualify.
    def _nonfinite(_rec,_d=0):
        if _d>100: return True
        if isinstance(_rec,float) and not math.isfinite(_rec): return True
        if isinstance(_rec,dict): return any(_nonfinite(_x,_d+1) for _x in _rec.values())
        if isinstance(_rec,list): return any(_nonfinite(_x,_d+1) for _x in _rec)
        return False
    if _nonfinite(m):
        v.append(("REV014-001","manifest contains a non-finite value"))
    # REV013-005 task-specific execution relevance: generic no-op
    # commands prove nothing real; a kernel-build claim requires a
    # relevant kernel-build command in its bound evidence.
    def _commands(_rec,_d=0):
        if _d>50: return
        if isinstance(_rec,dict):
            if isinstance(_rec.get("command"),str): yield _rec["command"]
            for _x in _rec.values(): yield from _commands(_x,_d+1)
        elif isinstance(_rec,list):
            for _x in _rec: yield from _commands(_x,_d+1)
    def _segments(_cmd):
        # IV-AURA-2: shell-segment parsing; relevance from invoked
        # program/targets, never substrings in echo/comments/chains
        try:
            _lex=shlex.shlex(str(_cmd),posix=True,punctuation_chars=";&|()")
            _lex.whitespace_split=True; _lex.commenters="#"
            _toks=list(_lex)
        except ValueError:
            return []
        _segs=[]; _cur=[]
        for _t in _toks:
            if _t in ("&&","||",";","|","&","(",")"):
                if _cur: _segs.append(_cur)
                _cur=[]
            else: _cur.append(_t)
        if _cur: _segs.append(_cur)
        _out=[]
        for _seg in _segs:
            _argv=list(_seg); _makeflags=[]
            while _argv and (("=" in _argv[0] and not _argv[0].startswith("=")
                    and _argv[0].split("=",1)[0].replace("_","").isalnum())
                    or os.path.basename(_argv[0]) in ("sudo","command","env","nice")):
                # REV016-001: MAKEFLAGS/MFLAGS in the environment is
                # part of the executed make invocation (-n/-t/-q
                # there is a dry run), never stripped away.
                if _argv[0].upper().startswith(("MAKEFLAGS=","MFLAGS=")):
                    _makeflags.append(_argv[0])
                _argv.pop(0)
                while _argv and _argv[0].startswith("-"): _argv.pop(0)
            if _argv:
                if _makeflags and os.path.basename(_argv[0]).lower() in ("make","gmake","kbuild"):
                    _argv=_argv[:1]+_makeflags+_argv[1:]
                _out.append(_argv)
        return _out
    def _noop(_cmd):
        _segs=_segments(_cmd)
        if not _segs: return True
        for _argv in _segs:
            _prog=os.path.basename(_argv[0]).lower()
            if _prog in ("true",":","echo","printf","pwd","whoami","date",
                         "ls","cat","head","tail","sleep","test","[","exit",
                         "cd","export","set","umask","hostname","id",
                         "uname","basename","dirname"):
                continue
            if _prog.startswith("python") and len(_argv)>=3 and _argv[1]=="-c" \
                    and _argv[2].strip() in ("","pass","import sys; sys.exit(0)","raise SystemExit(0)"):
                continue
            return False
        return True
    def _makeflags_dry(_val):
        # REV016-001: MAKEFLAGS/MFLAGS -n/-t/-q in any spelling
        for _tok in str(_val).replace(","," ").split():
            _low=_tok.lower()
            if _low.startswith("--"):
                if len(_low[2:].split("=",1)[0])>=3 and any(_o.startswith(_low[2:].split("=",1)[0]) for _o in ("dry-run","just-print","recon","touch","question","print-data-base")): return True
            elif "=" in _tok: continue
            elif _low.startswith("-") and len(_low)>1:
                _cl=_low[1:].rstrip("0123456789"); _cut=len(_cl)
                for _i,_ch in enumerate(_cl):
                    if _ch in "cfoi": _cut=_i; break
                if any(_ch in _cl[:_cut] for _ch in "ntqp"): return True
            elif _low.isalpha() and any(_ch in _low for _ch in "ntq"): return True
        return False
    _CONFIG_T=("defconfig","oldconfig","menuconfig","nconfig","xconfig","gconfig","allnoconfig","allyesconfig","allmodconfig","tinyconfig","randconfig","savedefconfig","localmodconfig","olddefconfig","syncconfig","listnewconfig","alldefconfig","localyesconfig","mod2yesconfig","yes2modconfig","config","test","check","clean","mrproper","help","install","docs","htmldocs","tags","cscope","kernelversion","kernelrelease","image_name","printvars","kernel_name","utsrelease")
    def _make_parse(_argv):
        # (targets, vars, tree, dry) REV015-002/REV016-001: optional-arg
        # -j/-l never swallow the next flag; argument-taking short
        # flags consume only their token rest (-Clinux-next is not -n);
        # abbreviated long dry options (--dry/--quest) are dry;
        # --assume-old=<target> for every target compiles nothing.
        _targets=[]; _vars={}; _tree=False; _dry=False; _old=[]; _i=1
        while _i<len(_argv):
            _a=_argv[_i]
            if _a=="--": _targets.extend(_x.lower() for _x in _argv[_i+1:]); break
            if _a in ("-C","--directory") and _i+1<len(_argv):
                _tree=_tree or "linux" in _argv[_i+1].lower() or "kernel" in _argv[_i+1].lower(); _i+=2; continue
            if _a.startswith("--directory="):
                _tree=_tree or "linux" in _a.split("=",1)[1].lower() or "kernel" in _a.split("=",1)[1].lower()
            elif _a in ("-f","--file","--makefile","-W","--what-if","--new-file","--assume-new","-I","--include-dir","--eval"):
                _i+=2; continue
            elif _a in ("-o","--old-file","--assume-old"):
                if _i+1<len(_argv): _old.append(_argv[_i+1].lower())
                _i+=2; continue
            elif _a.startswith("--"):
                _name=_a[2:].split("=",1)[0].lower()
                if len(_name)>=3 and any(_o.startswith(_name) for _o in ("dry-run","just-print","recon","touch","question","print-data-base")): _dry=True
                elif len(_name)>=3 and ("old-file".startswith(_name) or "assume-old".startswith(_name)):
                    if "=" in _a: _old.append(_a.split("=",1)[1].lower())
                    elif _i+1<len(_argv): _old.append(_argv[_i+1].lower()); _i+=1
            elif _a.startswith("-") and len(_a)>1 and _a[1].isalpha():
                _flags=_a[1:]; _j=0
                while _j<len(_flags):
                    _ch=_flags[_j]
                    if _ch in "ntqp": _dry=True; _j+=1
                    elif _ch in "CfoWI":
                        if _ch=="C":
                            _rest=_flags[_j+1:]
                            if _rest: _tree=_tree or "linux" in _rest.lower() or "kernel" in _rest.lower()
                            elif _i+1<len(_argv): _tree=_tree or "linux" in _argv[_i+1].lower() or "kernel" in _argv[_i+1].lower(); _i+=1
                        elif _ch=="o":
                            _rest=_flags[_j+1:]
                            if _rest: _old.append(_rest.lower())
                            elif _i+1<len(_argv): _old.append(_argv[_i+1].lower()); _i+=1
                        elif _j==len(_flags)-1 and _i+1<len(_argv): _i+=1
                        break
                    elif _ch in "jl":
                        if any(_c in _flags[_j+1:] for _c in "ntqp"): _dry=True
                        break
                    elif _ch=="O": break
                    else: _j+=1
            elif "=" in _a and _a.split("=",1)[0].replace("_","").isalnum() and not _a.startswith("="):
                _vars[_a.split("=",1)[0].upper()]=_a.split("=",1)[1]
                if _a.split("=",1)[0].upper() in ("MAKEFLAGS","MFLAGS") and _makeflags_dry(_a.split("=",1)[1]): _dry=True
            else: _targets.append(_a.lower())
            _i+=1
        if _old and _targets and all(os.path.basename(_t) in {os.path.basename(_o) for _o in _old} or _t in _old for _t in _targets): _dry=True
        return _targets,_vars,_tree,_dry
    def _kernel_cmd(_cmd):
        if _noop(_cmd): return False
        _tree=False
        for _argv in _segments(_cmd):
            _prog=os.path.basename(_argv[0]).lower()
            if _prog=="cd" and len(_argv)>1:
                _tree="linux" in _argv[1].lower() or "kernel" in _argv[1].lower(); continue
            if _prog not in ("make","gmake","kbuild"): continue
            _targets,_vars,_seg_tree,_dry=_make_parse(_argv)
            _seg_tree=_seg_tree or _tree or _prog=="kbuild"
            if _dry: continue
            if _targets and all(_t in _CONFIG_T or _t.endswith("defconfig") for _t in _targets): continue
            _kt=[_t for _t in _targets if _t in ("image","bzimage","zimage","vmlinux","modules","dtbs","all","dtb","uimage","fitimage") or _t.endswith((".ko",".dtb",".img")) or (_seg_tree and _t.endswith(".o"))]
            if _kt:
                if set(_kt)=={"all"} and not (_seg_tree or "ARCH" in _vars or "CROSS_COMPILE" in _vars): continue
                return True
            if _seg_tree and (not _targets or set(_targets)<={"all"}): return True
        return False
    def _is_compilation(*_texts):
        for _t in _texts:
            if not isinstance(_t,str): continue
            _f=_ud.normalize("NFKC",_t).translate(_ZW)
            _tok=set("".join(c if c.isalnum() else " " for c in _f).lower().split())
            if _tok&{"compilation","compile","compiled"}: return True
        return False
    def _inspection_cmd(_cmd):
        for _argv in _segments(_cmd):
            _prog=os.path.basename(_argv[0]).lower(); _args=[_a.lower() for _a in _argv[1:]]
            if _prog in ("make","gmake","kbuild"):
                _targets,_vars,_tree,_dry=_make_parse(_argv)
                if _dry or (_targets and all(_t in _CONFIG_T or _t.endswith("defconfig") for _t in _targets)): return True
            if (_prog in ("gcc","clang","cc","g++","clang++") or _prog.endswith(("-gcc","-clang","-cc"))) and any(_a in ("-fsyntax-only","-e","--version","-v") for _a in _args): return True
            if _prog=="ninja" and any(_a=="-t" or _a.startswith("--tool") for _a in _args): return True
        return False
    def _is_kernel_build(*_texts):
        for _t in _texts:
            if not isinstance(_t,str): continue
            _f=_ud.normalize("NFKC",_t).translate(_ZW)
            _tok=set("".join(c if c.isalnum() else " " for c in _f).lower().split())
            if {"kernel","build"}<=_tok or "kernelbuild" in _tok or "kbuild" in _tok or ("kernel" in _tok and _tok&{"compilation","compile","compiled"}): return True
        return False
    for _c in claims:
        if _c.get("status")!="PASS": continue
        _bound=[ev_by_id[_eid] for _eid in (_c.get("evidence_ids") or []) if _eid in ev_by_id]
        _cmds=[_cmd for _e in _bound for _cmd in _commands(_e)]
        if _requires_real(_c) and _bound and not any(not _noop(_cmd) for _cmd in _cmds):
            v.append(("REV013-005",f"claim {_c.get('id')} real requirement met only by a generic no-op command"))
        if _is_kernel_build(_c.get("kind"),_c.get("id"),_c.get("title"),m.get("task_type"),m.get("kind"),m.get("task_id")) and not any(_kernel_cmd(_cmd) for _cmd in _cmds):
            v.append(("REV013-005",f"kernel-build claim {_c.get('id')} requires a relevant kernel-build command, generic command does not qualify"))
        if _is_compilation(_c.get("kind"),_c.get("id"),_c.get("title"),m.get("task_type"),m.get("kind"),m.get("task_id")) and any(_inspection_cmd(_cmd) for _cmd in _cmds) and not any(_kernel_cmd(_cmd) for _cmd in _cmds):
            v.append(("REV016-001",f"compilation claim {_c.get('id')} is supported only by a configuration/inspection command (defconfig/oldconfig/make -q/-t/-n/-fsyntax-only): nothing was compiled"))

    # Artifact identity (REV012-001/002 + IV-017): canonical keys,
    # alternate digest/path forms, deep nesting, bare paths, exact
    # digest format, duplicate-occurrence consistency, containment
    # under base_dir (traversal/symlink escape never qualifies).
    import hashlib as _hl, os as _os
    def _ckey(_k):
        return _canon_key(_k)
    def _dprefix(_ck):
        for _suf in ("_sha256","_sha_256","_hash","_digest"):
            if _ck.endswith(_suf) and len(_ck)>len(_suf): return _ck[:-len(_suf)]
        return "artifact" if _ck in ("sha256","sha_256","hash","digest") else None
    def _pprefix(_ck):
        for _suf in ("_path","_filepath","_file"):
            if _ck.endswith(_suf) and len(_ck)>len(_suf): return _ck[:-len(_suf)]
        return "artifact" if _ck in ("path","filepath","file") else None
    def _walk(rec,_d=0):
        if _d>100:
            yield None; return
        if isinstance(rec,dict):
            yield rec
            for _val in rec.values(): yield from _walk(_val,_d+1)
        elif isinstance(rec,list):
            for _i in rec: yield from _walk(_i,_d+1)
    def _container(rec):
        _paths,_raw={},{}
        for _k,_val in rec.items():
            _ck=_ckey(_k)
            if _ck is None: continue
            if _pprefix(_ck): _paths.setdefault(_pprefix(_ck),_val)
            if _dprefix(_ck): _raw.setdefault(_dprefix(_ck),[]).append((_ck,_val))
        _digests={}
        for _pre,_entries in _raw.items():
            for _ck,_val in _entries:
                if _ck.endswith(("_sha256","_sha_256")) or _ck in ("sha256","sha_256") or _pre in _paths:
                    _digests.setdefault(_pre,_val)
        return _paths,_digests
    def _occurrences(rec):
        _out=[]
        for _c in _walk(rec):
            if _c is None: _out.append(("artifact","nesting-too-deep")); continue
            for _pre,_val in _container(_c)[1].items(): _out.append((_pre,_val))
        return _out
    def _is_sha(_val):
        return isinstance(_val,str) and len(_val)==64 and all(c in "0123456789abcdefABCDEF" for c in _val)
    _base_real=_os.path.realpath(base_dir) if base_dir else None
    _embedded=[]  # (prefix, digest, has_path, own_digest) REV014-002
    _embedded_providers=[]
    for _c in _walk(m):
        if _c is None:
            v.append(("IV-017","artifact declaration nesting too deep to audit")); continue
        _paths,_digests=_container(_c)
        for _pre,_path in _paths.items():
            if _pre not in _digests:
                v.append(("IV-017",f"declared {_pre}_path {_path!r} has no sibling sha256 digest"))
                continue
            _declared=_digests[_pre]
            if not isinstance(_path,str) or not _path.strip() or not _is_sha(_declared):
                v.append(("REV012-001",f"malformed artifact declaration {_pre}_path/{_pre}_sha256"))
                continue
            _fp=Path(_path)
            if not _fp.is_absolute() and base_dir and not _fp.is_file():
                _fp=Path(base_dir)/_path
            if not _fp.is_file():
                v.append(("REV012-001",f"declared artifact {_path!r} missing; never qualifies")); continue
            _real=_os.path.realpath(_fp)
            if _base_real and _os.path.commonpath([_real,_base_real])!=_base_real:
                v.append(("IV-017",f"declared artifact {_path!r} resolves outside manifest base (traversal/symlink)")); continue
            _data=Path(_real).read_bytes()
            if not _data:
                v.append(("REV012-001",f"declared artifact {_path!r} is empty"))
            elif _hl.sha256(_data).hexdigest()!=_declared.lower():
                v.append(("REV012-002",f"artifact identity mismatch for {_path!r}: declared {_pre}_sha256 != actual file sha256 (swapped/corrupt)"))
            elif _real.lower().endswith(".json") or _data.lstrip()[:1] in (b"{",b"["):
                try:
                    _parsed=strict_json_loads(_data.decode("utf-8"))
                    _schema=_artifact_content_failure(_parsed)
                    if _schema: v.append(("REV014-001",f"declared artifact {_path!r}: {_schema}"))
                    _embedded_providers.extend(_providers(_parsed))
                    for _cont in _walk(_parsed):
                        if _cont is None: continue
                        _cpaths,_cdigests=_container(_cont)
                        for _cpre,_cval in _cdigests.items():
                            _embedded.append((_cpre,_cval.lower() if _is_sha(_cval) else _cval,_cpre in _cpaths,_declared.lower()))
                except Exception as _e: v.append(("REV014-001",f"declared artifact {_path!r} is not strict JSON: {_e}"))
    for _pre,_val in _occurrences(m):
        if not _is_sha(_val):
            v.append(("IV-017",f"{_pre} digest {_val!r} is not an exact sha256 digest"))
    # REV014-002: dependency-task artifacts are upstream identity,
    # not this summary's self identity.
    def _is_src_pre(_pre):
        return bool(set(str(_pre).split("_"))&{"source","upstream","parent","input","dependency","dependencies","analysis","origin","base","previous","derived","based"})
    def _is_self_pre(_pre):
        return not _is_src_pre(_pre) and bool(set(str(_pre).split("_"))&{"artifact","summary","output","result","deliverable"})
    _self_vals={_val.lower() for _pre,_val in _occurrences({k:m.get(k) for k in m if k not in ("evidence","tasks")})
                if _is_self_pre(_pre) and _is_sha(_val)}
    if len(_self_vals)>1:
        v.append(("REV012-002",f"inconsistent self artifact identities {sorted(_self_vals)}"))
    _out_digest=next(iter(_self_vals)) if len(_self_vals)==1 else None
    for _e in evidence:
        _ev_self={_val.lower() for _pre,_val in _occurrences(_e)
                  if _is_self_pre(_pre) and _is_sha(_val)}
        if len(_ev_self)>1:
            v.append(("REV012-002",f"evidence {_e.get('id')} inconsistent self artifact identities"))
        elif _ev_self and _out_digest and _ev_self!={_out_digest}:
            v.append(("REV012-002",f"evidence {_e.get('id')} artifact identity != output artifact identity"))
    # REV021-004: a dependency's artifact identity is only its
    # own self-artifact declaration (artifact/output/result/
    # summary/deliverable prefix); an unrelated digest that
    # merely appears inside the dependency output (note_sha256,
    # source_sha256, embedded lineage, ...) is not that
    # dependency's identity and grants no lineage/coverage.
    _dep_digests=set()
    for _t in (m.get("tasks") or []):
        if isinstance(_t,dict):
            _dep_digests|={_val.lower() for _pre,_val in _occurrences(_t.get("output")) if _is_sha(_val) and _is_self_pre(_pre)}
    for _pre,_val in _occurrences(m):
        if _is_src_pre(_pre) and _is_sha(_val) \
                and (m.get("tasks") or []) and _val.lower() not in _dep_digests and _val.lower()!=_out_digest:
            v.append(("REV012-002",f"declared {_pre}_sha256 does not match any dependency artifact digest"))
    # REV014-002/REV012-002 remaining: embedded digest must equal the
    # actual upstream artifact digest; summary must have its own
    # distinct output artifact (no upstream reuse, no digest-only).
    _all_prov={_prov_id(_p) for _p in _embedded_providers} | (_prov_ids-{None})
    if (GO or _real_claim) and len(_all_prov-{None})>1:
        v.append(("REV013-005",f"contradictory provider identities incl. artifact content {sorted(x for x in _all_prov if x)}"))
    def _is_source(_pre):
        return _is_src_pre(_pre)
    for _pre,_val,_has_path,_own in _embedded:
        if _is_source(_pre) and _val not in _dep_digests:
            v.append(("REV014-002",f"embedded {_pre}_sha256 in artifact content does not equal any actual upstream artifact digest"))
        elif _is_self_pre(_pre) and _val!=_own:
            v.append(("REV014-002",f"embedded {_pre}_sha256 does not equal the artifact's actual digest"))
    if (m.get("tasks") or []) and _self_vals & _dep_digests:
        v.append(("REV014-002","summary reuses the upstream artifact as its own output artifact: distinct output artifact required"))
    _output=m.get("output") if isinstance(m.get("output"),dict) else {}
    _out_source={_val.lower() for _pre,_val in _occurrences(_output) if _is_source(_pre) and _is_sha(_val)}
    _out_self_files=set()
    for _cont in _walk(_output):
        if _cont is None: continue
        _cpaths,_cdigests=_container(_cont)
        for _cpre,_cval in _cdigests.items():
            if _is_self_pre(_cpre) and _cpre in _cpaths and _is_sha(_cval):
                _out_self_files.add(_cval.lower())
    if _out_source and not _out_self_files:
        v.append(("REV014-002","summary supplies only the upstream digest without its own output artifact file"))
    elif _out_source and (_out_self_files & _out_source):
        v.append(("REV014-002","summary output artifact digest equals the upstream source digest: distinct output artifact required"))

    # ---- GOV-EVIDENCE-015 (REV015-001..004) ----
    # 001 trusted measurement recomputation; 002 kernel execution
    # provenance (dry-run/config-only never compilation); 003
    # pre-declared summary output contract distinct from inputs with
    # lineage; 004 persisted invalidation generation (restoring
    # bytes without fresh review never restores PASS).
    import re as _re
    def _count_functions(_text):
        _text=_re.sub(r"/\*.*?\*/"," ",_text,flags=_re.S)
        _text=_re.sub(r"//[^\n]*"," ",_text)
        _text=_re.sub(r'"(?:\\.|[^"\\])*"','""',_text)
        _n=len(_re.findall(r"(?m)^[ \t]*(?:async[ \t]+)?def[ \t]+[A-Za-z_]\w*[ \t]*\(",_text))
        _n+=len(_re.findall(r"(?m)^[ \t]*func[ \t]+(?:\([^)]*\)[ \t]*)?[A-Za-z_]\w*[ \t]*\(",_text))
        _n+=len(_re.findall(r"(?m)^[ \t]*(?:pub[ \t]+)?(?:async[ \t]+)?fn[ \t]+[A-Za-z_]\w*[ \t]*\(",_text))
        _n+=len(_re.findall(r"\bfunction[ \t]+[A-Za-z_$][\w$]*[ \t]*\(",_text))
        if _n: return _n
        for _mt in _re.finditer(r"([A-Za-z_]\w*)[ \t]*\([^;{}]*\)\s*(?:const[ \t]*)?(?:->[^{;]+)?\{",_text):
            if _mt.group(1) in ("if","for","while","switch","return","sizeof","catch","else","do"): continue
            _pre=_text[:_mt.start()]
            if _pre.count("{")-_pre.count("}")!=0: continue
            _before=_re.split(r"[;}]",_pre[_pre.rfind("\n")+1:].strip())[-1].strip()
            if _before and not _re.search(r"[\w\*>\]]$",_before): continue
            if "=" in _before or "(" in _before: continue
            _n+=1
        return _n
    _METRIC={"functions":"functions","function_count":"functions","num_functions":"functions","total_functions":"functions","lines":"lines","line_count":"lines","findings_count":"findings","num_findings":"findings"}
    def _resolve(_path):
        _fp=Path(_path)
        if not _fp.is_absolute() and base_dir and not _fp.is_file(): _fp=Path(base_dir)/_path
        return _fp
    def _file_data(_path):
        try:
            _fp=_resolve(_path)
            return _fp.read_bytes() if _fp.is_file() else None
        except Exception:
            return None
    def _declared_files(_rec):
        _out=[]
        for _cont in _walk(_rec):
            if _cont is None: continue
            _paths,_digests=_container(_cont)
            for _pre,_path in _paths.items():
                if _pre in _digests and isinstance(_path,str) and _is_sha(_digests[_pre]):
                    _out.append((_pre,_path,_digests[_pre].lower(),_file_data(_path)))
        return _out
    def _parsed(_data):
        if _data is None or _data.lstrip()[:1] not in (b"{",b"["): return None
        try: return strict_json_loads(_data.decode("utf-8"))
        except Exception: return None
    def _recompute(_metric,_data):
        if _data is None: return None
        _p=_parsed(_data)
        if isinstance(_p,dict):
            for _k,_val in _p.items():
                if _METRIC.get(_canon_key(_k))==_metric and isinstance(_val,int) and not isinstance(_val,bool) and _val>=0: return _val
            if _metric=="findings" and isinstance(_p.get("findings"),list): return len(_p["findings"])
            return None
        try: _text=_data.decode("utf-8")
        except Exception: return None
        if _metric=="functions": return _count_functions(_text)
        if _metric=="lines": return len(_text.splitlines())
        return None
    _output_rec=m.get("output") if isinstance(m.get("output"),dict) else {}
    _own_parsed=[_parsed(_data) for _pre,_path,_d,_data in _declared_files(_output_rec)+[f for _e in evidence for f in _declared_files(_e)]]
    _own_parsed=[_p for _p in _own_parsed if _p is not None]
    def _claims_measurements(_rec,_d=0):
        if _d>50: return
        if isinstance(_rec,dict):
            for _k,_val in _rec.items():
                if _canon_key(_k) in ("required_outputs","output_contract","measurement","task_contract","kernel_provenance","execution_provenance","provenance"): continue
                if _METRIC.get(_canon_key(_k)) and isinstance(_val,int) and not isinstance(_val,bool):
                    yield (_METRIC[_canon_key(_k)],_val)
                yield from _claims_measurements(_val,_d+1)
        elif isinstance(_rec,list):
            for _i in _rec: yield from _claims_measurements(_i,_d+1)
    _meas_claims=list(_claims_measurements(_output_rec))+[c for _e in evidence for c in _claims_measurements(_e)]+[c for _p in _own_parsed for c in _claims_measurements(_p)]
    _materials=[]; _explicit=False
    for _rec in [_output_rec]+list(evidence)+_own_parsed:
        for _pre,_path,_d,_data in _declared_files(_rec):
            if _is_src_pre(_pre): _materials.append(_data); _explicit=True
        for _cont in _walk(_rec):
            if _cont is None: continue
            for _k,_val in _cont.items():
                if _canon_key(_k) in ("source","input","source_file","input_file") and isinstance(_val,str):
                    _materials.append(_file_data(_val)); _explicit=True
    for _t in (m.get("tasks") or []):
        if isinstance(_t,dict):
            for _pre,_path,_d,_data in _declared_files(_t.get("output")):
                _materials.append(_data)
    _claim_texts=" ".join(str(_c.get(_k) or "") for _c in claims for _k in ("kind","id","title","task_type","outcome"))+" "+str(m.get("task_id") or "")+" "+str(m.get("kind") or "")+" "+str(m.get("title") or "")+" "+str(m.get("task_type") or "")+" "+str(m.get("outcome") or "")+" "+str(_output_rec.get("kind") or "")+" "+str(_output_rec.get("task_type") or "")
    _tokens=set(_re.split(r"[^a-z]+",_re.sub(r"(?<=[a-z0-9])(?=[A-Z])"," ",_claim_texts).lower()))
    _analysis=bool(_tokens&{"analysis","analyse","analyze","measurement","measure","count","audit","metrics"})
    # REV017-002: vocabulary is only a hint that a deliverable
    # contract was required; summary/synopsis/abstract/overview/
    # recap are equivalent and enforcement comes from the contract
    _summary=bool(_tokens&{"summary","synopsis","abstract","overview","recap","digest","briefing","report","writeup","deliverable","summarize","summarise"}) or bool(_out_source)
    # REV017-001: pre-declared contract measurement specs bind the
    # intended source identity (path+digest or source_task)
    _contract_specs=[]  # (spec, owner_deps, owner)
    for _src_idx,_src in enumerate(claims+[m]):
        if not isinstance(_src,dict): continue
        _owner=("manifest",) if _src is m else ("claim",_src_idx,str(_src.get("id")))
        _tc=_src.get("task_contract") if isinstance(_src.get("task_contract"),dict) else {}
        if "task_contract" in _src and not _tc and (GO or _src.get("status")=="PASS"):
            v.append(("REV017-002","task_contract is empty/malformed; an empty contract enforces nothing and never qualifies"))
        if set(str(_tc.get("task_type") or "").split("_"))&{"summary","synopsis","abstract","overview","recap","digest","briefing","report","writeup","deliverable"}: _summary=True
        def _deps_of(_rec):
            _out=None
            for _dk in ("deps","dependencies"):
                _dv=_rec.get(_dk)
                if isinstance(_dv,(list,tuple)):
                    _vals={str(x) for x in _dv}
                    _out=_vals if _out is None else _out
            return _out
        _src_deps,_tc_deps=_deps_of(_src),_deps_of(_tc)
        # REV022-005: claim/execution deps and contract deps are
        # one identity, never pooled by union -- a source_task
        # declared only in the other list is not declared here
        if _src_deps is not None and _tc_deps is not None and _src_deps!=_tc_deps and (GO or _src.get("status")=="PASS"):
            v.append(("REV022-005",f"contract owner {_owner} execution deps {sorted(_src_deps)} != contract deps {sorted(_tc_deps)}; workflow/dependency identity is ambiguous and pooled dep lists never qualify (REV022-005)"))
        _owner_deps=_tc_deps if _tc_deps is not None else (_src_deps or set())
        _seen_specs=set()
        def _add_spec(_spec):
            _key=repr(sorted(_spec.items())) if isinstance(_spec,dict) else repr(_spec)
            if _key not in _seen_specs:
                _seen_specs.add(_key); _contract_specs.append((_spec,_owner_deps,_owner))
        for _meas in (_src.get("measurement"),_tc.get("measurement")):
            if isinstance(_meas,dict): _add_spec(_meas)
        for _req in (_src.get("required_outputs"),_src.get("output_contract"),_tc.get("required_outputs"),_tc.get("output_contract")):
            for _entry in (_req if isinstance(_req,list) else [_req] if _req else []):
                if isinstance(_entry,dict) and (_entry.get("metric") or _entry.get("measurement")): _add_spec(_entry)
    # REV022-005 producer ownership: every producer source
    # declaration is owned by the claim whose subtree / bound
    # evidence carries it, by the manifest (global output), or
    # by nobody (unbound evidence). With multiple contract
    # owners, globally pooled declarations satisfy/account for
    # nobody -- each contract needs its own owned declaration.
    _evidence_owner={}
    for _ci,_c in enumerate(claims):
        if not isinstance(_c,dict): continue
        for _eid in (_c.get("evidence_ids") or []):
            if isinstance(_eid,str):
                _evidence_owner.setdefault(_eid,set()).add(("claim",_ci,str(_c.get("id"))))
    def _owner_of_evidence(_e):
        _owners=_evidence_owner.get(_e.get("id")) if isinstance(_e,dict) else None
        return next(iter(_owners)) if _owners and len(_owners)==1 else None
    _producer_records=[(_output_rec,("manifest",))]
    _producer_records+=[(_e,_owner_of_evidence(_e)) for _e in evidence]
    for _rec,_own in list(_producer_records):
        for _pre,_path,_d,_data in _declared_files(_rec):
            _parsed_rec=_parsed(_data)
            if _parsed_rec is not None:
                _producer_records.append((_parsed_rec,_own))
    _producer_decls=[]  # (path, digest, owner)
    def _collect_producer(_rec,_own,_skip_contract=False):
        if _skip_contract:
            # claim subtree minus contract/spec subtrees: a
            # contract declaration is not a producer declaration
            _stack=[_rec]; _seen=set()
            while _stack:
                _node=_stack.pop()
                if isinstance(_node,(dict,list)):
                    if id(_node) in _seen: continue
                    _seen.add(id(_node))
                if isinstance(_node,dict):
                    _cpaths,_cdigests=_container(_node)
                    for _pre,_path in _cpaths.items():
                        if _is_src_pre(_pre) and _pre in _cdigests and isinstance(_path,str) and _is_sha(_cdigests[_pre]):
                            _producer_decls.append((_path,_cdigests[_pre].lower(),_own))
                    for _pre,_val in _cdigests.items():
                        if _is_src_pre(_pre) and _pre not in _cpaths and _is_sha(_val):
                            _producer_decls.append((None,_val.lower(),_own))
                    for _k,_val in _node.items():
                        if _canon_key(_k) in ("task_contract","contract","measurement","required_outputs","output_contract","pre_execution_contract","execution_contract","outcome_contract","deliverable_contract"):
                            continue
                        if _canon_key(_k) in ("source","input","source_file","input_file","upstream_file") and isinstance(_val,str) and _val.strip():
                            _producer_decls.append((_val.strip(),None,_own))
                        _stack.append(_val)
                elif isinstance(_node,list):
                    _stack.extend(_node)
            _claim_out=_rec.get("output") if isinstance(_rec,dict) else None
            if isinstance(_claim_out,dict):
                for _pre,_path,_d,_data in _declared_files(_claim_out):
                    _parsed_rec=_parsed(_data)
                    if _parsed_rec is not None:
                        _collect_producer(_parsed_rec,_own)
            return
        for _pre,_path,_d,_data in _declared_files(_rec):
            if _is_src_pre(_pre): _producer_decls.append((_path,_d,_own))
        for _cont in _walk(_rec):
            if _cont is None: continue
            _cpaths,_cdigests=_container(_cont)
            for _pre,_val in _cdigests.items():
                if _is_src_pre(_pre) and _pre not in _cpaths and _is_sha(_val): _producer_decls.append((None,_val.lower(),_own))
            for _k,_val in _cont.items():
                if _canon_key(_k) in ("source","input","source_file","input_file","upstream_file") and isinstance(_val,str) and _val.strip(): _producer_decls.append((_val.strip(),None,_own))
    for _rec,_own in _producer_records:
        _collect_producer(_rec,_own)
    for _ci,_c in enumerate(claims):
        if isinstance(_c,dict):
            _collect_producer(_c,("claim",_ci,str(_c.get("id"))),_skip_contract=True)
    if GO or any(_c.get("status")=="PASS" for _c in claims):
        # REV021-004 dependency-specific identity: exact task id
        # resolution (a short id resolves only when unique across
        # workflows), self-artifact identity only (unrelated
        # digests inside a dependency output never count), and
        # every pooled producer source declaration must be
        # accounted for by a contract spec -- correct A plus
        # incorrect B is contamination, never a pass.
        _accounted_decls=set()
        _has_source_spec=False
        _all_tasks=[_t for _t in (m.get("tasks") or [])
                    if isinstance(_t,dict)
                    and isinstance(_t.get("id"),str)]
        def _resolve_task(_tid):
            _exact=[_t for _t in _all_tasks if _t["id"]==_tid]
            if len(_exact)==1: return _exact[0],None
            if len(_exact)>1: return None,"duplicate"
            if ":" in str(_tid): return None,"missing"
            _short=[_t for _t in _all_tasks
                    if _t["id"].split(":")[-1]==_tid]
            if len(_short)==1: return _short[0],None
            if len(_short)>1: return None,"ambiguous"
            return None,"missing"
        _source_owners={_own for _sp,_od,_own in _contract_specs if (_sp.get("source_task") or _sp.get("dependency_task") or (_sp.get("source_path") or _sp.get("input_path")))}
        _multi_owner=len(_source_owners)>1
        def _owned(_decl_owner,_spec_owner):
            return not _multi_owner or _decl_owner==_spec_owner
        for _spec,_owner_deps,_spec_owner in _contract_specs:
            _metric=_METRIC.get(_canon_key(_spec.get("metric") or _spec.get("measurement") or _spec.get("name") or ""),_canon_key(_spec.get("metric") or _spec.get("measurement") or _spec.get("name") or ""))
            _want_path=_spec.get("source_path") or _spec.get("input_path")
            _want_digest=_spec.get("source_sha256") or _spec.get("input_sha256")
            _source_task=_spec.get("source_task") or _spec.get("dependency_task")
            for _a,_b in (("source_task","dependency_task"),("source_path","input_path"),("source_sha256","input_sha256")):
                if _spec.get(_a) is not None and _spec.get(_b) is not None and _spec.get(_a)!=_spec.get(_b):
                    v.append(("REV022-005",f"contract owner {_spec_owner} declares contradictory {_a}/{_b} source identity aliases; workflow/source identity is ambiguous (REV022-005)"))
            if _source_task:
                _has_source_spec=True
                # REV019-003/REV021-004: only THAT declared
                # dependency's own artifact identity satisfies
                # the contract.
                _dep_task,_resolve_err=_resolve_task(_source_task)
                if _resolve_err=="ambiguous":
                    v.append(("REV021-004",f"contract source_task {_source_task!r} is an ambiguous short task id shared across workflows; a fully qualified task id is required, cross-workflow digest contamination never qualifies"))
                    v.append(("REV019-003",f"contract source_task {_source_task!r} is ambiguous across workflows (REV021-004)"))
                _resolved_id=_dep_task["id"] if _dep_task else None
                def _dep_declared(_d):
                    if _d==_source_task or (_resolved_id and _d==_resolved_id):
                        return True
                    # REV022-005: two different fully qualified
                    # ids never match by shared suffix, however
                    # unique that suffix is among manifest tasks
                    if ":" in str(_d) and ":" in str(_source_task):
                        return False
                    # short dep / short source_task only when the
                    # short form is unique among manifest tasks
                    _short=str(_d).split(":")[-1]
                    if _short!=str(_source_task).split(":")[-1]:
                        return False
                    return len([_t for _t in _all_tasks
                                if _t["id"].split(":")[-1]==_short])==1
                if not any(_dep_declared(_d) for _d in _owner_deps):
                    v.append(("REV019-003",f"contract source_task {_source_task!r} is not declared as a dependency; an undeclared source task never satisfies the contract"))
                    v.append(("REV017-001",f"contract source_task {_source_task!r} is not a declared dependency (REV019-003)"))
                    v.append(("REV022-005",f"contract owner {_spec_owner} source_task {_source_task!r} is not exactly a declared dependency {sorted(_owner_deps)}; a different fully qualified id sharing a suffix never matches (REV022-005)"))
                elif _dep_task is None:
                    v.append(("REV021-004",f"contract source_task {_source_task!r} does not resolve to exactly one manifest task; dependency-specific identity cannot be established"))
                    v.append(("REV019-003",f"contract source_task {_source_task!r} unresolved/ambiguous (REV021-004)"))
                else:
                    _want_digests={_val.lower() for _pre,_val in _occurrences(_dep_task.get("output")) if _is_sha(_val) and _is_self_pre(_pre)}
                    if len(_want_digests)>1:
                        v.append(("REV021-004",f"contract source_task {_source_task!r} output declares inconsistent self artifact identities {sorted(_want_digests)}; dependency-specific identity is ambiguous"))
                    _want_paths={_os.path.realpath(_resolve(_path)) for _pre,_path,_d,_data in _declared_files(_dep_task.get("output")) if _is_self_pre(_pre) and isinstance(_path,str)}
                    _all_hits=[_i for _i,(_p,_d,_own) in enumerate(_producer_decls) if _d and _d in _want_digests and (_p is None or _os.path.realpath(_resolve(_p)) in _want_paths)]
                    _hits=[_i for _i in _all_hits if _owned(_producer_decls[_i][2],_spec_owner)]
                    _accounted_decls.update(_hits)
                    if _multi_owner and _all_hits and not _hits:
                        v.append(("REV022-005",f"contract owner {_spec_owner} source_task {_source_task!r} is satisfied only by globally pooled/other-owner producer declarations; multi-contract producer accounting requires an owned declaration per contract (REV022-005)"))
                    if not _hits:
                        v.append(("REV019-003",f"producer declared source does not equal contract source_task {_source_task!r} artifact identity; a digest from another dependency never satisfies it"))
                        v.append(("REV017-001",f"producer declared source does not equal contract source_task {_source_task!r} artifact identity; omission/substitution never qualifies"))
                        v.append(("REV021-004",f"producer declared source does not equal contract source_task {_source_task!r} own artifact identity; unrelated/other-dependency digests never satisfy it (REV021-004)"))
            elif not (isinstance(_want_path,str) and _want_path.strip() and _is_sha(_want_digest)):
                v.append(("REV017-001",f"contract measurement {_metric} does not bind the intended source identity (source_path+source_sha256 or source_task); producer omission/substitution must not change enforcement"))
            else:
                _has_source_spec=True
                _want_real=_os.path.realpath(_resolve(_want_path.strip()))
                _materials.append(_file_data(_want_path.strip())); _explicit=True
                _all_hits=[_i for _i,(_p,_d,_own) in enumerate(_producer_decls) if _p and _d==_want_digest.lower() and _os.path.realpath(_resolve(_p))==_want_real]
                _hits=[_i for _i in _all_hits if _owned(_producer_decls[_i][2],_spec_owner)]
                _accounted_decls.update(_hits)
                if _multi_owner and _all_hits and not _hits:
                    v.append(("REV022-005",f"contract owner {_spec_owner} source {_want_path!r} is satisfied only by globally pooled/other-owner producer declarations; multi-contract producer accounting requires an owned declaration per contract (REV022-005)"))
                if not _hits:
                    v.append(("REV017-001",f"producer declared source {_producer_decls} does not equal contract source {_want_path!r} path+digest; a correct measurement of a substitute source never qualifies"))
            if _metric and _metric not in {_mm for _mm,_vv in _meas_claims}:
                v.append(("REV017-001",f"pre-declared contract measurement {_metric} is absent from the output artifact"))
        if _has_source_spec:
            for _i,_decl in enumerate(_producer_decls):
                if _i not in _accounted_decls:
                    v.append(("REV021-004",f"producer declared an extra/mixed source {_decl!r} outside the contract source identity; pooled correct+incorrect producer declarations are cross-task digest contamination and never qualify"))
                    if _multi_owner:
                        v.append(("REV022-005",f"producer source declaration {_decl!r} is not owned/accounted by any contract owner {sorted(map(str,_source_owners))}; globally pooled multi-contract declarations never qualify (REV022-005)"))
        if not _contract_specs and (_tokens&{"measurement","measure","count","counting","metrics"}):
            v.append(("REV017-001","measurement task has no pre-declared measurement contract binding the metric and its intended source identity; generic output or producer-selected source never qualifies"))
        if not _meas_claims and _analysis and (_explicit or _materials):
            if any(_recompute(_metric,_data) is not None for _metric in ("functions","findings","lines") for _data in _materials) or _explicit:
                v.append(("REV015-001","measurement artifact declares no measurement recomputed from source; generic artifact never qualifies"))
        for _metric,_val in _meas_claims:
            if not (_explicit or _materials):
                if _analysis or _contract_specs:
                    v.append(("REV015-001",f"claimed {_metric}={_val} cannot be recomputed: no contract-bound source was declared; producer omission never changes enforcement"))
                    v.append(("REV017-001",f"claimed {_metric}={_val} has no contract-bound source identity; omission never qualifies"))
                continue
            _recomputed=[_r for _data in _materials for _r in [_recompute(_metric,_data)] if _r is not None]
            if not _recomputed:
                v.append(("REV015-001",f"claimed {_metric}={_val} cannot be recomputed from any declared source/dependency artifact; digest alone never proves a measurement"))
            elif any(_r!=_val for _r in _recomputed):
                v.append(("REV015-001",f"claimed {_metric}={_val} != trusted recomputation {sorted(set(_recomputed))} from source bytes"))
    # 002 kernel provenance
    def _kernel_analysis(_cmd):
        # REV015-002/REV016-001/002 (mirror of invariants): relevant
        # compilation only; dry/touch/question/config/inspection
        # never qualifies, incl. MAKEFLAGS and abbreviated long opts.
        _segs=_segments(_cmd); _tree=False; _best=(False,False,False,None,{},[])
        for _argv in _segs:
            _prog=os.path.basename(_argv[0]).lower()
            if _prog=="cd" and len(_argv)>1:
                _tree="linux" in _argv[1].lower() or "kernel" in _argv[1].lower(); continue
            if _prog not in ("make","gmake","kbuild"): continue
            _targets,_vars,_seg_tree,_dry=_make_parse(_argv)
            _seg_tree=_seg_tree or _tree or _prog=="kbuild"
            _config=bool(_targets) and all(_t in _CONFIG_T or _t.endswith("defconfig") for _t in _targets)
            _kt=[_t for _t in _targets if _t in ("image","bzimage","zimage","vmlinux","modules","dtbs","all","dtb","uimage","fitimage") or _t.endswith((".ko",".dtb",".img")) or (_seg_tree and _t.endswith(".o"))]
            _rel=bool(_kt and not _config and not (set(_kt)=={"all"} and not (_seg_tree or "ARCH" in _vars or "CROSS_COMPILE" in _vars))) or (_seg_tree and (not _targets or set(_targets)<={"all"}))
            if _rel and not _dry: return (True,False,False,_argv,_vars,_targets)
            if (_rel or _config or _dry) and (_best[3] is None or (_rel and not _best[0])): _best=(_rel,_dry,_config,_argv,_vars,_targets)
        return _best
    for _c in claims:
        if _c.get("status")!="PASS": continue
        if not _is_kernel_build(_c.get("kind"),_c.get("id"),_c.get("title"),m.get("task_type"),m.get("kind"),m.get("task_id")): continue
        _bound=[ev_by_id[_eid] for _eid in (_c.get("evidence_ids") or []) if _eid in ev_by_id]
        _cmds=[_cmd for _e in _bound for _cmd in _commands(_e)]
        _analyses=[_kernel_analysis(_cmd) for _cmd in _cmds]
        _qual=[_a for _a in _analyses if _a[0] and not _a[1] and not _a[2]]
        if not _qual:
            if any(_a[1] for _a in _analyses):
                v.append(("REV015-002",f"kernel-build claim {_c.get('id')} command is a dry run/touch/question (-n/-t/-q/--dry-run, incl. MAKEFLAGS): nothing was compiled"))
                v.append(("REV016-001",f"kernel-build claim {_c.get('id')} command is a dry run/touch/question (-n/-t/-q/--dry-run, incl. MAKEFLAGS): nothing was compiled"))
            elif any(_a[2] for _a in _analyses):
                v.append(("REV015-002",f"kernel-build claim {_c.get('id')} command is configuration/inspection-only (defconfig/oldconfig/kernelversion): no compilation ran"))
                v.append(("REV016-001",f"kernel-build claim {_c.get('id')} command is configuration/inspection-only (defconfig/oldconfig/kernelversion): no compilation ran"))
            continue
        _fields={}
        _aliases={"kernel_revision":"revision","kernel_commit":"revision","revision":"revision","git_revision":"revision","kernel_version":"revision","config_path":"config_path","kernel_config_path":"config_path","config_sha256":"config_sha256","kernel_config_sha256":"config_sha256","config_name":"config_name","defconfig":"config_name","config":"config","kernel_config":"config","arch":"arch","architecture":"arch","target_arch":"arch","toolchain":"toolchain","compiler":"toolchain","cross_compile":"toolchain","argv":"argv","command_argv":"argv","output_artifact":"output_artifact","image_path":"output_path","vmlinux_path":"output_path","output_path":"output_path","image_sha256":"output_sha256","vmlinux_sha256":"output_sha256","output_sha256":"output_sha256"}
        def _scan_prov(_cont):
            for _k,_val in _cont.items():
                _ck=_canon_key(_k)
                if _ck in ("kernel_provenance","execution_provenance","provenance","build_provenance","kernel_build") and isinstance(_val,dict): _scan_prov(_val)
                elif _ck in _aliases: _fields.setdefault(_aliases[_ck],_val)
        for _rec in [_output_rec,_c]+_bound+_own_parsed:
            for _cont in _walk(_rec):
                if _cont is not None: _scan_prov(_cont)
        _cfg=_fields.get("config")
        if isinstance(_cfg,dict):
            for _k,_val in _cfg.items():
                if _canon_key(_k) in ("path","config_path"): _fields.setdefault("config_path",_val)
                elif _canon_key(_k) in ("sha256","config_sha256","digest"): _fields.setdefault("config_sha256",_val)
                elif _canon_key(_k) in ("name","config_name","defconfig"): _fields.setdefault("config_name",_val)
        elif isinstance(_cfg,str) and _cfg.strip(): _fields.setdefault("config_name",_cfg.strip())
        _place={"","unknown","none","null","tbd","placeholder","head","main","master","latest","n/a","-"}
        _missing=[]
        if not isinstance(_fields.get("revision"),str) or _fields["revision"].strip().lower() in _place or len(_fields["revision"].strip())<4: _missing.append("kernel revision")
        if not _is_sha(_fields.get("config_sha256")): _missing.append("config sha256")
        elif _fields.get("config_path"):
            _data=_file_data(str(_fields["config_path"]))
            if _data is None or _hl.sha256(_data).hexdigest()!=_fields["config_sha256"].lower():
                v.append(("REV015-002","declared kernel config file does not match its provenance sha256"))
                v.append(("REV016-002","declared kernel config file does not match its provenance sha256"))
        else: _missing.append("config file (existing config_path with matching sha256)")
        _arch=_fields.get("arch") or _qual[0][4].get("ARCH")
        if not isinstance(_arch,str) or _arch.strip().lower() in _place: _missing.append("arch")
        _tc=_fields.get("toolchain") or _qual[0][4].get("CROSS_COMPILE") or _qual[0][4].get("CC")
        if not isinstance(_tc,str) or _tc.strip().lower() in _place: _missing.append("toolchain")
        if isinstance(_fields.get("arch"),str) and _qual[0][4].get("ARCH") and _fields["arch"].strip().lower()!=_qual[0][4]["ARCH"].strip().lower():
            v.append(("REV016-002",f"provenance arch {_fields['arch']!r} contradicts executed command ARCH={_qual[0][4]['ARCH']!r}: fabricated provenance"))
        if isinstance(_fields.get("toolchain"),str) and _qual[0][4].get("CROSS_COMPILE"):
            _tcb=os.path.basename(_fields["toolchain"].strip()); _cross=_qual[0][4]["CROSS_COMPILE"]
            if not (_tcb.startswith(_cross) or _cross.startswith(_tcb)):
                v.append(("REV016-002",f"provenance toolchain {_fields['toolchain']!r} contradicts executed command CROSS_COMPILE={_cross!r}: fabricated provenance"))
        _defcfg=[_t for _t in _qual[0][5] if _t.endswith("defconfig")]
        if _defcfg and isinstance(_fields.get("config_name"),str) and _fields["config_name"].strip() and _fields["config_name"].strip().lower() not in _defcfg:
            v.append(("REV016-002",f"provenance config {_fields['config_name']!r} contradicts executed defconfig target {_defcfg}: fabricated provenance"))
        _argv=_fields.get("argv")
        if _argv is None: _missing.append("argv (exact executed command argv)")
        if _argv is not None:
            if not isinstance(_argv,list) or not _argv or any(not isinstance(_a,str) or not _a.strip() for _a in _argv):
                v.append(("REV015-002","provenance argv must be a non-empty list of strings"))
            else:
                _aa=_kernel_analysis(" ".join(_argv))
                if tuple(_argv) in {tuple(_a[3]) for _a in _qual if _a[3]}: pass
                elif _aa[1]:
                    v.append(("REV015-002","provenance argv is a dry run")); v.append(("REV016-001","provenance argv is a dry run/touch/question"))
                elif _aa[2] or not _aa[0]:
                    v.append(("REV015-002","provenance argv is not a kernel compilation")); v.append(("REV016-001","provenance argv is configuration/inspection-only, not a kernel compilation"))
                elif tuple(_argv) not in {tuple(_a[3]) for _a in _qual if _a[3]}:
                    v.append(("REV015-002","provenance argv does not match the executed kernel-build command argv")); v.append(("REV016-002","provenance argv does not match the executed kernel-build command argv: fabricated provenance"))
        _out_cands=[]
        _oa=_fields.get("output_artifact")
        if isinstance(_oa,dict) and (_oa.get("path") or _oa.get("artifact_path")): _out_cands.append((_oa.get("path") or _oa.get("artifact_path"),_oa.get("sha256") or _oa.get("artifact_sha256")))
        if _fields.get("output_path"): _out_cands.append((_fields["output_path"],_fields.get("output_sha256")))
        for _rec in [_output_rec]+_bound:
            for _pre,_path,_d,_data in _declared_files(_rec):
                if _is_self_pre(_pre): _out_cands.append((_path,_d))
        _out_ok=False
        _img_targets=[_t for _t in _qual[0][5] if _t in ("image","bzimage","zimage","vmlinux","uimage","fitimage")]
        for _path,_d in _out_cands:
            if not isinstance(_path,str) or not _is_sha(_d): continue
            _base=os.path.basename(_path).lower()
            if not (_base in ("image","bzimage","zimage","vmlinux","uimage","fitimage") or _base.endswith((".ko",".dtb",".img")) or "image" in _base or "vmlinux" in _base): continue
            if _img_targets and _base not in _img_targets: continue
            if not _img_targets and ("modules" in _qual[0][5] or "dtbs" in _qual[0][5] or "dtb" in _qual[0][5]) and not (("modules" in _qual[0][5] and _base.endswith(".ko")) or ({"dtbs","dtb"}&set(_qual[0][5]) and _base.endswith(".dtb"))): continue
            if _is_sha(_fields.get("config_sha256")) and _d.lower()==_fields["config_sha256"].lower(): continue
            _data=_file_data(_path)
            if _data and _hl.sha256(_data).hexdigest()==_d.lower(): _out_ok=True; break
        if not _out_ok: _missing.append("output artifact (built Image/vmlinux/modules file with matching sha256)")
        if _missing:
            v.append(("REV015-002",f"kernel-build claim {_c.get('id')} lacks trusted execution provenance: "+ ", ".join(_missing)+" (kernel revision/config/arch/toolchain/argv/output artifact required)"))
            v.append(("REV016-002",f"kernel-build claim {_c.get('id')} lacks trusted execution provenance: "+ ", ".join(_missing)+" (declared make vmlinux without independently established execution and existing digest-bound output artifact never PASSes)"))
    # REV016-003 source change between completion and verification:
    # a declared source must be digest-bound so the validator can
    # re-hash it now; a plain source path (or a source digest that
    # no longer matches the file) means the analysis may describe
    # a source that no longer exists and never PASSes.
    if GO or any(_c.get("status")=="PASS" for _c in claims):
        for _rec in [_output_rec]+list(evidence):
            for _cont in _walk(_rec):
                if _cont is None: continue
                for _k,_val in _cont.items():
                    if _canon_key(_k) in ("source","input","source_file","input_file","upstream_file") and isinstance(_val,str) and _val.strip():
                        _bound=any(_is_src_pre(_pre) and _is_sha(_d) for _pre,_path,_d,_data in _declared_files(_rec))
                        if not _bound:
                            v.append(("REV016-003",f"declared source {_val!r} carries no digest binding: source change between completion and verification cannot invalidate the analysis; source_path+source_sha256 required"))
            for _pre,_path,_d,_data in _declared_files(_rec):
                if _is_src_pre(_pre) and (_data is None or _hl.sha256(_data).hexdigest()!=_d):
                    v.append(("REV016-003",f"source {_path!r} changed since completion: declared {_pre}_sha256 does not match the current source bytes; analysis invalidated, fresh review required"))
    # 003 summary contract / REV017-002 deliverable contract:
    # enforcement from the pre-declared contract, not vocabulary
    if _summary and (GO or any(_c.get("status")=="PASS" for _c in claims)):
        _contract=None
        for _src in claims+[m]+[ _t for _t in (m.get("tasks") or []) if isinstance(_t,dict)]:
            if isinstance(_src,dict):
                _tc=_src.get("task_contract") if isinstance(_src.get("task_contract"),dict) else {}
                _found=_src.get("required_outputs") or _src.get("output_contract") or _tc.get("required_outputs")
                if _found:
                    _contract=_found; break
        if not _contract:
            v.append(("REV015-003","summary has no pre-declared required_outputs contract; output contract must be declared before execution, distinct from inputs, with lineage"))
            v.append(("REV017-002","deliverable task (summary/synopsis/abstract/overview/recap are equivalent) has no pre-declared required_outputs contract; generic output never qualifies"))
        else:
            _entries=_contract if isinstance(_contract,list) else [_contract]
            _self_files=[(_path,_d,_data) for _pre,_path,_d,_data in _declared_files(_output_rec) if _is_self_pre(_pre)]
            _lineage={_val.lower() for _pre,_val in _occurrences(_output_rec) if _is_src_pre(_pre) and _is_sha(_val)}
            for _p in _own_parsed:
                _lineage|={_val.lower() for _pre,_val in _occurrences(_p) if _is_src_pre(_pre) and _is_sha(_val)}
            _used=set()
            for _entry in _entries:
                if isinstance(_entry,str): _entry={"name":_entry}
                if not isinstance(_entry,dict):
                    v.append(("REV015-003","required output declaration must be an object")); continue
                _want=_entry.get("artifact_path") or _entry.get("path")
                _chosen=None
                for _idx,(_path,_d,_data) in enumerate(_self_files):
                    if _idx in _used: continue
                    if _want and _path!=_want and os.path.basename(_path)!=os.path.basename(str(_want)): continue
                    _chosen=(_idx,_path,_d,_data); break
                if _chosen is None:
                    v.append(("REV015-003",f"required output {_entry.get('name') or _want!r} has no declared output artifact file; generic output or bare upstream digest never satisfies the contract"))
                    v.append(("REV017-002",f"required output {_entry.get('name') or _want!r} has no declared output artifact file; generic output never satisfies the pre-declared deliverable contract")); continue
                _idx,_path,_d,_data=_chosen; _used.add(_idx)
                if _d in _dep_digests:
                    v.append(("REV015-003","required output artifact is an input/upstream artifact; outputs must be distinct from inputs"))
                _fields_req=_entry.get("fields") or _entry.get("required_fields") or ([_entry.get("metric") or _entry.get("measurement")] if (_entry.get("metric") or _entry.get("measurement")) else [_entry.get("name") if isinstance(_entry.get("name"),str) and _entry.get("name").strip() else "summary"])
                _p=_parsed(_data)
                if not isinstance(_p,dict):
                    v.append(("REV015-003",f"required output artifact {_path!r} is not a JSON object carrying {_fields_req}"))
                    v.append(("REV017-002",f"required output artifact {_path!r} is not a JSON object carrying {_fields_req}; generic artifact never satisfies the deliverable contract"))
                else:
                    _present={_canon_key(_k):_val for _k,_val in _p.items()}
                    for _f in _fields_req:
                        if _canon_key(_f) not in _present and not (_METRIC.get(_canon_key(_f)) and any(_METRIC.get(_k)==_METRIC.get(_canon_key(_f)) for _k in _present)):
                            v.append(("REV015-003",f"required output artifact {_path!r} lacks required field {_f!r}; generic artifact never satisfies the contract"))
                            v.append(("REV017-002",f"required output artifact {_path!r} lacks required field {_f!r}; generic artifact never satisfies the pre-declared deliverable contract"))
                if (m.get("tasks") or []) and not (_lineage & _dep_digests):
                    v.append(("REV015-003","required output carries no lineage digest matching an upstream dependency artifact"))
                if _d in _lineage:
                    v.append(("REV015-003","output artifact digest equals its lineage/upstream digest"))
    # 004 persisted invalidation
    if GO:
        _review_gen=review.get("invalidation_generation") if isinstance(review,dict) else None
        for _t in (m.get("tasks") or []):
            if not isinstance(_t,dict): continue
            if _t.get("stale_artifact") or str(_t.get("status") or "").lower()=="invalidated":
                v.append(("REV015-004",f"task {_t.get('id')} has outstanding persisted artifact invalidation; restoring bytes without fresh review never restores PASS"))
            _gen=_t.get("invalidation_generation")
            if isinstance(_gen,int) and _gen>0 and _review_gen!=_gen:
                v.append(("REV015-004",f"task {_t.get('id')} invalidation generation {_gen} is not bound by the review decision; fresh review required"))
        for _ev in (m.get("invalidation_events") or []):
            if isinstance(_ev,dict) and isinstance(_ev.get("invalidation_generation"),int) and _review_gen!=_ev["invalidation_generation"]:
                v.append(("REV015-004","persisted invalidation event is not bound by the review decision; fresh review required"))
        if m.get("stale_artifact") or m.get("artifact_invalidated"):
            v.append(("REV015-004","manifest carries outstanding artifact invalidation; fresh review required"))

    # ---- GOV-REV-019/021 contract + negative-probe blocks ----
    # REV019-002 contract coverage; REV021-003 acceptance
    # criteria must exist inside the immutable contract (criteria
    # placed exclusively outside it, an unrecognised task type,
    # or a declared type with no substantive contract never
    # qualify); REV019-001/REV021-001/002 negative-probe
    # qualification with lossless protected-state snapshots and
    # unambiguous result/reason aliases.
    def _get19(node,*names):
        if not isinstance(node,dict): return None
        for _k,_val in node.items():
            if _canon_key(_k) in names: return _val
        return None
    def _all19(node,*names):
        if not isinstance(node,dict): return []
        return [(_k,_val) for _k,_val in node.items()
                if _canon_key(_k) in names]
    _KNOWN19={"version","task_type","outcome","type","kind","required_outputs","output_contract","measurement","function_names","source","source_path","source_content","source_sha256","source_task","dependency_task","acceptance_criteria","acceptance","criteria","requires_real","real_required","real_execution_required","requires_real_execution","human_approval_required","mandatory_human_approval","confirmation_required","mandatory_confirmation","confirmation_gate","deps","dependencies","declared_at","phase","pre_execution","contract_generation","added_after_execution"}
    _KNOWN_TYPES21={"analysis","measurement","measure","count","metrics","deliverable","summary","synopsis","abstract","overview","recap","digest","briefing","report","writeup","write_up","generic","task","work","do_work","general","misc","other","todo","job","activity","default","implementation","development","engineering","kernel_build","build","compilation","test","testing","verification","validation","qualification","review","research","design","documentation","deployment","investigation","audit","code","fix","bugfix","feature","integration","analysis_measurement"}
    _TYPE_TOKENS21={"analysis","measurement","measure","count","metrics","deliverable","summary","synopsis","abstract","overview","recap","digest","briefing","report","writeup","kernel","build","implementation","development","engineering","compilation","test","testing","verification","validation","qualification","review","research","design","documentation","deployment","investigation","audit","code","fix","bugfix","feature","integration","generic","task","work","general"}
    def _known_type21(_t):
        if not isinstance(_t,str) or not _t.strip(): return False
        _norm="_".join(_t.strip().lower().replace("-"," ").split())
        return _norm in _KNOWN_TYPES21 or (
            "_" in _norm and set(_norm.split("_")) <= _TYPE_TOKENS21)
    _containers19=[("manifest",m)]+[(f"claim {_c.get('id')}",_c) for _c in claims if isinstance(_c,dict)]+[(f"task {_t.get('id')}",_t) for _t in (m.get("tasks") or []) if isinstance(_t,dict)]
    _contract_keys19=("task_contract","pre_execution_contract","execution_contract","outcome_contract","deliverable_contract","contract")
    _all_contracts21=[]
    for _where,_cont in _containers19:
        for _k,_contract in _cont.items():
            if _canon_key(_k) in _contract_keys19 and isinstance(_contract,dict) and _contract:
                _all_contracts21.append((_where,_contract,id(_cont)))
    def _criteria_value21(_val):
        # substantive criteria value, or None for metadata-only
        # acceptance_criteria dicts ({hash, weakened, ...})
        if isinstance(_val,(list,tuple)):
            return list(_val) if _val else None
        if isinstance(_val,str):
            return _val if _val.strip() else None
        if isinstance(_val,dict) and _val:
            for _k,_sub in _val.items():
                if _canon_key(_k) in ("criteria","acceptance_criteria","acceptance","items","list","requirements"):
                    _inner=_criteria_value21(_sub)
                    if _inner is not None: return _inner
            _meta={"hash","current_hash","baseline_hash","criteria_hash","criteria_version","revision","version","weakened_during_implementation","change_reviewed_by","generation","criteria_generation"}
            if {_canon_key(_k) for _k in _val} <= _meta:
                return None
            return _val
        return None
    def _outside_criteria21(_where,_cont):
        _found=[]
        _skip={"claims","tasks","evidence","findings","review","approvals","output","negative_probes","mandatory_independent_review_requirements","review_intake","intake"} if _where=="manifest" else {"output","evidence"}
        _stack=[(_cont,_where)]; _seen=set()
        while _stack:
            _node,_path=_stack.pop()
            if isinstance(_node,(dict,list)):
                if id(_node) in _seen: continue
                _seen.add(id(_node))
            if isinstance(_node,dict):
                for _k,_val in _node.items():
                    _ck=_canon_key(_k)
                    if _node is _cont and _ck in _skip: continue
                    if _ck in _contract_keys19: continue
                    if _ck in ("acceptance_criteria","acceptance","criteria","acceptance_criteria_list","criteria_list","acceptance_requirements"):
                        _crit=_criteria_value21(_val)
                        if _crit is not None:
                            _found.append((f"{_path}.{_k}",_crit))
                        continue
                    _stack.append((_val,f"{_path}.{_k}"))
            elif isinstance(_node,list):
                for _i,_item in enumerate(_node):
                    _stack.append((_item,f"{_path}[{_i}]"))
        return _found
    for _where,_cont in _containers19:
        _contracts_here=[_c for _w,_c,_cid in _all_contracts21 if _cid==id(_cont)]
        # declared task type outside / without a contract
        for _k,_tval in _all19(_cont,"task_type","outcome"):
            if not _known_type21(_tval):
                v.append(("REV021-003",f"{_where} declares unrecognised task type {_tval!r}; unknown task types fail closed, never silently qualify"))
            elif not _contracts_here and (GO or _cont.get("status")=="PASS"):
                v.append(("REV021-003",f"{_where} declares task type {_tval!r} with no substantive immutable contract; a type declaration alone enforces nothing"))
        # acceptance criteria exclusively outside the contract
        for _path,_crit in _outside_criteria21(_where,_cont):
            # REV022-004: scoped to THIS container's contract --
            # criteria in another claim/task/manifest contract
            # can never be borrowed to satisfy this one
            _inside=[_get19(_c,"acceptance_criteria","acceptance","criteria") for _c in _contracts_here]
            _inside=[_criteria_value21(_x) for _x in _inside]
            if _crit not in _inside:
                v.append(("REV021-003",f"{_path} acceptance criteria exist outside the immutable contract (no contract carries them exactly); criteria outside the contract never qualify"))
                v.append(("REV019-002",f"{_path} acceptance criteria are not bound in the immutable contract (REV021-003)"))
                v.append(("REV022-004",f"{_path} acceptance criteria are not carried by this claim/task's own immutable contract; criteria borrowed from another contract never qualify (REV022-004)"))
        for _k,_contract in _cont.items():
            if _canon_key(_k) not in _contract_keys19: continue
            if not isinstance(_contract,dict) or not _contract: continue
            _unknown19=sorted({_canon_key(_k2) for _k2 in _contract}-_KNOWN19)
            if _unknown19:
                v.append(("REV019-002",f"{_where} task contract declares unknown qualification-critical field(s) {_unknown19}; unknown fields fail closed, never silently dropped from the immutable contract"))
            _ctype=_get19(_contract,"task_type","outcome","type","kind")
            if _ctype is not None and not _known_type21(_ctype):
                v.append(("REV021-003",f"{_where} task contract declares unrecognised task type {_ctype!r}; unknown task types fail closed (e.g. quickcheck never qualifies)"))
            _substantive19=bool(_get19(_contract,"required_outputs","output_contract") or isinstance(_get19(_contract,"measurement"),dict) or _criteria_value21(_get19(_contract,"acceptance_criteria","acceptance","criteria")) is not None or (_get19(_contract,"source_path") and _get19(_contract,"source_sha256")) or _get19(_contract,"requires_real","real_execution_required") is True or _get19(_contract,"human_approval_required","mandatory_human_approval") is True)
            if not _substantive19:
                v.append(("REV019-002",f"{_where} task contract is generic/non-substantive: required_outputs, measurement, acceptance_criteria or a bound source identity must be declared; a contract enforcing nothing never qualifies"))
                v.append(("REV021-003",f"{_where} task contract has no substantive requirements; no substantive contract never qualifies"))
            # REV022-004: alias agreement -- contradictory
            # authority/criteria/type/deps aliases inside the
            # contract, or a container mirror contradicting its
            # own contract, never silently pick the first value
            def _alias_vals22(_node,_aliases):
                _out=[]
                for _k,_val in _all19(_node,*_aliases):
                    if _val is None: continue
                    if _aliases[0]=="deps" and isinstance(_val,(list,tuple)):
                        _out.append(("deps",repr(sorted(map(str,_val)))))
                    else:
                        _out.append((type(_val).__name__,repr(_val)))
                return _out
            for _ak,_aliases in (("requires_real",("requires_real","real_required","real_execution_required","requires_real_execution")),("human_approval_required",("human_approval_required","mandatory_human_approval")),("acceptance_criteria",("acceptance_criteria","acceptance","criteria")),("task_type",("task_type","outcome","type","kind")),("deps",("deps","dependencies")),("required_outputs",("required_outputs","output_contract"))):
                _cvals=_alias_vals22(_contract,_aliases)
                if len(set(_cvals))>1:
                    v.append(("REV022-004",f"{_where} task contract declares contradictory {_ak} aliases {_cvals}; ambiguous authority/criteria aliases never qualify (REV022-004)"))
                    v.append(("REV019-002",f"{_where} task contract declares contradictory {_ak} aliases (REV022-004)"))
                if _ak in ("requires_real","human_approval_required"):
                    _ovals=_alias_vals22(_cont,_aliases)
                    if len(set(_ovals))>1:
                        v.append(("REV022-004",f"{_where} declares contradictory {_ak} aliases {_ovals} outside the contract; ambiguous authority aliases never qualify (REV022-004)"))
                    elif _ovals and _cvals and set(_ovals)!=set(_cvals):
                        v.append(("REV022-004",f"{_where} {_ak} mirror {_ovals} contradicts its immutable contract {_cvals}; contradictory authority aliases never qualify (REV022-004)"))
            for _ak,_aliases in (("requires_real",("requires_real","real_required","real_execution_required")),("human_approval_required",("human_approval_required","mandatory_human_approval"))):
                if (_get19(_cont,*_aliases) is True or any(_get19(_c2,*_aliases) is True for _w2,_c2 in _containers19)) and _get19(_contract,*_aliases) is not True:
                    v.append(("REV019-002",f"{_where} declares {_ak}=true outside the immutable contract; real-execution/human-approval requirements must be contract-bound"))
                for _k,_inside in _all19(_contract,*_aliases):
                    if _inside is not None and not isinstance(_inside,bool):
                        v.append(("REV019-002",f"{_where} contract {_ak} must be boolean"))
    # REV019-001/REV021-001/002 negative-probe qualification:
    # established rejection (operation + exact rejected result +
    # exact expected reason, all aliases in agreement, no
    # contradiction) plus complete unchanged protected state.
    # Snapshot normalisation is lossless (REV021-001): nested
    # fields such as evidence-anchor generation or a secondary
    # task status are preserved, never collapsed to a digest /
    # primary status.
    _PROT19={"criteria_version":("criteria_version","global_criteria_version","current_criteria_version","criteria_rev"),"criteria_hash":("criteria_hash","criteria_digest","global_criteria_hash"),"registry_anchor":("registry_anchor","registry_anchor_sha256","anchor_sha256","registry_sha256","baseline_sha256","anchor_digest"),"manifest_generation":("manifest_generation",),"evidence_generation":("evidence_generation",),"task_status":("task_status","task_state","status","tasks_status","task_statuses"),"evidence_anchor":("evidence_anchor","evidence_anchor_sha256","chain_anchor","evidence_chain_anchor")}
    def _canon_value21(_val,_depth=0):
        # REV022-003 lossless encoding: exact keys (no normalised
        # -key collisions), exact strings (no strip/case folding),
        # exact types (list != tuple, int != bool != float,
        # absent != null via the caller sentinel). The encoding
        # is injective JSON-safe data, so serialisation cannot
        # collide distinct protected states.
        if _depth>200:
            return ["too-deep",type(_val).__name__]
        if _val is None:
            return ["null"]
        if isinstance(_val,bool):
            return ["bool",_val]
        if isinstance(_val,int):
            return ["int",str(_val)]
        if isinstance(_val,float):
            return ["float",repr(_val)]
        if isinstance(_val,str):
            return ["str",_val]
        if isinstance(_val,(bytes,bytearray)):
            return [type(_val).__name__,bytes(_val).hex()]
        if isinstance(_val,list):
            return ["list",[_canon_value21(_x,_depth+1) for _x in _val]]
        if isinstance(_val,tuple):
            return ["tuple",[_canon_value21(_x,_depth+1) for _x in _val]]
        if isinstance(_val,dict):
            _items=[[_canon_value21(_k,_depth+1),
                     _canon_value21(_sub,_depth+1)]
                    for _k,_sub in _val.items()]
            _items.sort(key=lambda _kv:json.dumps(_kv[0],sort_keys=True))
            return ["dict",_items]
        if isinstance(_val,(set,frozenset)):
            _items=sorted((_canon_value21(_x,_depth+1) for _x in _val),
                          key=lambda _e:json.dumps(_e,sort_keys=True))
            return [type(_val).__name__,_items]
        return ["other",type(_val).__module__+"."+type(_val).__qualname__,
                repr(_val)]
    def _snap19(snap):
        _out={}
        if not isinstance(snap,dict): return _out
        for _group,_keys in _PROT19.items():
            _vals=[]; _invalid=False
            for _k,_val in snap.items():
                if _canon_key(_k) not in _keys: continue
                if _val is None or isinstance(_val,bool) or (isinstance(_val,str) and not _val.strip()) or (isinstance(_val,(dict,list,tuple)) and not _val):
                    _invalid=True
                _vals.append(json.dumps(_canon_value21(_val),sort_keys=True))
            if _invalid: _out[_group]="invalid:"+"|".join(sorted(set(_vals)))
            elif _vals: _out[_group]=_vals[0] if len(set(_vals))==1 else "conflict:"+"|".join(sorted(set(_vals)))
        return _out
    _probes19=[]
    for _node in _walk(m):
        if _node is None: continue
        for _k,_val in _node.items():
            if _canon_key(_k) in ("negative_probe","negative_probes","rejection_probe","rejection_probes","protected_state_probe","protected_state_probes"):
                for _item in (_val if isinstance(_val,list) else [_val]):
                    if isinstance(_item,dict): _probes19.append(_item)
                    else: v.append(("REV019-001","negative probe record is not an object"))
    if isinstance(m.get("protected_state_before"),dict) or isinstance(m.get("protected_state_after"),dict):
        _probes19.append({"id":"protected-state","before":m.get("protected_state_before"),"after":m.get("protected_state_after"),"operation":_get19(m,"negative_probe_operation","rejected_operation"),"result":_get19(m,"negative_probe_result","rejection_result"),"reason_code":_get19(m,"negative_probe_reason_code","rejection_reason_code"),"expected_reason_code":_get19(m,"negative_probe_expected_reason_code","expected_reason_code","expected_rejection_reason_code")})
    for _probe in _probes19:
        _pid=_get19(_probe,"id","name","probe_id") or "negative-probe"
        _ops=[_val for _k,_val in _all19(_probe,"operation","attempted_operation","rejected_operation","action")]
        if not _ops or any(not (isinstance(_o,str) and _o.strip()) for _o in _ops) or len({str(_o).strip() for _o in _ops})!=1:
            v.append(("REV019-001",f"negative probe {_pid} declares no unambiguous operation; rejection is not established"))
            v.append(("REV021-002",f"negative probe {_pid} operation aliases {_ops!r} are missing/conflicting; rejection is not established"))
        _results=[_val for _k,_val in _all19(_probe,"result","status","outcome","disposition")]
        _res_norms=["_".join(str(_r).strip().upper().replace("-"," ").split()) if isinstance(_r,str) else "" for _r in _results]
        if not _results or len(set(_res_norms))!=1 or _res_norms[0] not in ("REJECTED","REJECT","BLOCKED"):
            v.append(("REV019-001",f"negative probe {_pid} operation was not established as rejected (result aliases={_results!r}); missing/NOT_TESTED/accepted never qualifies"))
            v.append(("REV021-002",f"negative probe {_pid} result/status aliases {_results!r} are missing or contradictory (e.g. result=REJECTED with status=PASS); ambiguous rejection never qualifies"))
        _rejs=[_val for _k,_val in _all19(_probe,"rejected","operation_rejected")]
        if any(_r is not True for _r in _rejs):
            v.append(("REV019-001",f"negative probe {_pid} rejected flag {_rejs!r} contradicts established rejection"))
            v.append(("REV021-002",f"negative probe {_pid} rejected aliases {_rejs!r} contradict established rejection; rejected is never defaulted"))
        elif _rejs and (not _res_norms or _res_norms[0] not in ("REJECTED","REJECT","BLOCKED")):
            v.append(("REV019-001",f"negative probe {_pid} rejected=True contradicts result aliases={_results!r}"))
        _rcs=[_val for _k,_val in _all19(_probe,"reason_code","rejection_reason_code","reason","rejection_reason")]
        _ercs=[_val for _k,_val in _all19(_probe,"expected_reason_code","expected_reason","expected_rejection_reason_code")]
        if not _rcs or any(not (isinstance(_r,str) and _r.strip()) for _r in _rcs) or len(set(_rcs))!=1:
            v.append(("REV019-001",f"negative probe {_pid} declares no exact unambiguous rejection reason_code; rejection is not established"))
            v.append(("REV021-002",f"negative probe {_pid} reason aliases {_rcs!r} are missing/conflicting; rejection is not established"))
        elif not _ercs or any(not (isinstance(_r,str) and _r.strip()) for _r in _ercs) or len(set(_ercs))!=1:
            v.append(("REV019-001",f"negative probe {_pid} declares no exact expected rejection reason; an arbitrary reason never establishes rejection"))
            v.append(("REV021-002",f"negative probe {_pid} arbitrary reason {_rcs[0]!r} without an exact expected reason never establishes rejection"))
        elif _rcs[0]!=_ercs[0]:
            v.append(("REV019-001",f"negative probe {_pid} reason_code {_rcs[0]!r} is not the exact expected reason {_ercs[0]!r}"))
            v.append(("REV021-002",f"negative probe {_pid} reason {_rcs[0]!r} != exact expected reason {_ercs[0]!r}"))
        _befores=[_val for _k,_val in _all19(_probe,"before","snapshot_before","state_before","protected_state_before","pre_state","initial_state","pre")]
        _afters=[_val for _k,_val in _all19(_probe,"after","snapshot_after","state_after","protected_state_after","post_state","final_state","post")]
        _before=_befores[0] if _befores else None
        _after=_afters[0] if _afters else None
        if len(_befores)>1 and any(json.dumps(_canon_value21(_b),sort_keys=True)!=json.dumps(_canon_value21(_before),sort_keys=True) for _b in _befores[1:]) or len(_afters)>1 and any(json.dumps(_canon_value21(_a),sort_keys=True)!=json.dumps(_canon_value21(_after),sort_keys=True) for _a in _afters[1:]):
            v.append(("REV021-001",f"negative probe {_pid} before/after snapshot aliases conflict; protected state is ambiguous"))
            v.append(("REV022-003",f"negative probe {_pid} before/after snapshot aliases conflict under lossless comparison; protected state is ambiguous (REV022-003)"))
        if not isinstance(_before,dict) or not isinstance(_after,dict):
            v.append(("REV019-001",f"negative probe {_pid} snapshot omits protected state: complete before/after snapshots are mandatory"))
            v.append(("REV021-001",f"negative probe {_pid} snapshot omits protected state: complete before/after snapshots are mandatory"))
            continue
        _pb,_pa=_snap19(_before),_snap19(_after)
        if '["too-deep",' in json.dumps(_canon_value21(_before)) or '["too-deep",' in json.dumps(_canon_value21(_after)):
            v.append(("REV022-003",f"negative probe {_pid} snapshot nesting too deep for lossless comparison; protected state cannot be established (REV022-003)"))
        for _group in _PROT19:
            if _group not in _pb or _group not in _pa:
                v.append(("REV019-001",f"negative probe {_pid} snapshot omits protected state {_group}"))
                v.append(("REV021-001",f"negative probe {_pid} snapshot omits protected state {_group}"))
            elif any(_s.get(_group,"").split(":",1)[0] in ("invalid","conflict") for _s in (_pb,_pa)):
                v.append(("REV019-001",f"negative probe {_pid} protected state {_group} is blank or declared by conflicting aliases; identical conflict before/after never qualifies"))
                v.append(("REV021-001",f"negative probe {_pid} protected state {_group} is blank or declared by conflicting aliases"))
                v.append(("REV022-003",f"negative probe {_pid} protected state {_group} is blank or declared by conflicting aliases under lossless comparison (REV022-003)"))
            elif _pb[_group]!=_pa[_group]:
                v.append(("REV019-001",f"negative probe {_pid} protected state {_group} mutated during rejected operation"))
                v.append(("REV021-001",f"negative probe {_pid} protected state {_group} mutated during rejected operation (lossless nested comparison, incl. anchor generation / secondary status)"))
                v.append(("REV022-003",f"negative probe {_pid} protected state {_group} mutated during rejected operation (lossless exact-key/exact-string/type-distinct comparison; serialisation collisions never hide a change, REV022-003)"))
        _alias19={k for _keys in _PROT19.values() for k in _keys}
        def _extra_map22(_snap):
            # exact-key map: 1 / True / "1" are distinct keys,
            # and a missing key is absent, never null
            return {json.dumps(_canon_value21(_k),sort_keys=True):
                    json.dumps(_canon_value21(_val),sort_keys=True)
                    for _k,_val in _snap.items()
                    if _canon_key(_k) not in _alias19}
        _eb,_ea=_extra_map22(_before),_extra_map22(_after)
        for _key in sorted(set(_eb)|set(_ea)):
            if _eb.get(_key,"absent")!=_ea.get(_key,"absent"):
                v.append(("REV019-001",f"negative probe {_pid} state {_key} changed during rejected operation"))
                v.append(("REV021-001",f"negative probe {_pid} state {_key} changed during rejected operation"))
                v.append(("REV022-003",f"negative probe {_pid} state {_key} changed during rejected operation (lossless comparison; absent-vs-null and normalised-key collisions never hide a change, REV022-003)"))


    # ---- REV031-001 probe: manifest contract freeze ----
    # Exact REV031-001 definition pending; provisional class fix.
    # A declared contract is frozen only if (a) any declared
    # contract hash actually hashes that contract (a mutated
    # contract with a stale/foreign hash previously passed),
    # (b) contract deps resolve to manifest tasks / execution
    # deps (ghost contract deps passed), (c) declared_at is not
    # in the future or after the evidence it supposedly preceded
    # (post-hoc contract), and (d) human-approval/confirmation
    # gates declared INSIDE the contract are actually satisfied
    # by a bound record, not silently unenforced.
    def _ck31(_k):
        return "_".join(str(_k).strip().lower().replace("-"," ").split())
    _contract_keys31={"task_contract","pre_execution_contract",
        "execution_contract","outcome_contract",
        "deliverable_contract","contract"}
    _containers31=[("manifest",m)] \
        +[(f"claim {_c.get('id')}",_c) for _c in claims
          if isinstance(_c,dict)] \
        +[(f"task {_t.get('id')}",_t)
          for _t in (m.get("tasks") or []) if isinstance(_t,dict)]
    _task_ids31={_t.get("id") for _t in (m.get("tasks") or [])
                 if isinstance(_t,dict) and isinstance(_t.get("id"),str)}
    def _ts31(_val):
        if isinstance(_val,(int,float)) and not isinstance(_val,bool):
            return float(_val)
        if isinstance(_val,str) and _val.strip():
            try:
                import datetime as _dt
                _d=_dt.datetime.fromisoformat(
                    _val.strip().replace("Z","+00:00"))
                if _d.tzinfo is None:
                    _d=_d.replace(tzinfo=_dt.timezone.utc)
                return _d.timestamp()
            except Exception:
                return None
        return None
    _ev_ts31=[_ts31(_e.get(_k)) for _e in evidence
              if isinstance(_e,dict)
              for _k in ("timestamp","ts","created_at","completed_at",
                         "finished_at","date","time")]
    _ev_ts31=[_t for _t in _ev_ts31 if _t is not None]
    import time as _time31
    _now31=_time31.time()
    def _human_ok31():
        for _src in (m.get("approvals"),m.get("review"),m):
            if isinstance(_src,dict) and (
                    _src.get("human_approved") is True
                    or (isinstance(_src.get("human_approver"),str)
                        and _src["human_approver"].strip())
                    or (isinstance(_src.get("human"),str)
                        and _src["human"].strip()
                        and _src.get("human_approved") is True)):
                return True
        _apps=m.get("approvals")
        if isinstance(_apps,list):
            return any(isinstance(_a,dict) and (
                _a.get("human_approved") is True
                or _a.get("human") is True) for _a in _apps)
        return False
    def _conf_ok31(_digest):
        _recs=[]
        for _k in ("confirmations","confirmation_records",
                   "confirmation"):
            _val=m.get(_k)
            if isinstance(_val,dict):
                _recs.extend(_val.values() if _val and all(
                    isinstance(_x,dict) for _x in _val.values())
                    else [_val])
            elif isinstance(_val,list):
                _recs.extend(_val)
        return any(isinstance(_r,dict)
                   and _r.get("confirmed") is True
                   and str(_r.get("task_contract_hash")
                           or _r.get("contract_hash") or "").lower()
                   ==_digest for _r in _recs)
    for _where31,_cont31 in _containers31:
        _contracts31=[_val for _k,_val in _cont31.items()
                      if _ck31(_k) in _contract_keys31
                      and isinstance(_val,dict) and _val]
        _hashes31=[(_k,_val) for _k,_val in _cont31.items()
                   if _ck31(_k) in ("task_contract_hash",
                                    "contract_hash")]
        if _hashes31 and not _contracts31 and (
                GO or _cont31.get("status")=="PASS"):
            v.append(("REV031-001",
                f"{_where31} declares a contract hash with no "
                "contract; an unverifiable freeze never qualifies "
                "(REV031-001 probe)"))
        for _contract31 in _contracts31:
            try:
                _digest31=hashlib.sha256(json.dumps(
                    _contract31,sort_keys=True).encode()).hexdigest()
            except Exception:
                continue
            for _hk31,_hv31 in _hashes31:
                if not isinstance(_hv31,str) \
                        or _hv31.strip().lower()!=_digest31:
                    v.append(("REV031-001",
                        f"{_where31} {_hk31} does not hash its "
                        "declared contract; a contract mutated "
                        "after its hash was frozen never qualifies "
                        "(REV031-001 probe)"))
            _declared31=_ts31(_contract31.get("declared_at")
                              or _contract31.get("declaredAt"))
            if _declared31 is not None and (
                    _declared31>_now31+86400
                    or (_ev_ts31 and _declared31>min(_ev_ts31))):
                v.append(("REV031-001",
                    f"{_where31} contract declared_at is in the "
                    "future or after the evidence it supposedly "
                    "preceded; a post-hoc contract never qualifies "
                    "(REV031-001 probe)"))
            _cdeps31=[]
            for _k,_val in _contract31.items():
                if _ck31(_k) in ("deps","dependencies") \
                        and isinstance(_val,(list,tuple)):
                    _cdeps31=[str(_d) for _d in _val]
            _edeps31=set()
            for _k,_val in _cont31.items():
                if _ck31(_k) in ("deps","dependencies") \
                        and isinstance(_val,(list,tuple)):
                    _edeps31={str(_d) for _d in _val}
            for _d31 in _cdeps31:
                _short31=[_t for _t in _task_ids31
                          if _t==_d31 or _t.split(":")[-1]==_d31]
                if _d31 not in _edeps31 and len(_short31)!=1 \
                        and (GO or _cont31.get("status")=="PASS"):
                    v.append(("REV031-001",
                        f"{_where31} contract dep {_d31!r} does "
                        "not resolve to a manifest task or "
                        "execution dep; ghost contract dependencies "
                        "never qualify (REV031-001 probe)"))
            _get31=lambda *names: next(
                (_val for _k,_val in _contract31.items()
                 if _ck31(_k) in names),None)
            if (_get31("human_approval_required",
                       "mandatory_human_approval") is True
                    and (GO or _cont31.get("status")=="PASS")
                    and not _human_ok31()):
                v.append(("REV031-001",
                    f"{_where31} contract requires human approval "
                    "but no human approval record satisfies it; "
                    "a gate declared in the frozen contract is "
                    "never silently unenforced (REV031-001 probe)"))
            if (_get31("confirmation_required",
                       "mandatory_confirmation",
                       "confirmation_gate") is True
                    and (GO or _cont31.get("status")=="PASS")
                    and not _conf_ok31(_digest31)):
                v.append(("REV031-001",
                    f"{_where31} contract requires confirmation "
                    "but no confirmation record bound to this "
                    "contract hash satisfies it (REV031-001 probe)"))

    return v

def main(argv=None):
    p = argparse.ArgumentParser(description="Engineering quality gate v"+FRAMEWORK_VERSION)
    p.add_argument("manifest"); p.add_argument("--json", action="store_true")
    a = p.parse_args(argv)
    try:
        m = strict_json_loads(Path(a.manifest).read_text())
    except Exception as e:
        print(f"ERROR: cannot read manifest: {e}"); return 2
    violations = validate(m, base_dir=str(Path(a.manifest).resolve().parent))
    result = "PASS" if not violations else "FAIL"
    if a.json:
        print(json.dumps({"framework":FRAMEWORK_VERSION,"result":result,
            "violations":[{"code":c,"message":msg} for c,msg in violations]}, indent=2))
    else:
        print(f"quality-gate v{FRAMEWORK_VERSION}: {result}")
        for c,msg in violations: print(f"  [{c}] {msg}")
    return 0 if not violations else 1

if __name__ == "__main__":
    sys.exit(main())

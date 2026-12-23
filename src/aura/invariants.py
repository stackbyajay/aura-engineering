"""AURA invariants I01-I10: enforceable state machine (Framework v1.1).

Pure module: no aura imports, stdlib only (enforced by
tools/engineering/dependency_check.py). State is a plain JSON-serialisable
dict so budget/criteria/idempotency survive restart via to_dict/from_dict.

I01 no self-approval (principal identity closure: alias collisions and
    post-hoc aliases of the maker never verify the maker's work, REV008-001)
I02 verified/PASS requires complete evidence bound to the output hash,
    attempt, lease generation, contract and criteria (REV008-002/003)
I03 dependencies verified before claim/complete/verify
I04 lease: only assignee acts; expired lease cannot complete; completion
    and heartbeat must present the current lease generation, so an expired
    worker cannot complete a reassigned attempt even under the same
    identity (REV008-004)
I05 cancelled is terminal; stale completion/verify rejected
I06 rejected requires reassessment + changed output before re-verify
I07 budget is monotonic and survives restart; overspend blocked
I08 idempotency: same key+payload = no-op, same key+other payload = error
I09 acceptance criteria frozen by hash+version binding; change needs
    independent review, invalidates verified/done, stale evidence alone
    cannot re-verify; tampered criteria version is audit-visible
I10 mock evidence never satisfies a real-integration requirement;
    provider-failure output never becomes verified (REV008-005)

REV008: `accept_task` is the ONE authoritative atomic acceptance operation.
It validates principal, task/attempt, lease generation, output hash,
contract/criteria binding, evidence completeness (incl. the hash-chained
evidence log when required), qualifying execution, independent review and
human acceptance BEFORE any mutation; a failed acceptance leaves the task
untouched. InvariantMachine.verify and Engine.verify both delegate to it.
Attempt + output-hash + lease-generation binding is ALWAYS required, so an
old approval cannot survive an identical-output retry (REV008-002).
"""
import copy
import hashlib
import json
import math
import time
import unicodedata

TERMINAL = {"verified", "cancelled"}
CLAIMABLE = {"pending", "ready", "rejected"}
REVIEWER_ROLES = {"verifier", "reviewer", "approver", "human"}
HUMAN_ROLES = {"human", "approver"}
FAILURE_STATES = {"FAIL", "FAILED", "ERROR", "BLOCKED", "TIMED_OUT",
                  "TIMEOUT", "CANCELLED", "REJECTED", "NOT_TESTED",
                  "UNVERIFIED", "SKIPPED", "NOT_RUN",
                  # REV010-002: incomplete execution never qualifies
                  "PENDING", "RUNNING", "QUEUED", "IN_PROGRESS",
                  "WAITING", "UNKNOWN", "INCOMPLETE"}
NON_QUALIFYING_PROVIDERS = {"fault-injection", "unknown", "error", "failed"}
# Evidence fields stamped server-side at complete/add_evidence; the core
# identity of an evidence item excludes them (stale-evidence detection).
EVIDENCE_BINDING_FIELDS = ("output_hash", "criteria_hash", "criteria_version",
                           "contract_id", "task_id", "attempt",
                           "lease_generation")


class InvariantError(Exception):
    """Raised when a transition would violate I01-I10; .code is the invariant."""

    def __init__(self, code, message):
        super().__init__(f"{code}: {message}")
        self.code = code


def _hash(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True).encode()).hexdigest()


_ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff\u00ad"), None)

def _norm(agent_id):
    """IV-001: identity normalisation is unicode-aware: NFKC (fullwidth
    folds to ASCII) and zero-width/format characters are stripped, so
    'maker\u200b' or fullwidth 'maker' is the maker principal."""
    return unicodedata.normalize("NFKC", str(agent_id)).translate(
        _ZERO_WIDTH).strip().lower()


def _is_int(x):
    return isinstance(x, int) and not isinstance(x, bool)


def _criteria_binding(criteria, version):
    return _hash({"criteria": list(criteria), "criteria_version": version})


def _agent_sets(state):
    """{canonical_id: identity set} from the agent registry (tolerant)."""
    out = {}
    agents = state.get("agents", {}) if isinstance(state, dict) else {}
    if not isinstance(agents, dict):
        return out
    for canon, info in agents.items():
        if not isinstance(canon, str) or not canon.strip():
            continue
        ids = {_norm(canon)}
        if isinstance(info, dict):
            for a in info.get("aliases", []) or []:
                if isinstance(a, str) and a.strip():
                    ids.add(_norm(a))
        out[_norm(canon)] = ids
    return out


def identity_closure(state, agent_id, extra=()):
    """All identities of the same principal: transitive closure over the
    registry. If two registry records share an alias (collision, REV008-001)
    the closure contains both canonical ids, so maker/verifier closures
    intersect and acceptance is blocked instead of silently picking one."""
    seen = {_norm(agent_id)} | {_norm(x) for x in extra
                                 if isinstance(x, str) and x.strip()}
    sets = _agent_sets(state)
    changed = True
    while changed:
        changed = False
        for ids in sets.values():
            if ids & seen and not ids <= seen:
                seen |= ids
                changed = True
    return seen


def _canon(state, agent_id):
    a = _norm(agent_id)
    for canon, ids in _agent_sets(state).items():
        if a in ids:
            return canon
    return a


def register_principal(state, agent_id, aliases=(), role=None):
    """Register/extend a principal. REV008-001: an identity (canonical id or
    alias) already owned by a DIFFERENT principal is a collision and is
    rejected; aliases are unioned, never shed, so re-registration cannot
    launder a maker into an apparently independent verifier."""
    if not isinstance(agent_id, str) or not agent_id.strip():
        raise InvariantError("I01", "agent id must be non-empty string")
    if aliases is None:
        aliases = ()
    if isinstance(aliases, str) or not isinstance(aliases, (list, tuple)):
        raise InvariantError("I01", "aliases must be a list of strings")
    alias_list = []
    for a in aliases:
        if not isinstance(a, str) or not a.strip():
            raise InvariantError("I01", "aliases must be non-empty strings")
        alias_list.append(_norm(a))
    canon = _norm(agent_id)
    wanted = {canon} | set(alias_list)
    agents = state.setdefault("agents", {})
    for other, ids in _agent_sets(state).items():
        if other != canon and wanted & ids:
            raise InvariantError(
                "I01", f"alias collision: {sorted(wanted & ids)} already "
                       f"owned by principal {other}")
    if role is not None and (not isinstance(role, str) or not role.strip()):
        raise InvariantError("I01", "role must be a non-empty string")
    role = role.strip().lower() if isinstance(role, str) else None
    existing = agents.get(canon) or {}
    existing_role = existing.get("role")
    if existing_role is not None and not isinstance(existing_role, str):
        raise InvariantError("I01", "registered role is malformed")
    # REV009-007: ordinary registration can never reassign an existing
    # principal's role (same-role re-registration stays idempotent).
    if role is not None and existing_role is not None \
            and role != existing_role.strip().lower():
        raise InvariantError(
            "I01", f"role reassignment forbidden: {canon} is "
                   f"{existing_role!r}, cannot become {role!r} via "
                   "ordinary registration")
    merged = sorted(set(existing.get("aliases", [])) | set(alias_list) - {canon})
    agents[canon] = {"aliases": merged,
                     "role": role if role is not None else existing_role}
    return canon


def _registered_role(state, agent_id, roles, code="I01", what="reviewer"):
    if not isinstance(agent_id, str) or not agent_id.strip():
        raise InvariantError(code, f"{what} identity must be non-empty string")
    canon = _canon(state, agent_id)
    info = state.get("agents", {}).get(canon)
    if info is None:
        raise InvariantError(code, f"unregistered {what}: {agent_id}")
    if roles and (not isinstance(info.get("role"), str)
                  or info.get("role").strip().lower() not in roles):
        raise InvariantError(
            code, f"{what} role {info.get('role')!r} not authorised "
                  f"{sorted(roles)}")
    return canon


def execution_failure(record):
    """REV009-002: reason string if a record (output or evidence item) is a
    failed / not-tested execution: success is not boolean True when present,
    exit_code present and not integer 0, a failure/NOT_TESTED status field,
    an error, or a non-qualifying provider. Such a record can be rejected,
    never verified, and never qualifies as (real) evidence."""
    if not isinstance(record, dict):
        return None
    if record.get("error"):
        return f"record carries error {record.get('error')!r}"
    if "success" in record and record["success"] is not True:
        return f"success={record['success']!r} is not boolean true"
    if "exit_code" in record:
        ec = record["exit_code"]
        if ec is None:
            return "exit_code is null (incomplete execution, REV010-002)"
        if not _is_int(ec) or ec != 0:
            return f"exit_code={ec!r} is not integer 0"
    for key in ("status", "result", "state", "execution_status", "verdict"):
        val = record.get(key)
        if isinstance(val, str) and val.strip().upper() in FAILURE_STATES:
            return f"{key}={val!r} is a failure/not-tested state"
    nested = record.get("execution")
    if isinstance(nested, dict):
        nf = execution_failure(nested)
        if nf:
            return f"nested execution: {nf}"
    provider = record.get("provider")
    if isinstance(provider, str) and provider.strip().lower() in \
            NON_QUALIFYING_PROVIDERS:
        return f"provider {provider!r} is not a qualifying execution"
    return None


def output_failure(output):
    return execution_failure(output)


def _evidence_core_hash(item):
    core = {k: v for k, v in item.items()
            if k not in EVIDENCE_BINDING_FIELDS}
    return _hash(core)


def _stamp_evidence(state, task, evidence, preserve_criteria=False):
    """Validate + server-stamp evidence bindings. Caller-supplied bindings
    that disagree with the task are rejected, never trusted."""
    evidence = list(evidence)
    if any(not isinstance(e, dict) for e in evidence):
        raise InvariantError("I02", "evidence items must be objects")
    stamped = []
    for item in evidence:
        e = copy.deepcopy(item)
        bindings = {"output_hash": task.get("output_hash"),
                    "contract_id": task.get("contract_id"),
                    "task_id": task.get("id"),
                    "attempt": task.get("attempts"),
                    "lease_generation": task.get("completed_lease_generation",
                                                  task.get("lease_generation"))}
        if not preserve_criteria or "criteria_hash" not in e:
            bindings["criteria_hash"] = state.get("criteria_hash")
        if not preserve_criteria or "criteria_version" not in e:
            bindings["criteria_version"] = state.get("criteria_version", 1)
        for key, want in bindings.items():
            if key in e and e[key] != want:
                raise InvariantError(
                    "I02", f"evidence {key} {e[key]!r} does not bind to "
                           f"this task/attempt ({want!r})")
            e[key] = want
        if "dependency_mode" not in e:
            e["dependency_mode"] = "unknown"
        stamped.append(e)
    return stamped


def _qualifying_evidence(state, task):
    """Evidence items that completely qualify this exact attempt."""
    stale = set(task.get("stale_evidence_hashes") or [])
    out = []
    for e in task.get("evidence", []) or []:
        if not isinstance(e, dict):
            continue
        if e.get("result") != "PASS" or execution_failure(e):
            continue
        if e.get("dependency_mode") not in ("real", "mock"):
            continue
        if e.get("output_hash") != task.get("output_hash"):
            continue
        if e.get("attempt") != task.get("attempts"):
            continue
        if e.get("lease_generation") != task.get("completed_lease_generation"):
            continue
        if e.get("contract_id") != task.get("contract_id"):
            continue
        if e.get("task_id") != task.get("id"):
            continue
        if e.get("criteria_hash") != state.get("criteria_hash"):
            continue
        if e.get("criteria_version") != state.get("criteria_version", 1):
            continue
        if _evidence_core_hash(e) in stale:
            continue
        out.append(e)
    return out


def _validate_chain(state, task, chain, anchor):
    """REV008-003: evidence chain must be non-empty and complete: contiguous
    sequence, intact hash links, matching the anchored head/count (so
    truncation is detected), and containing submitted+claimed+completed
    events bound to this task, attempt, lease generation and output."""
    if not isinstance(chain, list) or not chain:
        raise InvariantError("I02", "evidence chain is empty; an emptied "
                                     "chain never qualifies")
    if not isinstance(anchor, dict) or not _is_int(anchor.get("count")) \
            or not isinstance(anchor.get("head_hash"), str):
        raise InvariantError("I02", "evidence chain anchor missing")
    prev = "0" * 64
    for i, entry in enumerate(chain, start=1):
        if not isinstance(entry, dict):
            raise InvariantError("I02", "evidence chain entry is not an object")
        body = {k: v for k, v in entry.items() if k != "hash"}
        if entry.get("seq") != i or entry.get("prev_hash") != prev \
                or _hash(body) != entry.get("hash"):
            raise InvariantError("I02", f"evidence chain broken at seq {i}")
        prev = entry["hash"]
    if anchor["count"] != len(chain) or anchor["head_hash"] != prev:
        raise InvariantError(
            "I02", "evidence chain truncated/extended: anchor "
                   f"count={anchor['count']} head={anchor['head_hash'][:12]} "
                   f"!= chain count={len(chain)} head={prev[:12]}")
    tid = task.get("id")
    submitted = claimed = completed = None
    for entry in chain:
        detail = entry.get("detail") or {}
        if entry.get("event") in ("workflow_submitted", "task_submitted") \
                and (entry.get("task_id") == task.get("contract_id")
                     or tid in (detail.get("tasks") or [])
                     or entry.get("task_id") == tid):
            submitted = entry
        if entry.get("task_id") != tid:
            continue
        if entry.get("event") == "claimed" \
                and detail.get("attempt") == task.get("attempts") \
                and detail.get("lease_generation") == \
                task.get("completed_lease_generation"):
            claimed = entry
        if entry.get("event") == "completed" \
                and detail.get("output_hash") == task.get("output_hash") \
                and detail.get("attempt") == task.get("attempts") \
                and detail.get("lease_generation") == \
                task.get("completed_lease_generation"):
            completed = entry
    if completed is not None:
        # Evidence identity across the I09 cycle (packet010): completed
        # hashes plus each later evidence_added event's hashes, in chain
        # order, must reconstruct exactly the task's current evidence.
        # Appending evidence outside the chain (or dropping it) fails.
        detail = completed.get("detail") or {}
        chain_hashes = list(detail.get("evidence_hashes") or [])
        for entry in chain:
            if entry.get("seq", 0) <= completed.get("seq", 0):
                continue
            if entry.get("task_id") == tid \
                    and entry.get("event") == "evidence_added":
                chain_hashes += list(
                    (entry.get("detail") or {}).get("evidence_hashes") or [])
        if chain_hashes != [_hash(e) for e in (task.get("evidence") or [])]:
            raise InvariantError(
                "I02", "evidence chain hashes do not reconstruct task "
                       "evidence (completed + evidence_added != current)")
        # A verified event blocks re-verification of this attempt unless
        # a later criteria_changed event invalidated it (I09); two
        # verified events with no intervening criteria change, and any
        # rejected/cancelled event, remain inconsistent.
        pending_verified = False
        for entry in chain:
            if entry.get("seq", 0) <= completed.get("seq", 0):
                continue
            if entry.get("event") == "criteria_changed":
                pending_verified = False
                continue
            detail = entry.get("detail") or {}
            if entry.get("task_id") == tid and entry.get("event") in (
                    "rejected", "cancelled", "verified") and detail.get(
                    "attempt", task.get("attempts")) == task.get("attempts"):
                if entry["event"] == "verified" and not pending_verified:
                    pending_verified = True
                    continue
                raise InvariantError(
                    "I02", f"evidence chain has later {entry['event']} event "
                           "for this attempt; state/chain inconsistent")
    if submitted is None or claimed is None or completed is None:
        raise InvariantError(
            "I02", "evidence chain incomplete for this attempt: submitted/"
                   "claimed/completed events bound to attempt, lease "
                   "generation and output hash are required")
    maker = identity_closure(state, task.get("assignee") or "",
                             task.get("maker_identities") or ())
    if _norm(claimed.get("agent_id") or "") not in maker \
            or _norm(completed.get("agent_id") or "") not in maker:
        raise InvariantError("I02", "evidence chain maker does not match "
                                     "task assignee principal")


def accept_task(state, task_id, verifier_id, approve, reason="",
                expected_task_id=None, expected_contract_id=None,
                expected_output_hash=None, expected_attempt=None,
                expected_lease_generation=None,
                expected_criteria_hash=None, expected_criteria_version=None,
                expected_evidence_generation=None,
                human_approver=None, human_approved=None,
                human_approval_required=None,
                evidence_chain=None, evidence_anchor=None,
                require_chain=False, now=None):
    """ONE authoritative atomic acceptance operation (REV008).

    Validates everything before mutating; on InvariantError the task is
    unchanged. Returns the task dict (live reference into state)."""
    if not isinstance(approve, bool):
        raise InvariantError("I01", "approve must be boolean, not "
                                    + repr(approve))
    task = state.get("tasks", {}).get(task_id)
    if task is None:
        raise InvariantError("I03", f"unknown task {task_id}")
    if task.get("status") == "cancelled":
        raise InvariantError("I05", f"task {task_id} is cancelled (terminal)")
    if task.get("status") != "done":
        raise InvariantError("I02", f"task not awaiting verification: "
                                    f"{task.get('status')}")
    # --- task/contract/attempt/output/lease binding: ALWAYS ---
    # REV009-001: a review binding captured for one task/contract can never
    # be reused for another, even with identical output/attempt/lease.
    if not isinstance(expected_task_id, str) or not expected_task_id.strip():
        raise InvariantError("I02", "binding required: expected_task_id "
                                     "must always be supplied")
    if expected_task_id != task_id:
        raise InvariantError("I02", "review binding is for a different task")
    if not isinstance(expected_contract_id, str) \
            or not expected_contract_id.strip():
        raise InvariantError("I02", "binding required: expected_contract_id "
                                     "must always be supplied")
    if expected_contract_id != task.get("contract_id"):
        raise InvariantError("I02", "review binding is for a different contract")
    if not isinstance(expected_output_hash, str) \
            or not expected_output_hash.strip():
        raise InvariantError("I02", "binding required: expected_output_hash "
                                     "must always be supplied")
    if not _is_int(expected_attempt):
        raise InvariantError("I02", "binding required: expected_attempt "
                                     "must always be supplied as an integer")
    if not _is_int(expected_lease_generation):
        raise InvariantError("I02", "binding required: "
                                     "expected_lease_generation must always "
                                     "be supplied as an integer")
    if expected_output_hash != task.get("output_hash"):
        raise InvariantError("I02", "obsolete review: output changed")
    if expected_attempt != task.get("attempts"):
        raise InvariantError("I02", "obsolete review: attempt changed")
    if expected_lease_generation != task.get("completed_lease_generation"):
        raise InvariantError("I02", "obsolete review: lease generation changed")
    if _hash(task.get("output")) != task.get("output_hash"):
        raise InvariantError("I02", "output hash tampered")
    # --- dependencies (I03) ---
    for dep_id in task.get("deps", []):
        dep = state.get("tasks", {}).get(dep_id)
        if dep is None or dep.get("status") != "verified":
            raise InvariantError("I03", f"dependency not verified: {dep_id}")
    # --- contract/criteria binding ---
    contract_id = task.get("contract_id")
    if not isinstance(contract_id, str) or not contract_id.strip():
        raise InvariantError("I02", "task has no contract binding")
    version = state.get("criteria_version", 1)
    if not _is_int(version) or version < 1:
        raise InvariantError("I09", "criteria_version is not a positive "
                                     "integer (tampered?)")
    if state.get("criteria_hash") != _hash(state.get("criteria", [])):
        raise InvariantError("I09", "criteria hash does not match criteria")
    binding = state.get("criteria_binding")
    if binding is None and version > 1:
        raise InvariantError("I09", "criteria binding missing at version "
                                     f"{version} (deleted/tampered?)")
    if binding is not None and binding != _criteria_binding(
            state.get("criteria", []), version):
        raise InvariantError("I09", "criteria version tampered: binding "
                                     "mismatch")
    if expected_criteria_hash is not None \
            and expected_criteria_hash != state.get("criteria_hash"):
        raise InvariantError("I09", "criteria hash binding mismatch")
    if expected_criteria_version is not None \
            and (not _is_int(expected_criteria_version)
                 or expected_criteria_version != version):
        raise InvariantError("I09", "criteria version binding mismatch")
    # --- principal + independent review (001) ---
    verifier = _registered_role(state, verifier_id, REVIEWER_ROLES)
    maker_closure = identity_closure(state, task.get("assignee") or "",
                                     task.get("maker_identities") or ())
    verifier_closure = identity_closure(state, verifier_id)
    if verifier_closure & maker_closure:
        raise InvariantError("I01", "self-approval forbidden: verifier is "
                                     "the maker principal (alias-resolved)")
    canons = set(_agent_sets(state))
    if len(verifier_closure & canons) > 1 or len(maker_closure & canons) > 1:
        raise InvariantError("I01", "alias collision in registry: principal "
                                     "identity is ambiguous")
    # --- human acceptance flags: one coordinate format (006) ---
    task_human_required = task.get("human_approval_required", False)
    if not isinstance(task_human_required, bool):
        raise InvariantError("I01", "task human_approval_required must be "
                                     "boolean")
    if human_approval_required is not None:
        if not isinstance(human_approval_required, bool):
            raise InvariantError("I01", "human_approval_required must be "
                                         "boolean")
        if human_approval_required != task_human_required:
            raise InvariantError("I01", "contradictory human-approval flags: "
                                         "caller requirement != task contract")
    if human_approved is not None and not isinstance(human_approved, bool):
        raise InvariantError("I01", "human_approved must be boolean")
    human = None
    if human_approver is not None:
        human = _registered_role(state, human_approver, HUMAN_ROLES,
                                 what="human approver")
        if identity_closure(state, human_approver) & maker_closure:
            raise InvariantError("I01", "human approver is the maker principal")
        if identity_closure(state, human_approver) & verifier_closure:
            raise InvariantError("I01", "human approver must be distinct "
                                         "from the independent reviewer")
    if approve:
        if human_approved is False:
            raise InvariantError("I01", "contradictory human-approval flags: "
                                         "human_approved=false cannot approve")
        if task_human_required:
            if human_approved is not True or human is None:
                raise InvariantError("I01", "human acceptance required: "
                                             "human_approved=true and a named "
                                             "human approver are required")
        elif human_approved is True and human is None:
            raise InvariantError("I01", "human_approved=true without a named "
                                         "human approver")
        elif human is not None and human_approved is not True:
            raise InvariantError("I01", "human approver named without "
                                         "human_approved=true")
        # REV009-005/REV010-004: decision bound to evidence generation;
        # a human/review decision predating fresh evidence is obsolete.
        if expected_evidence_generation is not None and (
                not _is_int(expected_evidence_generation)
                or expected_evidence_generation
                != task.get("evidence_generation", 0)):
            raise InvariantError(
                "I09", "obsolete decision: evidence generation changed "
                       "since review/human approval")
        # --- qualifying execution (005) ---
        failure = output_failure(task.get("output"))
        if failure:
            raise InvariantError("I02", "provider-failure output cannot be "
                                         f"verified: {failure}")
        # --- evidence completeness (002/003) ---
        evidence = task.get("evidence") or []
        if require_chain:
            _validate_chain(state, task, evidence_chain, evidence_anchor)
        if evidence or not require_chain:
            if not evidence:
                raise InvariantError("I02", "verified requires evidence")
            for e in evidence:
                if not isinstance(e, dict):
                    raise InvariantError("I02", "evidence items must be objects")
                if e.get("result") != "PASS":
                    raise InvariantError("I02", "evidence result is not PASS")
                _ef = execution_failure(e)
                if _ef:
                    raise InvariantError(
                        "I02", "contradictory/incomplete evidence cannot "
                               f"qualify (REV010-002): {_ef}")
                if e.get("output_hash") not in (None, task.get("output_hash")):
                    raise InvariantError("I02", "evidence bound to another output")
            qualifying = _qualifying_evidence(state, task)
            compat_ok = False
            if task.get("stale_criteria"):
                compat = task.get("compatibility_review") or {}
                compat_ok = (
                    compat.get("criteria_hash") == state.get("criteria_hash")
                    and compat.get("criteria_version") == version
                    and compat.get("attempt") == task.get("attempts")
                    and compat.get("output_hash") == task.get("output_hash")
                    and compat.get("lease_generation")
                    == task.get("completed_lease_generation")
                    and compat.get("evidence_generation")
                    == task.get("evidence_generation", 0)
                    and compat.get("evidence_hashes") == [
                        _hash(e) for e in (task.get("evidence") or [])]
                    and isinstance(compat.get("reason"), str)
                    and compat["reason"].strip()
                    and compat.get("by")
                    and not (identity_closure(state, compat["by"])
                             & maker_closure))
                if not qualifying and not compat_ok:
                    raise InvariantError(
                        "I09", "stale evidence cannot restore verified after "
                               "criteria change; add new criteria-bound "
                               "evidence or a non-maker compatibility review")
            if not qualifying and not compat_ok:
                raise InvariantError(
                    "I02", "no complete qualifying evidence bound to output, "
                           "attempt, lease generation, contract and criteria")
            if task.get("requires_real"):
                pool = qualifying or [e for e in evidence
                                      if not execution_failure(e)]
                # REV010-002 explicit positive qualification: a bare
                # PASS label with no command/exit/success never qualifies
                pool = [e for e in pool
                        if e.get("exit_code") == 0
                        or e.get("success") is True]
                if not any(e.get("dependency_mode") == "real" for e in pool):
                    raise InvariantError(
                        "I10", "mock evidence cannot satisfy real requirement")
                out = task.get("output")
                if isinstance(out, dict) and isinstance(
                        out.get("provider"), str) and \
                        out["provider"].strip().lower() in ("mock",):
                    raise InvariantError(
                        "I10", "mock provider cannot satisfy real requirement")
        else:
            # Engine path: the complete hash-chained log is the evidence;
            # a real requirement still needs real task evidence.
            if task.get("requires_real"):
                raise InvariantError(
                    "I10", "real requirement needs real evidence, chain alone "
                           "does not qualify")
            if task.get("stale_criteria"):
                raise InvariantError("I09", "criteria-stale task cannot be "
                                             "verified on chain evidence alone")
    # --- all validation passed: mutate atomically ---
    task["status"] = "verified" if approve else "rejected"
    if not approve:
        task["rejected_output_hash"] = task.get("output_hash")
    task["verdict"] = {"by": verifier, "approve": approve, "reason": reason,
                       "task_id": task_id,
                       "evidence_generation":
                           task.get("evidence_generation", 0),
                       "attempt": task.get("attempts"),
                       "output_hash": task.get("output_hash"),
                       "lease_generation":
                           task.get("completed_lease_generation"),
                       "contract_id": contract_id,
                       "criteria_hash": state.get("criteria_hash"),
                       "criteria_version": version,
                       "human_approver": human,
                       "human_approved": human_approved if approve else None}
    task["criteria_version"] = version
    task["criteria_hash"] = state.get("criteria_hash")
    if approve:
        task["stale_criteria"] = False
        task["stale_evidence_hashes"] = []
    return task


def new_state(budget_limit=0, criteria=None):
    criteria = list(criteria or [])
    return {
        "tasks": {}, "agents": {}, "idempotency": {},
        "budget_limit": budget_limit, "budget_used": 0,
        "criteria": criteria, "criteria_hash": _hash(criteria),
        "criteria_version": 1,
        "criteria_binding": _criteria_binding(criteria, 1),
    }


class InvariantMachine:
    def __init__(self, state=None, clock=time.time):
        self.state = state if state is not None else new_state()
        self.clock = clock

    # -- persistence (I07/I08/I09 survive restart) -------------------------
    def to_dict(self):
        return copy.deepcopy(self.state)

    @classmethod
    def from_dict(cls, data, clock=time.time):
        state = copy.deepcopy(data)
        for key, default in new_state().items():
            state.setdefault(key, default)
        if "criteria_binding" not in data \
                and state.get("criteria_version", 1) == 1:
            # Legacy migration only at version 1; a deleted binding at
            # version > 1 is tamper evidence and is never recomputed
            # (IV-009), so accept/check_state flag it.
            state["criteria_binding"] = _criteria_binding(
                state.get("criteria", []), 1)
        elif "criteria_binding" not in data:
            state.pop("criteria_binding", None)
        return cls(state, clock=clock)

    # -- helpers ------------------------------------------------------------
    def _task(self, task_id):
        t = self.state["tasks"].get(task_id)
        if t is None:
            raise InvariantError("I03", f"unknown task {task_id}")
        return t

    def _check_deps(self, t):
        for d in t["deps"]:
            dep = self.state["tasks"].get(d)
            if dep is None or dep["status"] != "verified":
                raise InvariantError("I03", f"dependency not verified: {d}")

    def _check_not_cancelled(self, t):
        if t["status"] == "cancelled":
            raise InvariantError("I05", f"task {t['id']} is cancelled (terminal)")

    # -- transitions ----------------------------------------------------------
    def register_agent(self, agent_id, aliases=(), role=None):
        return register_principal(self.state, agent_id, aliases, role)

    def _require_registered(self, agent_id, roles=None):
        return _registered_role(self.state, agent_id, roles)

    def submit(self, task_id, role, deps=(), idempotency_key=None,
               requires_real=False, contract_id=None,
               human_approval_required=False):
        if not isinstance(requires_real, bool) \
                or not isinstance(human_approval_required, bool):
            raise InvariantError("I02", "requires_real/human_approval_required"
                                         " must be boolean")
        contract_id = contract_id or task_id
        payload = {"task_id": task_id, "role": role, "deps": list(deps),
                   "requires_real": requires_real,
                   "contract_id": contract_id,
                   "human_approval_required": human_approval_required}
        if idempotency_key is not None:
            seen = self.state["idempotency"].get(idempotency_key)
            if seen is not None:
                if seen["payload_hash"] != _hash(payload):
                    raise InvariantError(
                        "I08", f"idempotency key {idempotency_key} reused "
                               "with a different payload")
                return copy.deepcopy(self.state["tasks"][seen["task_id"]])
        if task_id in self.state["tasks"]:
            raise InvariantError("I08", f"duplicate task {task_id}")
        for d in deps:
            if d not in self.state["tasks"]:
                raise InvariantError("I03", f"unknown dependency {d}")
        t = {"id": task_id, "role": role, "deps": list(deps),
             "status": "pending", "assignee": None, "output": None,
             "output_hash": None, "evidence": [], "attempts": 0,
             "lease_expires": None, "lease_generation": 0,
             "completed_lease_generation": None, "maker_identities": [],
             "contract_id": contract_id,
             "criteria_hash": self.state.get("criteria_hash"),
             "criteria_version": self.state.get("criteria_version", 1),
             "human_approval_required": human_approval_required,
             "requires_real": requires_real,
             "rejected_output_hash": None, "reassessment": None,
             "verdict": None, "stale_criteria": False,
             "stale_evidence_hashes": [], "compatibility_review": None,
             "evidence_generation": 0}
        self.state["tasks"][task_id] = t
        if idempotency_key is not None:
            self.state["idempotency"][idempotency_key] = {
                "payload_hash": _hash(payload), "task_id": task_id}
        return copy.deepcopy(t)

    def claim(self, task_id, agent_id, role, lease_seconds=300,
              reassessment=None):
        t = self._task(task_id)
        self._check_not_cancelled(t)
        if t["role"] != role:
            raise InvariantError("I04", f"role mismatch: need {t['role']}")
        # IV-005: finite positive lease; maker must be a registered
        # principal whose registered role matches the task role.
        if isinstance(lease_seconds, bool) \
                or not isinstance(lease_seconds, (int, float)) \
                or not math.isfinite(lease_seconds) or lease_seconds <= 0:
            raise InvariantError("I04", "lease_seconds must be finite positive")
        maker = _registered_role(self.state, agent_id, {t["role"]},
                                 code="I04", what="maker")
        reviewer = self.state.get("criteria_reviewed_by")
        if reviewer and identity_closure(self.state, agent_id) & \
                identity_closure(self.state, reviewer):
            raise InvariantError(
                "I09", "criteria-change reviewer cannot make work under "
                       "the criteria they reviewed (IV-007)")
        self._check_deps(t)
        now = self.clock()
        status = t["status"]
        expired = status == "running" and t.get("lease_expires") is not None \
            and isinstance(t["lease_expires"], (int, float)) \
            and math.isfinite(t["lease_expires"]) and t["lease_expires"] < now
        if expired:
            status = "ready"
        if status == "rejected" and (not reassessment
                                     or reassessment == t.get("reassessment")):
            raise InvariantError(
                "I06", "rejected task requires a new reassessment "
                       "before re-claim")
        if status not in CLAIMABLE:
            raise InvariantError("I04", f"task not claimable: {t['status']}")
        # all validation passed: mutate
        if expired:
            t["lease_generation"] = t.get("lease_generation", 0) + 1
        if status == "rejected":
            t["reassessment"] = reassessment
        t["status"] = "running"
        t["assignee"] = maker
        t["maker_identities"] = sorted(identity_closure(self.state, agent_id))
        t["attempts"] += 1
        t["lease_generation"] = t.get("lease_generation", 0) + 1
        t["completed_lease_generation"] = None
        t["compatibility_review"] = None
        t["contract_id"] = t.get("contract_id") or task_id
        t["criteria_hash"] = self.state.get("criteria_hash")
        t["criteria_version"] = self.state.get("criteria_version", 1)
        t["lease_expires"] = now + lease_seconds
        return copy.deepcopy(t)

    def _validate_completion(self, t, agent_id, lease_generation):
        if t["status"] != "running":
            raise InvariantError("I05", f"stale completion: task is {t['status']}")
        if not _is_int(lease_generation) \
                or lease_generation != t.get("lease_generation"):
            raise InvariantError(
                "I04", "lease generation mismatch: expired/superseded "
                       "worker cannot complete this attempt")
        maker = identity_closure(self.state, t.get("assignee") or "",
                                 t.get("maker_identities") or ())
        if _norm(agent_id) not in maker:
            raise InvariantError("I04", "only assignee may complete")
        exp = t.get("lease_expires")
        if exp is not None and (isinstance(exp, bool)
                                or not isinstance(exp, (int, float))
                                or not math.isfinite(exp)
                                or exp < self.clock()):
            raise InvariantError("I04", "lease expired/invalid")

    def heartbeat(self, task_id, agent_id, lease_generation=None,
                  extend_seconds=300):
        if isinstance(extend_seconds, bool) \
                or not isinstance(extend_seconds, (int, float)) \
                or not math.isfinite(extend_seconds) or extend_seconds <= 0:
            raise InvariantError("I04", "extend_seconds must be finite positive")
        t = self._task(task_id)
        self._check_not_cancelled(t)
        self._validate_completion(t, agent_id, lease_generation)
        t["lease_expires"] = self.clock() + extend_seconds
        return copy.deepcopy(t)

    def complete(self, task_id, agent_id, output, evidence=(),
                 lease_generation=None):
        t = self._task(task_id)
        self._check_not_cancelled(t)
        self._validate_completion(t, agent_id, lease_generation)
        self._check_deps(t)
        if t.get("rejected_output_hash") is not None \
                and _hash(output) == t["rejected_output_hash"]:
            raise InvariantError(
                "I06", "resubmitted output is identical to rejected output")
        # IV-006: stamp/validate evidence BEFORE mutating the task, so a
        # failure leaves the running attempt untouched.
        probe = dict(t, output_hash=_hash(output),
                     completed_lease_generation=t.get("lease_generation"))
        stamped = _stamp_evidence(self.state, probe, list(evidence))
        t["output"] = copy.deepcopy(output)
        t["output_hash"] = probe["output_hash"]
        t["completed_lease_generation"] = t.get("lease_generation")
        t["evidence"] = stamped
        t["evidence_generation"] = t.get("evidence_generation", 0) + 1
        t["compatibility_review"] = None
        if t.get("criteria_hash") != self.state.get("criteria_hash") \
                or t.get("criteria_version") != \
                self.state.get("criteria_version", 1):
            # REV010-001/REV009-005: produced under superseded criteria
            t["stale_criteria"] = True
            t["stale_evidence_hashes"] = [
                _evidence_core_hash(e) for e in stamped]
            t["verdict"] = None
        t["status"] = "done"
        t["lease_expires"] = None
        return copy.deepcopy(t)

    def verify(self, task_id, verifier_id, approve, reason="", **binding):
        """Delegates to the authoritative atomic accept_task (REV008)."""
        task = accept_task(self.state, task_id, verifier_id, approve,
                           reason=reason, **binding)
        return copy.deepcopy(task)

    accept = verify

    def add_evidence(self, task_id, agent_id, evidence):
        """Maker adds (new) evidence to a done task, e.g. after I09
        invalidation. Whether it qualifies is decided at verify()."""
        t = self._task(task_id)
        self._check_not_cancelled(t)
        if t["status"] != "done":
            raise InvariantError("I02", f"task not awaiting verification: {t['status']}")
        maker = identity_closure(self.state, t.get("assignee") or "",
                                 t.get("maker_identities") or ())
        if _norm(agent_id) not in maker:
            raise InvariantError("I04", "only assignee may add evidence")
        evidence = list(evidence)
        if not evidence or any(not isinstance(e, dict) for e in evidence):
            raise InvariantError("I02", "evidence must be a non-empty list of objects")
        stamped = _stamp_evidence(self.state, t, evidence,
                                  preserve_criteria=True)
        t.setdefault("evidence", []).extend(stamped)
        t["evidence_generation"] = t.get("evidence_generation", 0) + 1
        # REV009-005: fresh evidence obsoletes any prior criteria decision.
        t["compatibility_review"] = None
        return copy.deepcopy(t)

    def compatibility_review(self, task_id, reviewer_id, reason=""):
        """Authorised non-maker review that existing output/evidence is
        compatible with the CURRENT criteria (I09 alternative to new
        evidence). Bound to criteria, attempt, output and lease generation;
        a later criteria change or retry voids it. Does not itself verify."""
        t = self._task(task_id)
        self._check_not_cancelled(t)
        if t["status"] != "done" or not t.get("stale_criteria"):
            raise InvariantError("I09", "compatibility review only for a "
                                         "criteria-invalidated done task")
        reviewer = self._require_registered(reviewer_id, roles=REVIEWER_ROLES)
        maker = identity_closure(self.state, t.get("assignee") or "",
                                 t.get("maker_identities") or ())
        if identity_closure(self.state, reviewer_id) & maker:
            raise InvariantError("I09", "compatibility reviewer is the maker")
        if not isinstance(reason, str) or not reason.strip():
            raise InvariantError("I09", "compatibility review requires a reason")
        t["compatibility_review"] = {
            "by": reviewer, "reason": reason.strip(),
            "criteria_hash": self.state.get("criteria_hash"),
            "criteria_version": self.state.get("criteria_version", 1),
            "attempt": t.get("attempts"),
            "output_hash": t.get("output_hash"),
            "lease_generation": t.get("completed_lease_generation"),
            "contract_id": t.get("contract_id"),
            "evidence_generation": t.get("evidence_generation", 0),
            "evidence_hashes": [_hash(e) for e in (t.get("evidence") or [])]}
        return copy.deepcopy(t)

    def cancel(self, task_id, agent_id="orchestrator"):
        t = self._task(task_id)
        if t["status"] in TERMINAL:
            raise InvariantError("I05", f"cannot cancel terminal task: {t['status']}")
        t["status"] = "cancelled"
        t["lease_expires"] = None
        t["lease_generation"] = t.get("lease_generation", 0) + 1
        t["verdict"] = {"by": _canon(self.state, agent_id),
                        "approve": False, "reason": "cancelled"}
        return copy.deepcopy(t)

    def spend(self, amount):
        if isinstance(amount, bool) or not isinstance(amount, (int, float)) \
                or not math.isfinite(amount):
            raise InvariantError("I07", "budget spend must be a finite number")
        if amount < 0:
            raise InvariantError("I07", "budget spend cannot be negative")
        for k in ("budget_used", "budget_limit"):
            val = self.state.get(k)
            if isinstance(val, bool) or not isinstance(val, (int, float)) \
                    or not math.isfinite(val):
                raise InvariantError("I07", f"{k} is not a finite number")
        if self.state["budget_used"] + amount > self.state["budget_limit"]:
            raise InvariantError("I07", "budget exceeded; stop/escalate")
        self.state["budget_used"] += amount
        return self.state["budget_used"]

    def change_criteria(self, new_criteria, reviewed_by=None, weakened=False, implementer=None):
        new_criteria = list(new_criteria)
        if _hash(new_criteria) == self.state["criteria_hash"]:
            return self.state["criteria_version"]  # no-op, not a change
        if reviewed_by is not None and (not isinstance(reviewed_by, str)
                                        or not reviewed_by.strip()):
            raise InvariantError("I09", "criteria reviewer must be a named identity")
        if implementer is not None and (not isinstance(implementer, str)
                                        or not implementer.strip()):
            raise InvariantError("I09", "implementer must be a named identity")
        reviewer = self._require_registered(reviewed_by, roles=REVIEWER_ROLES) if reviewed_by else None
        if not reviewer:
            raise InvariantError(
                "I09", "criteria change requires independent review")
        makers = set()
        for t in self.state["tasks"].values():
            if t.get("assignee"):
                makers |= identity_closure(self.state, t["assignee"],
                                           t.get("maker_identities") or ())
        if implementer:
            makers |= identity_closure(self.state, implementer)
        if identity_closure(self.state, reviewed_by) & makers:
            raise InvariantError(
                "I09", "criteria reviewer is the implementer/assignee")
        self.state["criteria"] = new_criteria
        self.state["criteria_hash"] = _hash(new_criteria)
        self.state["criteria_version"] += 1
        self.state["criteria_binding"] = _criteria_binding(
            new_criteria, self.state["criteria_version"])
        self.state["criteria_weakened"] = bool(weakened)
        self.state["criteria_reviewed_by"] = reviewer
        # Material change invalidates prior verification. Snapshot evidence
        # core hashes so the same stale evidence cannot restore verified;
        # compatibility reviews are voided.
        for t in self.state["tasks"].values():
            if t["status"] == "running":
                t["stale_criteria"] = True
                t["compatibility_review"] = None
                t["verdict"] = None
            if t["status"] in ("verified", "done"):
                t["status"] = "done"; t["verdict"] = None
                t["stale_criteria"] = True
                t["stale_evidence_hashes"] = [
                    _evidence_core_hash(e) for e in t.get("evidence", [])
                    if isinstance(e, dict)]
                t["compatibility_review"] = None
        return self.state["criteria_version"]

    def check(self, now=None):
        return check_state(self.state, now=self.clock() if now is None else now)


def check_state(state, now=None):
    """Pure invariant audit over a state dict; returns [(code, message)]."""
    now = time.time() if now is None else now
    v = []
    if not isinstance(state, dict):
        return [("I02", "state is not an object")]
    tasks = state.get("tasks", {})
    # REV008-001: alias collision anywhere in the registry
    owner = {}
    for canon, ids in _agent_sets(state).items():
        for ident in ids:
            if ident in owner and owner[ident] != canon:
                v.append(("I01", f"alias collision: {ident} owned by "
                                 f"{owner[ident]} and {canon}"))
            owner.setdefault(ident, canon)
    for t in tasks.values():
        tid = t.get("id")
        status = t.get("status")
        verdict = t.get("verdict") or {}
        maker = identity_closure(state, t.get("assignee") or "",
                                 t.get("maker_identities") or ()) \
            if t.get("assignee") else set()
        maker_snapshot = ({_norm(t["assignee"])} if t.get("assignee") else set()) \
            | {_norm(x) for x in (t.get("maker_identities") or [])
               if isinstance(x, str)}
        for canon, ids in _agent_sets(state).items():
            if maker_snapshot and ids & maker_snapshot \
                    and canon not in maker_snapshot:
                v.append(("I01", f"{tid} maker identity claimed as alias "
                                 f"by principal {canon}"))
        # I01
        if status == "verified":
            if not verdict.get("by"):
                v.append(("I01", f"{tid} verified without a named verifier"))
            elif identity_closure(state, verdict["by"]) & maker:
                v.append(("I01", f"{tid} verified by its maker principal"))
            # atomic acceptance binding must be recorded and current
            if verdict.get("attempt") != t.get("attempts") \
                    or verdict.get("output_hash") != t.get("output_hash") \
                    or verdict.get("lease_generation") \
                    != t.get("completed_lease_generation"):
                v.append(("I02", f"{tid} verified without attempt/output/"
                                 "lease-generation binding"))
            if verdict.get("task_id") not in (None, tid):
                v.append(("I02", f"{tid} verified by review bound to "
                                 f"task {verdict.get('task_id')}"))
            if verdict.get("contract_id") != t.get("contract_id") \
                    or not t.get("contract_id"):
                v.append(("I02", f"{tid} verified without contract binding"))
            if verdict.get("criteria_version") \
                    != state.get("criteria_version", 1) \
                    or t.get("criteria_version") \
                    != state.get("criteria_version", 1):
                v.append(("I09", f"{tid} verified under stale/tampered "
                                 "criteria version"))
            if output_failure(t.get("output")):
                v.append(("I02", f"{tid} verified with provider-failure output"))
            if t.get("human_approval_required"):
                human = verdict.get("human_approver")
                if verdict.get("human_approved") is not True or not human \
                        or identity_closure(state, human) & maker:
                    v.append(("I01", f"{tid} verified without independent "
                                     "human acceptance"))
            # evidence completeness: chain-only engine tasks carry no task
            # evidence; those are audited via the anchored chain instead.
            if t.get("evidence") is not None and "evidence" in t \
                    and t.get("evidence"):
                if not _qualifying_evidence(state, t) \
                        and not t.get("compatibility_review"):
                    v.append(("I02", f"{tid} verified without complete "
                                     "qualifying evidence"))
        if status == "verified" and "evidence" in t and not t.get("evidence") \
                and not t.get("chain_evidence"):
            v.append(("I02", f"{tid} verified with no evidence"))
        if status in ("done", "verified") and t.get("output") is not None \
                and _hash(t["output"]) != t.get("output_hash"):
            v.append(("I02", f"{tid} output hash mismatch"))
        # I03
        if status in ("running", "done", "verified"):
            for d in t.get("deps", []):
                dep = tasks.get(d)
                if dep is None or dep.get("status") != "verified":
                    v.append(("I03", f"{tid} active but dep {d} not verified"))
        # I04
        if status == "running":
            if not t.get("assignee"):
                v.append(("I04", f"{tid} running with no assignee"))
            if not _is_int(t.get("lease_generation")):
                v.append(("I04", f"{tid} running without lease generation"))
            exp = t.get("lease_expires")
            if exp is not None and (isinstance(exp, bool)
                                    or not isinstance(exp, (int, float))
                                    or not math.isfinite(exp) or exp < now):
                v.append(("I04", f"{tid} running with expired/invalid lease"))
        # I05
        if status == "cancelled" and verdict.get("approve"):
            v.append(("I05", f"{tid} cancelled but approved"))
        # I06
        if status == "verified" and t.get("rejected_output_hash") is not None \
                and t.get("output_hash") == t["rejected_output_hash"]:
            v.append(("I06", f"{tid} verified with previously rejected output"))
        # I10
        if status == "verified" and t.get("requires_real") and not any(
                e.get("dependency_mode") == "real" and not execution_failure(e)
                for e in t.get("evidence", []) if isinstance(e, dict)):
            v.append(("I10", f"{tid} real requirement met only by mock"))
    # I07
    for k in ("budget_used", "budget_limit"):
        val = state.get(k, 0)
        if isinstance(val, bool) or not isinstance(val, (int, float)) \
                or not math.isfinite(val):
            v.append(("I07", f"{k} is not a finite number"))
    if isinstance(state.get("budget_used"), (int, float)) \
            and isinstance(state.get("budget_limit"), (int, float)) \
            and state.get("budget_used", 0) > state.get("budget_limit", 0):
        v.append(("I07", "budget_used exceeds budget_limit"))
    if state.get("budget_used", 0) < 0:
        v.append(("I07", "budget_used is negative"))
    # I08
    seen = {}
    for key, rec in state.get("idempotency", {}).items():
        other = seen.setdefault(rec.get("task_id"), key)
        if other != key:
            v.append(("I08", f"task {rec.get('task_id')} bound to two keys"))
    # I09 criteria + version binding (tampered criteria-version audit)
    version = state.get("criteria_version", 1)
    if not _is_int(version) or version < 1:
        v.append(("I09", "criteria_version is not a positive integer"))
    if "criteria" in state and state.get("criteria_hash") != _hash(state["criteria"]):
        v.append(("I09", "criteria hash does not match criteria (unreviewed change)"))
    if "criteria_binding" not in state and _is_int(version) and version > 1:
        v.append(("I09", "criteria binding missing at version > 1"))
    if "criteria_binding" in state and _is_int(version) \
            and state.get("criteria_binding") != _criteria_binding(
                state.get("criteria", []), version):
        v.append(("I09", "criteria version tampered: binding mismatch"))
    for t in tasks.values():
        if t.get("status") == "verified" and t.get("criteria_hash") not in (None, state.get("criteria_hash")):
            v.append(("I09", f"{t.get('id')} verified under stale criteria"))
        if t.get("status") == "verified" and t.get("stale_criteria"):
            v.append(("I09", f"{t.get('id')} verified while criteria-stale"))
        if t.get("status") == "verified":
            compat = t.get("compatibility_review") or {}
            if compat.get("by") and t.get("assignee") and \
                    identity_closure(state, compat["by"]) & identity_closure(
                        state, t["assignee"], t.get("maker_identities") or ()):
                v.append(("I09", f"{t.get('id')} compatibility review by maker"))
    return v

"""AURA invariants I01-I10: enforceable state machine (Framework v1.1).

Pure module: no aura imports, stdlib only (enforced by
tools/engineering/dependency_check.py). State is a plain JSON-serialisable
dict so budget/criteria/idempotency survive restart via to_dict/from_dict.

I01 no self-approval (alias-resolved maker != verifier)
I02 verified/PASS requires evidence bound to the output hash
I03 dependencies verified before claim/complete/verify
I04 lease: only assignee acts; expired lease cannot complete
I05 cancelled is terminal; stale completion/verify rejected
I06 rejected requires reassessment + changed output before re-verify
I07 budget is monotonic and survives restart; overspend blocked
I08 idempotency: same key+payload = no-op, same key+other payload = error
I09 acceptance criteria frozen by hash; change needs independent review,
    invalidates verified/done, and stale evidence alone cannot re-verify:
    new criteria-bound qualifying evidence or a non-maker compatibility
    review bound to the current criteria is required
I10 mock evidence never satisfies a real-integration requirement
"""
import copy
import hashlib
import json
import time

TERMINAL = {"verified", "cancelled"}
CLAIMABLE = {"pending", "ready", "rejected"}


class InvariantError(Exception):
    """Raised when a transition would violate I01-I10; .code is the invariant."""

    def __init__(self, code, message):
        super().__init__(f"{code}: {message}")
        self.code = code


def _hash(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True).encode()).hexdigest()


def _canon(state, agent_id):
    a = str(agent_id).strip().lower()
    for canon, info in state.get("agents", {}).items():
        if a == canon or a in info.get("aliases", []):
            return canon
    return a


def new_state(budget_limit=0, criteria=None):
    criteria = list(criteria or [])
    return {
        "tasks": {}, "agents": {}, "idempotency": {},
        "budget_limit": budget_limit, "budget_used": 0,
        "criteria": criteria, "criteria_hash": _hash(criteria),
        "criteria_version": 1,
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
        if not isinstance(agent_id,str) or not agent_id.strip(): raise InvariantError('I01','agent id must be non-empty string')
        canon = agent_id.strip().lower()
        self.state["agents"][canon] = {"aliases":[str(a).strip().lower() for a in aliases],"role":role}
        return canon
    def _require_registered(self, agent_id, roles=None):
        if not isinstance(agent_id,str) or not agent_id.strip(): raise InvariantError('I01','identity must be non-empty string')
        canon=_canon(self.state,agent_id)
        info=self.state.get('agents',{}).get(canon)
        if info is None: raise InvariantError('I01',f'unregistered reviewer: {agent_id}')
        if roles and info.get('role') not in roles: raise InvariantError('I01',f'reviewer role {info.get("role")!r} not authorised {sorted(roles)}')
        return canon

    def submit(self, task_id, role, deps=(), idempotency_key=None,
               requires_real=False):
        payload = {"task_id": task_id, "role": role, "deps": list(deps),
                   "requires_real": bool(requires_real)}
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
             "lease_expires": None, "requires_real": bool(requires_real),
             "rejected_output_hash": None, "reassessment": None,
             "verdict": None, "stale_criteria": False,
             "stale_evidence_hashes": [], "compatibility_review": None}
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
        self._check_deps(t)
        now = self.clock()
        if t["status"] == "running" and t["lease_expires"] is not None \
                and t["lease_expires"] < now:
            t["status"] = "ready"
            t["assignee"] = None
            t["lease_expires"] = None
        if t["status"] == "rejected":
            if not reassessment or reassessment == t.get("reassessment"):
                raise InvariantError(
                    "I06", "rejected task requires a new reassessment "
                           "before re-claim")
            t["reassessment"] = reassessment
        if t["status"] not in CLAIMABLE:
            raise InvariantError("I04", f"task not claimable: {t['status']}")
        t["status"] = "running"
        t["assignee"] = _canon(self.state, agent_id)
        t["attempts"] += 1
        t["lease_expires"] = now + lease_seconds
        return copy.deepcopy(t)

    def complete(self, task_id, agent_id, output, evidence=()):
        t = self._task(task_id)
        self._check_not_cancelled(t)
        if t["status"] != "running":
            raise InvariantError("I05", f"stale completion: task is {t['status']}")
        if t["assignee"] != _canon(self.state, agent_id):
            raise InvariantError("I04", "only assignee may complete")
        if t["lease_expires"] is not None and t["lease_expires"] < self.clock():
            raise InvariantError("I04", "lease expired")
        self._check_deps(t)
        if t["rejected_output_hash"] is not None \
                and _hash(output) == t["rejected_output_hash"]:
            raise InvariantError(
                "I06", "resubmitted output is identical to rejected output")
        evidence = list(evidence)
        if any(not isinstance(e, dict) for e in evidence):
            raise InvariantError("I02", "evidence items must be objects")
        t["output"] = copy.deepcopy(output)
        t["output_hash"] = _hash(output)
        t["evidence"] = copy.deepcopy(list(evidence))
        t["status"] = "done"
        t["lease_expires"] = None
        return copy.deepcopy(t)

    def verify(self, task_id, verifier_id, approve, reason="", expected_output_hash=None, expected_attempt=None):
        if not isinstance(approve,bool): raise InvariantError('I01','approve must be boolean, not '+repr(approve))
        t = self._task(task_id)
        if expected_output_hash is not None and expected_output_hash != t.get('output_hash'): raise InvariantError('I02','obsolete review: output changed since review')
        if expected_attempt is not None and (not isinstance(expected_attempt,int) or isinstance(expected_attempt,bool) or expected_attempt != t.get('attempts')): raise InvariantError('I02','obsolete review: attempt changed')
        if t.get('attempts',1)>1 and expected_output_hash is None: raise InvariantError('I02','binding required: reworked output needs expected_output_hash')
        self._check_not_cancelled(t)
        if t["status"] != "done":
            raise InvariantError("I02", f"task not awaiting verification: {t['status']}")
        verifier = self._require_registered(verifier_id, roles={'verifier','reviewer','approver','human'})
        if verifier == t["assignee"]:
            raise InvariantError("I01", "self-approval forbidden (alias-resolved)")
        self._check_deps(t)
        if approve:
            if not t["evidence"]:
                raise InvariantError("I02", "verified requires evidence")
            for e in t["evidence"]:
                if not isinstance(e, dict):
                    raise InvariantError("I02", "evidence items must be objects")
                if e.get("output_hash") not in (None, t["output_hash"]):
                    raise InvariantError("I02", "evidence bound to another output")
                if e.get("result") != "PASS":
                    raise InvariantError("I02", "evidence result is not PASS")
            if t["requires_real"] and not any(
                    e.get("dependency_mode") == "real" for e in t["evidence"]):
                raise InvariantError(
                    "I10", "mock evidence cannot satisfy real requirement")
            if _hash(t["output"]) != t["output_hash"]:
                raise InvariantError("I02", "output hash tampered")
            for e in t["evidence"]:
                if not isinstance(e, dict):
                    raise InvariantError("I02", "evidence items must be objects")
                if e.get("criteria_hash") not in (None, self.state.get("criteria_hash")):
                    raise InvariantError(
                        "I09", "evidence bound to stale acceptance criteria")
            if t.get("stale_criteria"):
                stale = set(t.get("stale_evidence_hashes") or [])
                qualifying = [e for e in t["evidence"]
                              if _hash(e) not in stale
                              and e.get("result") == "PASS"
                              and e.get("criteria_hash") == self.state.get("criteria_hash")]
                compat = t.get("compatibility_review") or {}
                compat_ok = (
                    compat.get("criteria_hash") == self.state.get("criteria_hash")
                    and isinstance(compat.get("reason"), str)
                    and compat["reason"].strip()
                    and compat.get("by")
                    and _canon(self.state, compat["by"]) != t["assignee"])
                if not qualifying and not compat_ok:
                    raise InvariantError(
                        "I09", "stale evidence cannot restore verified after "
                               "criteria change; add new criteria-bound "
                               "evidence or a non-maker compatibility review")
        t["status"] = "verified" if approve else "rejected"
        if not approve:
            t["rejected_output_hash"] = t["output_hash"]
        t["verdict"] = {"by": verifier, "approve": bool(approve),
                        "reason": reason}
        t["criteria_version"] = self.state.get("criteria_version", 1)
        t["criteria_hash"] = self.state.get("criteria_hash")
        if approve:
            t["stale_criteria"] = False
            t["stale_evidence_hashes"] = []
        return copy.deepcopy(t)

    def add_evidence(self, task_id, agent_id, evidence):
        """Maker adds (new) evidence to a done task, e.g. after I09
        invalidation. Whether it qualifies is decided at verify()."""
        t = self._task(task_id)
        self._check_not_cancelled(t)
        if t["status"] != "done":
            raise InvariantError("I02", f"task not awaiting verification: {t['status']}")
        if t["assignee"] != _canon(self.state, agent_id):
            raise InvariantError("I04", "only assignee may add evidence")
        evidence = list(evidence)
        if not evidence or any(not isinstance(e, dict) for e in evidence):
            raise InvariantError("I02", "evidence must be a non-empty list of objects")
        t.setdefault("evidence", []).extend(copy.deepcopy(evidence))
        return copy.deepcopy(t)

    def compatibility_review(self, task_id, reviewer_id, reason=""):
        """Authorised non-maker review that existing output/evidence is
        compatible with the CURRENT criteria (I09 alternative to new
        evidence). Bound to the current criteria hash; a later criteria
        change voids it. Does not itself verify the task."""
        t = self._task(task_id)
        self._check_not_cancelled(t)
        if t["status"] != "done" or not t.get("stale_criteria"):
            raise InvariantError("I09", "compatibility review only for a "
                                         "criteria-invalidated done task")
        if not isinstance(reviewer_id, str) or not reviewer_id.strip():
            raise InvariantError("I09", "compatibility reviewer must be named")
        reviewer = self._require_registered(reviewer_id, roles={'verifier','reviewer','approver','human'})
        if reviewer == t["assignee"]:
            raise InvariantError("I09", "compatibility reviewer is the maker")
        if not isinstance(reason, str) or not reason.strip():
            raise InvariantError("I09", "compatibility review requires a reason")
        t["compatibility_review"] = {
            "by": reviewer, "reason": reason.strip(),
            "criteria_hash": self.state.get("criteria_hash"),
            "criteria_version": self.state.get("criteria_version", 1)}
        return copy.deepcopy(t)

    def cancel(self, task_id, agent_id="orchestrator"):
        t = self._task(task_id)
        if t["status"] in TERMINAL:
            raise InvariantError("I05", f"cannot cancel terminal task: {t['status']}")
        t["status"] = "cancelled"
        t["lease_expires"] = None
        t["verdict"] = {"by": _canon(self.state, agent_id),
                        "approve": False, "reason": "cancelled"}
        return copy.deepcopy(t)

    def spend(self, amount):
        if amount < 0:
            raise InvariantError("I07", "budget spend cannot be negative")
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
        reviewer = self._require_registered(reviewed_by, roles={'verifier','reviewer','approver','human'}) if reviewed_by else None
        if not reviewer:
            raise InvariantError(
                "I09", "criteria change requires independent review")
        # DEF005: implementer/assignee cannot review own criteria change
        makers = {t.get("assignee") for t in self.state["tasks"].values()}
        if implementer: makers.add(_canon(self.state, implementer))
        if reviewer in makers:
            raise InvariantError(
                "I09", "criteria reviewer is the implementer/assignee")
        self.state["criteria"] = new_criteria
        self.state["criteria_hash"] = _hash(new_criteria)
        self.state["criteria_version"] += 1
        self.state["criteria_weakened"] = bool(weakened)
        self.state["criteria_reviewed_by"] = reviewer
        # DEF005/I09: material change invalidates prior verification.
        # Snapshot evidence hashes so the same stale evidence cannot
        # restore verified; compatibility reviews are voided.
        for t in self.state["tasks"].values():
            if t["status"] in ("verified", "done"):
                t["status"] = "done"; t["verdict"] = None
                t["stale_criteria"] = True
                t["stale_evidence_hashes"] = [
                    _hash(e) for e in t.get("evidence", [])
                    if isinstance(e, dict)]
                t["compatibility_review"] = None
        return self.state["criteria_version"]

    def check(self, now=None):
        return check_state(self.state, now=self.clock() if now is None else now)


def check_state(state, now=None):
    """Pure invariant audit over a state dict; returns [(code, message)]."""
    now = time.time() if now is None else now
    v = []
    tasks = state.get("tasks", {})
    for t in tasks.values():
        tid = t.get("id")
        status = t.get("status")
        # I01
        verdict = t.get("verdict") or {}
        if status == "verified" and verdict.get("by") is not None \
                and _canon(state, verdict["by"]) == t.get("assignee"):
            v.append(("I01", f"{tid} verified by its maker"))
        # I02
        if status == "verified" and not t.get("evidence"):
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
            if t.get("lease_expires") is not None and t["lease_expires"] < now:
                v.append(("I04", f"{tid} running with expired lease"))
        # I05
        if status == "cancelled" and verdict.get("approve"):
            v.append(("I05", f"{tid} cancelled but approved"))
        # I06
        if status == "verified" and t.get("rejected_output_hash") is not None \
                and t.get("output_hash") == t["rejected_output_hash"]:
            v.append(("I06", f"{tid} verified with previously rejected output"))
        # I10
        if status == "verified" and t.get("requires_real") and not any(
                e.get("dependency_mode") == "real"
                for e in t.get("evidence", [])):
            v.append(("I10", f"{tid} real requirement met only by mock"))
    # I07
    if state.get("budget_used", 0) > state.get("budget_limit", 0):
        v.append(("I07", "budget_used exceeds budget_limit"))
    if state.get("budget_used", 0) < 0:
        v.append(("I07", "budget_used is negative"))
    # I08
    seen = {}
    for key, rec in state.get("idempotency", {}).items():
        other = seen.setdefault(rec.get("task_id"), key)
        if other != key:
            v.append(("I08", f"task {rec.get('task_id')} bound to two keys"))
    # I09
    for t in tasks.values():
        if t.get("status") == "verified" and t.get("criteria_hash") not in (None, state.get("criteria_hash")):
            v.append(("I09", f"{tid if False else t.get('id')} verified under stale criteria"))
    for t in tasks.values():
        if t.get("status") == "verified" and t.get("stale_criteria"):
            v.append(("I09", f"{t.get('id')} verified while criteria-stale"))
        if t.get("status") == "verified":
            for e in t.get("evidence", []):
                if isinstance(e, dict) and e.get("criteria_hash") not in (
                        None, state.get("criteria_hash")):
                    v.append(("I09", f"{t.get('id')} verified on stale-criteria evidence"))
            compat = t.get("compatibility_review") or {}
            if compat.get("by") and _canon(state, compat["by"]) == t.get("assignee"):
                v.append(("I09", f"{t.get('id')} compatibility review by maker"))
    if "criteria" in state and state.get("criteria_hash") != _hash(state["criteria"]):
        v.append(("I09", "criteria hash does not match criteria (unreviewed change)"))
    return v

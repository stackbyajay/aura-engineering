"""Minimal genuine multi-agent execution engine.

Distinct agent identities invoke claim/complete/verify; every invocation is
recorded in a hash-chained append-only evidence log anchored in state
(count + head hash), so an emptied or truncated chain never qualifies
(REV008-003). Maker != verifier at principal level (REV008-001).
Engine.verify delegates to invariants.accept_task, the ONE authoritative
atomic acceptance operation (REV008).
"""
import copy, fcntl, hashlib, json, math, os, pathlib, tempfile, time, uuid

from .invariants import (InvariantError, InvariantMachine, accept_task, _identity_ok,
                         artifact_failure, check_state, ensure_admin,
                         identity_closure, register_principal,
                         revoke_principal, validate_task_artifacts,
                         _canon, _criteria_binding, _hash, _norm,
                         _registered_role, _stamp_evidence,
                         strict_json_loads,
                         provider_agreement_failure,
                         _declared_artifact_contents,
                         _kernel_build_command, _record_commands,
                         _task_is_kernel_build,
                         _kernel_provenance_failure,
                         _validate_required_outputs,
                         _validate_measurement_spec,
                         _build_task_contract,
                         _source_snapshot, _source_change_failure,
                         _task_is_compilation, _is_inspection_command,
                         _evidence_core_hash,
                         _record_commands as _engine_record_commands,
                         observe_artifact_invalidations,
                         confirmation_failure, record_confirmation)

class EngineError(Exception):
    """IV-AURA-7: carries the invariant code as an attribute when it
    wraps an InvariantError, so reason-code checks never parse (or
    trust) message text. REV015-005: exact reason/operation/task/
    state-transition attribution is carried too, so a same-family
    rejection for an unrelated reason is distinguishable."""
    def __init__(self, message, code=None, reason=None, operation=None,
                 task_id=None, from_status=None, to_status=None):
        super().__init__(message)
        self.code = code
        self.reason = reason
        self.operation = operation
        self.task_id = task_id
        self.from_status = from_status
        self.to_status = to_status

def _engine_error(e, operation=None):
    return EngineError(str(e), code=getattr(e, "code", None),
                       reason=getattr(e, "reason", None),
                       operation=getattr(e, "operation", None) or operation,
                       task_id=getattr(e, "task_id", None),
                       from_status=getattr(e, "from_status", None),
                       to_status=getattr(e, "to_status", None))

def acceptance_binding(task, decision_id=None):
    """Complete binding kwargs for verify() from the completed-task
    snapshot the reviewer actually reviewed (REV008-002/REV009-005:
    task/contract/output/attempt/lease/criteria hash+version/evidence
    generation AND a unique decision_id are always required; the
    legacy five-field binding fails). A fresh decision_id is minted
    per call unless the reviewer supplies their own unique id.
    REV013-001: after a criteria revision, fresh evidence (or a
    compatibility review) rebinds the task snapshot to the current
    criteria, so this ordinary helper on the fresh snapshot produces
    the correct binding automatically; a snapshot/binding captured
    before the revision remains stale and is rejected."""
    return {"expected_task_id":task["id"],
            "expected_contract_id":task["contract_id"],
            "expected_output_hash":task["output_hash"],
            "expected_attempt":task["attempts"],
            "expected_lease_generation":task["completed_lease_generation"],
            "expected_criteria_hash":task.get("criteria_hash"),
            "expected_criteria_version":task.get("criteria_version"),
            "expected_evidence_generation":task.get("evidence_generation",0),
            "decision_id":decision_id or uuid.uuid4().hex}

class EvidenceLog:
    def __init__(self,path): self.path=pathlib.Path(path); self.path.parent.mkdir(parents=True,exist_ok=True)
    def entries(self):
        if not self.path.exists(): return []
        return [strict_json_loads(l) for l in self.path.read_text().splitlines() if l.strip()]
    def append(self,event,agent_id,task_id,detail=None):
        prev=self.entries(); seq=len(prev)+1
        prev_hash=prev[-1]["hash"] if prev else "0"*64
        e={"seq":seq,"ts":int(time.time()),"event":event,"agent_id":agent_id,
           "invocation_id":uuid.uuid4().hex[:16],"task_id":task_id,"detail":detail or {},"prev_hash":prev_hash}
        e["hash"]=_hash(e)
        with open(self.path,"a") as f: f.write(json.dumps(e,sort_keys=True)+"\n"); f.flush(); os.fsync(f.fileno())
        return e
    def verify_chain(self,anchor=None):
        """Complete-chain check: non-empty (REV008-003), contiguous seq,
        intact hash links, and matching anchor count/head when given."""
        try: entries=self.entries()
        except (json.JSONDecodeError,UnicodeDecodeError,ValueError): return False
        if not entries: return False
        prev="0"*64
        for i,e in enumerate(entries,start=1):
            if not isinstance(e,dict): return False
            body={k:v for k,v in e.items() if k!="hash"}
            if e.get("seq")!=i or e.get("prev_hash")!=prev or _hash(body)!=e.get("hash"): return False
            prev=e["hash"]
        if anchor is not None:
            return anchor.get("count")==len(entries) and anchor.get("head_hash")==prev
        return True

class Engine:
    def __init__(self,state_path,evidence_path,admin_id="admin"):
        self.state_path=pathlib.Path(state_path); self.log=EvidenceLog(evidence_path)
        self.state_path.parent.mkdir(parents=True,exist_ok=True)
        self._lock_path=self.state_path.with_suffix(".lock")
        self._admin_id=admin_id
        self.artifact_base=self.state_path.parent
        # REV010-003 multi-stage persistence: an interrupted
        # transaction (journal present) is recovered deterministically
        # from the last-known-good backup pair before loading; without
        # a journal, inconsistency is tamper and fails closed.
        with open(self._lock_path,"w") as lf:
            fcntl.flock(lf,fcntl.LOCK_EX)
            self._recover_journal()
        self.state=self._load()
        self.admin_id=self.state.get("admin_id") or admin_id
        self._recover()
    def _defaults(self,data):
        data.setdefault("workflows",{}); data.setdefault("agents",{})
        data.setdefault("criteria",[]); data.setdefault("criteria_version",1)
        data.setdefault("criteria_hash",_hash(data["criteria"]))
        # Legacy migration only: an existing binding is never recomputed,
        # so a tampered criteria_version stays audit-visible.
        data.setdefault("criteria_binding",_criteria_binding(data["criteria"],data["criteria_version"]))
        data.setdefault("evidence_anchor",None); data.setdefault("workflow_specs",{})
        data.setdefault("decisions",{}); data.setdefault("human_decisions",{})
        data.setdefault("confirmations",{})
        data.setdefault("invalidation_events",[])
        # Admin authority bootstrapped only at init (REV010-005).
        try: ensure_admin(data,getattr(self,"_admin_id","admin"))
        except InvariantError as e: raise _engine_error(e) from e
        for t in data.get("tasks",{}).values():
            t.setdefault("evidence",[]); t.setdefault("lease_generation",0)
            t.setdefault("completed_lease_generation",None)
            t.setdefault("maker_identities",[])
            t.setdefault("contract_id",str(t.get("id","")).split(":")[0] or t.get("id"))
            t.setdefault("criteria_hash",data["criteria_hash"])
            t.setdefault("criteria_version",data["criteria_version"])
            t.setdefault("human_approval_required",False)
            t.setdefault("confirmation_required",
                         bool((t.get("task_contract") or {}).get(
                             "confirmation_required"))
                         if isinstance(t.get("task_contract"),dict)
                         else False)
            t.setdefault("requires_real",False); t.setdefault("acceptance_criteria",None)
            t.setdefault("stale_criteria",False); t.setdefault("stale_evidence_hashes",[])
            t.setdefault("compatibility_review",None); t.setdefault("chain_evidence",True); t.setdefault("evidence_generation",0)
            t.setdefault("required_outputs",None); t.setdefault("measurement",None)
            t.setdefault("task_type",None); t.setdefault("task_contract",None)
            t.setdefault("task_contract_hash",None)
            t.setdefault("invalidation_generation",0); t.setdefault("stale_artifact",False)
            t.setdefault("invalidated_reason",None)
            t.setdefault("source_snapshot",None); t.setdefault("invalidated_source_snapshot",None)
        return data
    def _load(self):
        if not self.state_path.exists():
            return self._defaults({"workflows":{},"tasks":{},"agents":{}})
        try: data=strict_json_loads(self.state_path.read_text())
        except (json.JSONDecodeError,UnicodeDecodeError,ValueError) as e:
            q=self.state_path.with_suffix(f".corrupt-{int(time.time())}")
            self.state_path.replace(q)
            raise EngineError(f"corrupt state quarantined to {q}: {e}") from e
        if not isinstance(data,dict) or "tasks" not in data: raise EngineError("invalid state shape")
        return self._defaults(data)
    def _save(self):
        fd,tmp=tempfile.mkstemp(dir=self.state_path.parent,suffix=".tmp")
        try:
            with os.fdopen(fd,"w") as f: json.dump(self.state,f,indent=2,sort_keys=True); f.flush(); os.fsync(f.fileno())
            os.replace(tmp,self.state_path)
            dfd=os.open(self.state_path.parent,os.O_RDONLY)
            try: os.fsync(dfd)
            finally: os.close(dfd)
        except BaseException: pathlib.Path(tmp).unlink(missing_ok=True); raise
    def chain_valid(self):
        """Anchored chain validity (REV009-003): deletion of the final
        event, emptying or truncation never validates."""
        anchor=self.state.get("evidence_anchor")
        if anchor is None:
            return not self.log.path.exists() or not self.log.path.read_text().strip()
        return self.log.verify_chain(anchor)
    # --- REV010-003: journal + last-known-good backup pair ----------
    # Every transaction first persists a backup of the pre-transaction
    # state+evidence pair and a journal naming it, then records the
    # intended post-transaction hashes before saving. Combined
    # failures (directory-sync failure after replace AND rollback
    # replacement failure) leave the journal behind; restart recovers
    # deterministically: intended pair present = committed, otherwise
    # restore the backup pair. No journal + inconsistency = tamper,
    # fail closed. Both pairs corrupt = fail closed.
    @property
    def _journal_path(self):
        return self.state_path.with_name(self.state_path.name+".journal")
    @property
    def _state_backup(self):
        return self.state_path.with_name(self.state_path.name+".bak")
    @property
    def _evidence_backup(self):
        return self.log.path.with_name(self.log.path.name+".bak")
    @staticmethod
    def _sha(data): return hashlib.sha256(data).hexdigest() if data is not None else None
    def _write_file_atomic(self,path,data):
        fd,tmp=tempfile.mkstemp(dir=path.parent,suffix=".tmp")
        try:
            with os.fdopen(fd,"wb") as f: f.write(data); f.flush(); os.fsync(f.fileno())
            os.replace(tmp,path)
            dfd=os.open(path.parent,os.O_RDONLY)
            try: os.fsync(dfd)
            finally: os.close(dfd)
        except BaseException: pathlib.Path(tmp).unlink(missing_ok=True); raise
    def _pair_consistent(self,state_bytes,ev_bytes):
        """(state,evidence) byte pair is a committed pair: state parses
        and its anchor exactly matches the evidence chain (or the
        initial empty pair with only the bootstrapped admin)."""
        if state_bytes is None:
            return ev_bytes is None or not ev_bytes.strip()
        try: data=strict_json_loads(state_bytes.decode("utf-8"))
        except (json.JSONDecodeError,UnicodeDecodeError,ValueError): return False
        if not isinstance(data,dict) or "tasks" not in data: return False
        anchor=data.get("evidence_anchor")
        if anchor is None:
            agents=data.get("agents") or {}
            only_admin=all(isinstance(v,dict) and v.get("role")=="admin"
                           for v in agents.values())
            return (not data.get("tasks") and not data.get("workflows")
                    and only_admin
                    and (ev_bytes is None or not ev_bytes.strip()))
        if not isinstance(anchor,dict) or not isinstance(anchor.get("count"),int) or isinstance(anchor.get("count"),bool) or not isinstance(anchor.get("head_hash"),str):
            return False
        if ev_bytes is None: return False
        try: entries=[strict_json_loads(l) for l in ev_bytes.decode().splitlines() if l.strip()]
        except (json.JSONDecodeError,UnicodeDecodeError,ValueError): return False
        if len(entries)!=anchor["count"]: return False
        prev="0"*64
        for i,e in enumerate(entries,start=1):
            if not isinstance(e,dict): return False
            body={k:v for k,v in e.items() if k!="hash"}
            if e.get("seq")!=i or e.get("prev_hash")!=prev or _hash(body)!=e.get("hash"): return False
            prev=e["hash"]
        return prev==anchor["head_hash"]
    def _begin_journal(self,state_snapshot,ev_snapshot):
        if state_snapshot is None: self._state_backup.unlink(missing_ok=True)
        else: self._write_file_atomic(self._state_backup,state_snapshot)
        if ev_snapshot is None: self._evidence_backup.unlink(missing_ok=True)
        else: self._write_file_atomic(self._evidence_backup,ev_snapshot)
        journal={"backup_state_exists":state_snapshot is not None,
                 "backup_evidence_exists":ev_snapshot is not None,
                 "backup_state_sha256":self._sha(state_snapshot),
                 "backup_evidence_sha256":self._sha(ev_snapshot),
                 "intended_state_sha256":None,
                 "intended_evidence_sha256":None}
        self._write_file_atomic(self._journal_path,
                                json.dumps(journal,sort_keys=True).encode())
        return journal
    def _mark_journal_intended(self,journal):
        intended_state=json.dumps(self.state,indent=2,sort_keys=True).encode()
        intended_ev=self.log.path.read_bytes() if self.log.path.exists() else None
        journal=dict(journal,intended_state_sha256=self._sha(intended_state),
                     intended_evidence_sha256=self._sha(intended_ev))
        self._write_file_atomic(self._journal_path,
                                json.dumps(journal,sort_keys=True).encode())
        return journal
    def _clear_journal(self):
        try: self._journal_path.unlink(missing_ok=True)
        except OSError: pass  # recovery recognises committed/backup pair
        # IV-022: a committed/recovered transaction leaves no stale
        # backup pair behind as a rollback/replay point (revoked
        # principals / used decision_ids must not resurrect by
        # copying .bak files back over the primary pair).
        for bak in (self._state_backup,self._evidence_backup):
            try: bak.unlink(missing_ok=True)
            except OSError: pass
    def _recover_journal(self):
        if not self._journal_path.exists(): return
        try: journal=strict_json_loads(self._journal_path.read_text())
        except (json.JSONDecodeError,UnicodeDecodeError,ValueError,OSError) as e:
            raise EngineError(f"transaction journal unreadable, failing closed: {e}") from e
        # IV-022: journal shape is strict; malformed journal fails
        # closed as EngineError, never a crash or a blessed pair.
        _hex=lambda x: x is None or (isinstance(x,str) and len(x)==64 and all(c in "0123456789abcdef" for c in x.lower()))
        if not isinstance(journal,dict) \
                or not isinstance(journal.get("backup_state_exists"),bool) \
                or not isinstance(journal.get("backup_evidence_exists"),bool) \
                or not all(_hex(journal.get(k)) for k in ("backup_state_sha256","backup_evidence_sha256","intended_state_sha256","intended_evidence_sha256")):
            raise EngineError("transaction journal malformed, failing closed (IV-022)")
        state_bytes=self.state_path.read_bytes() if self.state_path.exists() else None
        ev_bytes=self.log.path.read_bytes() if self.log.path.exists() else None
        intended=(journal.get("intended_state_sha256"),journal.get("intended_evidence_sha256"))
        current=(self._sha(state_bytes),self._sha(ev_bytes))
        backup=(journal.get("backup_state_sha256"),journal.get("backup_evidence_sha256"))
        if intended[0] is not None and current==intended and self._pair_consistent(state_bytes,ev_bytes):
            self._clear_journal(); return  # committed before crash
        if current==backup and self._pair_consistent(state_bytes,ev_bytes):
            self._clear_journal(); return  # never mutated / rollback done
        # Interrupted/inconsistent primary: restore last-known-good pair.
        backup_state=self._state_backup.read_bytes() if self._state_backup.exists() else None
        backup_ev=self._evidence_backup.read_bytes() if self._evidence_backup.exists() else None
        if journal.get("backup_state_exists") and backup_state is None: backup_state=b""
        if journal.get("backup_evidence_exists") and backup_ev is None: backup_ev=b""
        if (self._sha(backup_state),self._sha(backup_ev))!=backup \
                or not self._pair_consistent(backup_state,backup_ev):
            raise EngineError("transaction journal present but backup pair corrupt/missing: failing closed (both pairs invalid)")
        if backup_state is None: self.state_path.unlink(missing_ok=True)
        else: self._write_file_atomic(self.state_path,backup_state)
        if backup_ev is None: self.log.path.unlink(missing_ok=True)
        else: self._write_file_atomic(self.log.path,backup_ev)
        self._clear_journal()
    def _reconcile_chain(self):
        """REV009-004/IV-009: commit point is the persisted state+anchor.
        A valid chain tail beyond the anchor is an uncommitted transaction
        (crash after append, before save) and is rolled back. A chain
        shorter than / divergent from the anchor is deletion/tamper and
        fails closed; anchor=None with an existing log or non-empty state
        is never re-anchored/blessed."""
        anchor=self.state.get("evidence_anchor")
        raw=self.log.path.read_bytes() if self.log.path.exists() else b""
        if anchor is None:
            if raw.strip():
                raise EngineError("evidence log exists without anchor: refusing to re-anchor (tamper/state loss)")
            agents=self.state.get("agents") or {}
            only_admin=all(isinstance(v,dict) and v.get("role")=="admin" for v in agents.values())
            if self.state.get("tasks") or self.state.get("workflows") or not only_admin:
                raise EngineError("non-empty state without evidence anchor: refusing to bless emptied chain")
            return
        if not isinstance(anchor,dict) or not isinstance(anchor.get("count"),int) or isinstance(anchor.get("count"),bool) or not isinstance(anchor.get("head_hash"),str):
            raise EngineError("evidence anchor malformed")
        try: entries=self.log.entries()
        except (json.JSONDecodeError,UnicodeDecodeError,ValueError) as e:
            raise EngineError(f"evidence chain unreadable: {e}") from e
        if len(entries)<anchor["count"]:
            raise EngineError("evidence chain truncated/emptied: anchor mismatch")
        prev="0"*64
        for i,e in enumerate(entries,start=1):
            if not isinstance(e,dict): raise EngineError("evidence chain entry malformed")
            body={k:v for k,v in e.items() if k!="hash"}
            if e.get("seq")!=i or e.get("prev_hash")!=prev or _hash(body)!=e.get("hash"):
                raise EngineError(f"evidence chain broken at seq {i}")
            prev=e["hash"]
            if i==anchor["count"] and prev!=anchor["head_hash"]:
                raise EngineError("evidence chain diverges from anchor")
        if len(entries)>anchor["count"]:
            keep=raw.splitlines(keepends=True)[:anchor["count"]]
            with open(self.log.path,"wb") as f:
                f.writelines(keep); f.flush(); os.fsync(f.fileno())
    def _cross_check_chain_state(self):
        """IV-021: state and anchored chain must agree. A principal,
        decision/human record, or criteria version present in state
        but absent from (or different in) the chain is forged state,
        however internally consistent; likewise chain records deleted
        from state are tamper. (Full forgery of BOTH state and chain
        with recomputed hashes/anchor needs an external anchor and
        remains out of scope -- see NOT TESTED.)"""
        try: entries=self.log.entries()
        except (json.JSONDecodeError,UnicodeDecodeError,ValueError) as e:
            raise EngineError(f"evidence chain unreadable: {e}") from e
        if not entries:
            agents=self.state.get("agents") or {}
            if any(not (isinstance(v,dict) and v.get("role")=="admin") for v in agents.values()) \
                    or self.state.get("decisions") or self.state.get("human_decisions") \
                    or self.state.get("confirmations") \
                    or self.state.get("tasks") or self.state.get("workflows"):
                raise EngineError("state records without evidence chain: forged state (IV-021/REV031-001 probe)")
            return
        registered={}; revoked=set(); chain_decisions={}; chain_human={}
        chain_confirmations={}
        criteria_events=[]; chain_contract_hashes={}
        chain_workflows={}; chain_frozen={}; submit_criteria=[]
        for e in entries:
            detail=e.get("detail") or {}
            if e.get("event")=="agent_registered":
                registered[e.get("agent_id")]=detail
            elif e.get("event")=="agent_revoked":
                revoked.add(detail.get("revoked") or e.get("task_id"))
            elif e.get("event") in ("verified","rejected"):
                rec=detail.get("decision_record")
                if isinstance(rec,dict) and rec.get("decision_id"):
                    chain_decisions[rec["decision_id"]]=rec
                hrec=detail.get("human_decision_record")
                if isinstance(hrec,dict) and hrec.get("decision_id"):
                    chain_human[hrec["decision_id"]]=hrec
            elif e.get("event")=="confirmation_recorded":
                rec=detail.get("confirmation_record")
                if isinstance(rec,dict) and rec.get("decision_id"):
                    chain_confirmations[rec["decision_id"]]=rec
            elif e.get("event")=="criteria_changed":
                criteria_events.append(detail)
            elif e.get("event")=="workflow_submitted":
                # REV017-001/002: contract hashes anchored in chain.
                # REV031-001 probe: the submitted task/workflow set,
                # per-task frozen identity (title/role/contract_id/
                # qualified deps) and the criteria in force at
                # submit are anchored too; state must match exactly.
                for _tid,_h in (detail.get("task_contract_hashes") or {}).items():
                    chain_contract_hashes[_tid]=_h
                _wf=e.get("task_id")
                _ids=detail.get("tasks")
                if isinstance(_wf,str) and isinstance(_ids,list):
                    chain_workflows[_wf]=list(_ids)
                for _tid,_fz in (detail.get("task_frozen") or {}).items():
                    if isinstance(_fz,dict): chain_frozen[_tid]=_fz
                if isinstance(detail.get("criteria_anchor"),dict):
                    submit_criteria.append(detail["criteria_anchor"])
        for canon,info in (self.state.get("agents") or {}).items():
            if isinstance(info,dict) and info.get("role")=="admin":
                if info.get("aliases"):
                    raise EngineError("admin principal carries aliases: forged state (IV-019/021)")
                continue
            detail=registered.get(canon)
            if detail is None:
                raise EngineError(f"principal {canon!r} in state without chain registration: forged state (IV-021)")
            if detail.get("role")!= (info.get("role") if isinstance(info,dict) else None) \
                    or list(detail.get("aliases") or [])!=list(info.get("aliases") or []):
                raise EngineError(f"principal {canon!r} state/chain registration mismatch (IV-021)")
            if bool(info.get("revoked")) != (canon in revoked):
                raise EngineError(f"principal {canon!r} revocation state/chain mismatch (IV-021)")
            if isinstance(info,dict) and info.get("role") in ("verifier","reviewer","approver","human") \
                    and detail.get("authority")!=self.state.get("admin_id"):
                raise EngineError(f"privileged principal {canon!r} registered without admin authority in chain (IV-021)")
        for _tid,_h in chain_contract_hashes.items():
            _t=(self.state.get("tasks") or {}).get(_tid)
            if not isinstance(_t,dict) or _t.get("task_contract_hash")!=_h:
                raise EngineError(f"task {_tid!r} contract hash state/chain mismatch: contract mutated after submit (REV017-001/002)")
        # REV031-001 probe: a task/workflow present in state but
        # never submitted in the chain is a forged contract, however
        # internally consistent (it previously claimed/completed/
        # verified); a submitted workflow deleted/altered in state
        # is tamper. Legacy submit events without a task list fall
        # back to the anchored contract-hash keys.
        _chain_task_ids=set(chain_contract_hashes)
        for _ids in chain_workflows.values(): _chain_task_ids.update(_ids)
        _state_tasks=self.state.get("tasks") or {}
        if _chain_task_ids or _state_tasks:
            if set(_state_tasks)!=_chain_task_ids:
                raise EngineError(
                    "task set state/chain mismatch: forged or deleted "
                    f"task(s) state-only={sorted(set(_state_tasks)-_chain_task_ids)} "
                    f"chain-only={sorted(_chain_task_ids-set(_state_tasks))} "
                    "(REV031-001 probe)")
        if chain_workflows or self.state.get("workflows"):
            _sw={k:list(v) if isinstance(v,list) else v
                 for k,v in (self.state.get("workflows") or {}).items()}
            if _sw!=chain_workflows:
                raise EngineError("workflow set state/chain mismatch: forged, deleted or altered workflow membership (REV031-001 probe)")
        for _tid,_fz in chain_frozen.items():
            _t=_state_tasks.get(_tid) or {}
            for _k in ("title","role","contract_id"):
                if _k in _fz and _t.get(_k)!=_fz[_k]:
                    raise EngineError(f"task {_tid!r} frozen {_k} state/chain mismatch: submit-time identity mutated (REV031-001 probe)")
            if "deps" in _fz and list(_t.get("deps") or [])!=list(_fz["deps"]):
                raise EngineError(f"task {_tid!r} frozen deps state/chain mismatch: dependency identity mutated after submit (REV031-001 probe)")
        if (self.state.get("decisions") or {})!=chain_decisions:
            raise EngineError("decision records state/chain mismatch: forged or deleted decision record (IV-021)")
        if (self.state.get("human_decisions") or {})!=chain_human:
            raise EngineError("human-decision records state/chain mismatch: forged or deleted record (IV-021)")
        if (self.state.get("confirmations") or {})!=chain_confirmations:
            raise EngineError("confirmation records state/chain mismatch: forged or deleted confirmation (REV029-001 probe)")
        version=self.state.get("criteria_version",1)
        # REV031-001 probe: criteria are frozen by the chain at
        # EVERY version. Previously only version>1 was checked, so
        # silently weakening v1 criteria (hash+binding recomputed)
        # and downgrading v2->v1 (replaying a v1 confirmation) both
        # passed. Current criteria must equal the last recorded
        # criteria_changed event, or (no change recorded) the
        # criteria anchored at submit; anchors disagreeing with no
        # recorded change is tamper.
        _crit_anchor=None
        if criteria_events:
            _crit_anchor=criteria_events[-1]
        elif submit_criteria:
            if any(_a!=submit_criteria[0] for _a in submit_criteria[1:]):
                raise EngineError("criteria submit anchors disagree without a recorded criteria change: unrecorded criteria change (REV031-001 probe)")
            _crit_anchor=submit_criteria[0]
        if _crit_anchor is not None:
            if _crit_anchor.get("criteria_version")!=version \
                    or _crit_anchor.get("criteria_hash")!=self.state.get("criteria_hash") \
                    or _crit_anchor.get("criteria")!=self.state.get("criteria"):
                raise EngineError("criteria state/chain mismatch: unrecorded criteria change, weakening or downgrade (IV-021/REV031-001 probe)")
        elif isinstance(version,int) and version>1:
            raise EngineError("criteria state/chain mismatch: unrecorded criteria change (IV-021)")
    def _locked(self,fn):
        with open(self._lock_path,"w") as lf:
            fcntl.flock(lf,fcntl.LOCK_EX)
            self._recover_journal()
            # IV-022: a deleted state file is never silently
            # resurrected from memory once anything was persisted.
            if not self.state_path.exists() and (
                    self.state.get("evidence_anchor") is not None
                    or self.state.get("tasks") or self.state.get("workflows")
                    or (self.log.path.exists() and self.log.path.read_text().strip())):
                raise EngineError("state file deleted after persistence: refusing to resurrect from memory (IV-022)")
            # reload under lock so concurrent engines see each other's writes
            self.state=self._load() if self.state_path.exists() else self.state
            self._reconcile_chain(); self._cross_check_chain_state()
            snapshot=copy.deepcopy(self.state)
            ev_snapshot=self.log.path.read_bytes() if self.log.path.exists() else None
            state_snapshot=self.state_path.read_bytes() \
                if self.state_path.exists() else None
            # Journal+backup BEFORE any mutation (REV010-003): if the
            # backup cannot be persisted the transaction does not start.
            journal=self._begin_journal(state_snapshot,ev_snapshot)
            try:
                r=fn()
                self._mark_journal_intended(journal)
                self._save()
            except InvariantError as e:
                if self._rollback(snapshot,ev_snapshot,state_snapshot):
                    self._clear_journal()
                # else journal remains: restart recovers from backup
                raise _engine_error(e) from e
            except BaseException:
                if self._rollback(snapshot,ev_snapshot,state_snapshot):
                    self._clear_journal()
                raise
            self._clear_journal()
            return r
    def _rollback(self,snapshot,ev_snapshot,state_snapshot=None):
        """REV009-004/REV010-003: evidence append + state save are one
        transaction; any failure -- including directory-sync failure
        AFTER os.replace replaced the state file -- restores BOTH
        files. Returns True only when both files are byte-identical
        to the pre-transaction pair; on combined rollback failure the
        journal is left in place so restart deterministically restores
        the last-known-good backup pair instead of bricking."""
        self.state=snapshot
        try:
            if state_snapshot is None:
                self.state_path.unlink(missing_ok=True)
            else:
                fd,tmp=tempfile.mkstemp(dir=self.state_path.parent,
                                        suffix=".tmp")
                with os.fdopen(fd,"wb") as f:
                    f.write(state_snapshot); f.flush()
                    try: os.fsync(f.fileno())
                    except OSError: pass  # replace must still happen
                os.replace(tmp,self.state_path)
        except OSError:
            pass
        try:
            if ev_snapshot is None:
                self.log.path.unlink(missing_ok=True)
            else:
                with open(self.log.path,"wb") as f:
                    f.write(ev_snapshot); f.flush()
                    try: os.fsync(f.fileno())
                    except OSError: pass
        except OSError:
            pass
        state_now=self.state_path.read_bytes() if self.state_path.exists() else None
        ev_now=self.log.path.read_bytes() if self.log.path.exists() else None
        return state_now==state_snapshot and ev_now==ev_snapshot
    def _append(self,event,agent_id,task_id,detail=None):
        """Append only onto a chain that still matches the state anchor;
        appending onto an emptied/truncated chain would bless the tamper."""
        anchor=self.state.get("evidence_anchor")
        if anchor is not None and not self.log.verify_chain(anchor):
            raise EngineError("evidence chain incomplete/tampered: anchor mismatch")
        if anchor is None and self.log.path.exists() and self.log.path.read_text().strip():
            raise EngineError("evidence log exists without anchor: refusing to re-anchor")
        entry=self.log.append(event,agent_id,task_id,detail)
        self.state["evidence_anchor"]={"count":entry["seq"],"head_hash":entry["hash"]}
        return entry
    def _recover(self):
        # Recover only running tasks whose lease has expired (crashed
        # worker). Lease generation is bumped so the expired worker's
        # token can never complete the reassigned attempt (REV008-004).
        with open(self._lock_path,"w") as lf:
            fcntl.flock(lf,fcntl.LOCK_EX)
            self._recover_journal()
            if self.state_path.exists(): self.state=self._load()
            self._reconcile_chain(); self._cross_check_chain_state()
            changed=False
            # REV015-004: artifact tampering while closed is observed
            # and persisted as an invalidation event on load, never
            # silently restored to verified and never a brick.
            for _tid in observe_artifact_invalidations(
                    self.state, self.artifact_base):
                _t=self.state["tasks"][_tid]
                self._append("artifact_invalidated","engine",_tid,
                             {"invalidation_generation":_t.get("invalidation_generation",0),
                              "evidence_generation":_t.get("evidence_generation",0),
                              "previous_status":_t.get("recorded_status"),
                              "reason":_t.get("invalidated_reason")})
                changed=True
            for t in self.state["tasks"].values():
                if t["status"]=="running" and t.get("lease_expires") is not None \
                        and t["lease_expires"]<time.time():
                    t["status"]="ready"; t["assignee"]=None; t["lease_expires"]=None
                    t["lease_generation"]=t.get("lease_generation",0)+1; changed=True
                    self._append("recovered","engine",t["id"],{"reason":"lease expired at load","lease_generation":t["lease_generation"]})
            if changed:
                # _append already advanced the log; persist under the
                # same journal discipline or roll back the tail.
                try: self._save()
                except BaseException:
                    self._reconcile_chain(); raise
            violations=[(c,m) for c,m in check_state(self.state,artifact_base=self.artifact_base)
                        if not (c=="I04" and "expired" in m)
                        and not (c=="I02" and "artifact identity audit failed" in m
                                 and (self.state["tasks"].get(m.split(" ")[0]) or {}).get("stale_artifact"))]
            # REV015-004: a persisted-invalidated task whose artifact
            # is still tampered loads as invalidated awaiting fresh
            # review; it is not a brick and never verified.
            if violations:
                raise EngineError(f"persisted state violates invariants on load: {violations}")

    def _canonical(self,agent_id):
        return _canon(self.state,agent_id)
    @staticmethod
    def _require_task_id(task_id,operation):
        # REV024-002 adjacent: a malformed (non-string/unhashable)
        # task id fails closed as EngineError, never a TypeError
        # crash from a dict lookup (cancel wrapper probe).
        if not isinstance(task_id,str) or not task_id:
            raise EngineError(
                f"malformed task id {task_id!r}: task ids are "
                "non-empty strings",code="I03",operation=operation)
        return task_id
    def register_agent(self,agent_id,aliases=(),role=None,authority=None):
        """Ordinary registration for non-privileged roles. Privileged
        roles (verifier/reviewer/approver/human) require
        authority=<bootstrapped admin id> (REV010-005); the admin role
        itself is bootstrapped only at Engine init."""
        def fn():
            canon=register_principal(self.state,agent_id,aliases,role,authority=authority)
            self._append("agent_registered",canon,canon,{"aliases":list(self.state["agents"][canon]["aliases"]),"role":self.state["agents"][canon].get("role"),"authority":_norm(authority) if authority else None})
            return canon
        return self._locked(fn)
    def revoke_agent(self,agent_id,authority=None):
        """Admin-only revocation (REV010-005): a revoked principal
        cannot verify/review/approve/claim and cannot be resurrected
        by re-registration."""
        def fn():
            canon=revoke_principal(self.state,agent_id,authority=authority)
            self._append("agent_revoked",_norm(authority) if authority else authority,canon,{"revoked":canon})
            return canon
        return self._locked(fn)
    @staticmethod
    def _canonical_spec_deps(sp):
        """Dependency declarations must be detected under any alias
        key (dependencies/depends_on/dependsOn/Deps/prerequisites),
        never silently dropped, and malformed forms fail closed:
        a string/dict is not a dep list (previously deps="ac" was
        reinterpreted as deps on a and c, alias-only specs were
        created with no deps and claimable immediately). Aliases
        that disagree with deps are ambiguous identity."""
        aliases = {"deps", "dependencies", "dependency",
                   "dependson", "prerequisites", "prerequisite"}
        found = []
        for k, val in sp.items():
            canon = "".join(c for c in str(k).lower()
                            if c.isalnum())
            if canon in aliases:
                found.append((k, val))
        if not found:
            return []
        lists = []
        for k, val in found:
            if isinstance(val, str) or \
                    not isinstance(val, (list, tuple)) or \
                    any(not _identity_ok(d) for d in val):
                raise EngineError(
                    f"spec {k} must be a list of task ids; "
                    "malformed dependency declaration fails closed",
                    code="I03", reason="dependency_malformed",
                    operation="submit_workflow")
            if len(val) != len(set(val)):
                raise EngineError(
                    f"spec {k} contains duplicate dependencies "
                    f"{list(val)!r}", code="I03",
                    reason="dependency_malformed",
                    operation="submit_workflow")
            lists.append(list(val))
        if any(set(x) != set(lists[0]) for x in lists[1:]):
            raise EngineError(
                "spec dependency aliases disagree: "
                f"{lists!r}; ambiguous dependency identity",
                code="I03", reason="dependency_malformed",
                operation="submit_workflow")
        return lists[0]
    @staticmethod
    def _validate_specs(specs):
        ids=[s["id"] for s in specs]
        if len(ids)!=len(set(ids)): raise EngineError("duplicate task id")
        known=set(ids)
        for s in specs:
            for d in s.get("deps",[]):
                if d not in known: raise EngineError(f"unknown dependency: {d}")
            for k in ("requires_real","human_approval_required",
                      "confirmation_required","mandatory_confirmation",
                      "confirmation_gate"):
                if k in s and not isinstance(s[k],bool):
                    raise EngineError(f"spec {k} must be boolean")
        graph={s["id"]:list(s.get("deps",[])) for s in specs}; state={}
        def visit(n,path):
            if state.get(n)==1: raise EngineError("dependency cycle: "+"->".join(path+[n]))
            if state.get(n)==2: return
            state[n]=1
            for d in graph[n]: visit(d,path+[n])
            state[n]=2
        for n in ids: visit(n,[])
    def _spec_contract(self,sp):
        # REV017-001/002: immutable pre-execution task contract
        # built from the spec (task_type/outcome + required outputs
        # + source-bound measurement) before any execution; title
        # vocabulary only hints that a contract is required.
        # REV021-003: acceptance criteria declared under any
        # other spec key would sit outside the immutable
        # contract and be silently dropped; fail closed.
        for _k in sp:
            _ck=str(_k).strip().lower().replace("-","_")
            if _ck in ("acceptance","criteria","criteria_list",
                       "acceptance_criteria_list",
                       "acceptance_requirements"):
                raise EngineError(
                    f"spec {_k!r} declares acceptance criteria "
                    "outside the immutable contract; declare "
                    "acceptance_criteria or task_contract "
                    "acceptance_criteria (REV021-003)",
                    code="I02",reason="task_contract_conflict",
                    operation="submit_workflow")
        # REV031-001 probe: qualification-critical declarations
        # under unrecognised spec keys (human_approval,
        # approval_required, must_confirm, outputs, deliverables,
        # unknown_requirement, ...) were silently dropped, so the
        # frozen contract enforced less than declared. Any unknown
        # spec key that looks qualification-critical fails closed;
        # declare it under the canonical contract keys.
        _known_spec={"id","title","role","deps","dependencies",
            "dependency","dependson","depends_on","prerequisites",
            "prerequisite","contract_id","task_type","outcome",
            "required_outputs","output_contract","measurement",
            "task_contract","acceptance_criteria","requires_real",
            "human_approval_required","confirmation_required",
            "mandatory_confirmation","confirmation_gate"}
        _crit_tokens={"approval","approve","confirm","confirmation",
            "criteria","criterion","output","outputs","deliverable",
            "deliverables","measurement","measure","contract",
            "requirement","requirements","gate","real","human",
            "acceptance","artifact","artifacts"}
        for _k in sp:
            _ck=str(_k).strip().lower().replace("-","_")
            if _ck in _known_spec: continue
            if set(_ck.split("_")) & _crit_tokens:
                raise EngineError(
                    f"spec {_k!r} declares a qualification-critical "
                    "requirement outside the immutable contract "
                    "schema; declare it via the canonical contract "
                    "keys or it fails closed (REV031-001 probe)",
                    code="I02",reason="task_contract_unknown_field",
                    operation="submit_workflow")
        _conf_values=[sp[k] for k in ("confirmation_required",
                                      "mandatory_confirmation",
                                      "confirmation_gate") if k in sp]
        if _conf_values and any(v is not _conf_values[0]
                                for v in _conf_values[1:]):
            raise EngineError(
                "contradictory confirmation_required declarations "
                "in spec (REV029-001 probe)",code="I02",
                reason="task_contract_conflict",
                operation="submit_workflow")
        req=sp.get("required_outputs", sp.get("output_contract"))
        if "required_outputs" in sp and "output_contract" in sp \
                and sp["required_outputs"]!=sp["output_contract"]:
            raise EngineError("contradictory required_outputs/output_contract in spec (REV015-003)",code="I02",reason="output_contract_conflict",operation="submit_workflow")
        try:
            return _build_task_contract(
                task_id=sp["id"],title=sp["title"],
                task_type=sp.get("task_type",sp.get("outcome")),
                required_outputs=req,
                measurement=sp.get("measurement"),
                task_contract=sp.get("task_contract"),
                artifact_base=self.artifact_base,
                operation="submit_workflow",
                deps=list(sp.get("deps",[])),
                acceptance_criteria=sp.get("acceptance_criteria"),
                requires_real=sp.get("requires_real"),
                human_approval_required=sp.get(
                    "human_approval_required"),
                confirmation_required=(_conf_values[0]
                                       if _conf_values else None))
        except InvariantError as e:
            raise _engine_error(e,"submit_workflow") from e
    def _spec_payload(self,workflow_key,specs):
        norm=[]
        for sp in specs:
            _contract=self._spec_contract(sp)
            _entry={"id":sp["id"],"title":sp["title"],"role":sp["role"],
                "deps":sorted(sp.get("deps",[])),
                "contract_id":sp.get("contract_id") or workflow_key,
                "requires_real":_contract["requires_real"],
                "human_approval_required":_contract["human_approval_required"],
                "acceptance_criteria":_contract["acceptance_criteria"],
                "task_contract":_contract,
                "required_outputs":_contract["required_outputs"],
                "measurement":_contract["measurement"]}
            if _contract.get("confirmation_required"):
                _entry["confirmation_required"]=True
            norm.append(_entry)
        return sorted(norm,key=lambda x:x["id"])
    def submit_workflow(self,workflow_key,specs,agent_id="orchestrator"):
        """Idempotent: same key+same requirements returns existing;
        same key+different requirements is an error (REV009-008)."""
        if not _identity_ok(workflow_key) or ":" in workflow_key:
            raise EngineError("workflow_key must be a non-empty string without ':' (IV-003/IV-018)")
        if isinstance(specs,str) or not isinstance(specs,(list,tuple)) or any(not isinstance(sp,dict) for sp in specs):
            raise EngineError("specs must be a list of objects (IV-023)")
        specs = [dict(sp) for sp in specs]
        for sp in specs:
            if not _identity_ok(sp.get("id")) or ":" in sp["id"] \
                    or not _identity_ok(sp.get("title")) or not _identity_ok(sp.get("role")):
                raise EngineError("task id/title/role must be non-empty identities without ':' in id (IV-003/IV-018)")
            sp["deps"] = self._canonical_spec_deps(sp)
        self._validate_specs(specs)
        payload_hash=_hash(self._spec_payload(workflow_key,specs))
        def fn():
            if workflow_key in self.state["workflows"]:
                seen=self.state.setdefault("workflow_specs",{}).get(workflow_key)
                if seen is None:
                    # legacy state: derive requirements from persisted tasks
                    legacy=[]
                    for tid in self.state["workflows"][workflow_key]:
                        t=self.state["tasks"][tid]
                        legacy.append({"id":tid.split(":",1)[1],"title":t["title"],
                            "role":t["role"],"deps":sorted(d.split(":",1)[1] for d in t["deps"]),
                            "contract_id":t.get("contract_id") or workflow_key,
                            "requires_real":t.get("requires_real",False),
                            "human_approval_required":t.get("human_approval_required",False),
                            "acceptance_criteria":t.get("acceptance_criteria"),
                            "task_contract":t.get("task_contract") or {"version":1,"task_type":t.get("task_type"),"required_outputs":t.get("required_outputs"),"measurement":t.get("measurement"),"acceptance_criteria":t.get("acceptance_criteria"),"requires_real":t.get("requires_real",False),"human_approval_required":t.get("human_approval_required",False),"deps":sorted(d.split(":",1)[1] for d in t["deps"])},
                            "required_outputs":t.get("required_outputs"),
                            "measurement":t.get("measurement"),
                            **({"confirmation_required":True}
                               if t.get("confirmation_required")
                               else {})})
                    seen=_hash(sorted(legacy,key=lambda x:x["id"]))
                    self.state["workflow_specs"][workflow_key]=seen
                if seen!=payload_hash:
                    raise EngineError(f"idempotency key {workflow_key!r} reused with different workflow requirements")
                return list(self.state["workflows"][workflow_key])
            ids=[]
            for sp in specs:
                tid=f"{workflow_key}:{sp['id']}"
                if tid in self.state["tasks"]:
                    raise EngineError(f"task id collision: {tid} already exists (IV-003)")
                ids.append(tid)
            _contracts={}
            for sp,tid in zip(specs,ids):
                _contract=self._spec_contract(sp); _contracts[tid]=_contract
                self.state["tasks"][tid]={"id":tid,"title":sp["title"],"role":sp["role"],
                    "deps":[f"{workflow_key}:{d}" for d in sp.get("deps",[])],
                    "status":"pending","assignee":None,"output":None,"output_hash":None,
                    "attempts":0,"verdict":None,"lease_expires":None,
                    "lease_generation":0,"completed_lease_generation":None,
                    "maker_identities":[],"evidence":[],"chain_evidence":True,
                    "evidence_generation":0,
                    "contract_id":sp.get("contract_id") or workflow_key,
                    "criteria_hash":self.state.get("criteria_hash"),
                    "criteria_version":self.state.get("criteria_version",1),
                    "human_approval_required":_contract["human_approval_required"],
                    "confirmation_required":bool(_contract.get("confirmation_required")),
                    "requires_real":_contract["requires_real"],
                    "acceptance_criteria":_contract["acceptance_criteria"],
                    "stale_criteria":False,"stale_evidence_hashes":[],
                    "task_type":_contract["task_type"],
                    "task_contract":copy.deepcopy(_contract),
                    "task_contract_hash":_hash(_contract),
                    "required_outputs":_contract["required_outputs"],
                    "measurement":_contract["measurement"],
                    "invalidation_generation":0,"stale_artifact":False,
                    "invalidated_reason":None,
                    "source_snapshot":None,"invalidated_source_snapshot":None,
                    "compatibility_review":None,"rejected_output_hash":None,
                    "reassessment":None}
            self.state["workflows"][workflow_key]=ids
            self.state.setdefault("workflow_specs",{})[workflow_key]=payload_hash
            self._append("workflow_submitted",agent_id,workflow_key,{"tasks":ids,"task_contract_hashes":{tid:_hash(_contracts[tid]) for tid in ids},"task_frozen":{tid:{"title":self.state["tasks"][tid]["title"],"role":self.state["tasks"][tid]["role"],"contract_id":self.state["tasks"][tid]["contract_id"],"deps":list(self.state["tasks"][tid]["deps"])} for tid in ids},"criteria_anchor":{"criteria":copy.deepcopy(self.state.get("criteria")),"criteria_hash":self.state.get("criteria_hash"),"criteria_version":self.state.get("criteria_version",1)}})
            return list(ids)
        return self._locked(fn)
    def _observe_invalidations(self):
        """REV015-004: persist observed artifact invalidation as a
        chain event + generation bump in its own transaction, so
        restoring the original bytes cannot restore verified.
        Read-only when nothing is newly invalidated."""
        if not self.state_path.exists():
            return []
        with open(self._lock_path,"w") as lf:
            fcntl.flock(lf,fcntl.LOCK_EX)
            self._recover_journal()
            if not self.state_path.exists():
                return []
            probe=self._load()
            candidates=observe_artifact_invalidations(
                copy.deepcopy(probe),self.artifact_base)
        if not candidates:
            return []
        def fn():
            newly=observe_artifact_invalidations(
                self.state,self.artifact_base)
            for _tid in newly:
                _t=self.state["tasks"][_tid]
                self._append("artifact_invalidated","engine",_tid,
                             {"invalidation_generation":_t.get("invalidation_generation",0),
                              "evidence_generation":_t.get("evidence_generation",0),
                              "previous_status":_t.get("recorded_status"),
                              "reason":_t.get("invalidated_reason")})
            return newly
        return self._locked(fn)
    def record_confirmation(self,task_id,approver_id,statement,
                            confirmed=None,expected_contract_hash=None,
                            expected_criteria_hash=None,
                            expected_criteria_version=None,
                            decision_id=None):
        """REV029-001 probe class fix: record a confirmation bound
        to the task contract hash + current criteria, by a
        registered human/approver distinct from the maker, in the
        anchored chain in the same transaction. A confirmation
        file or confirm-task output alone never authorises a
        confirmation_required task; claim/complete/verify check
        this record. Simulated approvers must be labelled as such
        in the statement and are not human approval."""
        self._require_task_id(task_id,"record_confirmation")
        def fn():
            try:
                record=record_confirmation(
                    self.state,task_id,approver_id,statement,
                    confirmed=confirmed,
                    expected_contract_hash=expected_contract_hash,
                    expected_criteria_hash=expected_criteria_hash,
                    expected_criteria_version=expected_criteria_version,
                    decision_id=decision_id or uuid.uuid4().hex)
            except InvariantError as e:
                raise _engine_error(e,"record_confirmation") from e
            self._append("confirmation_recorded",record["approver"],
                         task_id,{"confirmation_record":
                                  copy.deepcopy(record)})
            return copy.deepcopy(record)
        return self._locked(fn)
    def claim(self,task_id,agent_id,role,lease_seconds=300,reassessment=None):
        self._require_task_id(task_id,"claim")
        self._observe_invalidations()
        def fn():
            t=self.state["tasks"].get(task_id)
            if not t: raise EngineError("unknown task")
            if t["status"]=="cancelled": raise EngineError("task cancelled (terminal)")
            if t["role"]!=role: raise EngineError(f"role mismatch: need {t['role']}")
            if isinstance(lease_seconds,bool) or not isinstance(lease_seconds,(int,float)) or not math.isfinite(lease_seconds) or lease_seconds<=0:
                raise EngineError("lease_seconds must be finite positive (IV-005)")
            try: canon=_registered_role(self.state,agent_id,{t["role"]},code="I04",what="maker")
            except InvariantError as e: raise _engine_error(e) from e
            reviewer=self.state.get("criteria_reviewed_by")
            if reviewer and identity_closure(self.state,agent_id) & identity_closure(self.state,reviewer):
                raise EngineError("I09: criteria-change reviewer cannot make work under reviewed criteria (IV-007)", code="I09")
            for d in t["deps"]:
                if self.state["tasks"][d]["status"]!="verified":
                    raise EngineError(f"dependency not verified: {d}")
                # REV012-001: corrupted dependency artifact invalidates dependents
                failure=artifact_failure(self.state["tasks"][d].get("output"),self.artifact_base)
                if not failure:
                    for _item in self.state["tasks"][d].get("evidence") or []:
                        failure=artifact_failure(_item,self.artifact_base)
                        if failure: break
                if failure: raise EngineError(f"dependency {d} artifact invalidated: {failure}",code="I02",reason="dependency_artifact_invalidated",operation="claim",task_id=task_id,from_status=t["status"],to_status="running")
            _conf=confirmation_failure(self.state,t,claimer_id=agent_id)
            if _conf: raise EngineError(_conf[1],code="I01",reason=_conf[0],operation="claim",task_id=task_id,from_status=t["status"],to_status="running")
            status=t["status"]; expired=False
            if status=="running" and t.get("lease_expires") is not None and isinstance(t["lease_expires"],(int,float)) and math.isfinite(t["lease_expires"]) and t["lease_expires"]<time.time():
                status="ready"; expired=True
            if status=="rejected" and (not reassessment or reassessment==t.get("reassessment")):
                raise EngineError("I06: rejected task requires a new reassessment before re-claim (IV-002)", code="I06")
            if status not in ("pending","ready","rejected"):
                raise EngineError(f"task not claimable: {t['status']}")
            if expired:
                self._append("lease_expired",canon,task_id,{"previous":t["assignee"],"lease_generation":t.get("lease_generation",0)})
                t["lease_generation"]=t.get("lease_generation",0)+1
            if status=="rejected": t["reassessment"]=reassessment
            t["status"]="running"; t["assignee"]=canon; t["attempts"]+=1
            t["maker_identities"]=sorted(identity_closure(self.state,agent_id))
            t["lease_generation"]=t.get("lease_generation",0)+1
            t["completed_lease_generation"]=None; t["compatibility_review"]=None
            t["source_snapshot"]=None; t["invalidated_source_snapshot"]=None
            t["criteria_hash"]=self.state.get("criteria_hash")
            t["criteria_version"]=self.state.get("criteria_version",1)
            # Fresh attempt under current criteria: previous
            # attempt's criteria invalidation does not haunt it
            # (lease-expired/rejected stale reclaim); a later
            # change_criteria while running re-marks stale.
            t["stale_criteria"]=False; t["stale_evidence_hashes"]=[]
            t["lease_expires"]=time.time()+lease_seconds
            self._append("claimed",canon,task_id,{"attempt":t["attempts"],"lease_seconds":lease_seconds,"lease_generation":t["lease_generation"]})
            return copy.deepcopy(t)
        return self._locked(fn)
    def _check_worker(self,t,agent_id,lease_generation):
        if not t or t["status"]!="running": raise EngineError("task not running")
        if not isinstance(lease_generation,int) or isinstance(lease_generation,bool) \
                or lease_generation!=t.get("lease_generation"):
            raise EngineError("lease generation mismatch: expired/superseded worker")
        maker=identity_closure(self.state,t.get("assignee") or "",t.get("maker_identities") or ())
        if _norm(agent_id) not in maker: raise EngineError("only assignee may act on this attempt")
        _info=self.state.get("agents",{}).get(_canon(self.state,t.get("assignee") or ""))
        if isinstance(_info,dict) and _info.get("revoked"): raise EngineError("revoked maker cannot act")
    def heartbeat(self,task_id,agent_id,lease_generation=None,extend_seconds=300):
        self._require_task_id(task_id,"heartbeat")
        if isinstance(extend_seconds,bool) or not isinstance(extend_seconds,(int,float)) or not math.isfinite(extend_seconds) or extend_seconds<=0:
            raise EngineError("extend_seconds must be finite positive")
        def fn():
            t=self.state["tasks"].get(task_id)
            self._check_worker(t,agent_id,lease_generation)
            exp=t.get("lease_expires")
            if exp is not None and (isinstance(exp,bool) or not isinstance(exp,(int,float)) or not math.isfinite(exp) or exp<time.time()): raise EngineError("lease expired/invalid")
            t["lease_expires"]=time.time()+extend_seconds
            self._append("heartbeat",t["assignee"],task_id,{"attempt":t["attempts"],"lease_generation":t["lease_generation"]})
            return copy.deepcopy(t)
        return self._locked(fn)
    def complete(self,task_id,agent_id,output,evidence=(),lease_generation=None):
        self._require_task_id(task_id,"complete")
        self._observe_invalidations()
        def fn():
            t=self.state["tasks"].get(task_id)
            self._check_worker(t,agent_id,lease_generation)
            exp=t.get("lease_expires")
            if exp is not None and (isinstance(exp,bool) or not isinstance(exp,(int,float)) or not math.isfinite(exp) or exp<time.time()): raise EngineError("lease expired/invalid")
            for d in t["deps"]:
                if self.state["tasks"][d]["status"]!="verified":
                    raise EngineError(f"dependency not verified: {d}")
            _conf=confirmation_failure(self.state,t)
            if _conf: raise EngineError(_conf[1],code="I01",reason=_conf[0],operation="complete",task_id=task_id,from_status=t["status"],to_status="done")
            if t.get("rejected_output_hash") is not None and _hash(output)==t["rejected_output_hash"]:
                raise EngineError("I06: resubmitted output is identical to rejected output (IV-002)", code="I06")
            probe=dict(t,output_hash=_hash(output),completed_lease_generation=t.get("lease_generation"))
            try:
                stamped=_stamp_evidence(self.state,probe,list(evidence))
                # REV012-001/002 artifact identity at complete
                validate_task_artifacts(self.state,t,output=output,evidence=stamped,artifact_base=self.artifact_base)
            except InvariantError as e: raise _engine_error(e) from e
            # REV016-003: completion-time source snapshot, server-stamped
            t["source_snapshot"]=_source_snapshot(self.state,t,output,stamped,self.artifact_base)
            t["invalidated_source_snapshot"]=None
            t["output"]=copy.deepcopy(output); t["output_hash"]=probe["output_hash"]
            t["completed_lease_generation"]=t.get("lease_generation")
            t["evidence"]=stamped; t["evidence_generation"]=t.get("evidence_generation",0)+1
            t["compatibility_review"]=None
            if t.get("stale_criteria") or t.get("criteria_hash")!=self.state.get("criteria_hash") or t.get("criteria_version")!=self.state.get("criteria_version",1):
                # Adjacent REV026-001/I09: work claimed under
                # superseded criteria cannot borrow the new
                # criteria by completing after the change (even
                # after restart + dependency re-verification).
                # Mirror InvariantMachine.complete: completion
                # evidence is stale; verify needs fresh evidence
                # or a compatibility review.
                t["stale_criteria"]=True
                t["stale_evidence_hashes"]=[_evidence_core_hash(e) for e in stamped]
                t["verdict"]=None
            t["chain_evidence"]=True
            t["status"]="done"; t["lease_expires"]=None
            self._append("completed",t["assignee"],task_id,{"output_hash":t["output_hash"],"attempt":t["attempts"],"lease_generation":t["completed_lease_generation"],"evidence_hashes":[_hash(e) for e in t["evidence"]]})
            return copy.deepcopy(t)
        return self._locked(fn)
    def verify(self,task_id,verifier_id,approve,reason="",**binding):
        """Authoritative atomic acceptance (invariants.accept_task) under
        the engine lock, with the anchored evidence chain required.
        Binding (expected_output_hash, expected_attempt,
        expected_lease_generation) is always required (REV008-002)."""
        self._require_task_id(task_id,"verify")
        self._observe_invalidations()
        if not isinstance(approve,bool): raise EngineError('approve must be boolean, not '+repr(approve))
        def fn():
            try: chain=self.log.entries()
            except (json.JSONDecodeError,UnicodeDecodeError,ValueError) as e:
                raise EngineError(f"evidence chain unreadable: {e}") from e
            binding["artifact_base"]=self.artifact_base
            t=accept_task(self.state,task_id,verifier_id,approve,reason=reason,
                          evidence_chain=chain,
                          evidence_anchor=self.state.get("evidence_anchor"),
                          require_chain=True,**binding)
            decision_id=t["verdict"]["decision_id"]
            detail={"reason":reason,"output_hash":t["output_hash"],
                    "attempt":t["attempts"],
                    "lease_generation":t["completed_lease_generation"],
                    "decision_id":decision_id,
                    "decision_record":copy.deepcopy(self.state["decisions"][decision_id])}
            # REV010-004: human-decision record persisted in state AND chain
            if decision_id in self.state.get("human_decisions",{}):
                detail["human_decision_record"]=copy.deepcopy(self.state["human_decisions"][decision_id])
            self._append("verified" if approve else "rejected",t["verdict"]["by"],task_id,detail)
            return copy.deepcopy(t)
        return self._locked(fn)
    accept=verify
    # I09 transitions on the persistent path (packet010 practical defect:
    # these existed only on the in-memory InvariantMachine, so a real
    # Engine workflow could not change criteria / add fresh evidence
    # without bypassing the lock, anchored chain and rollback). Each
    # delegates to InvariantMachine under _locked and appends a chain
    # event in the same transaction; _validate_chain recognises the
    # criteria_changed/evidence_added cycle on re-verification.
    def change_criteria(self,new_criteria,reviewed_by=None,weakened=False,
                        implementer=None):
        def fn():
            before=(self.state.get("criteria_version"),
                    self.state.get("criteria_hash"))
            version=InvariantMachine(self.state,artifact_base=self.artifact_base).change_criteria(
                new_criteria,reviewed_by=reviewed_by,weakened=weakened,
                implementer=implementer)
            if (version,self.state.get("criteria_hash"))!=before:
                self._append("criteria_changed",
                             self.state.get("criteria_reviewed_by"),"criteria",
                             {"criteria":list(self.state["criteria"]),
                              "criteria_hash":self.state["criteria_hash"],
                              "criteria_version":version,
                              "weakened":bool(weakened)})
            return version
        return self._locked(fn)
    def add_evidence(self,task_id,agent_id,evidence):
        self._require_task_id(task_id,"add_evidence")
        self._observe_invalidations()
        def fn():
            before=len(self.state["tasks"].get(task_id,{}).get("evidence") or [])
            t=InvariantMachine(self.state,artifact_base=self.artifact_base).add_evidence(task_id,agent_id,evidence)
            self._append("evidence_added",t["assignee"],task_id,
                         {"attempt":t["attempts"],
                          "lease_generation":t["completed_lease_generation"],
                          "evidence_generation":t["evidence_generation"],
                          "evidence_hashes":[_hash(e) for e in t["evidence"][before:]]})
            return copy.deepcopy(t)
        return self._locked(fn)
    def compatibility_review(self,task_id,reviewer_id,reason=""):
        self._require_task_id(task_id,"compatibility_review")
        def fn():
            t=InvariantMachine(self.state,artifact_base=self.artifact_base).compatibility_review(
                task_id,reviewer_id,reason=reason)
            self._append("compatibility_reviewed",
                         t["compatibility_review"]["by"],task_id,
                         {"attempt":t["attempts"],
                          "criteria_hash":self.state.get("criteria_hash"),
                          "criteria_version":self.state.get("criteria_version",1),
                          "evidence_generation":t.get("evidence_generation",0)})
            return copy.deepcopy(t)
        return self._locked(fn)
    def cancel(self,task_id,agent_id):
        """REV026-001 operator recovery: persistent cancel wrapper
        (previously only the in-memory InvariantMachine could
        cancel, so a criteria-invalidated workflow had no operator
        exit). Admin-authority only, fail-closed: the bootstrapped
        admin principal must authorise; maker/verifier/unknown
        identities cannot cancel. Terminal tasks cannot be
        cancelled (I05). The cancellation is chain-appended in the
        same transaction; superseding a task is cancel + submit a
        new workflow, never an in-place rewrite."""
        self._require_task_id(task_id,"cancel")
        def fn():
            if not _identity_ok(agent_id) or \
                    _canon(self.state,agent_id)!=self.state.get("admin_id"):
                raise EngineError(
                    "cancel requires the bootstrapped admin "
                    "authority (REV026-001)",code="I01",
                    operation="cancel",task_id=task_id)
            _prev=(self.state["tasks"].get(task_id) or {}).get("status")
            t=InvariantMachine(self.state,artifact_base=self.artifact_base).cancel(task_id,agent_id=self.state["admin_id"])
            self._append("cancelled",self.state["admin_id"],task_id,
                         {"attempt":t.get("attempts"),
                          "previous_status":_prev,
                          "reason":"cancelled by admin authority"})
            return copy.deepcopy(t)
        return self._locked(fn)
    def status(self):
        """Read path revalidates NOW (REV014-001/IV-AURA-9): persisted
        state is reloaded under the lock (an external criteria change
        or revocation is reflected immediately, never stale verified
        from memory), and done/verified tasks are revalidated for
        artifact identity, provider agreement (incl. artifact
        content), kernel-build relevance and the full invariant
        audit. A verified task failing revalidation is shown
        invalidated with its recorded status preserved. REV015-004:
        observed artifact invalidation is persisted (chain event +
        generation) by the read, so restoring bytes afterwards
        still shows invalidated until a fresh review verifies it."""
        chain_error = None
        try:
            self._observe_invalidations()
        except EngineError as e:
            chain_error = str(e)
        if self.state_path.exists():
            with open(self._lock_path, "w") as lf:
                fcntl.flock(lf, fcntl.LOCK_EX)
                self._recover_journal()
                if self.state_path.exists():
                    self.state = self._load()
                    try:
                        self._reconcile_chain()
                        self._cross_check_chain_state()
                    except EngineError as e:
                        # tampered/truncated chain: status reports
                        # it as invalidating, never as verified and
                        # never silently from stale memory
                        chain_error = str(e)
        elif self.state.get("evidence_anchor") is not None or \
                self.state.get("tasks") or self.state.get("workflows"):
            raise EngineError(
                "state file deleted after persistence: refusing to "
                "report stale status from memory (IV-AURA-9)")
        snapshot = json.loads(json.dumps(self.state))
        violations = check_state(self.state,
                                 artifact_base=self.artifact_base)
        for t in self.state.get("tasks", {}).values():
            if t.get("status") not in ("done", "verified"):
                continue
            reasons = [chain_error] if chain_error else []
            try:
                validate_task_artifacts(self.state, t,
                                        artifact_base=self.artifact_base)
            except InvariantError as e:
                reasons.append(str(e))
            embedded = [parsed for record in
                        [t.get("output")] + list(t.get("evidence") or [])
                        for _pre, _own, parsed in
                        _declared_artifact_contents(
                            record, self.artifact_base)
                        if parsed is not None]
            pf = provider_agreement_failure(
                [t.get("output")] + list(t.get("evidence") or [])
                + embedded)
            if pf:
                reasons.append(pf)
            _scf=_source_change_failure(self.state,t,self.artifact_base)
            if _scf: reasons.append(_scf[1])
            if _task_is_kernel_build(t) or (_task_is_compilation(t) and any(_is_inspection_command(c) for e in (t.get("evidence") or []) if isinstance(e,dict) for c in _engine_record_commands(e))):
                _kf=_kernel_provenance_failure(
                    self.state,t,t.get("evidence") or [],
                    self.artifact_base)
                if _kf:
                    reasons.append(_kf[1])
            if t.get("stale_artifact"):
                reasons.append(
                    t.get("invalidated_reason") or
                    "persisted artifact invalidation outstanding: "
                    "fresh review required (REV015-004)")
            if t.get("status") == "verified":
                reasons += [f"{c}: {m}" for c, m in violations
                            if m.startswith(f"{t['id']} ")]
            # de-duplicate, order preserved
            reasons = list(dict.fromkeys(reasons))
            if reasons:
                shown = snapshot["tasks"][t["id"]]
                shown["recorded_status"] = shown.get(
                    "recorded_status") or shown["status"]
                shown["artifact_invalid"] = reasons[0]
                shown["invalidated_reason"] = "; ".join(reasons)
                if shown["status"] == "verified" or \
                        t.get("stale_artifact"):
                    shown["status"] = "invalidated"
        return snapshot

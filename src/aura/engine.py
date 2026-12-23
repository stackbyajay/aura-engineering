"""Minimal genuine multi-agent execution engine.

Distinct agent identities invoke claim/complete/verify; every invocation is
recorded in a hash-chained append-only evidence log anchored in state
(count + head hash), so an emptied or truncated chain never qualifies
(REV008-003). Maker != verifier at principal level (REV008-001).
Engine.verify delegates to invariants.accept_task, the ONE authoritative
atomic acceptance operation (REV008).
"""
import copy, fcntl, hashlib, json, math, os, pathlib, tempfile, time, uuid

from .invariants import (InvariantError, InvariantMachine, accept_task,
                         check_state, identity_closure, register_principal,
                         _canon, _criteria_binding, _hash, _norm,
                         _registered_role, _stamp_evidence)

class EngineError(Exception): pass

def acceptance_binding(task):
    """Binding kwargs for verify() from the completed-task snapshot the
    reviewer actually reviewed (REV008-002: always required)."""
    return {"expected_task_id":task["id"],
            "expected_contract_id":task["contract_id"],
            "expected_output_hash":task["output_hash"],
            "expected_attempt":task["attempts"],
            "expected_lease_generation":task["completed_lease_generation"],
            "expected_criteria_hash":task.get("criteria_hash"),
            "expected_criteria_version":task.get("criteria_version"),
            "expected_evidence_generation":task.get("evidence_generation",0)}

class EvidenceLog:
    def __init__(self,path): self.path=pathlib.Path(path); self.path.parent.mkdir(parents=True,exist_ok=True)
    def entries(self):
        if not self.path.exists(): return []
        return [json.loads(l) for l in self.path.read_text().splitlines() if l.strip()]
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
        except (json.JSONDecodeError,UnicodeDecodeError): return False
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
    def __init__(self,state_path,evidence_path):
        self.state_path=pathlib.Path(state_path); self.log=EvidenceLog(evidence_path)
        self.state_path.parent.mkdir(parents=True,exist_ok=True)
        self._lock_path=self.state_path.with_suffix(".lock")
        self.state=self._load()
        self._recover()
    def _defaults(self,data):
        data.setdefault("workflows",{}); data.setdefault("agents",{})
        data.setdefault("criteria",[]); data.setdefault("criteria_version",1)
        data.setdefault("criteria_hash",_hash(data["criteria"]))
        # Legacy migration only: an existing binding is never recomputed,
        # so a tampered criteria_version stays audit-visible.
        data.setdefault("criteria_binding",_criteria_binding(data["criteria"],data["criteria_version"]))
        data.setdefault("evidence_anchor",None); data.setdefault("workflow_specs",{})
        for t in data.get("tasks",{}).values():
            t.setdefault("evidence",[]); t.setdefault("lease_generation",0)
            t.setdefault("completed_lease_generation",None)
            t.setdefault("maker_identities",[])
            t.setdefault("contract_id",str(t.get("id","")).split(":")[0] or t.get("id"))
            t.setdefault("criteria_hash",data["criteria_hash"])
            t.setdefault("criteria_version",data["criteria_version"])
            t.setdefault("human_approval_required",False)
            t.setdefault("requires_real",False)
            t.setdefault("stale_criteria",False); t.setdefault("stale_evidence_hashes",[])
            t.setdefault("compatibility_review",None); t.setdefault("chain_evidence",True); t.setdefault("evidence_generation",0)
        return data
    def _load(self):
        if not self.state_path.exists():
            return self._defaults({"workflows":{},"tasks":{},"agents":{}})
        try: data=json.loads(self.state_path.read_text())
        except (json.JSONDecodeError,UnicodeDecodeError) as e:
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
            if self.state.get("tasks") or self.state.get("workflows") or self.state.get("agents"):
                raise EngineError("non-empty state without evidence anchor: refusing to bless emptied chain")
            return
        if not isinstance(anchor,dict) or not isinstance(anchor.get("count"),int) or isinstance(anchor.get("count"),bool) or not isinstance(anchor.get("head_hash"),str):
            raise EngineError("evidence anchor malformed")
        try: entries=self.log.entries()
        except (json.JSONDecodeError,UnicodeDecodeError) as e:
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
    def _locked(self,fn):
        with open(self._lock_path,"w") as lf:
            fcntl.flock(lf,fcntl.LOCK_EX)
            # reload under lock so concurrent engines see each other's writes
            self.state=self._load() if self.state_path.exists() else self.state
            self._reconcile_chain()
            snapshot=copy.deepcopy(self.state)
            ev_snapshot=self.log.path.read_bytes() if self.log.path.exists() else None
            state_snapshot=self.state_path.read_bytes() \
                if self.state_path.exists() else None
            try:
                r=fn()
                self._save()
            except InvariantError as e:
                self._rollback(snapshot,ev_snapshot,state_snapshot)
                raise EngineError(str(e)) from e
            except BaseException:
                self._rollback(snapshot,ev_snapshot,state_snapshot)
                raise
            return r
    def _rollback(self,snapshot,ev_snapshot,state_snapshot=None):
        """REV009-004/REV010-003: evidence append + state save are one
        transaction; any failure -- including directory-sync failure
        AFTER os.replace replaced the state file -- restores BOTH files,
        so the anchor never ends up ahead of the chain and the Engine
        can always restart."""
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
            pass  # recovery on next load reconciles tail beyond anchor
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
            if self.state_path.exists(): self.state=self._load()
            self._reconcile_chain()
            changed=False
            for t in self.state["tasks"].values():
                if t["status"]=="running" and t.get("lease_expires") is not None \
                        and t["lease_expires"]<time.time():
                    t["status"]="ready"; t["assignee"]=None; t["lease_expires"]=None
                    t["lease_generation"]=t.get("lease_generation",0)+1; changed=True
                    self._append("recovered","engine",t["id"],{"reason":"lease expired at load","lease_generation":t["lease_generation"]})
            if changed:
                ev_snapshot=self.log.path.read_bytes() if self.log.path.exists() else None
                # _append already advanced the log; persist or roll back tail
                try: self._save()
                except BaseException:
                    self._reconcile_chain(); raise
            violations=[(c,m) for c,m in check_state(self.state)
                        if not (c=="I04" and "expired" in m)]
            if violations:
                raise EngineError(f"persisted state violates invariants on load: {violations}")

    def _canonical(self,agent_id):
        return _canon(self.state,agent_id)
    def register_agent(self,agent_id,aliases=(),role=None):
        def fn():
            canon=register_principal(self.state,agent_id,aliases,role)
            self._append("agent_registered",canon,canon,{"aliases":list(self.state["agents"][canon]["aliases"])})
            return canon
        return self._locked(fn)
    @staticmethod
    def _validate_specs(specs):
        ids=[s["id"] for s in specs]
        if len(ids)!=len(set(ids)): raise EngineError("duplicate task id")
        known=set(ids)
        for s in specs:
            for d in s.get("deps",[]):
                if d not in known: raise EngineError(f"unknown dependency: {d}")
            for k in ("requires_real","human_approval_required"):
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
    @staticmethod
    def _spec_payload(workflow_key,specs):
        norm=[]
        for sp in specs:
            norm.append({"id":sp["id"],"title":sp["title"],"role":sp["role"],
                "deps":sorted(sp.get("deps",[])),
                "contract_id":sp.get("contract_id") or workflow_key,
                "requires_real":sp.get("requires_real",False),
                "human_approval_required":sp.get("human_approval_required",False)})
        return sorted(norm,key=lambda x:x["id"])
    def submit_workflow(self,workflow_key,specs,agent_id="orchestrator"):
        """Idempotent: same key+same requirements returns existing;
        same key+different requirements is an error (REV009-008)."""
        if not isinstance(workflow_key,str) or not workflow_key.strip() or ":" in workflow_key:
            raise EngineError("workflow_key must be a non-empty string without ':' (IV-003)")
        for sp in specs:
            if not isinstance(sp.get("id"),str) or not sp["id"].strip() or ":" in sp["id"]:
                raise EngineError("task id must be a non-empty string without ':' (IV-003)")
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
                            "human_approval_required":t.get("human_approval_required",False)})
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
            for sp,tid in zip(specs,ids):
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
                    "human_approval_required":sp.get("human_approval_required",False),
                    "requires_real":sp.get("requires_real",False),
                    "stale_criteria":False,"stale_evidence_hashes":[],
                    "compatibility_review":None,"rejected_output_hash":None,
                    "reassessment":None}
            self.state["workflows"][workflow_key]=ids
            self.state.setdefault("workflow_specs",{})[workflow_key]=payload_hash
            self._append("workflow_submitted",agent_id,workflow_key,{"tasks":ids})
            return list(ids)
        return self._locked(fn)
    def claim(self,task_id,agent_id,role,lease_seconds=300,reassessment=None):
        def fn():
            t=self.state["tasks"].get(task_id)
            if not t: raise EngineError("unknown task")
            if t["status"]=="cancelled": raise EngineError("task cancelled (terminal)")
            if t["role"]!=role: raise EngineError(f"role mismatch: need {t['role']}")
            if isinstance(lease_seconds,bool) or not isinstance(lease_seconds,(int,float)) or not math.isfinite(lease_seconds) or lease_seconds<=0:
                raise EngineError("lease_seconds must be finite positive (IV-005)")
            try: canon=_registered_role(self.state,agent_id,{t["role"]},code="I04",what="maker")
            except InvariantError as e: raise EngineError(str(e)) from e
            reviewer=self.state.get("criteria_reviewed_by")
            if reviewer and identity_closure(self.state,agent_id) & identity_closure(self.state,reviewer):
                raise EngineError("I09: criteria-change reviewer cannot make work under reviewed criteria (IV-007)")
            for d in t["deps"]:
                if self.state["tasks"][d]["status"]!="verified":
                    raise EngineError(f"dependency not verified: {d}")
            status=t["status"]; expired=False
            if status=="running" and t.get("lease_expires") is not None and isinstance(t["lease_expires"],(int,float)) and math.isfinite(t["lease_expires"]) and t["lease_expires"]<time.time():
                status="ready"; expired=True
            if status=="rejected" and (not reassessment or reassessment==t.get("reassessment")):
                raise EngineError("I06: rejected task requires a new reassessment before re-claim (IV-002)")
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
            t["criteria_hash"]=self.state.get("criteria_hash")
            t["criteria_version"]=self.state.get("criteria_version",1)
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
    def heartbeat(self,task_id,agent_id,lease_generation=None,extend_seconds=300):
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
        def fn():
            t=self.state["tasks"].get(task_id)
            self._check_worker(t,agent_id,lease_generation)
            exp=t.get("lease_expires")
            if exp is not None and (isinstance(exp,bool) or not isinstance(exp,(int,float)) or not math.isfinite(exp) or exp<time.time()): raise EngineError("lease expired/invalid")
            for d in t["deps"]:
                if self.state["tasks"][d]["status"]!="verified":
                    raise EngineError(f"dependency not verified: {d}")
            if t.get("rejected_output_hash") is not None and _hash(output)==t["rejected_output_hash"]:
                raise EngineError("I06: resubmitted output is identical to rejected output (IV-002)")
            probe=dict(t,output_hash=_hash(output),completed_lease_generation=t.get("lease_generation"))
            try: stamped=_stamp_evidence(self.state,probe,list(evidence))
            except InvariantError as e: raise EngineError(str(e)) from e
            t["output"]=copy.deepcopy(output); t["output_hash"]=probe["output_hash"]
            t["completed_lease_generation"]=t.get("lease_generation")
            t["evidence"]=stamped; t["evidence_generation"]=t.get("evidence_generation",0)+1
            t["compatibility_review"]=None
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
        if not isinstance(approve,bool): raise EngineError('approve must be boolean, not '+repr(approve))
        def fn():
            try: chain=self.log.entries()
            except (json.JSONDecodeError,UnicodeDecodeError) as e:
                raise EngineError(f"evidence chain unreadable: {e}") from e
            t=accept_task(self.state,task_id,verifier_id,approve,reason=reason,
                          evidence_chain=chain,
                          evidence_anchor=self.state.get("evidence_anchor"),
                          require_chain=True,**binding)
            self._append("verified" if approve else "rejected",t["verdict"]["by"],task_id,
                         {"reason":reason,"output_hash":t["output_hash"],
                          "attempt":t["attempts"],
                          "lease_generation":t["completed_lease_generation"]})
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
            version=InvariantMachine(self.state).change_criteria(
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
        def fn():
            before=len(self.state["tasks"].get(task_id,{}).get("evidence") or [])
            t=InvariantMachine(self.state).add_evidence(task_id,agent_id,evidence)
            self._append("evidence_added",t["assignee"],task_id,
                         {"attempt":t["attempts"],
                          "lease_generation":t["completed_lease_generation"],
                          "evidence_generation":t["evidence_generation"],
                          "evidence_hashes":[_hash(e) for e in t["evidence"][before:]]})
            return copy.deepcopy(t)
        return self._locked(fn)
    def compatibility_review(self,task_id,reviewer_id,reason=""):
        def fn():
            t=InvariantMachine(self.state).compatibility_review(
                task_id,reviewer_id,reason=reason)
            self._append("compatibility_reviewed",
                         t["compatibility_review"]["by"],task_id,
                         {"attempt":t["attempts"],
                          "criteria_hash":self.state.get("criteria_hash"),
                          "criteria_version":self.state.get("criteria_version",1),
                          "evidence_generation":t.get("evidence_generation",0)})
            return copy.deepcopy(t)
        return self._locked(fn)
    def status(self): return json.loads(json.dumps(self.state))

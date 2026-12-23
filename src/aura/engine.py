"""Minimal genuine multi-agent execution engine.

Distinct agent identities invoke claim/complete/verify; every invocation is
recorded in a hash-chained append-only evidence log anchored in state
(count + head hash), so an emptied or truncated chain never qualifies
(REV008-003). Maker != verifier at principal level (REV008-001).
Engine.verify delegates to invariants.accept_task, the ONE authoritative
atomic acceptance operation (REV008).
"""
import copy, fcntl, hashlib, json, os, pathlib, tempfile, time, uuid

from .invariants import (InvariantError, accept_task, identity_closure,
                         register_principal, _canon, _criteria_binding,
                         _hash, _norm, _stamp_evidence)

class EngineError(Exception): pass

def acceptance_binding(task):
    """Binding kwargs for verify() from the completed-task snapshot the
    reviewer actually reviewed (REV008-002: always required)."""
    return {"expected_output_hash":task["output_hash"],
            "expected_attempt":task["attempts"],
            "expected_lease_generation":task["completed_lease_generation"]}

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
        data.setdefault("evidence_anchor",None)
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
            t.setdefault("compatibility_review",None); t.setdefault("chain_evidence",True)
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
        except BaseException: pathlib.Path(tmp).unlink(missing_ok=True); raise
    def _locked(self,fn):
        with open(self._lock_path,"w") as lf:
            fcntl.flock(lf,fcntl.LOCK_EX)
            # reload under lock so concurrent engines see each other's writes
            self.state=self._load() if self.state_path.exists() else self.state
            snapshot=copy.deepcopy(self.state)
            try:
                r=fn()
            except InvariantError as e:
                self.state=snapshot  # atomic: failed op leaves state untouched
                raise EngineError(str(e)) from e
            except BaseException:
                self.state=snapshot
                raise
            self._save(); return r
    def _append(self,event,agent_id,task_id,detail=None):
        """Append only onto a chain that still matches the state anchor;
        appending onto an emptied/truncated chain would bless the tamper."""
        anchor=self.state.get("evidence_anchor")
        if anchor is not None and not self.log.verify_chain(anchor):
            raise EngineError("evidence chain incomplete/tampered: anchor mismatch")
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
            changed=False
            for t in self.state["tasks"].values():
                if t["status"]=="running" and t.get("lease_expires") is not None \
                        and t["lease_expires"]<time.time():
                    t["status"]="ready"; t["assignee"]=None; t["lease_expires"]=None
                    t["lease_generation"]=t.get("lease_generation",0)+1; changed=True
                    self._append("recovered","engine",t["id"],{"reason":"lease expired at load","lease_generation":t["lease_generation"]})
            if changed: self._save()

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
    def submit_workflow(self,workflow_key,specs,agent_id="orchestrator"):
        """Idempotent: same workflow_key returns existing, no duplicates."""
        self._validate_specs(specs)
        def fn():
            if workflow_key in self.state["workflows"]:
                return self.state["workflows"][workflow_key]
            ids=[]
            for s in specs:
                tid=f"{workflow_key}:{s['id']}"
                self.state["tasks"][tid]={"id":tid,"title":s["title"],"role":s["role"],
                    "deps":[f"{workflow_key}:{d}" for d in s.get("deps",[])],
                    "status":"pending","assignee":None,"output":None,"output_hash":None,
                    "attempts":0,"verdict":None,"lease_expires":None,
                    "lease_generation":0,"completed_lease_generation":None,
                    "maker_identities":[],"evidence":[],"chain_evidence":True,
                    "contract_id":s.get("contract_id") or workflow_key,
                    "criteria_hash":self.state.get("criteria_hash"),
                    "criteria_version":self.state.get("criteria_version",1),
                    "human_approval_required":s.get("human_approval_required",False),
                    "requires_real":s.get("requires_real",False),
                    "stale_criteria":False,"stale_evidence_hashes":[],
                    "compatibility_review":None,"rejected_output_hash":None}
                ids.append(tid)
            self.state["workflows"][workflow_key]=ids
            self._append("workflow_submitted",agent_id,workflow_key,{"tasks":ids})
            return ids
        return self._locked(fn)
    def claim(self,task_id,agent_id,role,lease_seconds=300):
        def fn():
            t=self.state["tasks"].get(task_id)
            if not t: raise EngineError("unknown task")
            if t["role"]!=role: raise EngineError(f"role mismatch: need {t['role']}")
            for d in t["deps"]:
                if self.state["tasks"][d]["status"]!="verified":
                    raise EngineError(f"dependency not verified: {d}")
            if t["status"]=="running" and t.get("lease_expires") and t["lease_expires"]<time.time():
                self._append("lease_expired",self._canonical(agent_id),task_id,{"previous":t["assignee"],"lease_generation":t.get("lease_generation",0)})
                t["status"]="ready"; t["assignee"]=None
                t["lease_generation"]=t.get("lease_generation",0)+1
            if t["status"] not in ("pending","ready","rejected"):
                raise EngineError(f"task not claimable: {t['status']}")
            canon=self._canonical(agent_id)
            t["status"]="running"; t["assignee"]=canon; t["attempts"]+=1
            t["maker_identities"]=sorted(identity_closure(self.state,agent_id))
            t["lease_generation"]=t.get("lease_generation",0)+1
            t["completed_lease_generation"]=None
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
        def fn():
            t=self.state["tasks"].get(task_id)
            self._check_worker(t,agent_id,lease_generation)
            if t.get("lease_expires") and t["lease_expires"]<time.time(): raise EngineError("lease expired")
            t["lease_expires"]=time.time()+extend_seconds
            self._append("heartbeat",t["assignee"],task_id,{"attempt":t["attempts"],"lease_generation":t["lease_generation"]})
            return copy.deepcopy(t)
        return self._locked(fn)
    def complete(self,task_id,agent_id,output,evidence=(),lease_generation=None):
        def fn():
            t=self.state["tasks"].get(task_id)
            self._check_worker(t,agent_id,lease_generation)
            if t.get("lease_expires") and t["lease_expires"]<time.time(): raise EngineError("lease expired")
            for d in t["deps"]:
                if self.state["tasks"][d]["status"]!="verified":
                    raise EngineError(f"dependency not verified: {d}")
            t["output"]=copy.deepcopy(output); t["output_hash"]=_hash(output)
            t["completed_lease_generation"]=t.get("lease_generation")
            t["evidence"]=_stamp_evidence(self.state,t,list(evidence))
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
    def status(self): return json.loads(json.dumps(self.state))

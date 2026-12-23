"""Minimal genuine multi-agent execution engine.

Distinct agent identities invoke claim/complete/verify; every invocation is
recorded in a hash-chained append-only evidence log. Maker != verifier.
"""
import fcntl, hashlib, json, os, pathlib, tempfile, time, uuid

def _hash(obj): return hashlib.sha256(json.dumps(obj,sort_keys=True).encode()).hexdigest()

class EngineError(Exception): pass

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
    def verify_chain(self):
        prev="0"*64
        for e in self.entries():
            h=e.pop("hash")
            if e["prev_hash"]!=prev or _hash(e)!=h: return False
            prev=h
        return True

class Engine:
    def __init__(self,state_path,evidence_path):
        self.state_path=pathlib.Path(state_path); self.log=EvidenceLog(evidence_path)
        self.state_path.parent.mkdir(parents=True,exist_ok=True)
        self._lock_path=self.state_path.with_suffix(".lock")
        self.state=self._load()
        self._recover()
    def _load(self):
        if not self.state_path.exists(): return {"workflows":{},"tasks":{},"agents":{}}
        try: data=json.loads(self.state_path.read_text())
        except (json.JSONDecodeError,UnicodeDecodeError) as e:
            q=self.state_path.with_suffix(f".corrupt-{int(time.time())}")
            self.state_path.replace(q)
            raise EngineError(f"corrupt state quarantined to {q}: {e}") from e
        if not isinstance(data,dict) or "tasks" not in data: raise EngineError("invalid state shape")
        data.setdefault("agents",{})
        return data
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
            r=fn(); self._save(); return r
    def _recover(self):
        # Recover only running tasks whose lease has expired (crashed
        # worker). Resetting every running task on load un-claimed live
        # workers when concurrent Engines were constructed -- a real race
        # producing two claim winners (v1.1 GOV-11). Lease is liveness.
        with open(self._lock_path,"w") as lf:
            fcntl.flock(lf,fcntl.LOCK_EX)
            if self.state_path.exists(): self.state=self._load()
            changed=False
            for t in self.state["tasks"].values():
                if t["status"]=="running" and t.get("lease_expires") is not None \
                        and t["lease_expires"]<time.time():
                    t["status"]="ready"; t["assignee"]=None; t["lease_expires"]=None; changed=True
                    self.log.append("recovered","engine",t["id"],{"reason":"lease expired at load"})
            if changed: self._save()

    def _canonical(self,agent_id):
        a=str(agent_id).strip().lower()
        for canon,info in self.state.get("agents",{}).items():
            if a==canon or a in info.get("aliases",[]): return canon
        return a
    def register_agent(self,agent_id,aliases=(),role=None):
        canon=str(agent_id).strip().lower()
        def fn():
            self.state.setdefault("agents",{})[canon]={"aliases":[str(x).strip().lower() for x in aliases],"role":role}
            self.log.append("agent_registered",canon,canon,{"aliases":list(aliases)})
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
        # cycle detection (DFS)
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
                    "attempts":0,"verdict":None,"lease_expires":None}
                ids.append(tid)
            self.state["workflows"][workflow_key]=ids
            self.log.append("workflow_submitted",agent_id,workflow_key,{"tasks":ids})
            return ids
        return self._locked(fn)
    def claim(self,task_id,agent_id,role,lease_seconds=300):
        def fn():
            nonlocal agent_id
            t=self.state["tasks"].get(task_id)
            if not t: raise EngineError("unknown task")
            if t["role"]!=role: raise EngineError(f"role mismatch: need {t['role']}")
            for d in t["deps"]:
                if self.state["tasks"][d]["status"]!="verified":
                    raise EngineError(f"dependency not verified: {d}")
            agent_id=self._canonical(agent_id)
            if t["status"]=="running" and t.get("lease_expires") and t["lease_expires"]<time.time():
                self.log.append("lease_expired",agent_id,task_id,{"previous":t["assignee"]})
                t["status"]="ready"; t["assignee"]=None
            if t["status"] not in ("pending","ready","rejected"):
                raise EngineError(f"task not claimable: {t['status']}")
            t["status"]="running"; t["assignee"]=agent_id; t["attempts"]+=1
            t["lease_expires"]=time.time()+lease_seconds
            self.log.append("claimed",agent_id,task_id,{"attempt":t["attempts"],"lease_seconds":lease_seconds})
            return dict(t)
        return self._locked(fn)
    def heartbeat(self,task_id,agent_id,extend_seconds=300):
        def fn():
            nonlocal agent_id
            t=self.state["tasks"].get(task_id)
            if not t or t["status"]!="running": raise EngineError("task not running")
            if t["assignee"]!=self._canonical(agent_id): raise EngineError("only assignee may heartbeat")
            t["lease_expires"]=time.time()+extend_seconds
            self.log.append("heartbeat",t["assignee"],task_id,{})
            return dict(t)
        return self._locked(fn)
    def complete(self,task_id,agent_id,output):
        def fn():
            nonlocal agent_id
            t=self.state["tasks"].get(task_id)
            if not t or t["status"]!="running": raise EngineError("task not running")
            agent_id=self._canonical(agent_id)
            if t["assignee"]!=agent_id: raise EngineError("only assignee may complete")
            if t.get("lease_expires") and t["lease_expires"]<time.time(): raise EngineError("lease expired")
            t["output"]=output; t["output_hash"]=_hash(output); t["status"]="done"; t["lease_expires"]=None
            self.log.append("completed",agent_id,task_id,{"output_hash":t["output_hash"]})
            return dict(t)
        return self._locked(fn)
    def verify(self,task_id,verifier_id,approve,reason="",expected_output_hash=None,expected_attempt=None):
        if not isinstance(approve,bool): raise EngineError('approve must be boolean, not '+repr(approve))
        def fn():
            nonlocal verifier_id
            t=self.state["tasks"].get(task_id)
            if not t or t["status"]!="done": raise EngineError("task not awaiting verification")
            if not isinstance(verifier_id,str) or not verifier_id.strip(): raise EngineError("verifier identity required")
            verifier_id=self._canonical(verifier_id)
            _info=self.state.get("agents",{}).get(verifier_id)
            if _info is None: raise EngineError(f"unregistered reviewer: {verifier_id}")
            if _info.get("role") not in ("verifier","reviewer","approver","human"): raise EngineError("reviewer role not authorised")
            if expected_output_hash is not None and expected_output_hash!=t.get("output_hash"): raise EngineError("obsolete review: output changed")
            if expected_attempt is not None and (not isinstance(expected_attempt,int) or isinstance(expected_attempt,bool) or expected_attempt!=t.get("attempts")): raise EngineError("obsolete review: attempt changed")
            if t.get("attempts",1)>1 and expected_output_hash is None: raise EngineError("binding required: reworked output needs expected_output_hash")
            if verifier_id==t["assignee"]: raise EngineError("self-approval forbidden: maker != verifier (alias-resolved)")
            if _hash(t["output"])!=t["output_hash"]: raise EngineError("output hash tampered")
            t["status"]="verified" if approve else "rejected"; t["verdict"]={"by":verifier_id,"approve":approve,"reason":reason}
            self.log.append("verified" if approve else "rejected",verifier_id,task_id,{"reason":reason,"output_hash":t["output_hash"]})
            return dict(t)
        return self._locked(fn)
    def status(self): return json.loads(json.dumps(self.state))

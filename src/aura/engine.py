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
        if not self.state_path.exists(): return {"workflows":{},"tasks":{}}
        try: data=json.loads(self.state_path.read_text())
        except (json.JSONDecodeError,UnicodeDecodeError) as e:
            q=self.state_path.with_suffix(f".corrupt-{int(time.time())}")
            self.state_path.replace(q)
            raise EngineError(f"corrupt state quarantined to {q}: {e}") from e
        if not isinstance(data,dict) or "tasks" not in data: raise EngineError("invalid state shape")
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
        changed=False
        for t in self.state["tasks"].values():
            if t["status"]=="running":
                t["status"]="ready"; t["assignee"]=None; changed=True
                self.log.append("recovered","engine",t["id"],{"reason":"running at load"})
        if changed: self._save()
    def submit_workflow(self,workflow_key,specs,agent_id="orchestrator"):
        """Idempotent: same workflow_key returns existing, no duplicates."""
        def fn():
            if workflow_key in self.state["workflows"]:
                return self.state["workflows"][workflow_key]
            ids=[]
            for s in specs:
                tid=f"{workflow_key}:{s['id']}"
                self.state["tasks"][tid]={"id":tid,"title":s["title"],"role":s["role"],
                    "deps":[f"{workflow_key}:{d}" for d in s.get("deps",[])],
                    "status":"pending","assignee":None,"output":None,"output_hash":None,
                    "attempts":0,"verdict":None}
                ids.append(tid)
            self.state["workflows"][workflow_key]=ids
            self.log.append("workflow_submitted",agent_id,workflow_key,{"tasks":ids})
            return ids
        return self._locked(fn)
    def claim(self,task_id,agent_id,role):
        def fn():
            t=self.state["tasks"].get(task_id)
            if not t: raise EngineError("unknown task")
            if t["role"]!=role: raise EngineError(f"role mismatch: need {t['role']}")
            for d in t["deps"]:
                if self.state["tasks"][d]["status"]!="verified":
                    raise EngineError(f"dependency not verified: {d}")
            if t["status"] not in ("pending","ready","rejected"):
                raise EngineError(f"task not claimable: {t['status']}")
            t["status"]="running"; t["assignee"]=agent_id; t["attempts"]+=1
            self.log.append("claimed",agent_id,task_id,{"attempt":t["attempts"]})
            return dict(t)
        return self._locked(fn)
    def complete(self,task_id,agent_id,output):
        def fn():
            t=self.state["tasks"].get(task_id)
            if not t or t["status"]!="running": raise EngineError("task not running")
            if t["assignee"]!=agent_id: raise EngineError("only assignee may complete")
            t["output"]=output; t["output_hash"]=_hash(output); t["status"]="done"
            self.log.append("completed",agent_id,task_id,{"output_hash":t["output_hash"]})
            return dict(t)
        return self._locked(fn)
    def verify(self,task_id,verifier_id,approve,reason=""):
        def fn():
            t=self.state["tasks"].get(task_id)
            if not t or t["status"]!="done": raise EngineError("task not awaiting verification")
            if verifier_id==t["assignee"]: raise EngineError("self-approval forbidden: maker != verifier")
            if _hash(t["output"])!=t["output_hash"]: raise EngineError("output hash tampered")
            t["status"]="verified" if approve else "rejected"; t["verdict"]={"by":verifier_id,"approve":approve,"reason":reason}
            self.log.append("verified" if approve else "rejected",verifier_id,task_id,{"reason":reason,"output_hash":t["output_hash"]})
            return dict(t)
        return self._locked(fn)
    def status(self): return json.loads(json.dumps(self.state))

"""AURA deterministic orchestrator CLI. Atomic state writes; corrupt state quarantined."""
import argparse, hashlib, json, os, pathlib, subprocess, sys, tempfile, time
STAGES=["understand","research","architecture","implement","integrate","verify","release","retrospective"]
ROLES=["product","research","engineering","verification"]
def state_path(): return pathlib.Path(os.environ.get("AURA_STATE","state/tasks.json"))
def load(path=None):
 path=pathlib.Path(path) if path else state_path()
 if not path.exists(): return []
 try: data=json.loads(path.read_text())
 except (json.JSONDecodeError,UnicodeDecodeError) as e:
  q=path.with_suffix(path.suffix+f".corrupt-{int(time.time())}"); path.replace(q)
  raise ValueError(f"corrupt state quarantined to {q}: {e}") from e
 if not isinstance(data,list) or not all(isinstance(t,dict) for t in data): raise ValueError("state must be a JSON list of task objects")
 return data
def save(tasks,path=None):
 path=pathlib.Path(path) if path else state_path(); path.parent.mkdir(parents=True,exist_ok=True)
 fd,tmp=tempfile.mkstemp(dir=path.parent,suffix=".tmp")
 try:
  with os.fdopen(fd,"w") as f: json.dump(tasks,f,indent=2); f.flush(); os.fsync(f.fileno())
  os.replace(tmp,path)
 except BaseException: pathlib.Path(tmp).unlink(missing_ok=True); raise
def plan(objective):
 if not isinstance(objective,str) or not objective.strip(): raise ValueError("objective must be a non-empty string")
 objective=objective.strip(); created=int(time.time())
 tid=hashlib.sha256(f"{created}:{objective}".encode()).hexdigest()[:12]
 return {"id":tid,"objective":objective,"stages":list(STAGES),"roles":list(ROLES),"acceptance":["tests pass","independent review","docs"],"status":"planned","created":created}
def submit(objective,path=None):
 task=plan(objective); tasks=load(path)
 for t in tasks:
  if t.get("id")==task["id"]: return t
 tasks.append(task); save(tasks,path); return task
def main(argv=None):
 p=argparse.ArgumentParser(prog="aura"); s=p.add_subparsers(dest="cmd",required=True)
 s.add_parser("doctor"); s.add_parser("demo"); s.add_parser("status")
 a=s.add_parser("submit"); a.add_argument("objective"); x=p.parse_args(argv)
 try:
  if x.cmd=="doctor":
   ok=sys.version_info>=(3,10); print(("PASS" if ok else "FAIL"),"python",sys.version.split()[0]); return 0 if ok else 1
  if x.cmd=="submit": print(json.dumps(submit(x.objective),indent=2)); return 0
  if x.cmd=="status": print(json.dumps(load(),indent=2)); return 0
  if x.cmd=="demo":
   print(json.dumps(plan("embedded ring buffer"),indent=2))
   root=pathlib.Path(__file__).resolve().parents[2]
   env={**os.environ,"PYTHONPATH":str(root/"src")}
   r=subprocess.run([sys.executable,"-m","unittest","discover","-s",str(root/"tests")],cwd=root,env=env)
   print("benchmark","PASS" if r.returncode==0 else "FAIL"); return r.returncode
 except ValueError as e: print(f"error: {e}",file=sys.stderr); return 2
 return 2
if __name__=="__main__": raise SystemExit(main())

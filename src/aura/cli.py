import argparse,json,pathlib,subprocess,sys,time
STATE=pathlib.Path("state/tasks.json")
def load():
 return json.loads(STATE.read_text()) if STATE.exists() else []
def save(x):
 STATE.parent.mkdir(exist_ok=True); STATE.write_text(json.dumps(x,indent=2))
def plan(obj):
 return {"objective":obj,"stages":["understand","research","architecture","implement","integrate","verify","release","retrospective"],"roles":["product","research","engineering","verification"],"acceptance":["tests pass","independent review","docs"],"status":"planned","created":int(time.time())}
def main():
 p=argparse.ArgumentParser(prog="aura"); s=p.add_subparsers(dest="cmd",required=True)
 s.add_parser("doctor"); s.add_parser("demo"); a=s.add_parser("submit"); a.add_argument("objective"); s.add_parser("status")
 x=p.parse_args()
 if x.cmd=="doctor": print("PASS python",sys.version.split()[0]); return 0
 if x.cmd=="submit":
  t=plan(x.objective); d=load(); d.append(t); save(d); print(json.dumps(t,indent=2)); return 0
 if x.cmd=="status": print(json.dumps(load(),indent=2)); return 0
 if x.cmd=="demo":
  t=plan("embedded ring buffer"); print(json.dumps(t,indent=2))
  r=subprocess.run([sys.executable,"-m","unittest","discover","-s","tests"],text=True)
  print("benchmark", "PASS" if r.returncode==0 else "FAIL"); return r.returncode

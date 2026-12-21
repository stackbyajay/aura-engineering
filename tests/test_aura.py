import json, os, pathlib, subprocess, sys, tempfile, unittest
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"benchmarks/embedded-c")); sys.path.insert(0,str(ROOT/"benchmarks/rtos"))
sys.path.insert(0,str(ROOT/"benchmarks/performance")); sys.path.insert(0,str(ROOT/"src"))
from ring_buffer import RingBuffer
from scheduler_sim import simulate
from bench_ring import bench
from aura.cli import plan, load, save, submit, main

class RingBufferTests(unittest.TestCase):
 def test_fifo_wrap(self):
  r=RingBuffer(3)
  for i in [1,2,3]: assert r.push(i)
  assert not r.push(4) and r.is_full() and len(r)==3
  assert r.pop()==1 and r.push(4) and list(r)==[2,3,4]
  assert [r.pop() for _ in range(3)]==[2,3,4] and r.is_empty()
 def test_capacity_one_and_none(self):
  r=RingBuffer(1); assert r.push(None) and not r.push(1); assert r.peek() is None; assert r.pop() is None
  with self.assertRaises(IndexError): r.pop()
  with self.assertRaises(IndexError): r.peek()
 def test_invalid_capacity(self):
  for bad in [0,-1]: 
   with self.assertRaises(ValueError): RingBuffer(bad)
  for bad in [True,1.5,"3",None]:
   with self.assertRaises(TypeError): RingBuffer(bad)
 def test_clear_reuse_and_stress(self):
  r=RingBuffer(4); [r.push(i) for i in range(4)]; r.clear(); assert len(r)==0 and r.push(9) and r.pop()==9
  r=RingBuffer(16); out=[]
  for i in range(10000):
   if not r.push(i): out.append(r.pop()); assert r.push(i)
  while len(r): out.append(r.pop())
  assert out==list(range(10000))

class PlanStateTests(unittest.TestCase):
 def test_plan_validation(self):
  for bad in ["","   ",None,123]:
   with self.assertRaises(ValueError): plan(bad)
  p=plan("  x  "); assert p["objective"]=="x" and p["status"]=="planned" and len(p["stages"])==8 and p["id"]
 def test_submit_persist_idempotent_same_second(self):
  with tempfile.TemporaryDirectory() as d:
   path=pathlib.Path(d)/"sub/tasks.json"; a=submit("obj",path); b=submit("obj",path)
   assert a["id"]==b["id"] and len(load(path))==1
 def test_corrupt_state_quarantined(self):
  with tempfile.TemporaryDirectory() as d:
   path=pathlib.Path(d)/"tasks.json"; path.write_text("{bad")
   with self.assertRaises(ValueError): load(path)
   assert not path.exists() and list(pathlib.Path(d).glob("*.corrupt-*"))
   assert load(path)==[]  # recovery: fresh start after quarantine
 def test_wrong_shape_state(self):
  with tempfile.TemporaryDirectory() as d:
   path=pathlib.Path(d)/"tasks.json"; path.write_text('{"a":1}')
   with self.assertRaises(ValueError): load(path)
 def test_atomic_save_no_tmp_left(self):
  with tempfile.TemporaryDirectory() as d:
   path=pathlib.Path(d)/"tasks.json"; save([{"id":"1"}],path)
   assert load(path)==[{"id":"1"}] and not list(pathlib.Path(d).glob("*.tmp"))
 def test_cli_empty_objective_exit2(self):
  assert main(["submit","   "])==2
 def test_cli_doctor(self): assert main(["doctor"])==0

class BenchmarkTests(unittest.TestCase):
 def test_rtos_schedulable(self):
  r=simulate([{"name":"hi","period":5,"wcet":1,"priority":1,"deadline":5},
              {"name":"lo","period":10,"wcet":2,"priority":2,"deadline":10}],50)
  assert r["deadline_misses"]==0 and r["completed"]>=10
 def test_rtos_overload_detected(self):
  r=simulate([{"name":"a","period":2,"wcet":2,"priority":1,"deadline":2},
              {"name":"b","period":2,"wcet":2,"priority":2,"deadline":2}],10)
  assert r["pending"]>0  # overload visible, not hidden
 def test_perf_bench_runs(self):
  r=bench(20000); assert r["ops"]==20000 and r["ops_per_sec"]>0
 def test_c_ring_buffer(self):
  with tempfile.TemporaryDirectory() as d:
   exe=str(pathlib.Path(d)/"rb")
   c=subprocess.run(["gcc","-Wall","-Wextra","-Werror","-fsanitize=address,undefined",
                     str(ROOT/"benchmarks/embedded-c/ring_buffer.c"),"-o",exe],
                    capture_output=True,text=True)
   assert c.returncode==0, c.stderr
   assert subprocess.run([exe]).returncode==0
 def test_kernel_source_static(self):
  src=(ROOT/"benchmarks/linux-kernel/aura_hello.c").read_text()
  assert "SPDX-License-Identifier" in src and "module_init" in src and "MODULE_LICENSE" in src
if __name__=="__main__": unittest.main()

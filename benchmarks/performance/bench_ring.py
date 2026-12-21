import sys,time
sys.path.insert(0,"benchmarks/embedded-c")
from ring_buffer import RingBuffer
def bench(n=200000):
 r=RingBuffer(1024); t0=time.perf_counter()
 for i in range(n):
  if not r.push(i): r.pop(); r.push(i)
 dt=time.perf_counter()-t0
 return {"ops":n,"seconds":round(dt,4),"ops_per_sec":int(n/dt) if dt else None}
if __name__=="__main__": print(bench())

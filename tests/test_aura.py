import sys; sys.path.insert(0,'benchmarks/embedded-c'); sys.path.insert(0,'src')
import unittest
from ring_buffer import RingBuffer
from aura.cli import plan
class T(unittest.TestCase):
 def test_rb(self):
  r=RingBuffer(2); assert r.push(1) and r.push(2) and not r.push(3); assert r.pop()==1
 def test_plan(self): assert plan('x')['status']=='planned'
if __name__=='__main__': unittest.main()

"""Fixed-capacity FIFO. push on full=False (no overwrite); pop/peek empty raise IndexError (None unambiguous)."""
class RingBuffer:
 def __init__(self,capacity):
  if isinstance(capacity,bool) or not isinstance(capacity,int): raise TypeError("capacity must be an int")
  if capacity<=0: raise ValueError("capacity must be > 0")
  self._buf=[None]*capacity; self._cap=capacity; self._r=self._w=self._c=0
 @property
 def capacity(self): return self._cap
 def __len__(self): return self._c
 def is_empty(self): return self._c==0
 def is_full(self): return self._c==self._cap
 def push(self,value):
  if self.is_full(): return False
  self._buf[self._w]=value; self._w=(self._w+1)%self._cap; self._c+=1; return True
 def pop(self):
  if self.is_empty(): raise IndexError("pop from empty RingBuffer")
  v=self._buf[self._r]; self._buf[self._r]=None; self._r=(self._r+1)%self._cap; self._c-=1; return v
 def peek(self):
  if self.is_empty(): raise IndexError("peek from empty RingBuffer")
  return self._buf[self._r]
 def clear(self): self._buf=[None]*self._cap; self._r=self._w=self._c=0
 def __iter__(self):
  for i in range(self._c): yield self._buf[(self._r+i)%self._cap]

class RingBuffer:
 def __init__(self,n):
  assert n>0; self.buf=[None]*n; self.n=n; self.r=self.w=self.c=0
 def push(self,v):
  if self.c==self.n: return False
  self.buf[self.w]=v; self.w=(self.w+1)%self.n; self.c+=1; return True
 def pop(self):
  if not self.c: return None
  v=self.buf[self.r]; self.r=(self.r+1)%self.n; self.c-=1; return v

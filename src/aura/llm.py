"""LLM worker adapter: Ollama (localhost only) with explicit mock fallback.

No cloud calls. If Ollama is unavailable and fallback is enabled, output is
labelled provider="mock" so mock work is never presented as real LLM work.
"""
import json, urllib.request, urllib.error

class LLMError(Exception): pass

class MockLLM:
    provider="mock"
    def generate(self,prompt,model=None):
        # Deterministic: echo a structured acknowledgement of the task title line.
        title=prompt.splitlines()[0][:120] if prompt else ""
        return json.dumps({"result":f"mock-completed: {title}","provider":"mock"})

class OllamaClient:
    provider="ollama"
    def __init__(self,base_url="http://localhost:11434",model="llama3.2",timeout=30,retries=2):
        if "localhost" not in base_url and "127.0.0.1" not in base_url:
            raise LLMError("Ollama adapter is localhost-only by policy")
        self.base_url=base_url.rstrip("/"); self.model=model
        self.timeout=timeout; self.retries=max(0,min(retries,2))
    def available(self):
        try:
            with urllib.request.urlopen(self.base_url+"/api/tags",timeout=2) as r:
                return r.status==200
        except Exception:
            return False
    def generate(self,prompt,model=None):
        body=json.dumps({"model":model or self.model,"prompt":prompt,"stream":False}).encode()
        last=None
        for _ in range(self.retries+1):
            try:
                req=urllib.request.Request(self.base_url+"/api/generate",data=body,
                    headers={"Content-Type":"application/json"})
                with urllib.request.urlopen(req,timeout=self.timeout) as r:
                    data=json.loads(r.read().decode())
                text=data.get("response")
                if not isinstance(text,str) or not text.strip():
                    raise LLMError("invalid/empty Ollama response")
                return text
            except (urllib.error.URLError,TimeoutError,json.JSONDecodeError,LLMError) as e:
                last=e
        raise LLMError(f"Ollama generate failed after {self.retries+1} attempts: {last}")

def get_llm(prefer_ollama=True,allow_mock_fallback=True,**kw):
    if prefer_ollama:
        c=OllamaClient(**kw)
        if c.available(): return c
        if not allow_mock_fallback: raise LLMError("Ollama unavailable at localhost:11434")
    return MockLLM()

class LLMWorker:
    """Distinct agent identity that claims a task, calls LLM, completes it.
    Verification must be done by a different agent (engine enforces)."""
    def __init__(self,engine,agent_id,role,llm=None):
        self.engine=engine; self.agent_id=agent_id; self.role=role
        self.llm=llm or get_llm()
    def run_task(self,task_id,prompt,reassessment=None):
        self.engine.register_agent(self.agent_id,role=self.role)
        claimed=self.engine.claim(task_id,self.agent_id,self.role,reassessment=reassessment)
        gen=claimed["lease_generation"]
        try:
            text=self.llm.generate(prompt)
        except LLMError:
            # Bounded failure record: completable for rejection, but the
            # atomic acceptance operation can never verify it (REV008-005).
            return self.engine.complete(task_id,self.agent_id,
                {"error":"llm_unavailable","provider":provider_of(self.llm),
                 "execution_status":"FAILED"},lease_generation=gen)
        try: output=json.loads(text)
        except json.JSONDecodeError: output={"result":text}
        if not isinstance(output,dict): output={"result":output}
        # REV008: provider is derived from the EXACT class only. A mock
        # subclass claiming provider="ollama" (or an Ollama subclass) is
        # "unknown" -- non-qualifying -- never Ollama.
        output["provider"]=provider_of(self.llm)
        return self.engine.complete(task_id,self.agent_id,output,lease_generation=gen)

def provider_of(llm):
    """Exact-type provider identity; subclasses/duck-types are unknown."""
    if type(llm) is MockLLM: return "mock"
    if type(llm) is OllamaClient: return "ollama"
    if type(llm) is FaultLLM: return "fault-injection"
    return "unknown"

# --- v0.5 explicit execution modes: never silent downgrade ---
from enum import Enum
class ExecutionMode(Enum):
    MOCK="MOCK"; REAL="REAL"; FAULT_INJECTION="FAULT_INJECTION"
class FaultLLM:
    provider="fault-injection"
    def __init__(self,fault="timeout"): self.fault=fault
    def generate(self,prompt,model=None):
        if self.fault=="malformed": return "{not-json"
        raise LLMError(f"injected fault: {self.fault}")
def get_llm_for_mode(mode,**kw):
    mode=ExecutionMode(mode)
    if mode is ExecutionMode.MOCK: return MockLLM()
    if mode is ExecutionMode.FAULT_INJECTION: return FaultLLM(kw.pop("fault","timeout"))
    c=OllamaClient(**kw)
    if not c.available():
        raise LLMError("BLOCKED: REAL mode requires Ollama at localhost:11434; no mock downgrade")
    return c

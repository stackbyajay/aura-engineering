import unittest, tempfile, os, threading
from aura.llm import ExecutionMode, get_llm_for_mode, LLMError, FaultLLM
from aura.engine import Engine
class Modes(unittest.TestCase):
    def test_mock_explicit(self): self.assertEqual(get_llm_for_mode("MOCK").provider,"mock")
    def test_real_blocked_no_downgrade(self):
        # Ollama not running in CI/VM; if it is, REAL returns ollama not mock
        try:
            llm=get_llm_for_mode(ExecutionMode.REAL,timeout=1)
            self.assertEqual(llm.provider,"ollama")
        except LLMError as e: self.assertIn("BLOCKED",str(e))
    def test_fault(self):
        with self.assertRaises(LLMError): get_llm_for_mode("FAULT_INJECTION").generate("x")
        self.assertEqual(FaultLLM("malformed").generate("x"),"{not-json")
class Adversarial(unittest.TestCase):
    def _engine(self):
        d=tempfile.mkdtemp(); return Engine(os.path.join(d,"s.json"),os.path.join(d,"ev.jsonl"))
    def test_100_concurrent_submissions(self):
        e=self._engine(); ids=[]
        def sub(i): ids.append(tuple(e.submit_workflow(f"w{i}",[{"id":"t","role":"eng","title":"x"}])))
        ts=[threading.Thread(target=sub,args=(i,)) for i in range(100)]
        [t.start() for t in ts]; [t.join() for t in ts]
        self.assertEqual(len(set(ids)),100)
    def test_20_duplicates_one_task(self):
        e=self._engine(); ids=set()
        def sub(): ids.add(tuple(e.submit_workflow("same",[{"id":"t","role":"eng","title":"x"}])))
        ts=[threading.Thread(target=sub) for _ in range(20)]
        [t.start() for t in ts]; [t.join() for t in ts]
        self.assertEqual(len(ids),1)
    def test_repeated_concurrency_10x(self):
        for _ in range(10):
            e=self._engine(); w=e.submit_workflow("w",[{"id":"t","role":"eng","title":"x"}])
            tid=w[0]; wins=[]
            [e.register_agent(f"a{i}",role="eng") for i in range(10)]
            def claim(a):
                try: e.claim(tid,a,"eng"); wins.append(a)
                except Exception: pass
            ts=[threading.Thread(target=claim,args=(f"a{i}",)) for i in range(10)]
            [t.start() for t in ts]; [t.join() for t in ts]
            self.assertEqual(len(wins),1)
if __name__=="__main__": unittest.main()

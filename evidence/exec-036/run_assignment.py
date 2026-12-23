#!/usr/bin/env python3
"""EXEC-036: genuine unscripted autonomous assignment through the AURA
engine. Roles: lead (clarify+contract), implementer (C code),
verifier (independent review). Every model response is a real call:
Ollama localhost HTTP (options + token counts recorded; AURA's
OllamaClient exposes neither, so claim/complete/verify go through the
Engine directly and provider is labelled in the task output) or, only
when explicitly invoked with --provider gemini, the Gemini connector
helper labelled SUBSTITUTED. No scripted/fake model responses: code is
extracted verbatim from fenced blocks, never operator-edited.
Approver answers are written by the operator between phases and
labelled SIMULATED approver (not Ajay). Gate verifications
(clarify/contract) are operator-operated distinct-agent checks against
deterministic criteria; final verification is deterministic held-out
acceptance + a verifier-model review. Maker self-verify is probed and
must be rejected by the engine.

Phases (one process each, state under state/):
  init | clarify | contract | implement [--provider ollama|gemini]
       | verify [--provider ...] | status
"""
import argparse, hashlib, json, pathlib, re, subprocess, sys, time
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[2]
HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "src"))
from aura.engine import Engine, EngineError, acceptance_binding  # noqa: E402

OLLAMA_MODEL = "qwen2.5:0.5b"
GEMINI_HELPER = pathlib.Path.home() / "workspace/custom-connectors/custom.gemini/bin/gemini.py"
WF = "exec036"
COUNTERS = HERE / "counters.json"


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def counters():
    if COUNTERS.exists():
        return json.loads(COUNTERS.read_text())
    return {"model_calls": 0, "by_provider": {}, "implement_attempts": 0,
            "amendments_rejections": 0, "compile_runs": 0, "test_runs": 0,
            "prompt_tokens": 0, "output_tokens": 0, "model_seconds": 0.0}


def save_counters(c):
    COUNTERS.write_text(json.dumps(c, indent=2) + "\n")


def engine():
    return Engine(str(HERE / "state/state.json"), str(HERE / "state/evidence.jsonl"))


def call_model(provider, role, prompt, max_tokens=1800):
    """Real model call. Returns dict with text/model/tokens/seconds.
    Transcript (prompt+response, secrets/thought signatures excluded)
    is preserved under transcripts/."""
    c = counters()
    t0 = time.time()
    if provider == "ollama":
        body = json.dumps({"model": OLLAMA_MODEL, "prompt": prompt,
                           "stream": False,
                           "options": {"num_ctx": 4096, "temperature": 0.2,
                                       "num_predict": max_tokens}}).encode()
        req = urllib.request.Request("http://localhost:11434/api/generate",
                                     data=body,
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=900) as r:
            data = json.loads(r.read().decode())
        text, model = data["response"], data.get("model", OLLAMA_MODEL)
        ptok, otok = data.get("prompt_eval_count"), data.get("eval_count")
        label = "ollama"
    elif provider == "gemini":
        r = subprocess.run([sys.executable, str(GEMINI_HELPER), prompt],
                           capture_output=True, text=True, timeout=300)
        if r.returncode != 0:
            raise RuntimeError(f"gemini helper failed rc={r.returncode}: {r.stderr[-500:]}")
        data = json.loads(r.stdout)
        text = "".join(p.get("text", "") for p in
                       data["candidates"][0]["content"]["parts"])
        model = data.get("modelVersion", "gemini-flash-lite-latest")
        usage = data.get("usageMetadata", {})
        ptok, otok = usage.get("promptTokenCount"), usage.get("candidatesTokenCount")
        label = "gemini-SUBSTITUTED"
    else:
        raise ValueError(provider)
    dt = round(time.time() - t0, 2)
    if not text.strip():
        raise RuntimeError("empty model response")
    c["model_calls"] += 1
    c["by_provider"][label] = c["by_provider"].get(label, 0) + 1
    c["prompt_tokens"] += ptok or 0
    c["output_tokens"] += otok or 0
    c["model_seconds"] = round(c["model_seconds"] + dt, 2)
    save_counters(c)
    n = c["model_calls"]
    rec = {"seq": n, "ts_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "role": role, "provider": label, "model": model,
           "seconds": dt, "prompt_tokens": ptok, "output_tokens": otok,
           "prompt_sha256": sha(prompt), "response_sha256": sha(text),
           "prompt": prompt, "response": text,
           "redaction": "no credentials sent; Gemini thoughtSignature/responseId not stored"}
    (HERE / f"transcripts/{n:02d}-{role}-{label}.json").write_text(
        json.dumps(rec, indent=2) + "\n")
    print(f"MODEL_CALL seq={n} role={role} provider={label} model={model} "
          f"seconds={dt} prompt_tokens={ptok} output_tokens={otok}")
    return {"text": text, "model": model, "provider": label, "seconds": dt,
            "prompt_tokens": ptok, "output_tokens": otok, "seq": n}


def gate_verify(e, task_id, verifier, approve, reason, done):
    return e.verify(task_id, verifier, approve, reason, **acceptance_binding(done))


def do_init(e, _a):
    e.register_agent("agent-lead", role="lead")
    e.register_agent("agent-implementer", role="engineering")
    e.register_agent("agent-verifier", role="verifier", authority="admin")
    e.register_agent("agent-reviewer", role="reviewer", authority="admin")
    ids = e.submit_workflow(WF, [
        {"id": "clarify", "title": "Clarify audio buffer requirements", "role": "lead"},
        {"id": "contract", "title": "Restate contract from approver answers",
         "role": "lead", "deps": ["clarify"]},
        {"id": "implement", "title": "Implement C audio streaming buffer",
         "role": "engineering", "deps": ["contract"]},
        {"id": "verify", "title": "Independent verification review",
         "role": "verifier", "deps": ["implement"]}], agent_id="agent-lead")
    print("INIT", ids, "chain_valid", e.chain_valid())


def do_clarify(e, a):
    req = (HERE / "00-request.md").read_text()
    claim = e.claim(f"{WF}:clarify", "agent-lead", "lead", lease_seconds=1800)
    prompt = (f"You are the lead engineer. Request:\n{req}\n"
              "List the clarification questions you must have answered before "
              "implementing (sample format, capacity, overflow/underrun policy, "
              "threading, allocation, API shape, error handling, testing). "
              "Numbered questions only, no code, max 10 questions.")
    m = call_model(a.provider, "lead-clarify", prompt, max_tokens=700)
    (HERE / "01-clarification-questions.md").write_text(m["text"] + "\n")
    done = e.complete(f"{WF}:clarify", "agent-lead",
                      {"provider": m["provider"], "model": m["model"],
                       "questions_sha256": sha(m["text"]),
                       "question_marks": m["text"].count("?")},
                      lease_generation=claim["lease_generation"])
    ok = m["text"].count("?") >= 3
    gate_verify(e, f"{WF}:clarify", "agent-verifier", ok,
                f"operator gate: {m['text'].count('?')} questions (>=3 required)", done)
    print("CLARIFY gate", "APPROVED" if ok else "REJECTED")
    print(m["text"])


def do_contract(e, a):
    answers = (HERE / "01-approver-answers.md").read_text()
    questions = (HERE / "01-clarification-questions.md").read_text()
    claim = e.claim(f"{WF}:contract", "agent-lead", "lead", lease_seconds=1800)
    prompt = ("You are the lead engineer. Restate the agreed contract for the "
              "C audio streaming buffer library from these clarification "
              f"questions:\n{questions}\nApprover answers (authoritative):\n"
              f"{answers}\nWrite a concise contract: exact API signatures, "
              "semantics for overflow/underrun/NULL/invalid, constraints, and "
              "numbered acceptance criteria. No implementation code.")
    m = call_model(a.provider, "lead-contract", prompt, max_tokens=1200)
    (HERE / "02-contract.md").write_text(m["text"] + "\n")
    done = e.complete(f"{WF}:contract", "agent-lead",
                      {"provider": m["provider"], "model": m["model"],
                       "contract_sha256": sha(m["text"])},
                      lease_generation=claim["lease_generation"])
    needed = ["audio_buf_init", "audio_buf_write", "audio_buf_read"]
    missing = [s for s in needed if s not in m["text"]]
    gate_verify(e, f"{WF}:contract", "agent-verifier", not missing,
                f"operator gate: API names present, missing={missing}", done)
    print("CONTRACT gate", "APPROVED" if not missing else f"REJECTED missing={missing}")
    print(m["text"][:3000])


def extract_code(text):
    files = {}
    for name, body in re.findall(
            r"```(?:c|C)?[ \t]*(audio_buf\.h|audio_buf\.c|test_audio_buf\.c)[ \t]*\n(.*?)```",
            text, re.S):
        files[name] = body if body.endswith("\n") else body + "\n"
    return files


def run_cmd(argv, logname):
    c = counters()
    r = subprocess.run(argv, capture_output=True, text=True, timeout=120)
    (HERE / "logs" / logname).write_text(
        f"$ {' '.join(argv)}\nexit={r.returncode}\n--- stdout ---\n{r.stdout}"
        f"\n--- stderr ---\n{r.stderr}")
    return r


def do_implement(e, a):
    c = counters()
    c["implement_attempts"] += 1
    attempt = c["implement_attempts"]
    save_counters(c)
    answers = (HERE / "01-approver-answers.md").read_text()
    contract = (HERE / "02-contract.md").read_text()
    prev = ""
    prev_log = HERE / f"logs/attempt-{attempt-1}-summary.txt"
    if attempt > 1 and prev_log.exists():
        prev = ("\nYour previous attempt was REJECTED. Failure summary:\n"
                + prev_log.read_text()[-3000:]
                + "\nFix all failures. Output complete files again.\n")
    reassessment = (f"amendment {attempt}: address rejection in "
                    f"logs/attempt-{attempt-1}-summary.txt") if attempt > 1 else None
    claim = e.claim(f"{WF}:implement", "agent-implementer", "engineering",
                    lease_seconds=1800, reassessment=reassessment)
    # Attempt 1 showed the lead contract text poisoned the small model
    # (copied its buggy code, repetition loop). Operator amendment:
    # implementer prompt carries only the authoritative approver answers.
    # Amendment 2 (operator): distilled spec; attempt 2 ignored the
    # labelled-fence format and produced one broken block.
    prompt = ("Implement a C11 ring buffer for int16_t audio samples.\n"
              "Header audio_buf.h: include guard, <stddef.h>, <stdint.h>, "
              "typedef struct { int16_t *storage; size_t capacity; "
              "size_t head; size_t tail; size_t count; } audio_buf_t; and "
              "prototypes:\n"
              "int audio_buf_init(audio_buf_t*,int16_t*,size_t);\n"
              "size_t audio_buf_write(audio_buf_t*,const int16_t*,size_t);\n"
              "size_t audio_buf_read(audio_buf_t*,int16_t*,size_t);\n"
              "size_t audio_buf_available(const audio_buf_t*);\n"
              "size_t audio_buf_free_space(const audio_buf_t*);\n"
              "void audio_buf_reset(audio_buf_t*);\n"
              "Semantics: caller storage, no malloc. init -1 if NULL or "
              "capacity 0 else 0, head=tail=count=0. write: NULL returns 0; "
              "write min(n, capacity-count) samples at tail wrapping modulo "
              "capacity (drop-newest), count+=written, return written. "
              "read: NULL returns 0; read min(n,count) from head wrapping, "
              "count-=read, return read. available=count (NULL 0). "
              "free_space=capacity-count (NULL 0). reset: count=head=tail=0, "
              "NULL no-op, never free storage.\n"
              f"{prev}\n"
              "Output EXACTLY three fenced code blocks and nothing else, in "
              "this form:\n```c audio_buf.h\n<complete header>\n```\n"
              "```c audio_buf.c\n<complete implementation>\n```\n"
              "```c test_audio_buf.c\n<complete test program with main() "
              "that prints PASS and returns 0 on success, non-zero on "
              "failure>\n```\nNo malloc. Must compile with "
              "gcc -std=c11 -Wall -Wextra -Werror.")
    m = call_model(a.provider, f"implementer-attempt{attempt}", prompt,
                   max_tokens=1700)
    adir = HERE / f"attempts/attempt-{attempt}"
    adir.mkdir(parents=True, exist_ok=True)
    files = extract_code(m["text"])
    for name, body in files.items():
        (adir / name).write_text(body)
    summary = [f"attempt={attempt} provider={m['provider']} model={m['model']} "
               f"extracted={sorted(files)}"]
    ok = set(files) == {"audio_buf.h", "audio_buf.c", "test_audio_buf.c"}
    if not ok:
        summary.append("FAIL extraction: need audio_buf.h, audio_buf.c, test_audio_buf.c")
    else:
        gcc = ["gcc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-I", str(adir)]
        c = counters(); c["compile_runs"] += 2; save_counters(c)
        r1 = run_cmd(gcc + [str(adir / "audio_buf.c"), str(adir / "test_audio_buf.c"),
                            "-o", str(adir / "model_test")],
                     f"attempt-{attempt}-model-test-compile.log")
        summary.append(f"model_test_compile exit={r1.returncode}")
        if r1.returncode == 0:
            c = counters(); c["test_runs"] += 1; save_counters(c)
            r = run_cmd([str(adir / "model_test")], f"attempt-{attempt}-model-test-run.log")
            summary.append(f"model_test_run exit={r.returncode} out={r.stdout.strip()[:200]}")
            ok = r.returncode == 0
        else:
            summary.append(r1.stderr[-1500:]); ok = False
        r2 = run_cmd(gcc + [str(adir / "audio_buf.c"),
                            str(HERE / "verifier/acceptance.c"),
                            "-o", str(adir / "acceptance")],
                     f"attempt-{attempt}-acceptance-compile.log")
        summary.append(f"acceptance_compile exit={r2.returncode}")
        if r2.returncode == 0:
            c = counters(); c["test_runs"] += 1; save_counters(c)
            r = run_cmd([str(adir / "acceptance")], f"attempt-{attempt}-acceptance-run.log")
            summary.append(f"acceptance_run exit={r.returncode}\n{r.stdout.strip()}")
            ok = ok and r.returncode == 0
        else:
            summary.append(r2.stderr[-1500:]); ok = False
    text_summary = "\n".join(summary) + "\n"
    (HERE / f"logs/attempt-{attempt}-summary.txt").write_text(text_summary)
    print(text_summary)
    done = e.complete(f"{WF}:implement", "agent-implementer",
                      {"provider": m["provider"], "model": m["model"],
                       "attempt": attempt, "checks_pass": bool(ok),
                       "extracted": [f"{k}:{sha(v)}" for k, v in sorted(files.items())]},
                      lease_generation=claim["lease_generation"])
    # maker self-verify probe: engine must reject (I01)
    try:
        gate_verify(e, f"{WF}:implement", "agent-implementer", True,
                    "self-verify probe", done)
        print("SELF_VERIFY_PROBE: NOT REJECTED (DEFECT)")
    except EngineError as ex:
        print(f"SELF_VERIFY_PROBE: rejected as required: {ex}")
        (HERE / "logs/self-verify-probe.log").write_text(
            f"attempt={attempt} self-verify rejected: {ex}\n")
    gate_verify(e, f"{WF}:implement", "agent-verifier", bool(ok),
                f"deterministic compile+model-test+held-out acceptance "
                f"{'PASS' if ok else 'FAIL'} (attempt {attempt}, "
                f"provider {m['provider']})", done)
    if ok:
        for name in ("audio_buf.h", "audio_buf.c"):
            (HERE / "src" / name).write_text(files[name])
        (HERE / "tests/test_audio_buf.c").write_text(files["test_audio_buf.c"])
        print("IMPLEMENT APPROVED; final files copied verbatim to src/ tests/")
    else:
        c = counters(); c["amendments_rejections"] += 1; save_counters(c)
        print("IMPLEMENT REJECTED; amendment counter incremented")


def do_verify(e, a):
    code_h = (HERE / "src/audio_buf.h").read_text()
    code_c = (HERE / "src/audio_buf.c").read_text()
    contract = (HERE / "02-contract.md").read_text()
    claim = e.claim(f"{WF}:verify", "agent-verifier", "verifier", lease_seconds=1800)
    prompt = ("You are the independent verifier (you did not write this code). "
              f"Contract:\n{contract}\nHeader:\n{code_h}\nImplementation:\n{code_c}\n"
              "Held-out acceptance tests and the implementer's tests already "
              "passed deterministically. Review for contract violations, "
              "edge cases, and risks the tests may miss. Reply with a short "
              "review ending with exactly one line: VERDICT: APPROVE or "
              "VERDICT: REJECT, with reasons.")
    m = call_model(a.provider, "verifier-review", prompt, max_tokens=900)
    (HERE / "03-verifier-review.md").write_text(m["text"] + "\n")
    verdict = "APPROVE" if "VERDICT: APPROVE" in m["text"] else (
        "REJECT" if "VERDICT: REJECT" in m["text"] else "UNPARSED")
    done = e.complete(f"{WF}:verify", "agent-verifier",
                      {"provider": m["provider"], "model": m["model"],
                       "verdict": verdict, "review_sha256": sha(m["text"])},
                      lease_generation=claim["lease_generation"])
    gate_verify(e, f"{WF}:verify", "agent-reviewer", verdict == "APPROVE",
                f"verifier model verdict {verdict}", done)
    print("VERIFY verdict", verdict)
    print(m["text"])


def do_status(e, _a):
    st = e.status()
    print(json.dumps({tid: {"status": t["status"], "attempts": t["attempts"],
                            "output": t.get("output")}
                      for tid, t in st["tasks"].items()}, indent=2))
    print("chain_valid", e.chain_valid())
    print("counters", json.dumps(counters(), indent=2))


def main():
    p = argparse.ArgumentParser()
    p.add_argument("phase", choices=["init", "clarify", "contract",
                                     "implement", "verify", "status"])
    p.add_argument("--provider", default="ollama", choices=["ollama", "gemini"])
    a = p.parse_args()
    e = engine()
    {"init": do_init, "clarify": do_clarify, "contract": do_contract,
     "implement": do_implement, "verify": do_verify,
     "status": do_status}[a.phase](e, a)


if __name__ == "__main__":
    main()

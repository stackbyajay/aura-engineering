# PRACTICAL-027 graded assignment — original ambiguous request

> "Our service logs are messy. Make a small log parser that handles
> bad lines sensibly and tells us what's in there. It should be
> fast enough and not fall over on a big file."

Ambiguities deliberately present: malformed-line policy (skip?
count? fail?), log format, summary contents, level filtering,
empty lines, failure threshold/exit behaviour, streaming/memory,
interface (library vs CLI), acceptance evidence. Implementation
must not start until clarification + restated contract +
confirmation gate (SIMULATED approver, labelled — not Ajay).

Real Ollama inference: probed, unreachable (logs/00-ollama-probe.log),
BLOCKED — no mock substituted. Agent identities are operated by
one operator; approver/verifier separation is procedural, not
independent human/LLM review.

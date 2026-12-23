"""AURA invariants I01-I10: enforceable state machine (Framework v1.1).

Pure module: no aura imports, stdlib only (enforced by
tools/engineering/dependency_check.py). State is a plain JSON-serialisable
dict so budget/criteria/idempotency survive restart via to_dict/from_dict.

I01 no self-approval (principal identity closure: alias collisions and
    post-hoc aliases of the maker never verify the maker's work, REV008-001)
I02 verified/PASS requires complete evidence bound to the output hash,
    attempt, lease generation, contract and criteria (REV008-002/003)
I03 dependencies verified before claim/complete/verify
I04 lease: only assignee acts; expired lease cannot complete; completion
    and heartbeat must present the current lease generation, so an expired
    worker cannot complete a reassigned attempt even under the same
    identity (REV008-004)
I05 cancelled is terminal; stale completion/verify rejected
I06 rejected requires reassessment + changed output before re-verify
I07 budget is monotonic and survives restart; overspend blocked
I08 idempotency: same key+payload = no-op, same key+other payload = error
I09 acceptance criteria frozen by hash+version binding; change needs
    independent review, invalidates verified/done, stale evidence alone
    cannot re-verify; tampered criteria version is audit-visible
I10 mock evidence never satisfies a real-integration requirement;
    provider-failure output never becomes verified (REV008-005)

REV008: `accept_task` is the ONE authoritative atomic acceptance operation.
It validates principal, task/attempt, lease generation, output hash,
contract/criteria binding, evidence completeness (incl. the hash-chained
evidence log when required), qualifying execution, independent review and
human acceptance BEFORE any mutation; a failed acceptance leaves the task
untouched. InvariantMachine.verify and Engine.verify both delegate to it.
Attempt + output-hash + lease-generation binding is ALWAYS required, so an
old approval cannot survive an identical-output retry (REV008-002).
"""
import copy
import hashlib
import re
import json
import math
import os
import shlex
import time
import unicodedata

TERMINAL = {"verified", "cancelled"}
CLAIMABLE = {"pending", "ready", "rejected"}
REVIEWER_ROLES = {"verifier", "reviewer", "approver", "human"}
# GOV-EVIDENCE-011 / REV010-005: privileged roles are created only
# under a separate admin authority bootstrapped at init; ordinary
# registration can never mint a verifier/reviewer/approver/human.
PRIVILEGED_ROLES = REVIEWER_ROLES
ADMIN_ROLE = "admin"
PASS_STATES = {"PASS", "PASSED", "SUCCESS", "OK", "COMPLETED"}
HUMAN_ROLES = {"human", "approver"}
FAILURE_STATES = {"FAIL", "FAILED", "ERROR", "BLOCKED", "TIMED_OUT",
                  "TIMEOUT", "CANCELLED", "REJECTED", "NOT_TESTED",
                  "UNVERIFIED", "SKIPPED", "NOT_RUN",
                  # REV010-002: incomplete execution never qualifies
                  "PENDING", "RUNNING", "QUEUED", "IN_PROGRESS",
                  "WAITING", "UNKNOWN", "INCOMPLETE",
                  # IV-020 adjacent failure spellings
                  "NO_GO", "DENIED", "ABORTED", "CRASHED"}
NON_QUALIFYING_PROVIDERS = {"fault-injection", "unknown", "error", "failed"}
# Evidence fields stamped server-side at complete/add_evidence; the core
# identity of an evidence item excludes them (stale-evidence detection).
EVIDENCE_BINDING_FIELDS = ("output_hash", "criteria_hash", "criteria_version",
                           "contract_id", "task_id", "attempt",
                           "lease_generation")


class InvariantError(Exception):
    """Raised when a transition would violate I01-I10; .code is the
    invariant family. REV015-005: exact attribution is carried
    separately -- .reason is the exact reason code, .operation the
    operation that rejected, .task_id/.from_status/.to_status the
    state transition attempted -- so a rejection in the same
    invariant family for an unrelated reason can never masquerade
    as the expected rejection."""

    def __init__(self, code, message, reason=None, operation=None,
                 task_id=None, from_status=None, to_status=None):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.reason = reason or f"unspecified_{str(code).lower()}"
        self.operation = operation
        self.task_id = task_id
        self.from_status = from_status
        self.to_status = to_status


def _hash(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True).encode()).hexdigest()


_ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff\u00ad"), None)

def _norm(agent_id):
    """IV-001: identity normalisation is unicode-aware: NFKC (fullwidth
    folds to ASCII) and zero-width/format characters are stripped, so
    'maker\u200b' or fullwidth 'maker' is the maker principal."""
    return unicodedata.normalize("NFKC", str(agent_id)).translate(
        _ZERO_WIDTH).strip().lower()


def _is_int(x):
    return isinstance(x, int) and not isinstance(x, bool)


def _criteria_binding(criteria, version):
    return _hash({"criteria": list(criteria), "criteria_version": version})


def _identity_ok(x):
    """IV-018: an identity is valid only if its canonical form is
    non-empty; zero-width-only / format-only strings are empty."""
    return isinstance(x, str) and bool(_norm(x))


def _agent_sets(state):
    """{canonical_id: identity set} from the agent registry (tolerant).
    IV-019: aliases must be a list/tuple; a bare string is malformed,
    never iterated character-by-character into fake identities."""
    out = {}
    agents = state.get("agents", {}) if isinstance(state, dict) else {}
    if not isinstance(agents, dict):
        return out
    for canon, info in agents.items():
        if not _identity_ok(canon):
            continue
        ids = {_norm(canon)}
        if isinstance(info, dict) and isinstance(
                info.get("aliases"), (list, tuple)):
            for a in info["aliases"]:
                if _identity_ok(a):
                    ids.add(_norm(a))
        out[_norm(canon)] = ids
    return out


def identity_closure(state, agent_id, extra=()):
    """All identities of the same principal: transitive closure over the
    registry. If two registry records share an alias (collision, REV008-001)
    the closure contains both canonical ids, so maker/verifier closures
    intersect and acceptance is blocked instead of silently picking one."""
    seen = {_norm(agent_id)} | {_norm(x) for x in extra
                                 if isinstance(x, str) and x.strip()}
    sets = _agent_sets(state)
    changed = True
    while changed:
        changed = False
        for ids in sets.values():
            if ids & seen and not ids <= seen:
                seen |= ids
                changed = True
    return seen


def _canon(state, agent_id):
    a = _norm(agent_id)
    for canon, ids in _agent_sets(state).items():
        if a in ids:
            return canon
    return a


def ensure_admin(state, admin_id="admin"):
    """Bootstrap the ONE admin authority. Called only from Engine /
    InvariantMachine initialisation (REV010-005): there is no ordinary
    registration path to the admin role, and an existing admin is never
    replaced. Returns the admin canonical id."""
    if not _identity_ok(admin_id):
        raise InvariantError("I01", "admin id must be non-empty string")
    agents = state.setdefault("agents", {})
    if not isinstance(agents, dict):
        raise InvariantError("I01", "agent registry is malformed")
    # IV-019: exactly one admin record may exist. A second (forged)
    # admin, a revoked admin, or an admin_id pointing elsewhere is
    # tamper: never mint a replacement admin under a new id.
    admins = [canon for canon, info in agents.items()
              if isinstance(info, dict) and isinstance(info.get("role"), str)
              and info["role"].strip().lower() == ADMIN_ROLE]
    if len(admins) > 1:
        raise InvariantError(
            "I01", f"multiple admin principals {sorted(map(str, admins))}: "
                   "exactly one bootstrapped admin may exist (IV-019)")
    if admins:
        canon = admins[0]
        if not _identity_ok(canon) or _norm(canon) != canon:
            raise InvariantError("I01", "admin principal id is not canonical")
        if agents[canon].get("revoked"):
            raise InvariantError(
                "I01", "bootstrapped admin is revoked; a replacement "
                       "admin cannot be minted at init (IV-019)")
        recorded = state.get("admin_id")
        if recorded is not None and _norm(recorded) != canon:
            raise InvariantError(
                "I01", "state admin_id does not match the admin principal")
        state["admin_id"] = canon
        return canon
    if state.get("admin_id") is not None:
        raise InvariantError(
            "I01", "state admin_id recorded but admin principal missing")
    canon = _norm(admin_id)
    existing = agents.get(canon)
    if existing is not None:
        raise InvariantError(
            "I01", f"cannot bootstrap admin: {canon} already registered "
                   f"with role {existing.get('role')!r}")
    for other, ids in _agent_sets(state).items():
        if canon in ids:
            raise InvariantError(
                "I01", f"cannot bootstrap admin: {canon} is an alias of {other}")
    agents[canon] = {"aliases": [], "role": ADMIN_ROLE}
    state["admin_id"] = canon
    return canon


def _require_admin(state, authority, what="privileged registration"):
    """Separate admin authority (REV010-005): the authority principal
    must be the bootstrapped, non-revoked admin. Naming oneself, a
    verifier, or an unregistered identity never authorises."""
    if not _identity_ok(authority):
        raise InvariantError(
            "I01", f"{what} requires admin authority: pass "
                   "authority=<bootstrapped admin id>; ordinary "
                   "registration cannot create privileged roles",
            reason="privileged_registration_requires_admin",
            operation="register_agent")
    # IV-019: authority must BE the bootstrapped admin principal
    # (state admin_id), not an alias of it and not any other record
    # carrying role=admin.
    canon = _norm(authority)
    if canon != _norm(state.get("admin_id") or ""):
        raise InvariantError(
            "I01", f"authority {authority!r} is not the bootstrapped admin")
    info = state.get("agents", {}).get(canon)
    if not isinstance(info, dict):
        raise InvariantError(
            "I01", f"authority {authority!r} is not the bootstrapped admin")
    if info is None or not isinstance(info.get("role"), str) \
            or info["role"].strip().lower() != ADMIN_ROLE:
        raise InvariantError(
            "I01", f"authority {authority!r} is not the bootstrapped admin")
    if info.get("revoked"):
        raise InvariantError("I01", f"admin authority {canon} is revoked")
    return canon


def register_principal(state, agent_id, aliases=(), role=None, authority=None):
    """Register/extend a principal. REV008-001: an identity (canonical id or
    alias) already owned by a DIFFERENT principal is a collision and is
    rejected; aliases are unioned, never shed, so re-registration cannot
    launder a maker into an apparently independent verifier.
    REV010-005: creating (or extending the aliases of) a privileged
    principal -- verifier/reviewer/approver/human -- requires the
    separate bootstrapped admin authority; the admin role itself can
    only be bootstrapped at init (ensure_admin), never registered."""
    if not _identity_ok(agent_id):
        raise InvariantError("I01", "agent id must be non-empty string")
    if aliases is None:
        aliases = ()
    if isinstance(aliases, str) or not isinstance(aliases, (list, tuple)):
        raise InvariantError("I01", "aliases must be a list of strings")
    alias_list = []
    for a in aliases:
        if not _identity_ok(a):
            raise InvariantError("I01", "aliases must be non-empty strings")
        alias_list.append(_norm(a))
    canon = _norm(agent_id)
    wanted = {canon} | set(alias_list)
    agents = state.setdefault("agents", {})
    for other, ids in _agent_sets(state).items():
        if other != canon and wanted & ids:
            raise InvariantError(
                "I01", f"alias collision: {sorted(wanted & ids)} already "
                       f"owned by principal {other}")
    if role is not None and (not isinstance(role, str) or not role.strip()):
        raise InvariantError("I01", "role must be a non-empty string")
    role = role.strip().lower() if isinstance(role, str) else None
    if role == ADMIN_ROLE:
        raise InvariantError(
            "I01", "admin role is bootstrapped only at init; it cannot "
                   "be registered through the ordinary interface")
    existing = agents.get(canon) or {}
    if not isinstance(existing, dict):
        raise InvariantError("I01", "registered principal record is malformed")
    if existing.get("aliases") is not None and not isinstance(
            existing.get("aliases"), (list, tuple)):
        raise InvariantError("I01", "registered aliases are malformed")
    existing_role = existing.get("role")
    if existing_role is not None and not isinstance(existing_role, str):
        raise InvariantError("I01", "registered role is malformed")
    existing_role_norm = existing_role.strip().lower() \
        if isinstance(existing_role, str) else None
    # REV009-007: ordinary registration can never reassign an existing
    # principal's role (same-role re-registration stays idempotent).
    if role is not None and existing_role is not None \
            and role != existing_role_norm:
        raise InvariantError(
            "I01", f"role reassignment forbidden: {canon} is "
                   f"{existing_role!r}, cannot become {role!r} via "
                   "ordinary registration")
    privileged = role in PRIVILEGED_ROLES \
        or existing_role_norm in PRIVILEGED_ROLES \
        or existing_role_norm == ADMIN_ROLE
    if privileged:
        admin = _require_admin(state, authority)
        if admin == canon or identity_closure(state, admin) & wanted:
            raise InvariantError(
                "I01", "admin authority cannot register itself as a "
                       "privileged verifier/reviewer/human")
    if existing.get("revoked"):
        raise InvariantError(
            "I01", f"principal {canon} is revoked; re-registration "
                   "cannot resurrect it")
    merged = sorted(({_norm(a) for a in existing.get("aliases", [])
                       if _identity_ok(a)} | set(alias_list)) - {canon})
    record = {"aliases": merged,
              "role": role if role is not None else existing_role}
    if existing.get("revoked"):
        record["revoked"] = True
    agents[canon] = record
    return canon


def revoke_principal(state, agent_id, authority=None):
    """REV010-005 revocation: only the bootstrapped admin may revoke;
    a revoked principal can no longer verify/review/approve/claim and
    cannot be resurrected by re-registration. The admin itself cannot
    be revoked through this interface."""
    admin = _require_admin(state, authority, what="revocation")
    if not _identity_ok(agent_id):
        raise InvariantError("I01", "agent id must be non-empty string")
    canon = _canon(state, agent_id)
    info = state.get("agents", {}).get(canon)
    if info is None:
        raise InvariantError("I01", f"unregistered principal: {agent_id}")
    if canon == admin or (isinstance(info.get("role"), str)
                          and info["role"].strip().lower() == ADMIN_ROLE):
        raise InvariantError("I01", "the bootstrapped admin cannot be revoked")
    info["revoked"] = True
    return canon


def _registered_role(state, agent_id, roles, code="I01", what="reviewer"):
    if not _identity_ok(agent_id):
        raise InvariantError(code, f"{what} identity must be non-empty string")
    canon = _canon(state, agent_id)
    info = state.get("agents", {}).get(canon)
    if info is not None and not isinstance(info, dict):
        raise InvariantError(code, f"{what} principal record is malformed")
    if info is None:
        raise InvariantError(code, f"unregistered {what}: {agent_id}")
    if isinstance(info, dict) and info.get("revoked"):
        raise InvariantError(code, f"revoked {what}: {agent_id} "
                                   "cannot act (REV010-005)")
    if roles and (not isinstance(info.get("role"), str)
                  or info.get("role").strip().lower() not in roles):
        raise InvariantError(
            code, f"{what} role {info.get('role')!r} not authorised "
                  f"{sorted(roles)}")
    return canon


def _norm_status(val):
    """REV010-001/IV-020: status normalisation is canonical: NFKC
    (fullwidth folds), zero-width stripped, every non-alphanumeric
    run folds to one underscore, so 'NOT.TESTED', 'not/tested',
    'failed!' and invisible-character variants cannot evade."""
    if not isinstance(val, str):
        return None
    folded = unicodedata.normalize("NFKC", val).translate(_ZERO_WIDTH)
    norm = "_".join("".join(c if c.isalnum() else " "
                            for c in folded).upper().split())
    # IV-020: compact spellings (zero-width removed the separator)
    compact = {"NOTTESTED": "NOT_TESTED", "INPROGRESS": "IN_PROGRESS",
               "TIMEDOUT": "TIMED_OUT", "NOTRUN": "NOT_RUN",
               "NOGO": "NO_GO"}
    return compact.get(norm.replace("_", ""), norm)


_MOCKLIKE_TOKENS = {"mock", "synthetic", "fake", "stub", "simulated",
                    "simulation", "dummy", "testdouble", "double"}


def _provider_is_mocklike(provider):
    """IV-020: provider identity is token-canonical; 'mock-provider',
    'synthetic-data', 'fake', 'stub', 'simulated' are mock providers,
    not real ones, whatever dependency_mode claims."""
    if not isinstance(provider, str):
        return False
    folded = unicodedata.normalize("NFKC", provider).translate(_ZERO_WIDTH)
    flat = "".join(c if c.isalnum() else " " for c in folded).lower().split()
    return bool(set(flat) & _MOCKLIKE_TOKENS) or \
        "".join(flat) in _MOCKLIKE_TOKENS


_PROVIDER_KEYS = {"provider", "provider_name", "provider_id",
                  "provider_type", "llm_provider", "model_provider",
                  "ai_provider", "service_provider"}


def _is_provider_key(key):
    """IV-AURA-1: provider declarations are canonical-key based, so
    Provider/provider_name/providerName/llm_provider cannot evade
    provider agreement by renaming the field."""
    canon = _canon_key(key)
    return canon in _PROVIDER_KEYS or (
        canon is not None and canon.endswith("_provider"))


def _provider_norm(record):
    provider = None
    if isinstance(record, dict):
        for key, val in record.items():
            if _is_provider_key(key):
                provider = val
                break
    if not isinstance(provider, str):
        return None
    if _provider_is_mocklike(provider):
        return "mock"  # canonical mocklike identity (IV-020)
    return provider.strip().lower()


def _record_providers(record, _depth=0):
    """Every provider declaration anywhere in a record (IV-020:
    nested execution/steps providers count, not only top level;
    IV-AURA-1: canonical provider key variants count too)."""
    if _depth > 50:
        return
    if isinstance(record, dict):
        for key, val in record.items():
            if _is_provider_key(key):
                yield val
            yield from _record_providers(val, _depth + 1)
    elif isinstance(record, (list, tuple)):
        for item in record:
            yield from _record_providers(item, _depth + 1)


def _provider_identity(provider):
    """Canonical provider identity (REV013-005): NFKC, zero-width
    stripped, case/punctuation folded; mocklike collapses to 'mock'."""
    if not isinstance(provider, str) or not _identity_ok(provider):
        return None
    if _provider_is_mocklike(provider):
        return "mock"
    folded = unicodedata.normalize("NFKC", provider).translate(_ZERO_WIDTH)
    return "-".join("".join(c if c.isalnum() else " "
                            for c in folded).lower().split())


def provider_agreement_failure(records):
    """REV013-005: every provider identity anywhere in output/evidence
    must agree and be real. Contradictory outer/inner identities
    (ollama vs gemini) never verify, whatever dependency_mode claims."""
    identities = set()
    for record in records:
        for prov in _record_providers(record):
            ident = _provider_identity(prov)
            if ident is None:
                return f"provider {prov!r} is not a valid identity (REV013-005)"
            identities.add(ident)
    if len(identities) > 1:
        return ("contradictory provider identities "
                f"{sorted(identities)}: all provider identities must "
                "agree (REV013-005)")
    # A single honestly-labelled mock/synthetic provider may verify
    # as mock work; it still never satisfies requires_real (I10
    # below). Unknown/error/fault providers never qualify at all.
    if identities & NON_QUALIFYING_PROVIDERS:
        return (f"provider {sorted(identities)} is not a real qualifying "
                "provider (REV013-005)")
    return None


_NOOP_PROGRAMS = {"true", ":", "echo", "printf", "pwd", "whoami", "date",
                  "ls", "cat", "head", "tail", "sleep", "test", "[",
                  "exit", "cd", "export", "set", "umask", "hostname",
                  "id", "uname", "basename", "dirname"}


def _shell_segments(command):
    """IV-AURA-2: split a command into shell segments (argv lists),
    honouring quotes and stripping comments, so relevance is decided
    by the program/arguments actually invoked -- never by substrings
    in echo text, comments, or an unrelated chained segment."""
    if not isinstance(command, str) or not command.strip():
        return []
    try:
        lexer = shlex.shlex(command, posix=True, punctuation_chars=";&|()")
        lexer.whitespace_split = True
        lexer.commenters = "#"
        tokens = list(lexer)
    except ValueError:
        return []
    segments, current = [], []
    for tok in tokens:
        if tok in ("&&", "||", ";", "|", "&", "(", ")"):
            if current:
                segments.append(current)
            current = []
        else:
            current.append(tok)
    if current:
        segments.append(current)
    return segments


def _segment_argv(segment):
    """Strip leading env assignments / sudo / command / env wrappers."""
    argv = list(segment)
    while argv:
        head = argv[0]
        if "=" in head and not head.startswith("=") and \
                head.split("=", 1)[0].replace("_", "").isalnum():
            argv.pop(0)
        elif os.path.basename(head) in ("sudo", "command", "env", "nice"):
            argv.pop(0)
            while argv and argv[0].startswith("-"):
                argv.pop(0)
        else:
            break
    # drop redirections and their targets
    out, skip = [], False
    for tok in argv:
        if skip:
            skip = False
            continue
        if tok in (">", ">>", "<", "2>", "2>>", "&>"):
            skip = True
            continue
        if any(tok.startswith(p) for p in (">", ">>", "2>")) and len(tok) > 1:
            continue
        out.append(tok)
    return out


def _is_noop_command(command):
    """Generic no-op commands prove no execution (REV013-005).
    IV-AURA-2: a chain of trivial segments (echo ok && true, ls,
    cat /dev/null, python3 -c pass) is still a no-op."""
    segments = _shell_segments(command)
    if not segments:
        return True
    for segment in segments:
        argv = _segment_argv(segment)
        if not argv:
            continue
        prog = os.path.basename(argv[0]).lower()
        if prog in _NOOP_PROGRAMS:
            continue
        if prog.startswith("python") and len(argv) >= 3 \
                and argv[1] == "-c" and argv[2].strip() in (
                    "", "pass", "import sys; sys.exit(0)",
                    "raise SystemExit(0)"):
            continue
        return False
    return True


def _record_commands(record, _depth=0):
    if _depth > 50:
        return
    if isinstance(record, dict):
        if isinstance(record.get("command"), str):
            yield record["command"]
        for val in record.values():
            yield from _record_commands(val, _depth + 1)
    elif isinstance(record, (list, tuple)):
        for item in record:
            yield from _record_commands(item, _depth + 1)


def _task_is_kernel_build(task):
    """Task-specific execution relevance (REV013-005): a kernel-build
    task is identified by its id/title/role/contract or an explicit
    kind/task_type declaration in the output."""
    texts = [task.get(k) for k in ("id", "title", "role", "contract_id",
                                   "kind", "task_type", "type")]
    out = task.get("output")
    if isinstance(out, dict):
        texts += [out.get(k) for k in ("kind", "task_type", "type", "task")]
    for text in texts:
        if not isinstance(text, str):
            continue
        folded = unicodedata.normalize("NFKC", text).translate(_ZERO_WIDTH)
        tokens = set("".join(c if c.isalnum() else " "
                             for c in folded).lower().split())
        if {"kernel", "build"} <= tokens or "kernelbuild" in tokens \
                or "kbuild" in tokens or (
                    "kernel" in tokens and tokens & {
                        "compilation", "compile", "compiled"}):
            return True
    return False


def _task_is_compilation(task):
    texts = [task.get(k) for k in ("id", "title", "role", "contract_id",
                                   "kind", "task_type", "type")]
    out = task.get("output")
    if isinstance(out, dict):
        texts += [out.get(k) for k in ("kind", "task_type", "type", "task")]
    for text in texts:
        if not isinstance(text, str):
            continue
        folded = unicodedata.normalize("NFKC", text).translate(_ZERO_WIDTH)
        tokens = set("".join(c if c.isalnum() else " "
                             for c in folded).lower().split())
        if tokens & {"compilation", "compile", "compiled"}:
            return True
        if "kernel" in tokens and tokens & {"build", "compilation",
                                            "compile"}:
            return True
    return False


def _is_inspection_command(command):
    """REV016-001: configuration/inspection commands never qualify
    as completed compilation, whatever the claim is called."""
    rel, dry, cfg = _kernel_command_analysis(command)[:3]
    if dry or cfg:
        return True
    if isinstance(command, (list, tuple)):
        segments = [[str(a) for a in command]] if command else []
    else:
        segments = [_segment_argv(seg)
                    for seg in _shell_segments(command)]
    for argv in segments:
        if not argv:
            continue
        prog = os.path.basename(argv[0]).lower()
        args = [a.lower() for a in argv[1:]]
        if prog in ("gcc", "clang", "cc", "g++", "clang++") or \
                prog.endswith(("-gcc", "-clang", "-cc")):
            if any(a in ("-fsyntax-only", "-e", "--version", "-v")
                   for a in args):
                return True
        if prog == "ninja" and any(
                a == "-t" or a.startswith("--tool") for a in args):
            return True
    return False


_KERNEL_TARGETS = {"image", "bzimage", "zimage", "vmlinux", "modules",
                   "dtbs", "all", "dtb", "uimage", "fitimage"}
# REV015-002: configuration-only targets produce a .config, never a
# compiled kernel; they qualify only alongside a compilation target.
_CONFIG_TARGETS = {"defconfig", "oldconfig", "menuconfig", "nconfig",
                   "xconfig", "gconfig", "allnoconfig", "allyesconfig",
                   "allmodconfig", "tinyconfig", "randconfig",
                   "savedefconfig", "localmodconfig", "olddefconfig",
                   "syncconfig", "listnewconfig", "alldefconfig",
                   "localyesconfig", "mod2yesconfig", "yes2modconfig",
                   "config"}
_NON_BUILD_TARGETS = {"test", "check", "clean", "mrproper", "help",
                      "install", "docs", "htmldocs", "tags", "cscope",
                      # REV016-001 inspection targets: print kernel
                      # identity/database, compile nothing.
                      "kernelversion", "kernelrelease", "image_name",
                      "printvars", "kernel_name", "utsrelease"}


def _path_has_kernel_context(path):
    tokens = set("".join(c if c.isalnum() else " "
                         for c in str(path).lower()).split())
    return bool(tokens & {"kernel", "linux", "linux-next", "next"}) or \
        "linux" in str(path).lower()


def _makeflags_dry(value):
    """REV016-001: MAKEFLAGS/MFLAGS carrying -n/-t/-q (short cluster,
    bare cluster or long form) is a dry-run/touch/question run,
    however it is spelled: -q, -jnq, q, --question, --touch."""
    for token in str(value).replace(",", " ").split():
        low = token.lower()
        if low.startswith("--"):
            if low[2:].split("=", 1)[0] in (
                    "dry-run", "just-print", "recon", "touch",
                    "question", "print-data-base"):
                return True
        elif "=" in token:
            continue  # variable assignment, not a flag cluster
        elif low.startswith("-") and len(low) > 1:
            cluster = low[1:].rstrip("0123456789")
            # argument-taking letters consume the rest of the token
            cut = len(cluster)
            for i, ch in enumerate(cluster):
                if ch in "cfoi":
                    cut = i
                    break
            if any(ch in cluster[:cut] for ch in "ntqp"):
                return True
        elif low.isalpha() and any(ch in low for ch in "ntq"):
            return True  # bare MAKEFLAGS cluster, e.g. MAKEFLAGS=q
    return False


def _make_argv_analysis(argv):
    """Parse one make/kbuild argv (REV015-002/REV016-001): targets,
    variables, tree context and dry-run/no-op flags. -n/--dry-run/
    --just-print/--recon print recipes without executing them;
    -t/--touch touches, -q/--question questions, -p prints the
    database -- none is a completed compilation. Optional-argument
    flags (-j/--jobs, -l/--load-average, -O/--output-sync) never
    consume the next token, so `make -j -q Image` cannot swallow
    the -q; argument-taking short flags consume only the rest of
    their own token, so `-Clinux-next` is not a -n run."""
    targets, variables, seg_tree, dry_run = [], {}, False, False
    assume_old = []
    _dry_long = ("dry-run", "just-print", "recon", "touch",
                 "question", "print-data-base")
    i = 1
    while i < len(argv):
        arg = argv[i]
        if arg == "--":
            targets.extend(a.lower() for a in argv[i + 1:])
            break
        if arg in ("-C", "--directory") and i + 1 < len(argv):
            seg_tree = seg_tree or _path_has_kernel_context(argv[i + 1])
            i += 2
            continue
        if arg.startswith("--directory="):
            seg_tree = seg_tree or _path_has_kernel_context(
                arg.split("=", 1)[1])
        elif arg in ("-f", "--file", "--makefile", "-W", "--what-if",
                     "--new-file", "--assume-new", "-I",
                     "--include-dir", "--eval"):
            i += 2  # required-argument option consumes its value
            continue
        elif arg in ("-o", "--old-file", "--assume-old"):
            # REV016-001: --assume-old=<target> pretends the target
            # is old, so make rebuilds nothing for it.
            if i + 1 < len(argv):
                assume_old.append(argv[i + 1].lower())
            i += 2
            continue
        elif arg.startswith("--"):
            name = arg[2:].split("=", 1)[0].lower()
            # GNU getopt_long accepts unambiguous abbreviations
            # (--dry, --quest, --tou): prefix of a dry option is dry.
            if len(name) >= 3 and any(
                    opt.startswith(name) for opt in _dry_long):
                dry_run = True
            elif name in ("old-file", "assume-old") or (
                    len(name) >= 3 and ("old-file".startswith(name)
                                        or "assume-old".startswith(name))):
                if "=" in arg:
                    assume_old.append(arg.split("=", 1)[1].lower())
                elif i + 1 < len(argv):
                    assume_old.append(argv[i + 1].lower())
                    i += 1
            # --jobs/--load-average/--output-sync take optional
            # attached values only; the next token stays a flag.
        elif arg.startswith("-") and len(arg) > 1 and arg[1].isalpha():
            flags = arg[1:]
            j = 0
            while j < len(flags):
                ch = flags[j]
                if ch in "ntqp":
                    dry_run = True
                    j += 1
                elif ch in "CfoWI":
                    # argument-taking: rest of token is its value
                    if ch == "C":
                        rest = flags[j + 1:]
                        if rest:
                            seg_tree = seg_tree or \
                                _path_has_kernel_context(rest)
                        elif i + 1 < len(argv):
                            seg_tree = seg_tree or \
                                _path_has_kernel_context(argv[i + 1])
                            i += 1
                    elif ch == "o":
                        rest = flags[j + 1:]
                        if rest:
                            assume_old.append(rest.lower())
                        elif i + 1 < len(argv):
                            assume_old.append(argv[i + 1].lower())
                            i += 1
                    elif j == len(flags) - 1 and i + 1 < len(argv):
                        i += 1  # value is the next token
                    break
                elif ch in "jl":
                    # optional attached argument only (-j8); a bare
                    # -j/-l never swallows the following flag token.
                    # Fail closed on -jn8-style clusters (REV015-002).
                    if any(c in flags[j + 1:] for c in "ntqp"):
                        dry_run = True
                    break
                elif ch == "O":
                    break  # --output-sync optional attached value
                else:
                    j += 1
        elif "=" in arg and arg.split("=", 1)[0].replace(
                "_", "").isalnum() and not arg.startswith("="):
            k, _, val = arg.partition("=")
            variables[k.upper()] = val
            if k.upper() in ("MAKEFLAGS", "MFLAGS") and \
                    _makeflags_dry(val):
                dry_run = True
        else:
            targets.append(arg.lower())
        i += 1
    if assume_old and targets and all(
            os.path.basename(t) in
            {os.path.basename(a) for a in assume_old}
            or t in assume_old for t in targets):
        dry_run = True  # every target assumed old: nothing compiles
    return targets, variables, seg_tree, dry_run


def _kernel_command_analysis(command):
    """(relevant, dry_run, config_only, argv, variables, targets)
    for a command
    string or argv list (REV015-002). Relevant = a make/kbuild segment
    with a kernel compilation target (or default target in a kernel
    tree) that is not a dry run and not configuration-only."""
    if isinstance(command, (list, tuple)):
        segments = [[str(a) for a in command]] if command else []
    else:
        segments = []
        for seg in _shell_segments(command):
            argv = _segment_argv(seg)
            # REV015-002: MAKEFLAGS=-n in the environment prefix is a
            # dry run even though env assignments are stripped from
            # argv; carry it into the make segment for analysis.
            env = [t for t in seg[:len(seg) - len(argv)]
                   if t.upper().startswith(("MAKEFLAGS=", "MFLAGS="))]
            if env and argv and os.path.basename(argv[0]).lower() in (
                    "make", "gmake", "kbuild"):
                argv = argv[:1] + env + argv[1:]
            segments.append(argv)
    tree_context = False
    best = (False, False, False, None, {}, [])
    for argv in segments:
        if not argv:
            continue
        prog = os.path.basename(argv[0]).lower()
        if prog == "cd" and len(argv) > 1:
            tree_context = _path_has_kernel_context(argv[1])
            continue
        if prog not in ("make", "gmake", "kbuild"):
            continue
        targets, variables, seg_tree, dry_run = _make_argv_analysis(argv)
        seg_tree = seg_tree or tree_context or prog == "kbuild"
        config_only = bool(targets) and all(
            t in _CONFIG_TARGETS or t.endswith("defconfig")
            or t in _NON_BUILD_TARGETS for t in targets)
        kernel_targets = [t for t in targets
                          if t in _KERNEL_TARGETS
                          or t.endswith((".ko", ".dtb", ".img"))
                          or (seg_tree and t.endswith(".o"))]
        relevant = False
        if kernel_targets and not config_only:
            if set(kernel_targets) == {"all"} and not (
                    seg_tree or "ARCH" in variables
                    or "CROSS_COMPILE" in variables):
                relevant = False
            else:
                relevant = True
        if seg_tree and not targets:
            relevant = True  # default target in a kernel tree
        if seg_tree and set(targets) <= {"all"} and targets:
            relevant = True
        if relevant and not dry_run:
            return (True, False, False, argv, variables, targets)
        if relevant or config_only or dry_run:
            # remember the closest segment for exact attribution
            if best[3] is None or (relevant and not best[0]):
                best = (relevant, dry_run, config_only, argv,
                        variables, targets)
    return best


def _kernel_build_command(command):
    """A relevant kernel-build command (REV013-005, IV-AURA-2,
    REV015-002): a make/kbuild segment whose TARGETS or tree context
    are kernel compilation targets, actually executed -- never a
    dry run (-n/--dry-run), never configuration-only (defconfig),
    never substrings in echo/comments/other segments."""
    if isinstance(command, str) and _is_noop_command(command):
        return False
    relevant, dry_run, config_only = \
        _kernel_command_analysis(command)[:3]
    return bool(relevant and not dry_run and not config_only)

def execution_failure(record, _depth=0):
    """REV009-002/REV010-001/002 + IV-020: reason string if a record
    (output or evidence item) is a failed / not-tested / incomplete
    execution ANYWHERE in its structure. Strict schema: any dict
    presenting execution identity fields (command / exit_code /
    success) must present ALL of them validly; every status-like
    field, canonically normalised, must never be a failure state
    (and must be a pass state when execution identity is presented);
    nested steps/execution lists carrying a failure contradict a
    top-level PASS and never qualify."""
    if _depth > 50:
        return "execution record nesting too deep to qualify (IV-020)"
    if isinstance(record, (list, tuple)):
        for item in record:
            failure = execution_failure(item, _depth + 1)
            if failure:
                return failure
        return None
    if not isinstance(record, dict):
        return None
    if record.get("error"):
        return f"record carries error {record.get('error')!r}"
    for _k, _v in record.items():
        if _is_provider_key(_k) and not _identity_ok(_v):
            return f"provider {_v!r} is not a valid identity"
    presents_execution = any(k in record
                             for k in ("command", "exit_code", "success"))
    if presents_execution:
        command = record.get("command")
        if not isinstance(command, str) or not command.strip():
            return ("execution identity incomplete: command must be a "
                    "non-empty string (REV010-001)")
        if "exit_code" not in record:
            return ("execution identity incomplete: success/command "
                    "without exit_code (REV010-001)")
        ec = record["exit_code"]
        if ec is None:
            return "exit_code is null (incomplete execution, REV010-002)"
        if not _is_int(ec) or ec != 0:
            return f"exit_code={ec!r} is not integer 0"
        if record.get("success") is not True:
            return (f"success={record.get('success')!r} is not boolean "
                    "true (execution identity incomplete, REV010-001)")
    for key in ("status", "result", "state", "execution_status", "verdict"):
        if key not in record:
            continue
        val = record.get(key)
        norm = _norm_status(val)
        if norm is None or not norm:
            return f"{key}={val!r} is not a valid execution status"
        if norm in FAILURE_STATES:
            return f"{key}={val!r} is a failure/not-tested state"
        if presents_execution and norm not in PASS_STATES:
            return (f"{key}={val!r} normalised {norm!r} is not a pass "
                    f"state {sorted(PASS_STATES)} (REV010-001)")
    provider = _provider_norm(record)
    if provider in NON_QUALIFYING_PROVIDERS:
        return f"provider {record.get('provider')!r} is not a qualifying execution"
    for val in record.values():
        if isinstance(val, (dict, list, tuple)):
            failure = execution_failure(val, _depth + 1)
            if failure:
                return f"nested execution: {failure}"
    return None


def _execution_identity_failure(record):
    """Qualifying-evidence identity (REV010-001): a PASS label alone is
    not evidence. Command evidence must carry the full identity --
    non-empty command, integer exit_code 0, success boolean True and a
    normalised pass result/status -- at top level or in a nested
    execution record, with no contradictory field anywhere."""
    if not isinstance(record, dict):
        return "evidence is not an object"
    failure = execution_failure(record)
    if failure:
        return failure
    candidates = [record]
    if isinstance(record.get("execution"), dict):
        candidates.append(record["execution"])
    for cand in candidates:
        if isinstance(cand.get("command"), str) and cand["command"].strip() \
                and _is_int(cand.get("exit_code")) and cand["exit_code"] == 0 \
                and cand.get("success") is True:
            statuses = [_norm_status(cand.get(k)) for k in
                        ("result", "status", "state", "execution_status")
                        if k in cand]
            top_statuses = [_norm_status(record.get(k)) for k in
                            ("result", "status", "state", "execution_status")
                            if k in record]
            if any(st in PASS_STATES for st in statuses + top_statuses) \
                    and all(st in PASS_STATES
                            for st in statuses + top_statuses):
                return None
    return ("evidence has no meaningful execution identity: command + "
            "exit_code 0 + success true + pass status are all required "
            "(REV010-001)")


def output_failure(output):
    return execution_failure(output)


# --- GOV-EVIDENCE-011 / REV012-001/002: artifact identity --------------
# An output/evidence record declaring an artifact path + sha256 must
# match the actual file bytes at complete AND at verify; a corrupted,
# swapped, missing, empty or (for .json) unparseable artifact never
# verifies, and post-verification modification is audit-visible.
# Generic: every <prefix>_sha256 with a sibling <prefix>_path (and
# nested {"path": ..., "sha256": ...} objects) is validated against
# the declared file. A bare manifest {"name":..., "sha256":...} with
# no path declares no file and is not treated as one.
_SOURCE_PREFIXES = ("source", "analysis", "input", "dependency",
                    "upstream", "parent", "based_on", "derived_from")
_SOURCE_TOKENS = {"source", "upstream", "parent", "input", "dependency",
                  "dependencies", "analysis", "origin", "base",
                  "previous", "derived", "based"}
_SELF_TOKENS = {"artifact", "summary", "output", "result", "deliverable"}


def _is_source_prefix(prefix):
    """IV-AURA-4: source linkage is token-based, so
    parent_artifact_sha256 / origin_sha256 / inputArtifactSha256
    are source declarations, not unbound digests."""
    return prefix in _SOURCE_PREFIXES or bool(
        set(str(prefix).split("_")) & _SOURCE_TOKENS)


def _is_self_prefix(prefix):
    return not _is_source_prefix(prefix) and bool(
        set(str(prefix).split("_")) & _SELF_TOKENS)
_HEX64 = set("0123456789abcdef")


def _is_sha256(val):
    """IV-017: a digest declaration is exactly 64 hex chars; padded /
    whitespace-wrapped digests are malformed, never trimmed into
    validity (uppercase hex is canonicalised by callers)."""
    return isinstance(val, str) and len(val) == 64 \
        and set(val.lower()) <= _HEX64


def _canon_key(key):
    """IV-017: declaration keys are canonical (NFKC, zero-width
    stripped, non-alphanumeric folded to '_'), so 'artifact-sha256',
    'Artifact_Path' or invisible-character keys cannot evade.
    IV-AURA-3: camelCase is split too, so artifactPath /
    artifactSha256 / functionCount canonicalise to snake_case."""
    if not isinstance(key, str):
        return None
    folded = unicodedata.normalize("NFKC", key).translate(_ZERO_WIDTH)
    spaced = []
    for i, c in enumerate(folded):
        if c.isupper() and i and (folded[i - 1].islower()
                                  or folded[i - 1].isdigit()
                                  or (folded[i - 1].isupper()
                                      and i + 1 < len(folded)
                                      and folded[i + 1].islower())):
            spaced.append(" ")
        spaced.append(c)
    return "_".join("".join(c if c.isalnum() else " "
                            for c in "".join(spaced)).lower().split())


def strict_json_loads(text):
    """Trusted JSON load (REV014-001, KRI strict protections): duplicate
    keys (exact or canonical), NaN/Infinity constants and non-finite
    floats (1e999) are rejected, never silently collapsed/accepted."""
    def _pairs(pairs):
        out, seen = {}, set()
        for key, val in pairs:
            canon = _canon_key(key) if isinstance(key, str) else key
            if key in out or canon in seen:
                raise ValueError(f"duplicate JSON key {key!r} (REV014-001)")
            seen.add(canon); out[key] = val
        return out
    def _constant(name):
        raise ValueError(f"non-finite JSON constant {name} (REV014-001)")
    def _float(raw):
        val = float(raw)
        if not math.isfinite(val):
            raise ValueError(f"non-finite JSON number {raw} (REV014-001)")
        return val
    return json.loads(text, object_pairs_hook=_pairs,
                      parse_constant=_constant, parse_float=_float)


_COUNT_KEYS = {"functions", "function_count", "count", "total",
               "executed", "passed", "failed", "findings_count",
               "lines", "line_count", "size", "size_bytes", "bytes",
               "errors", "error_count", "warnings", "warning_count",
               "tests", "test_count", "files", "file_count"}


def _is_count_key(canon):
    """IV-AURA-3: count-like fields under variant names
    (functionCount, num_functions, total_functions, passed_tests)
    are counts too."""
    if canon is None:
        return False
    if canon in _COUNT_KEYS:
        return True
    if canon.endswith(("_count", "_tests", "_files", "_lines",
                       "_errors", "_warnings", "_functions")):
        return True
    return canon.startswith(("num_", "number_of_", "total_",
                             "count_of_"))


def _artifact_content_failure(parsed, _depth=0):
    """Trusted artifact schema (REV014-001/REV012-001): a JSON artifact
    is a non-empty object; count-like fields (functions etc.) are
    non-negative integers; no non-finite value anywhere. {}, [], null
    and {"functions": -1} never qualify, matching digest or not."""
    if _depth == 0 and (not isinstance(parsed, dict) or not parsed):
        return ("artifact JSON must be a non-empty object, got "
                f"{type(parsed).__name__} (REV014-001)")
    if _depth > 100:
        return "artifact JSON nesting too deep (REV014-001)"
    if isinstance(parsed, float) and not math.isfinite(parsed):
        return "artifact contains a non-finite value (REV014-001)"
    if isinstance(parsed, dict):
        for key, val in parsed.items():
            canon = _canon_key(key)
            if _is_count_key(canon) and not (
                    _is_int(val) and val >= 0):
                return (f"artifact field {key!r}={val!r} must be a "
                        "non-negative integer (REV014-001)")
            if canon == "summary" and not (
                    isinstance(val, str) and val.strip()):
                return (f"artifact field {key!r}={val!r} must be a "
                        "non-empty string (REV014-001/IV-AURA-3)")
            if canon == "score" and not (
                    isinstance(val, (int, float))
                    and not isinstance(val, bool)
                    and math.isfinite(val) and val >= 0):
                return (f"artifact field {key!r}={val!r} must be a "
                        "non-negative finite number (IV-AURA-3)")
            if canon == "findings" and not isinstance(val, list):
                return (f"artifact field {key!r} must be a list "
                        "(IV-AURA-3)")
            failure = _artifact_content_failure(val, _depth + 1)
            if failure:
                return failure
    elif isinstance(parsed, (list, tuple)):
        for item in parsed:
            failure = _artifact_content_failure(item, _depth + 1)
            if failure:
                return failure
    return None


def _nonfinite_failure(record, _depth=0):
    """Non-finite floats in an output/evidence record never qualify
    (REV014-001): NaN/Infinity cannot be bound, hashed or persisted
    as trusted evidence."""
    if _depth > 100:
        return "record nesting too deep to audit (REV014-001)"
    if isinstance(record, float) and not math.isfinite(record):
        return "record contains a non-finite value (REV014-001)"
    if isinstance(record, dict):
        for val in record.values():
            failure = _nonfinite_failure(val, _depth + 1)
            if failure:
                return failure
    elif isinstance(record, (list, tuple)):
        for item in record:
            failure = _nonfinite_failure(item, _depth + 1)
            if failure:
                return failure
    return None


_DIGEST_SUFFIXES = ("_sha256", "_sha_256", "_hash", "_digest")
_PATH_SUFFIXES = ("_path", "_filepath", "_file")


def _digest_prefix(canon_key):
    for suffix in _DIGEST_SUFFIXES:
        if canon_key.endswith(suffix) and len(canon_key) > len(suffix):
            return canon_key[:-len(suffix)]
    if canon_key in ("sha256", "sha_256", "hash", "digest"):
        return "artifact"
    return None


def _path_prefix(canon_key):
    for suffix in _PATH_SUFFIXES:
        if canon_key.endswith(suffix) and len(canon_key) > len(suffix):
            return canon_key[:-len(suffix)]
    if canon_key in ("path", "filepath", "file"):
        return "artifact"
    return None


def _walk_records(record, _depth=0):
    """Yield every dict in record; raise via sentinel depth>100.
    IV-017: deep nesting never silently evades declaration checks."""
    if _depth > 100:
        yield None
        return
    if isinstance(record, dict):
        yield record
        for val in record.values():
            yield from _walk_records(val, _depth + 1)
    elif isinstance(record, (list, tuple)):
        for item in record:
            yield from _walk_records(item, _depth + 1)


def _container_decls(container):
    """(paths, digests) canonical declaration maps for one dict.
    IV-017: *_hash/*_digest are artifact digests only beside a
    sibling path, so binding fields (output_hash/criteria_hash)
    are never miscounted as artifact identity."""
    paths, raw_digests = {}, {}
    for key, val in container.items():
        canon = _canon_key(key)
        if canon is None:
            continue
        pp = _path_prefix(canon)
        if pp:
            paths.setdefault(pp, val)
        dp = _digest_prefix(canon)
        if dp:
            raw_digests.setdefault(dp, []).append((canon, val))
    digests = {}
    for prefix, entries in raw_digests.items():
        for canon, val in entries:
            if canon.endswith(("_sha256", "_sha_256")) \
                    or canon in ("sha256", "sha_256") or prefix in paths:
                digests.setdefault(prefix, val)
    return paths, digests


def _artifact_declarations(record):
    """Yield (prefix, path, sha256, container_dict) declarations,
    including alternate digest/path key forms (IV-017)."""
    for container in _walk_records(record):
        if container is None:
            yield ("artifact", None, "nesting-too-deep", {})
            continue
        paths, digests = _container_decls(container)
        for prefix, path in paths.items():
            if prefix in digests:
                yield (prefix, path, digests[prefix], container)


def _declared_digest_occurrences(record):
    """[(prefix, digest)] for EVERY digest declaration, duplicates
    included (IV-017: a second, conflicting declaration is never
    masked by the first)."""
    out = []
    for container in _walk_records(record):
        if container is None:
            out.append(("artifact", "nesting-too-deep"))
            continue
        _paths, digests = _container_decls(container)
        for prefix, val in digests.items():
            out.append((prefix, val))
    return out


def _declared_digests(record):
    """{prefix: sha256} first valid declaration per prefix."""
    out = {}
    for prefix, digest in _declared_digest_occurrences(record):
        if _is_sha256(digest):
            out.setdefault(prefix, digest.lower())
    return out


def _artifact_declaration_failure(record):
    """IV-017 structural declaration check: every declared path must
    carry a sibling digest, every digest must be well-formed, and
    nesting beyond the audit bound fails closed."""
    for container in _walk_records(record):
        if container is None:
            return "artifact declaration nesting too deep to audit (IV-017)"
        paths, digests = {}, {}
        raw_paths, _raw = {}, {}
        for key, val in container.items():
            canon = _canon_key(key)
            if canon is None:
                continue
            pp = _path_prefix(canon)
            if pp:
                if pp in raw_paths and raw_paths[pp] != val:
                    return f"conflicting {pp}_path declarations (IV-017)"
                raw_paths[pp] = val
        paths, digests = _container_decls(container)
        # conflicting alternate-form digests for one prefix
        seen = {}
        for key, val in container.items():
            canon = _canon_key(key)
            dp = _digest_prefix(canon) if canon else None
            if dp and dp in digests:
                if dp in seen and seen[dp] != val:
                    return f"conflicting {dp} digest declarations (IV-017)"
                seen[dp] = val
        for dp, val in digests.items():
            if not _is_sha256(val):
                return (f"{dp} digest {val!r} is not a sha256 digest "
                        "(IV-017)")
        for prefix, path in paths.items():
            if not isinstance(path, str) or not path.strip():
                return f"{prefix}_path must be a non-empty string"
            if prefix not in digests:
                return (f"declared {prefix}_path {path!r} has no sibling "
                        "sha256 digest: an unbound artifact path never "
                        "verifies (IV-017)")
    return None


def _resolve_artifact_path(path, artifact_base=None):
    if os.path.isabs(path):
        return path
    candidates = []
    if artifact_base:
        candidates.append(os.path.join(str(artifact_base), path))
    candidates.append(os.path.join(os.getcwd(), path))
    for cand in candidates:
        if os.path.isfile(cand):
            return cand
    return candidates[0]


def artifact_failure(record, artifact_base=None, _depth=0):
    """Reason string if any declared artifact file in record is
    missing/empty/swapped/corrupt, escapes the artifact base
    (traversal/symlink, IV-017), or its digest/size/JSON content
    does not match the declaration; None when every declaration
    matches the actual bytes (or none is declared)."""
    structural = _artifact_declaration_failure(record)
    if structural:
        return structural
    base_real = os.path.realpath(str(artifact_base)) if artifact_base else None
    for prefix, path, declared, container in _artifact_declarations(record):
        if not isinstance(path, str) or not path.strip():
            return f"{prefix}_path must be a non-empty string"
        if not _is_sha256(declared):
            return f"{prefix}_sha256 {declared!r} is not a sha256 digest"
        resolved = _resolve_artifact_path(path.strip(), artifact_base)
        if not os.path.isfile(resolved):
            return (f"declared artifact {path!r} ({prefix}) is missing; "
                    "a missing artifact never verifies (REV012-001)")
        real = os.path.realpath(resolved)
        if base_real and os.path.commonpath([real, base_real]) != base_real:
            return (f"declared artifact {path!r} resolves outside the "
                    "artifact base (path traversal/symlink, IV-017)")
        try:
            before = os.stat(real)
            with open(real, "rb") as f:
                data = f.read()
                after = os.fstat(f.fileno())
        except OSError as e:
            return f"declared artifact {path!r} unreadable: {e}"
        if (before.st_ino, before.st_dev) != (after.st_ino, after.st_dev) \
                or os.path.realpath(resolved) != real:
            return (f"declared artifact {path!r} was swapped during "
                    "validation (IV-017)")
        if not data:
            return f"declared artifact {path!r} is empty (REV012-001)"
        actual = hashlib.sha256(data).hexdigest()
        if actual != declared.lower():
            return (f"artifact identity mismatch for {path!r}: declared "
                    f"{prefix}_sha256 {declared.lower()[:12]}... "
                    f"!= actual file sha256 {actual[:12]}... "
                    "(swapped/corrupt artifact, REV012-001/002)")
        # IV-017: EVERY declared size must match, not only the first.
        for size_key in (f"{prefix}_size", "artifact_size", "size_bytes"):
            if size_key in container and _canon_key(size_key):
                size = container[size_key]
                if not _is_int(size) or size != len(data):
                    return (f"artifact {path!r} declared {size_key}="
                            f"{size!r} != actual size {len(data)}")
        # IV-AURA-3: JSON-looking content is held to the strict
        # artifact contract whatever the filename extension is;
        # renaming art.json to art.txt cannot evade it.
        if real.lower().endswith(".json") or \
                data.lstrip()[:1] in (b"{", b"["):
            try:
                parsed = strict_json_loads(data.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError,
                    ValueError) as e:
                return (f"declared artifact {path!r} is not strict JSON: "
                        f"{e} (corrupt artifact, REV012-001/REV014-001)")
            schema = _artifact_content_failure(parsed)
            if schema:
                return f"declared artifact {path!r}: {schema}"
            inner = artifact_failure(parsed, artifact_base, _depth + 1) \
                if _depth < 10 else 'artifact nesting too deep'
            if inner:
                return f"artifact {path!r} content invalid: {inner}"
    return None


def _task_artifact_digests(task):
    digests = set()
    for record in [task.get("output")] + list(task.get("evidence") or []):
        for _prefix, digest in _declared_digest_occurrences(record):
            if _is_sha256(digest):
                digests.add(digest.lower())
    return digests


def _declared_artifact_contents(record, artifact_base=None):
    """[(prefix, declared_digest, parsed_json_or_None)] for each
    declared artifact file in record (already digest-validated by
    artifact_failure); used for embedded-digest claims (REV014-002)."""
    out = []
    for prefix, path, declared, _container in _artifact_declarations(record):
        if not isinstance(path, str) or not _is_sha256(declared):
            continue
        resolved = _resolve_artifact_path(path.strip(), artifact_base)
        parsed = None
        if os.path.isfile(resolved):
            try:
                with open(resolved, "rb") as f:
                    data = f.read()
                if resolved.lower().endswith(".json") or \
                        data.lstrip()[:1] in (b"{", b"["):
                    parsed = strict_json_loads(data.decode("utf-8"))
            except (OSError, UnicodeDecodeError, ValueError):
                parsed = None
        out.append((prefix, declared.lower(), parsed))
    return out


def _embedded_digest_claims(parsed):
    """[(prefix, digest, has_sibling_path)] digest claims embedded in
    an artifact's own JSON content (REV014-002)."""
    claims = []
    for container in _walk_records(parsed):
        if container is None:
            continue
        paths, digests = _container_decls(container)
        for prefix, digest in digests.items():
            if _is_sha256(digest):
                claims.append((prefix, digest.lower(), prefix in paths))
    return claims


# --- GOV-EVIDENCE-015 / REV015-001..004 --------------------------------
# Trusted recomputation of measurements, kernel execution provenance,
# pre-declared summary output contracts. A matching digest proves the
# artifact is the artifact claimed; it never proves the numbers in it
# are true, that a compilation actually ran, or that a summary
# produced the outputs it was contracted to produce.

def _task_tokens(task):
    texts = [task.get(k) for k in ("id", "title", "role", "contract_id",
                                   "kind", "task_type", "type")]
    out = task.get("output")
    if isinstance(out, dict):
        texts += [out.get(k) for k in ("kind", "task_type", "type", "task")]
    tokens = set()
    for text in texts:
        if isinstance(text, str):
            folded = unicodedata.normalize("NFKC", text).translate(_ZERO_WIDTH)
            tokens |= set("".join(c if c.isalnum() else " "
                                  for c in folded).lower().split())
    return tokens


def _is_summary_task(task):
    return "summary" in _task_tokens(task)


def _is_analysis_task(task):
    return bool(_task_tokens(task) & {"analysis", "analyse", "analyze",
                                      "measurement", "measure", "count",
                                      "audit", "metrics"})


def _validate_required_outputs(value, operation="submit"):
    """Pre-declared output contract shape (REV015-003). Declared at
    submit time only; a contract invented in the output itself is
    not pre-declared and never satisfies this."""
    if value is None:
        return None
    if isinstance(value, dict):
        value = [value]
    if not isinstance(value, (list, tuple)) or not value:
        raise InvariantError(
            "I02", "required_outputs must be a non-empty list of output "
                   "declarations (REV015-003)",
            reason="output_contract_malformed", operation=operation)
    out = []
    for entry in value:
        if isinstance(entry, str) and entry.strip():
            entry = {"name": entry.strip()}
        if not isinstance(entry, dict) or not entry:
            raise InvariantError(
                "I02", "each required output must be a non-empty object "
                       "(REV015-003)",
                reason="output_contract_malformed", operation=operation)
        entry = copy.deepcopy(entry)
        for key in ("name", "kind", "type", "artifact_path", "path",
                    "metric", "measurement", "source_path",
                    "source_sha256", "lineage_sha256"):
            if key in entry and entry[key] is not None and not (
                    isinstance(entry[key], str) and entry[key].strip()):
                raise InvariantError(
                    "I02", f"required output {key} must be a non-empty "
                           "string (REV015-003)",
                    reason="output_contract_malformed", operation=operation)
        fields = entry.get("fields", entry.get("required_fields"))
        if fields is not None and (not isinstance(fields, (list, tuple))
                                   or any(not _identity_ok(f)
                                          for f in fields)):
            raise InvariantError(
                "I02", "required output fields must be a list of field "
                       "names (REV015-003)",
                reason="output_contract_malformed", operation=operation)
        out.append(entry)
    return out


def _validate_measurement_spec(value, operation="submit"):
    if value is None:
        return None
    if isinstance(value, str) and value.strip():
        value = {"metric": value.strip()}
    if not isinstance(value, dict) or not value:
        raise InvariantError(
            "I02", "measurement must declare a metric and its source "
                   "(REV015-001)",
            reason="measurement_spec_malformed", operation=operation)
    value = copy.deepcopy(value)
    metric = value.get("metric") or value.get("measurement") \
        or value.get("name")
    if not _identity_ok(metric):
        raise InvariantError(
            "I02", "measurement spec requires a metric name (REV015-001)",
            reason="measurement_spec_malformed", operation=operation)
    return value


_METRIC_KEYS = {"functions": "functions", "function_count": "functions",
                "num_functions": "functions",
                "total_functions": "functions",
                "number_of_functions": "functions",
                "lines": "lines", "line_count": "lines",
                "num_lines": "lines", "total_lines": "lines",
                "findings_count": "findings",
                "num_findings": "findings", "total_findings": "findings"}


def _metric_name(value):
    if not isinstance(value, str):
        return None
    canon = _canon_key(value)
    return _METRIC_KEYS.get(canon, canon)


# --- GOV-EVIDENCE-017 / REV017-001..002 --------------------------------
# Immutable pre-execution task contract. The contract -- declared at
# submit time, hash-bound into the task (and, on the Engine path, into
# the evidence chain) -- is the ONLY authoritative statement of what
# outcome is required: task type, required outputs, and for a source
# measurement the intended source identity (path + digest, or the
# dependency task whose verified artifact is the source). Producer
# omission or substitution can never change enforcement: a contract
# measurement without a bound source identity is rejected at submit,
# and at complete/verify the producer's declared source must equal
# the contract source exactly. Task vocabulary (summary/synopsis/
# count/...) is at most a hint that a contract is required; it never
# defines the enforcement, so synonyms cannot evade it and a contract
# is enforced identically whatever words the title uses. A contract
# invented in the output after completion is not a contract.

_DELIVERABLE_TYPES = {"deliverable", "summary", "synopsis", "abstract",
                      "overview", "recap", "digest", "briefing",
                      "report", "writeup", "write_up"}
_DELIVERABLE_HINT_TOKENS = _DELIVERABLE_TYPES | {"summarize",
                                                 "summarise"}
_MEASUREMENT_TYPES = {"measurement", "measure", "count", "metrics",
                      "analysis_measurement"}
_MEASUREMENT_HINT_TOKENS = {"measurement", "measure", "count",
                            "counting", "metrics"}


def _type_is_deliverable(task_type):
    return isinstance(task_type, str) and bool(
        set(task_type.split("_")) & _DELIVERABLE_TYPES)


def _type_is_measurement(task_type):
    return isinstance(task_type, str) and bool(
        set(task_type.split("_")) & _MEASUREMENT_TYPES)


def _norm_task_type(value):
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise InvariantError(
            "I02", "task_type/outcome must be a non-empty string "
                   "(REV017-002)",
            reason="task_contract_malformed", operation="submit")
    return "_".join(value.strip().lower().replace("-", " ").split())


def _hint_tokens(task_id=None, title=None, task=None):
    texts = [task_id, title]
    if isinstance(task, dict):
        texts += [task.get(k) for k in ("id", "title", "kind",
                                        "task_type", "type")]
        out = task.get("output")
        if isinstance(out, dict):
            texts += [out.get(k) for k in ("kind", "task_type",
                                           "type", "task")]
    tokens = set()
    for text in texts:
        if isinstance(text, str):
            folded = unicodedata.normalize("NFKC", text).translate(
                _ZERO_WIDTH)
            spaced = []
            for i, c in enumerate(folded):
                if c.isupper() and i and (folded[i - 1].islower()
                                          or folded[i - 1].isdigit()):
                    spaced.append(" ")
                spaced.append(c)
            tokens |= set("".join(c if c.isalnum() else " "
                                  for c in "".join(spaced))
                          .lower().split())
    return tokens


def _bind_source_identity(spec, artifact_base, operation, deps,
                          required, what="measurement"):
    """Normalise the source identity in a contract spec in place.

    A measurement source is bound as (source_path + source_sha256)
    or as source_task (a declared dependency whose verified artifact
    is the source). A path without a digest is hashed server-side at
    submit time so the identity is bound before execution; a path
    that cannot be read then, a digest without a path, or no source
    at all fails closed (REV017-001)."""
    source = spec.get("source")
    if isinstance(source, dict):
        for key, alt in (("source_path", "path"),
                         ("source_sha256", "sha256"),
                         ("source_task", "task")):
            if spec.get(key) is None and source.get(alt) is not None:
                spec[key] = source.get(alt)
    elif isinstance(source, str) and source.strip() \
            and spec.get("source_path") is None:
        spec["source_path"] = source.strip()
    path = spec.get("source_path") or spec.get("input_path")
    digest = spec.get("source_sha256") or spec.get("input_sha256")
    source_task = spec.get("source_task") or spec.get("dependency_task")
    if source_task is not None:
        if not _identity_ok(source_task):
            raise InvariantError(
                "I02", f"{what} source_task must be a task id "
                       "(REV017-001)",
                reason="measurement_source_contract_omitted",
                operation=operation)
        dep_ids = {str(d) for d in (deps or ())}
        # REV019-003: source_task not declared as a dependency is
        # never accepted, including when no dependencies are
        # declared at all (empty deps cannot bind a source task).
        # REV021-004: a short source_task matching the same short
        # id in multiple workflows is ambiguous and fails closed;
        # a fully qualified id must match exactly.
        _short_matches = [d for d in dep_ids
                          if d.split(":")[-1] == source_task]
        if source_task not in dep_ids and len(_short_matches) > 1:
            raise InvariantError(
                "I02", f"{what} source_task {source_task!r} is an "
                       "ambiguous short task id shared across "
                       "workflows; a fully qualified task id is "
                       "required (REV021-004)",
                reason="measurement_source_ambiguous",
                operation=operation)
        if source_task not in dep_ids and not (
                ":" not in source_task and len(_short_matches) == 1):
            raise InvariantError(
                "I02", f"{what} source_task {source_task!r} is not a "
                       "declared dependency; the intended source "
                       "must be bound in the pre-execution contract "
                       "(REV017-001)",
                reason="measurement_source_contract_omitted",
                operation=operation)
        spec["source_task"] = source_task
        return spec
    if path is None and digest is None:
        if required:
            raise InvariantError(
                "I02", f"{what} declares no source identity: the "
                       "intended source (source_path+source_sha256 "
                       "or source_task) must be bound in the "
                       "immutable pre-execution task contract; "
                       "producer omission/substitution never "
                       "changes enforcement (REV017-001)",
                reason="measurement_source_contract_omitted",
                operation=operation)
        return spec
    if not (isinstance(path, str) and path.strip()):
        raise InvariantError(
            "I02", f"{what} source digest without a source path "
                   "does not bind the intended source identity "
                   "(REV017-001)",
            reason="measurement_source_contract_omitted",
            operation=operation)
    path = path.strip()
    resolved = _resolve_artifact_path(path, artifact_base)
    data = None
    if os.path.isfile(resolved):
        try:
            with open(resolved, "rb") as f:
                data = f.read()
        except OSError:
            data = None
    actual = hashlib.sha256(data).hexdigest() if data is not None \
        else None
    if digest is not None and not _is_sha256(digest):
        raise InvariantError(
            "I02", f"{what} source_sha256 is not a sha256 digest "
                   "(REV017-001)",
            reason="measurement_source_contract_omitted",
            operation=operation)
    if digest is None:
        if actual is None:
            raise InvariantError(
                "I02", f"{what} source {path!r} cannot be read at "
                       "submit time to bind its digest into the "
                       "task contract; failing closed (REV017-001)",
                reason="measurement_source_unbound",
                operation=operation)
        digest = actual
    elif actual is not None and actual != digest.lower():
        raise InvariantError(
            "I02", f"{what} contract source {path!r} digest does "
                   "not match the source bytes at submit time; "
                   "the intended source identity is inconsistent "
                   "(REV017-001)",
            reason="measurement_source_unbound", operation=operation)
    spec["source_path"] = path
    spec["source_sha256"] = digest.lower()
    return spec


def _normalize_measurement_contract(value, artifact_base, operation,
                                    deps):
    spec = _validate_measurement_spec(value, operation=operation)
    if spec is None:
        return None
    spec["metric"] = _metric_name(spec.get("metric")
                                  or spec.get("measurement")
                                  or spec.get("name"))
    return _bind_source_identity(spec, artifact_base, operation, deps,
                                 required=True, what="measurement")


def _normalize_required_outputs_contract(value, artifact_base,
                                         operation, deps,
                                         measurement=None):
    entries = _validate_required_outputs(value, operation=operation)
    if entries is None:
        return None
    for entry in entries:
        metric = entry.get("metric") or entry.get("measurement")
        if metric:
            entry["metric"] = _metric_name(metric)
            has_source = any(entry.get(k) for k in (
                "source_path", "input_path", "source_sha256",
                "input_sha256", "source_task", "dependency_task",
                "source"))
            if not has_source and isinstance(measurement, dict):
                for key in ("source_path", "source_sha256",
                            "source_task"):
                    if measurement.get(key) is not None:
                        entry[key] = measurement[key]
                has_source = True
            _bind_source_identity(entry, artifact_base, operation,
                                  deps, required=True,
                                  what="required-output measurement")
        elif entry.get("source_path") or entry.get("input_path") \
                or entry.get("source_task"):
            # lineage source declared in the contract: bind its
            # digest now so it cannot be re-pointed after execution
            _bind_source_identity(entry, artifact_base, operation,
                                  deps, required=False,
                                  what="required-output lineage")
    return entries


_CONTRACT_KNOWN_KEYS = {
    "version", "task_type", "outcome", "type", "kind",
    "required_outputs", "output_contract", "measurement",
    "source", "source_path", "source_content", "source_sha256", "source_task",
    "dependency_task", "acceptance_criteria", "acceptance",
    "criteria", "requires_real", "real_execution_required",
    "requires_real_execution", "human_approval_required",
    "mandatory_human_approval", "confirmation_required",
    "mandatory_confirmation", "confirmation_gate",
    "deps", "dependencies"}
_GENERIC_TASK_TYPES = {"generic", "task", "work", "do_work",
                       "general", "misc", "other", "todo", "job",
                       "activity", "default"}
# REV021-003: recognised task types. An unrecognised declared
# type (e.g. "quickcheck") fails closed instead of silently
# qualifying under no known contract semantics. Compound types
# are recognised only when every token is a known type token.
_KNOWN_TASK_TYPES = _GENERIC_TASK_TYPES | _DELIVERABLE_TYPES | {
    "analysis", "measurement", "measure", "count", "metrics",
    "analysis_measurement", "implementation", "development",
    "engineering", "kernel_build", "build", "compilation",
    "test", "testing", "verification", "validation",
    "qualification", "review", "research", "design",
    "documentation", "deployment", "investigation", "audit",
    "code", "fix", "bugfix", "feature", "integration"}
_TASK_TYPE_TOKENS = {
    "analysis", "measurement", "measure", "count", "metrics",
    "deliverable", "summary", "synopsis", "abstract", "overview",
    "recap", "digest", "briefing", "report", "writeup", "kernel",
    "build", "implementation", "development", "engineering",
    "compilation", "test", "testing", "verification",
    "validation", "qualification", "review", "research",
    "design", "documentation", "deployment", "investigation",
    "audit", "code", "fix", "bugfix", "feature", "integration",
    "generic", "task", "work", "general"}


def _known_task_type(norm_type):
    return norm_type in _KNOWN_TASK_TYPES or (
        isinstance(norm_type, str) and "_" in norm_type
        and set(norm_type.split("_")) <= _TASK_TYPE_TOKENS)


def _norm_acceptance(value, operation, task_id):
    if value is None:
        return None
    if isinstance(value, str):
        if not value.strip():
            raise InvariantError(
                "I02", "acceptance_criteria must not be blank "
                       "(REV019-002)",
                reason="task_contract_malformed",
                operation=operation, task_id=task_id)
        return value.strip()
    if isinstance(value, (list, tuple)):
        if not value or any(
                not (isinstance(x, str) and x.strip())
                and not (isinstance(x, dict) and x)
                for x in value):
            raise InvariantError(
                "I02", "acceptance_criteria list must carry "
                       "non-blank criteria (REV019-002)",
                reason="task_contract_malformed",
                operation=operation, task_id=task_id)
        return copy.deepcopy(list(value))
    if isinstance(value, dict) and value:
        return copy.deepcopy(value)
    raise InvariantError(
        "I02", "acceptance_criteria must be a non-empty string, "
               "list or object (REV019-002)",
        reason="task_contract_malformed", operation=operation,
        task_id=task_id)


def _build_task_contract(task_id=None, title=None, task_type=None,
                         required_outputs=None, measurement=None,
                         task_contract=None, artifact_base=None,
                         operation="submit", deps=(),
                         acceptance_criteria=None,
                         requires_real=None,
                         human_approval_required=None,
                         confirmation_required=None):
    """Build the immutable pre-execution contract from the submit
    declaration. Returns the contract dict; raises InvariantError
    when a deliverable/measurement requirement is hinted or declared
    without the contract that defines its enforcement."""
    declared = {}
    if task_contract is not None:
        if not isinstance(task_contract, dict) or not task_contract:
            raise InvariantError(
                "I02", "task_contract must be a non-empty object "
                       "declaring task_type/required_outputs/"
                       "measurement; an empty contract enforces "
                       "nothing and never qualifies (REV017-002)",
                reason="task_contract_malformed", operation=operation,
                task_id=task_id)
        declared = copy.deepcopy(task_contract)
        # REV019-002: unknown qualification-critical contract
        # fields fail closed; silently dropping a declared
        # requirement from the immutable contract (and its hash)
        # would let materially different contracts normalise to
        # the same contract.
        _unknown = sorted(set(declared) - _CONTRACT_KNOWN_KEYS)
        if _unknown:
            raise InvariantError(
                "I02", f"unknown task_contract field(s) {_unknown}: "
                       "qualification-critical fields must be "
                       "declared in the canonical contract schema "
                       "or the contract fails closed (REV019-002)",
                reason="task_contract_unknown_field",
                operation=operation, task_id=task_id)
        if "version" in declared and declared["version"] != 1:
            raise InvariantError(
                "I02", "unsupported task_contract version "
                       f"{declared['version']!r} (REV019-002)",
                reason="task_contract_malformed",
                operation=operation, task_id=task_id)
    def _pick(key, explicit, *alts):
        # REV022-004: every alias present must agree -- picking
        # the first alias silently would let contradictory
        # authority/criteria/type declarations qualify under
        # whichever value happened to be read first.
        values = [declared[k] for k in (key,) + alts
                  if declared.get(k) is not None]
        if explicit is not None:
            values.append(explicit)
        if values and any(
                type(v) is not type(values[0]) or v != values[0]
                for v in values[1:]):
            raise InvariantError(
                "I02", f"contradictory {key} declarations in task "
                       f"contract: aliases {values!r} disagree "
                       "(REV017-002/REV022-004)",
                reason="task_contract_conflict", operation=operation,
                task_id=task_id)
        return values[0] if values else None
    raw_type = _pick("task_type", task_type, "outcome", "type",
                     "kind")
    try:
        norm_type = _norm_task_type(raw_type)
    except InvariantError as e:
        e.operation = operation
        e.task_id = task_id
        raise
    if norm_type is not None and not _known_task_type(norm_type):
        raise InvariantError(
            "I02", f"unrecognised task_type {norm_type!r}: unknown "
                   "task types fail closed instead of qualifying "
                   "under no known contract semantics "
                   "(REV021-003)",
            reason="task_contract_unknown_task_type",
            operation=operation, task_id=task_id)
    raw_required = _pick("required_outputs", required_outputs,
                         "output_contract")
    raw_measurement = _pick("measurement", measurement)
    # REV019-002: acceptance criteria and authority requirements
    # (real execution, mandatory human approval) are part of the
    # immutable contract and its hash, never dropped.
    acceptance_norm = _norm_acceptance(
        _pick("acceptance_criteria", acceptance_criteria,
              "acceptance", "criteria"), operation, task_id)
    def _authority(key, explicit, *alts):
        value = _pick(key, explicit, *alts)
        if value is None:
            return False
        if not isinstance(value, bool):
            raise InvariantError(
                "I02", f"{key} must be boolean (REV019-002)",
                reason="task_contract_malformed",
                operation=operation, task_id=task_id)
        return value
    requires_real_norm = _authority(
        "requires_real", requires_real, "real_execution_required",
        "requires_real_execution")
    human_approval_norm = _authority(
        "human_approval_required", human_approval_required,
        "mandatory_human_approval")
    # REV029-001 probe (definition pending, not invented): a
    # pre-implementation confirmation gate is an authority
    # requirement of the immutable contract, like human approval.
    # Declared here it can never be dropped by producer omission;
    # enforcement is record_confirmation/confirmation_failure.
    confirmation_norm = _authority(
        "confirmation_required", confirmation_required,
        "mandatory_confirmation", "confirmation_gate")
    # REV021-003: contract-declared dependencies must equal the
    # execution dependency list exactly, including when the
    # execution list is empty -- a contract cannot declare
    # dependencies the execution does not have (or omit ones it
    # does).
    _exec_deps = [str(d) for d in (deps or ())]
    _contract_dep_values = [declared[k] for k in
                            ("deps", "dependencies")
                            if k in declared]
    for _declared_deps in _contract_dep_values:
        if isinstance(_declared_deps, str) or not isinstance(
                _declared_deps, (list, tuple)) or any(
                not _identity_ok(d) for d in _declared_deps):
            raise InvariantError(
                "I02", "contract deps must be a list of task ids "
                       "(REV019-002/003)",
                reason="task_contract_malformed",
                operation=operation, task_id=task_id)
        if {str(d) for d in _declared_deps} != set(_exec_deps):
            raise InvariantError(
                "I02", "contract-declared dependencies "
                       f"{sorted(str(d) for d in _declared_deps)} "
                       "do not match the execution dependency "
                       f"list {sorted(set(_exec_deps))}; contract "
                       "dependencies cannot exist outside the "
                       "execution dependencies (REV021-003)",
                reason="task_contract_conflict",
                operation=operation, task_id=task_id)
    deps_norm = sorted(set(_exec_deps))
    # a contract-level source binds the measurement source identity
    if isinstance(raw_measurement, dict) and any(
            declared.get(k) is not None for k in (
                "source", "source_path", "source_content", "source_sha256",
                "source_task")):
        raw_measurement = copy.deepcopy(raw_measurement)
        for key in ("source", "source_path", "source_content", "source_sha256",
                    "source_task"):
            if raw_measurement.get(key) is None \
                    and declared.get(key) is not None:
                raw_measurement[key] = declared[key]
    measurement_norm = _normalize_measurement_contract(
        raw_measurement, artifact_base, operation, deps)
    required_norm = _normalize_required_outputs_contract(
        raw_required, artifact_base, operation, deps,
        measurement=measurement_norm)
    tokens = _hint_tokens(task_id, title)
    deliverable = _type_is_deliverable(norm_type)
    measuring = _type_is_measurement(norm_type)
    if (deliverable or tokens & _DELIVERABLE_HINT_TOKENS) \
            and not required_norm:
        reason = "summary_output_contract_omitted" \
            if "summary" in tokens or norm_type == "summary" \
            else "deliverable_contract_omitted"
        raise InvariantError(
            "I02", "deliverable task has no pre-declared "
                   "required_outputs contract: the required "
                   "outputs must be declared in the immutable "
                   "pre-execution task contract, whatever words "
                   "the task title uses (summary/synopsis/"
                   "abstract/overview/recap are equivalent, "
                   "REV017-002)",
            reason=reason, operation=operation, task_id=task_id)
    has_metric_entry = any(
        isinstance(e, dict) and e.get("metric")
        for e in (required_norm or []))
    if (measuring or tokens & _MEASUREMENT_HINT_TOKENS) \
            and measurement_norm is None and not has_metric_entry:
        raise InvariantError(
            "I02", "measurement task has no pre-declared "
                   "measurement contract binding the metric and "
                   "its intended source identity (REV017-001)",
            reason="measurement_contract_omitted",
            operation=operation, task_id=task_id)
    # REV019-002/REV021-003: a declared contract, or any
    # declared task type, without substantive requirements
    # (required outputs, measurement or acceptance criteria)
    # enforces nothing and never qualifies. (A plain legacy task
    # declaring neither type nor contract remains governed by
    # the global criteria; claiming a type/contract is claiming
    # qualification under it.)
    if not required_norm and measurement_norm is None \
            and acceptance_norm is None \
            and not requires_real_norm \
            and not human_approval_norm \
            and not confirmation_norm and (
                task_contract is not None
                or norm_type is not None):
        raise InvariantError(
            "I02", "task has no substantive contract: "
                   "required_outputs, measurement or "
                   "acceptance_criteria must be declared in the "
                   "immutable pre-execution contract "
                   "(REV019-002/REV021-003)",
            reason="task_contract_not_substantive",
            operation=operation, task_id=task_id)
    contract = {"version": 1, "task_type": norm_type,
            "required_outputs": required_norm,
            "measurement": measurement_norm,
            "acceptance_criteria": acceptance_norm,
            "requires_real": requires_real_norm,
            "human_approval_required": human_approval_norm,
            "deps": deps_norm}
    if confirmation_norm:
        # Only present when required, so pre-existing persisted
        # contract hashes (which never declared the gate) remain
        # byte-identical; absence means not required.
        contract["confirmation_required"] = True
    return contract


def _effective_contract(task):
    """(contract, integrity_failure) for a persisted task.

    The stored contract is authoritative; its hash and the
    required_outputs/measurement/task_type mirrors must agree with
    it, so a contract mutated (or invented) after submit is
    detected. Legacy tasks without a stored contract synthesise one
    from the mirrors -- deleting the contract therefore never
    removes enforcement."""
    contract = task.get("task_contract")
    contract_hash = task.get("task_contract_hash")
    if contract is None:
        if contract_hash is not None:
            return None, ("task_contract_tampered",
                          "task contract was deleted after submit; "
                          "the pre-execution contract is immutable "
                          "(REV017-001/002)")
        return {"version": 1,
                "task_type": _norm_task_type(task.get("task_type"))
                if isinstance(task.get("task_type"), str) else None,
                "required_outputs": task.get("required_outputs"),
                "measurement": task.get("measurement"),
                "acceptance_criteria":
                    task.get("acceptance_criteria"),
                "requires_real": task.get("requires_real", False),
                "human_approval_required":
                    task.get("human_approval_required", False),
                "confirmation_required":
                    task.get("confirmation_required", False),
                "deps": sorted({str(d).split(":")[-1]
                                for d in task.get("deps") or []})}, None
    if not isinstance(contract, dict) or not contract:
        return None, ("task_contract_tampered",
                      "persisted task contract is malformed "
                      "(REV017-001/002)")
    if not _is_sha256(contract_hash) \
            or _hash(contract) != contract_hash.lower():
        return None, ("task_contract_tampered",
                      "task contract does not match its "
                      "submit-time hash; a contract declared or "
                      "mutated after execution never qualifies "
                      "(REV017-001/002)")
    for key in ("required_outputs", "measurement", "task_type"):
        if task.get(key) != contract.get(key):
            return None, ("task_contract_tampered",
                          f"task {key} mirror does not match the "
                          "immutable task contract (REV017-001/002)")
    # REV019-002: acceptance/authority mirrors must match the
    # hash-bound contract when present (legacy v1 contracts
    # without these keys synthesise from mirrors, never drop a
    # declared requirement silently in new contracts).
    for key in ("acceptance_criteria", "requires_real",
                "human_approval_required", "confirmation_required"):
        if key in contract and task.get(key, False if key !=
                "acceptance_criteria" else None) != contract[key]:
            return None, ("task_contract_tampered",
                          f"task {key} mirror does not match the "
                          "immutable task contract (REV019-002)")
    if "confirmation_required" not in contract \
            and task.get("confirmation_required"):
        return None, ("task_contract_tampered",
                      "task confirmation_required mirror is not in "
                      "the immutable task contract (REV029-001 probe)")
    if "deps" in contract:
        # REV031-001 probe: qualified deps must stay in the task's
        # own workflow namespace; swapping w:a -> x:a (same local
        # id, already verified elsewhere) previously satisfied the
        # contract deps mirror and borrowed the other workflow's
        # verified dependency.
        _tid = task.get("id")
        if isinstance(_tid, str) and ":" in _tid:
            _prefix = _tid.split(":", 1)[0] + ":"
            for _d in task.get("deps") or []:
                if not (isinstance(_d, str)
                        and _d.startswith(_prefix)
                        and ":" not in _d[len(_prefix):]):
                    return None, ("task_contract_tampered",
                                  f"task dep {_d!r} is outside the "
                                  "task's workflow namespace; "
                                  "dependency identity is frozen "
                                  "at submit (REV031-001 probe)")
        task_deps = sorted({str(d).split(":")[-1]
                            for d in task.get("deps") or []})
        if task_deps != sorted(contract["deps"] or []):
            return None, ("task_contract_tampered",
                          "task deps mirror does not match the "
                          "immutable task contract (REV019-003)")
    return contract, None


def _contract_source_specs(contract):
    """[(metric, spec)] source-bound measurements in the contract."""
    specs = []
    measurement = (contract or {}).get("measurement")
    if isinstance(measurement, dict):
        specs.append((_metric_name(measurement.get("metric")
                                   or measurement.get("measurement")
                                   or measurement.get("name")),
                      measurement))
    for entry in (contract or {}).get("required_outputs") or []:
        if isinstance(entry, dict) and (entry.get("metric")
                                        or entry.get("measurement")):
            specs.append((_metric_name(entry.get("metric")
                                       or entry.get("measurement")),
                          entry))
    return specs


def _count_functions(text):
    """Trusted function-definition count recomputed from source bytes
    (REV015-001): Python def, Go func, Rust fn, JS function, and
    C-like definitions at brace depth 0. Prototypes, calls and
    control-flow blocks are not definitions."""
    # strip comments and string/char literals
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    text = re.sub(r"//[^\n]*", " ", text)
    text = re.sub(r"#[^\n]*", lambda m: m.group(0)
                  if m.group(0).startswith("#include") else " ", text)
    text = re.sub(r'"(?:\\.|[^"\\])*"', '""', text)
    text = re.sub(r"'(?:\\.|[^'\\])'", "''", text)
    count = 0
    count += len(re.findall(r"(?m)^[ \t]*(?:async[ \t]+)?def[ \t]+"
                            r"[A-Za-z_]\w*[ \t]*\(", text))
    count += len(re.findall(r"(?m)^[ \t]*func[ \t]+(?:\([^)]*\)[ \t]*)?"
                            r"[A-Za-z_]\w*[ \t]*\(", text))
    count += len(re.findall(r"(?m)^[ \t]*(?:pub[ \t]+)?(?:async[ \t]+)?"
                            r"fn[ \t]+[A-Za-z_]\w*[ \t]*\(", text))
    count += len(re.findall(r"\bfunction[ \t]+[A-Za-z_$][\w$]*[ \t]*\(",
                            text))
    if count:
        return count
    keywords = {"if", "for", "while", "switch", "return", "sizeof",
                "catch", "else", "do"}
    for match in re.finditer(
            r"([A-Za-z_]\w*)[ \t]*\([^;{}]*\)\s*"
            r"(?:const[ \t]*)?(?:->[^{;]+)?\{", text):
        if match.group(1) in keywords:
            continue
        prefix = text[:match.start()]
        if prefix.count("{") - prefix.count("}") != 0:
            continue  # nested call/block, not a definition
        # a definition has a return type / qualifier before the name
        # on its logical line, or the name starts the line (K&R style)
        line_start = prefix.rfind("\n") + 1
        before = prefix[line_start:].strip()
        before = re.split(r"[;}]", before)[-1].strip()
        if before and not re.search(r"[\w\*>\]]$", before):
            continue
        if "=" in before or "(" in before:
            continue
        count += 1
    return count


def _recompute_metric(metric, data, path=None):
    """Recompute one metric from source bytes; None when this source
    cannot recompute it (never guess a trusted value)."""
    if data is None:
        return None
    parsed = None
    if data.lstrip()[:1] in (b"{", b"["):
        try:
            parsed = strict_json_loads(data.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            parsed = None
    if isinstance(parsed, dict):
        for key, val in parsed.items():
            if _METRIC_KEYS.get(_canon_key(key)) == metric \
                    and _is_int(val) and val >= 0:
                return val
        if metric == "findings" and isinstance(parsed.get("findings"),
                                               list):
            return len(parsed["findings"])
        return None
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if metric == "functions":
        return _count_functions(text)
    if metric == "lines":
        return len(text.splitlines())
    return None


def _declared_artifact_files(record, artifact_base=None):
    """[(prefix, path, digest, data, parsed)] for declared artifact
    files in record (digest already validated by artifact_failure)."""
    out = []
    for prefix, path, declared, _c in _artifact_declarations(record):
        if not isinstance(path, str) or not _is_sha256(declared):
            continue
        resolved = _resolve_artifact_path(path.strip(), artifact_base)
        data, parsed = None, None
        if os.path.isfile(resolved):
            try:
                with open(resolved, "rb") as f:
                    data = f.read()
            except OSError:
                data = None
        if data is not None and (resolved.lower().endswith(".json")
                                 or data.lstrip()[:1] in (b"{", b"[")):
            try:
                parsed = strict_json_loads(data.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                parsed = None
        out.append((prefix, path, declared.lower(), data, parsed))
    return out


def _dep_closure(state, task):
    seen, stack, deps = set(), list(task.get("deps", []) or []), []
    while stack:
        dep_id = stack.pop()
        if dep_id in seen:
            continue
        seen.add(dep_id)
        dep = state.get("tasks", {}).get(dep_id)
        if dep is None:
            continue
        deps.append(dep)
        stack.extend(dep.get("deps", []) or [])
    return deps


_SKIP_CLAIM_KEYS = {"required_outputs", "output_contract", "measurement",
                    "kernel_provenance", "execution_provenance",
                    "provenance", "build_provenance"}


def _claimed_measurements(records):
    """[(metric, value)] measurement claims in output/evidence/own
    artifact content, excluding contract/provenance declarations."""
    claims = []
    def walk(rec, depth=0):
        if depth > 50:
            return
        if isinstance(rec, dict):
            for key, val in rec.items():
                canon = _canon_key(key)
                if canon in _SKIP_CLAIM_KEYS:
                    continue
                metric = _METRIC_KEYS.get(canon)
                if metric and _is_int(val):
                    claims.append((metric, val))
                walk(val, depth + 1)
        elif isinstance(rec, (list, tuple)):
            for item in rec:
                walk(item, depth + 1)
    for record in records:
        walk(record)
    return claims


def _source_materials(state, task, out, ev, artifact_base):
    """Source bytes a measurement must be recomputed from: explicit
    source declarations (path+digest or plain source path), the
    pre-declared measurement/contract source, and dependency
    artifacts. Each: {path,digest,data,explicit}."""
    materials, seen = [], set()
    def add(path, digest, explicit):
        if not isinstance(path, str) or not path.strip():
            return
        resolved = _resolve_artifact_path(path.strip(), artifact_base)
        real = os.path.realpath(resolved)
        key = (real, digest.lower() if _is_sha256(digest) else None)
        if key in seen:
            return
        seen.add(key)
        data = None
        if os.path.isfile(resolved):
            try:
                with open(resolved, "rb") as f:
                    data = f.read()
            except OSError:
                data = None
        materials.append({"path": path, "digest": key[1], "data": data,
                          "explicit": explicit})
    # pre-declared specs
    specs = []
    if isinstance(task.get("measurement"), dict):
        specs.append(task["measurement"])
    for entry in task.get("required_outputs") or []:
        if isinstance(entry, dict):
            specs.append(entry)
    for spec in specs:
        add(spec.get("source_path") or spec.get("input_path"),
            spec.get("source_sha256") or spec.get("input_sha256"), True)
    # explicit declarations in output/evidence/own artifact content
    own_parsed = [parsed for record in [out] + list(ev)
                  for _pre, _p, _d, _data, parsed in
                  _declared_artifact_files(record, artifact_base)
                  if parsed is not None]
    for record in [out] + list(ev) + own_parsed:
        for prefix, path, digest, _data, _parsed in \
                _declared_artifact_files(record, artifact_base):
            if _is_source_prefix(prefix):
                add(path, digest, True)
        for container in _walk_records(record):
            if container is None:
                continue
            for key, val in container.items():
                if _canon_key(key) in ("source", "input", "source_file",
                                       "input_file", "upstream_file") \
                        and isinstance(val, str):
                    add(val, None, True)
    # dependency artifacts are upstream source material
    for dep in _dep_closure(state, task):
        for record in [dep.get("output")] + list(dep.get("evidence")
                                                  or []):
            for _pre, path, digest, _data, _parsed in \
                    _declared_artifact_files(record, artifact_base):
                add(path, digest, False)
    return materials


def _source_snapshot(state, task, out, ev, artifact_base):
    """REV016-003: server-stamped digest of every source material
    (explicit source declarations incl. plain paths with no declared
    digest, pre-declared spec sources, dependency artifacts) as it
    was at completion. Verification re-hashes the same materials;
    any change since completion invalidates the analysis."""
    snap = {}
    for mat in _source_materials(state, task, out, ev, artifact_base):
        digest = hashlib.sha256(mat["data"]).hexdigest() \
            if mat["data"] is not None else None
        snap[mat["path"]] = digest
    return [{"path": path, "sha256": snap[path]}
            for path in sorted(snap)]


def _snapshot_map(snapshot):
    if snapshot is None:
        return None
    if not isinstance(snapshot, list):
        return False
    out = {}
    for entry in snapshot:
        if not isinstance(entry, dict) \
                or not isinstance(entry.get("path"), str) \
                or not (entry.get("sha256") is None
                        or _is_sha256(entry.get("sha256"))):
            return False
        out[entry["path"]] = entry["sha256"].lower() \
            if entry.get("sha256") else None
    return out


def _source_change_failure(state, task, artifact_base):
    """(reason, message, current_snapshot) if source materials have
    changed since completion and the change has not already been
    persisted as an invalidation awaiting fresh review (REV016-003).
    Restoring the completion bytes, or a fresh review bound to the
    invalidated generation, is the only way back."""
    snap = _snapshot_map(task.get("source_snapshot"))
    if snap is None:
        return None
    if snap is False:
        return ("source_snapshot_malformed",
                "persisted source snapshot is malformed; analysis "
                "cannot be verified against its source (REV016-003)",
                None)
    if not snap:
        return None
    current = _source_snapshot(state, task, task.get("output"),
                                task.get("evidence") or [],
                                artifact_base)
    current_map = _snapshot_map(current)
    if current_map == snap:
        return None
    invalidated = _snapshot_map(
        task.get("invalidated_source_snapshot"))
    if task.get("stale_artifact") and invalidated is not None \
            and invalidated is not False \
            and current_map == invalidated:
        return None  # already invalidated; fresh review decides
    changed = sorted(path for path in set(snap) | set(current_map)
                     if snap.get(path) != current_map.get(path))
    return ("source_changed_since_completion",
            "source changed between completion and verification: "
            + ", ".join(changed)
            + " no longer matches the completion-time source "
              "snapshot; analysis is invalidated and requires "
              "fresh review (REV016-003)",
            current)


def _producer_source_declarations(out, ev, artifact_base):
    """[(path, digest)] source identities the producer declared in
    output/evidence/own artifact content. Contract-shaped subtrees
    in the output (required_outputs/measurement/task_contract) are
    NOT declarations: a contract invented after completion neither
    binds nor satisfies the pre-execution contract (REV017-001)."""
    decls = []

    def walk(rec, depth=0):
        if depth > 50:
            return
        if isinstance(rec, dict):
            paths, digests = _container_decls(rec)
            for prefix, path in paths.items():
                if _is_source_prefix(prefix) \
                        and isinstance(path, str) and path.strip():
                    digest = digests.get(prefix)
                    decls.append((path.strip(),
                                  digest.lower()
                                  if _is_sha256(digest) else None))
            for prefix, digest in digests.items():
                if _is_source_prefix(prefix) and prefix not in paths \
                        and _is_sha256(digest):
                    decls.append((None, digest.lower()))
            for key, val in rec.items():
                canon = _canon_key(key)
                if canon in _SKIP_CLAIM_KEYS or canon == "task_contract":
                    continue
                if canon in ("source", "input", "source_file",
                             "input_file", "upstream_file") \
                        and isinstance(val, str) and val.strip():
                    decls.append((val.strip(), None))
                walk(val, depth + 1)
        elif isinstance(rec, (list, tuple)):
            for item in rec:
                walk(item, depth + 1)

    own_parsed = [parsed for record in [out] + list(ev)
                  for _pre, _p, _d, _data, parsed in
                  _declared_artifact_files(record, artifact_base)
                  if parsed is not None]
    for record in [out] + list(ev) + own_parsed:
        walk(record)
    # de-duplicate, order preserved
    seen, unique = set(), []
    for decl in decls:
        if decl not in seen:
            seen.add(decl)
            unique.append(decl)
    return unique


def _real_source_path(path, artifact_base):
    return os.path.realpath(_resolve_artifact_path(path, artifact_base))


def _source_identity_failure(state, task, out, ev, artifact_base,
                             contract):
    """REV017-001: the producer's declared source must equal the
    contract source identity exactly (resolved path + digest).
    Omission, a digest-only or path-only declaration, and any
    substituted/extra source fail closed; correctly measuring a
    substitute source never qualifies the requested task."""
    specs = _contract_source_specs(contract)
    if not specs:
        return None
    decls = _producer_source_declarations(out, ev, artifact_base)
    # REV021-004: no pooled exemption -- an extra producer source
    # declaration matching some other dependency is cross-task
    # digest contamination (correct A plus incorrect B), never a
    # legitimate lineage extra under a specific contract.
    matched = set()
    for metric, spec in specs:
        source_task = spec.get("source_task") \
            or spec.get("dependency_task")
        if source_task:
            # REV021-004: exact id, or a short id unique among
            # the dependency closure; the same short id across
            # workflows is ambiguous, never first-match.
            _closure = _dep_closure(state, task)
            _exact = [c for c in _closure
                      if c.get("id") == source_task]
            _short = [c for c in _closure
                      if str(c.get("id", "")).split(":")[-1]
                      == source_task]
            if len(_exact) == 1:
                dep = _exact[0]
            elif len(_exact) > 1 or (
                    ":" not in str(source_task)
                    and len(_short) > 1):
                return ("measurement_source_ambiguous",
                        f"contract measurement {metric} "
                        f"source_task {source_task!r} is an "
                        "ambiguous short task id shared across "
                        "workflows; cross-workflow digest "
                        "contamination never qualifies "
                        "(REV021-004)")
            elif ":" not in str(source_task) and len(_short) == 1:
                dep = _short[0]
            else:
                dep = None
            identities = set()
            if dep is not None:
                # REV021-004: only the dependency's own
                # self-artifact identity in its output; an
                # unrelated digest inside the dependency output
                # (or its evidence) is not its identity.
                for _pre, path, digest, _d, _p in \
                        _declared_artifact_files(
                            dep.get("output"), artifact_base):
                    if not _is_self_prefix(_pre):
                        continue
                    identities.add(
                        (_real_source_path(path, artifact_base),
                         digest))
                    identities.add((None, digest))
            if not identities:
                return ("measurement_source_unbound",
                        f"contract measurement {metric} source_task "
                        f"{source_task!r} has no verified dependency "
                        "artifact to bind the source identity "
                        "(REV017-001)")
            hits = [d for d in decls
                    if ((_real_source_path(d[0], artifact_base)
                         if d[0] else None), d[1]) in identities
                    and d[1] is not None]
            if not hits:
                if not decls:
                    return ("measurement_source_omitted",
                            f"producer declared no source for the "
                            f"contract measurement {metric} of "
                            f"dependency {source_task!r}; omission "
                            "never changes enforcement (REV017-001)")
                return ("measurement_source_substituted",
                        f"producer declared source {decls} does not "
                        f"equal the contract source dependency "
                        f"{source_task!r} artifact identity; a "
                        "correct measurement of a substitute source "
                        "never qualifies (REV017-001)")
            matched.update(hits)
            continue
        want_path = spec.get("source_path") or spec.get("input_path")
        want_digest = spec.get("source_sha256") \
            or spec.get("input_sha256")
        if not (isinstance(want_path, str) and want_path.strip()
                and _is_sha256(want_digest)):
            return ("measurement_source_contract_omitted",
                    f"contract measurement {metric} does not bind "
                    "the intended source identity "
                    "(source_path+source_sha256 or source_task); "
                    "failing closed (REV017-001)")
        want_real = _real_source_path(want_path.strip(), artifact_base)
        hits = [d for d in decls if d[0] and d[1] == want_digest.lower()
                and _real_source_path(d[0], artifact_base) == want_real]
        if hits:
            matched.update(hits)
            continue
        if not decls:
            return ("measurement_source_omitted",
                    f"producer declared no source for the contract "
                    f"measurement {metric} of {want_path!r}; "
                    "omission never changes enforcement "
                    "(REV017-001)")
        if any(d[0] is None and d[1] == want_digest.lower()
               for d in decls):
            return ("measurement_source_digest_only",
                    f"producer declared only the digest of contract "
                    f"source {want_path!r} without its path; the "
                    "declared source must equal the contract "
                    "source path+digest (REV017-001)")
        if any(d[0] and d[1] is None
               and _real_source_path(d[0], artifact_base) == want_real
               for d in decls):
            return ("measurement_source_omitted",
                    f"producer declared contract source "
                    f"{want_path!r} without its digest; the "
                    "declared source must equal the contract "
                    "source path+digest (REV017-001)")
        return ("measurement_source_substituted",
                f"producer declared source {decls} does not equal "
                f"the contract source {want_path!r} "
                f"({want_digest.lower()[:12]}...); a correct "
                "measurement of a substitute source never "
                "qualifies the requested task (REV017-001)")
    for decl in decls:
        if decl in matched:
            continue
        return ("measurement_source_substituted",
                f"producer declared an extra/mixed source "
                f"{decl!r} outside the contract source identity; "
                "pooled correct+incorrect producer declarations "
                "are cross-task digest contamination and never "
                "qualify (REV017-001/REV021-004)")
    return None


def _measurement_failure(state, task, out, ev, artifact_base):
    """REV015-001: a plausible-but-incorrect measurement never passes
    on digest alone. The trusted verifier recomputes the metric
    from the source bytes and the claim must equal it exactly; a
    measurement-context artifact with no measurement ({"x": 1})
    fails closed."""
    own_parsed = [parsed for record in [out] + list(ev)
                  for _pre, _p, _d, _data, parsed in
                  _declared_artifact_files(record, artifact_base)
                  if parsed is not None]
    claims = _claimed_measurements([out] + list(ev) + own_parsed)
    materials = _source_materials(state, task, out, ev, artifact_base)
    explicit = any(m["explicit"] for m in materials)
    contract, integrity = _effective_contract(task)
    if integrity:
        return integrity
    # REV017-001: contract source identity is enforced before any
    # recomputation, so a correct measurement of a substitute
    # source is rejected for substitution, never recomputed into a
    # PASS, and omission cannot switch verification off.
    identity_failure = _source_identity_failure(
        state, task, out, ev, artifact_base, contract)
    if identity_failure:
        return identity_failure
    required_metrics = []
    for metric, _spec in _contract_source_specs(contract):
        if metric and metric not in required_metrics:
            required_metrics.append(metric)
    analysis = _is_analysis_task(task)
    out_tokens = _hint_tokens(task={"output": out}) \
        if isinstance(out, dict) else set()
    measuring_hint = bool((_hint_tokens(task=task) | out_tokens)
                          & _MEASUREMENT_HINT_TOKENS) \
        or _type_is_measurement((contract or {}).get("task_type"))
    if measuring_hint and not required_metrics:
        # claiming measurement qualification (task type/title/output
        # kind) without a contract-bound source fails closed, even
        # if the producer-selected source recomputes correctly
        return ("measurement_contract_omitted",
                "measurement qualification claimed without a "
                "pre-declared measurement contract binding the "
                "intended source identity (REV017-001)")
    if not claims and not required_metrics:
        if analysis and (explicit or materials):
            # measurement context with no measurement at all
            for metric in ("functions", "findings", "lines"):
                if any(_recompute_metric(metric, m["data"], m["path"])
                       is not None for m in materials):
                    return ("measurement_missing",
                            f"measurement artifact declares no {metric} "
                            "measurement recomputed from source; a "
                            "generic artifact never qualifies "
                            "(REV015-001)")
            if explicit:
                return ("measurement_missing",
                        "measurement artifact declares no measurement "
                        "recomputed from its declared source "
                        "(REV015-001)")
        if measuring_hint:
            # REV017-001: a measurement task with a generic output
            # and no source declaration never qualifies; the
            # producer cannot switch verification off by omitting
            # the source.
            return ("measurement_contract_omitted",
                    "measurement task declares no measurement "
                    "recomputed from a contract-bound source; a "
                    "generic output never qualifies (REV017-001)")
        return None
    if not materials and not required_metrics:
        if measuring_hint:
            return ("measurement_unverifiable",
                    "claimed measurement cannot be recomputed: no "
                    "contract-bound source was declared, and "
                    "producer omission never changes enforcement "
                    "(REV017-001)")
        return None  # bare count data, no source context to recompute
    for metric in required_metrics:
        if metric not in {m for m, _v in claims}:
            return ("measurement_missing",
                    f"pre-declared measurement {metric} is absent from "
                    "the output artifact (REV015-001)")
    for metric, value in claims:
        if not (explicit or materials or required_metrics):
            continue
        recomputed = []
        for mat in materials:
            val = _recompute_metric(metric, mat["data"], mat["path"])
            if val is not None:
                recomputed.append(val)
        if not recomputed:
            return ("measurement_unverifiable",
                    f"claimed {metric}={value} cannot be recomputed "
                    "from any declared source/dependency artifact; "
                    "digest alone never proves a measurement "
                    "(REV015-001)")
        if any(val != value for val in recomputed):
            return ("measurement_mismatch",
                    f"claimed {metric}={value} != trusted recomputation "
                    f"{sorted(set(recomputed))} from source bytes "
                    "(REV015-001)")
    return None


def _contract_failure(state, task, out, ev, artifact_base, dep_digests):
    """REV015-003: summary (and any contract-declaring) tasks need a
    mandatory pre-declared required-outputs contract, satisfied by
    distinct output artifacts with lineage to the inputs. Omitted
    contract, generic {"v": 1}, upstream digest re-labelled as the
    output digest, and lineage-free artifacts never pass."""
    # REV017-002: enforcement comes from the pre-declared contract
    # (task_type + required_outputs), never from task vocabulary.
    # Vocabulary is only a hint that a contract was required, so
    # "summary" and "synopsis" (abstract/overview/recap/...) are
    # enforced identically and a contract-declaring task is
    # enforced whatever words its title uses.
    contract, integrity = _effective_contract(task)
    if integrity:
        return integrity
    tokens = _hint_tokens(task=task) | (
        _hint_tokens(task={"output": out})
        if isinstance(out, dict) else set())
    deliverable = _type_is_deliverable(
        (contract or {}).get("task_type")) \
        or bool(tokens & _DELIVERABLE_HINT_TOKENS)
    required = (contract or {}).get("required_outputs")
    if deliverable and not required:
        reason = "summary_output_contract_omitted" \
            if "summary" in tokens \
            or (contract or {}).get("task_type") == "summary" \
            else "deliverable_contract_omitted"
        return (reason,
                "deliverable task has no pre-declared "
                "required_outputs contract; the output contract "
                "must be declared in the immutable pre-execution "
                "task contract, distinct from inputs, with "
                "lineage, whatever words the task uses "
                "(REV017-002)")
    if not required:
        return None
    try:
        entries = _validate_required_outputs(required,
                                             operation="verify")
    except InvariantError as e:
        return (e.reason, str(e))
    materials = _source_materials(state, task, out, ev, artifact_base)
    input_digests = set(dep_digests) | {m["digest"] for m in materials
                                        if m["digest"]}
    input_paths = {os.path.realpath(_resolve_artifact_path(
        m["path"], artifact_base)) for m in materials}
    self_files = [(path, digest, data, parsed)
                  for _pre, path, digest, data, parsed in
                  _declared_artifact_files(out, artifact_base)
                  if _is_self_prefix(_pre)]
    lineage = {d.lower() for record in [out] + list(ev)
               for pre, d in _declared_digest_occurrences(record)
               if _is_source_prefix(pre) and _is_sha256(d)}
    for _pre, _p, _d, _data, parsed in _declared_artifact_files(
            out, artifact_base):
        if parsed is not None:
            lineage |= {d for pre, d, _hp in
                        _embedded_digest_claims(parsed)
                        if _is_source_prefix(pre)}
    used = set()
    for entry in entries:
        want_path = entry.get("artifact_path") or entry.get("path")
        chosen = None
        for idx, (path, digest, data, parsed) in enumerate(self_files):
            if idx in used:
                continue
            if want_path and path != want_path and \
                    os.path.basename(path) != os.path.basename(want_path):
                continue
            chosen = (idx, path, digest, data, parsed)
            break
        if chosen is None:
            return ("required_output_missing",
                    f"required output {entry.get('name') or want_path!r} "
                    "has no declared output artifact file; a generic "
                    "output or a bare upstream digest never satisfies "
                    "the pre-declared contract (REV015-003)")
        idx, path, digest, data, parsed = chosen
        used.add(idx)
        if digest in input_digests or os.path.realpath(
                _resolve_artifact_path(path, artifact_base)) \
                in input_paths:
            return ("required_output_not_distinct",
                    "required output artifact is an input/upstream "
                    "artifact; outputs must be distinct from inputs "
                    "(REV015-003)")
        fields = entry.get("fields") or entry.get("required_fields")
        if fields is None:
            metric = entry.get("metric") or entry.get("measurement")
            if metric:
                fields = [metric]
            elif deliverable:
                # a deliverable contract entry with no explicit
                # fields requires the named deliverable field, so
                # a generic {"x": 1} artifact never satisfies it
                # under any synonym (REV017-002)
                name = entry.get("name")
                fields = [name if isinstance(name, str)
                          and name.strip() else "summary"]
            else:
                fields = []
        if fields:
            if not isinstance(parsed, dict):
                return ("required_output_fields_missing",
                        f"required output artifact {path!r} is not a "
                        f"JSON object carrying {list(fields)} "
                        "(REV015-003)")
            present = {_canon_key(k): v for k, v in parsed.items()}
            for field in fields:
                canon = _canon_key(field)
                # metric field aliases satisfy the metric field
                ok = canon in present or any(
                    _METRIC_KEYS.get(k) == _metric_name(field)
                    for k in present)
                if not ok or present.get(canon) is None or (
                        isinstance(present.get(canon), str)
                        and not present[canon].strip()):
                    return ("required_output_fields_missing",
                            f"required output artifact {path!r} lacks "
                            f"required field {field!r}; a generic "
                            "artifact never satisfies the contract "
                            "(REV015-003)")
        want_lineage = entry.get("lineage_sha256") \
            or entry.get("source_sha256")
        if task.get("deps"):
            if not (lineage & set(dep_digests)):
                return ("required_output_lineage_missing",
                        "required output carries no lineage digest "
                        "matching an upstream dependency artifact "
                        "(REV015-003)")
            if digest in lineage:
                return ("required_output_not_distinct",
                        "output artifact digest equals its lineage/"
                        "upstream digest (REV015-003)")
        if want_lineage and _is_sha256(want_lineage) \
                and want_lineage.lower() not in lineage:
            return ("required_output_lineage_missing",
                    "required output lineage does not match the "
                    "pre-declared source digest (REV015-003)")
    return None


_PLACEHOLDERS = {"", "unknown", "none", "null", "tbd", "placeholder",
                 "head", "main", "master", "latest", "n/a", "na", "-"}


def _provenance_fields(records):
    """Canonical provenance field map from provenance records and
    flat declarations anywhere in output/evidence/artifact content."""
    aliases = {
        "kernel_revision": "revision", "kernel_commit": "revision",
        "revision": "revision",
        "git_revision": "revision", "kernel_version": "revision",
        "source_revision": "revision",
        "config_path": "config_path", "kernel_config_path": "config_path",
        "config_sha256": "config_sha256",
        "kernel_config_sha256": "config_sha256",
        "config_digest": "config_sha256",
        "config_name": "config_name", "defconfig": "config_name",
        "config": "config", "kernel_config": "config",
        "arch": "arch", "architecture": "arch", "target_arch": "arch",
        "toolchain": "toolchain", "compiler": "toolchain",
        "cross_compile": "toolchain", "cross_compiler": "toolchain",
        "argv": "argv", "command_argv": "argv", "args": "argv",
        "output_artifact": "output_artifact",
        "kernel_output": "output_artifact",
        "image_path": "output_path", "vmlinux_path": "output_path",
        "output_path": "output_path",
        "image_sha256": "output_sha256",
        "vmlinux_sha256": "output_sha256",
        "output_sha256": "output_sha256",
    }
    fields, conflicts = {}, set()
    def put(name, val):
        if name in fields and fields[name] != val:
            conflicts.add(name)
        fields.setdefault(name, val)
    def scan(container):
        for key, val in container.items():
            canon = _canon_key(key)
            if canon in ("kernel_provenance", "execution_provenance",
                         "provenance", "build_provenance",
                         "kernel_build") and isinstance(val, dict):
                scan(val)
            elif canon in aliases:
                put(aliases[canon], val)
    for record in records:
        for container in _walk_records(record):
            if container is not None:
                scan(container)
    return fields, conflicts


def _kernel_provenance_failure(state, task, evidence, artifact_base):
    """REV015-002/REV016-001/002: a kernel-build PASS needs trusted
    execution provenance -- kernel revision, existing digest-bound
    config file, arch, toolchain, mandatory argv exactly matching
    the executed evidence command, and the existing digest-bound
    output artifact for the compiled target -- and a command that
    actually compiled (never dry-run/touch/question, no-op,
    config-only or inspection-only). Declared provenance alone
    (argv without a qualifying executed command, invented config
    name/digest, arch/toolchain contradicting the command) never
    qualifies: fabricated provenance is not execution."""
    out = task.get("output")
    own_parsed = [parsed for record in [out] + list(evidence or [])
                  for _pre, _p, _d, _data, parsed in
                  _declared_artifact_files(record, artifact_base)
                  if parsed is not None]
    commands = [cmd for e in (evidence or []) if isinstance(e, dict)
                for cmd in _record_commands(e)]
    fields, conflicts = _provenance_fields(
        [out] + list(evidence or []) + own_parsed)
    argv_decl = fields.get("argv")
    # REV016-002: only executed evidence commands can qualify. A
    # declared provenance argv is a claim to be checked against the
    # executed command, never a substitute for one (a dry-run /
    # config-only / generic command plus a fabricated argv for a
    # compilation that never ran must not PASS).
    analyses = [_kernel_command_analysis(c) for c in commands]
    qualifying = [a for a in analyses if a[0] and not a[1] and not a[2]]
    if not qualifying:
        if any(a[1] for a in analyses):
            return ("kernel_dry_run",
                    "kernel-build command is a dry run/touch/question "
                    "(-n/-t/-q/--dry-run/--touch/--question, incl. "
                    "MAKEFLAGS): nothing was compiled "
                    "(REV015-002/REV016-001)")
        if any(a[2] for a in analyses):
            return ("kernel_config_only",
                    "kernel-build command is configuration/inspection-"
                    "only (defconfig/oldconfig/kernelversion): no "
                    "compilation ran (REV015-002/REV016-001)")
        return ("kernel_command_not_relevant",
                "kernel-build task requires a relevant kernel-build "
                "command, generic command does not qualify "
                "(REV013-005)")
    _rel, _dry, _cfg, cmd_argv, cmd_vars, cmd_targets = qualifying[0]
    if conflicts:
        return ("kernel_provenance_conflict",
                f"contradictory kernel provenance fields "
                f"{sorted(conflicts)} (REV015-002)")
    missing = []
    revision = fields.get("revision")
    if not isinstance(revision, str) \
            or revision.strip().lower() in _PLACEHOLDERS \
            or len(revision.strip()) < 4:
        missing.append("kernel revision")
    # config identity: path+digest validated, or digest+name
    config = fields.get("config")
    if isinstance(config, dict):
        for k, v in config.items():
            canon = _canon_key(k)
            if canon in ("path", "config_path"):
                fields.setdefault("config_path", v)
            elif canon in ("sha256", "config_sha256", "digest"):
                fields.setdefault("config_sha256", v)
            elif canon in ("name", "config_name", "defconfig"):
                fields.setdefault("config_name", v)
    elif isinstance(config, str) and config.strip() \
            and config.strip().lower() not in _PLACEHOLDERS:
        fields.setdefault("config_name", config.strip())
    config_sha = fields.get("config_sha256")
    config_path = fields.get("config_path")
    if not _is_sha256(config_sha):
        missing.append("config sha256")
    elif config_path:
        resolved = _resolve_artifact_path(str(config_path), artifact_base)
        _config_data = None
        if os.path.isfile(resolved):
            with open(resolved, "rb") as _f:
                _config_data = _f.read()
        if _config_data is None or hashlib.sha256(
                _config_data).hexdigest() != config_sha.lower():
            return ("kernel_config_identity_mismatch",
                    "declared kernel config file does not match its "
                    "provenance sha256 (REV015-002/REV016-002)")
    else:
        # REV016-002: a config name plus an invented digest, with no
        # existing config file to re-hash, is fabricated provenance.
        missing.append("config file (existing config_path with "
                       "matching sha256)")
    arch = fields.get("arch") or cmd_vars.get("ARCH")
    if not isinstance(arch, str) \
            or arch.strip().lower() in _PLACEHOLDERS:
        missing.append("arch")
    elif cmd_vars.get("ARCH") and arch.strip().lower() != \
            cmd_vars["ARCH"].strip().lower():
        return ("kernel_provenance_conflict",
                f"provenance arch {arch!r} contradicts executed "
                f"command ARCH={cmd_vars['ARCH']!r} (REV016-002)")
    toolchain = fields.get("toolchain") \
        or cmd_vars.get("CROSS_COMPILE") or cmd_vars.get("CC")
    if not isinstance(toolchain, str) \
            or toolchain.strip().lower() in _PLACEHOLDERS:
        missing.append("toolchain")
    else:
        _cross = cmd_vars.get("CROSS_COMPILE")
        _cc = cmd_vars.get("CC")
        _tc = os.path.basename(toolchain.strip())
        if _cross and not (_tc.startswith(_cross)
                           or _cross.startswith(_tc)):
            return ("kernel_provenance_conflict",
                    f"provenance toolchain {toolchain!r} contradicts "
                    f"executed command CROSS_COMPILE={_cross!r} "
                    "(REV016-002)")
        if _cc and os.path.basename(_cc.strip()) != _tc and \
                not _tc.startswith(os.path.basename(_cc.strip())):
            return ("kernel_provenance_conflict",
                    f"provenance toolchain {toolchain!r} contradicts "
                    f"executed command CC={_cc!r} (REV016-002)")
    _defcfg = [t for t in cmd_targets if t.endswith("defconfig")]
    _cfg_name = fields.get("config_name")
    if _defcfg and isinstance(_cfg_name, str) and _cfg_name.strip() \
            and _cfg_name.strip().lower() not in _defcfg:
        return ("kernel_provenance_conflict",
                f"provenance config {_cfg_name!r} contradicts "
                f"executed defconfig target {_defcfg} (REV016-002)")
    if argv_decl is None:
        # REV016-002: argv is mandatory provenance, not optional.
        missing.append("argv (exact executed command argv)")
    if argv_decl is not None:
        if not isinstance(argv_decl, (list, tuple)) or not argv_decl \
                or any(not isinstance(a, str) or not a.strip()
                       for a in argv_decl):
            return ("kernel_argv_malformed",
                    "provenance argv must be a non-empty list of "
                    "strings (REV015-002)")
        cmd_argvs = {tuple(a[3]) for a in qualifying if a[3]}
        # Exact match to the executed qualifying command argv is
        # the consistency requirement (REV016-002); standalone
        # relevance is not re-judged, since tree context may come
        # from a preceding `cd linux-next &&` segment.
        if tuple(str(a) for a in argv_decl) not in cmd_argvs:
            rel, dry, cfg = _kernel_command_analysis(
                [str(a) for a in argv_decl])[:3]
            if dry:
                return ("kernel_dry_run",
                        "provenance argv is a dry run (REV015-002)")
            if cfg or not rel:
                return ("kernel_config_only" if cfg
                        else "kernel_command_not_relevant",
                        "provenance argv is not a kernel compilation "
                        "(REV015-002)")
            return ("kernel_argv_mismatch",
                    "provenance argv does not match the executed "
                    "kernel-build command argv "
                    "(REV015-002/REV016-002)")
    # output artifact: actual built file, digest-bound, distinct
    out_candidates = []
    oa = fields.get("output_artifact")
    if isinstance(oa, dict):
        opath = oa.get("path") or oa.get("artifact_path")
        osha = oa.get("sha256") or oa.get("artifact_sha256")
        if opath:
            out_candidates.append((opath, osha))
    if fields.get("output_path"):
        out_candidates.append((fields["output_path"],
                               fields.get("output_sha256")))
    for record in [out] + list(evidence or []):
        for pre, path, digest, _data, _parsed in \
                _declared_artifact_files(record, artifact_base):
            if _is_self_prefix(pre):
                out_candidates.append((path, digest))
    kernel_names = ("image", "bzimage", "zimage", "vmlinux", "uimage",
                    "fitimage")
    output_ok, output_seen = False, False
    _image_targets = [t for t in cmd_targets if t in (
        "image", "bzimage", "zimage", "vmlinux", "uimage",
        "fitimage")]
    for path, digest in out_candidates:
        if not isinstance(path, str) or not _is_sha256(digest):
            continue
        output_seen = True
        base = os.path.basename(path).lower()
        if not (base in kernel_names or base.endswith(
                (".ko", ".dtb", ".img")) or "image" in base
                or "vmlinux" in base):
            continue
        # REV016-002: the artifact must be the output of the target
        # that was actually compiled (vmlinux target + Image file,
        # modules/dtbs + Image, are fabricated provenance).
        if _image_targets and base not in _image_targets:
            continue
        if not _image_targets and (
                "modules" in cmd_targets or "dtbs" in cmd_targets
                or "dtb" in cmd_targets) and not (
                ("modules" in cmd_targets and base.endswith(".ko"))
                or ({"dtbs", "dtb"} & set(cmd_targets)
                    and base.endswith(".dtb"))):
            continue
        if _is_sha256(config_sha) and digest.lower() == config_sha.lower():
            continue
        resolved = _resolve_artifact_path(path, artifact_base)
        if os.path.isfile(resolved):
            with open(resolved, "rb") as _f:
                data = _f.read()
            if data and hashlib.sha256(data).hexdigest() \
                    == digest.lower():
                output_ok = True
                break
    if not output_ok:
        missing.append("output artifact (built Image/vmlinux/modules "
                       "file with matching sha256)"
                       if not output_seen else
                       "valid kernel output artifact identity")
    if missing:
        return ("kernel_provenance_incomplete",
                "kernel-build PASS lacks trusted execution provenance: "
                + ", ".join(missing)
                + " (kernel revision/config/arch/toolchain/argv/"
                  "output artifact required, "
                  "REV015-002/REV016-002)")
    return None


def _execution_reason(message):
    """Exact reason code for an execution-identity failure
    (REV015-005): same invariant family, distinct reasons."""
    msg = str(message)
    if "exit_code is null" in msg:
        return "exit_code_null"
    if "without exit_code" in msg:
        return "exit_code_missing"
    if "is not integer 0" in msg:
        return "exit_code_not_zero"
    if "success=" in msg:
        return "success_not_true"
    if "command must be" in msg or "command missing" in msg:
        return "command_missing"
    if "failure/not-tested" in msg:
        return "failure_status"
    if "not a pass state" in msg or "not a normalised pass" in msg:
        return "status_not_pass"
    if "not a valid execution status" in msg:
        return "status_malformed"
    if "provider" in msg:
        return "provider_not_qualifying"
    if "carries error" in msg:
        return "record_carries_error"
    if "no meaningful execution identity" in msg:
        return "execution_identity_missing"
    return "evidence_execution_identity"



def validate_task_artifacts(state, task, output=None, evidence=None,
                            artifact_base=None):
    """REV012-001/002 + IV-017 atomic artifact-identity validation:
    every declaration occurrence (duplicates included), transitive
    dependency artifacts, summary/source linkage for output AND
    evidence, and cross-record self-identity agreement."""
    out = task.get("output") if output is None else output
    ev = task.get("evidence") or [] if evidence is None else evidence
    for record in [out] + list(ev):
        failure = _nonfinite_failure(record)
        if failure:
            raise InvariantError("I02", failure)
    failure = artifact_failure(out, artifact_base)
    if failure:
        raise InvariantError("I02", failure)
    _SELF = ("artifact", "summary", "output", "result", "deliverable")
    def _self(pre):
        return pre in _SELF or _is_self_prefix(pre)
    self_by_record = []
    for record in [out] + list(ev):
        occurrences = _declared_digest_occurrences(record)
        for prefix, digest in occurrences:
            if not _is_sha256(digest):
                raise InvariantError(
                    "I02", f"{prefix} digest {digest!r} is not a sha256 "
                           "digest (IV-017)")
        self_digests = {digest.lower() for prefix, digest in occurrences
                        if _self(prefix)}
        if len(self_digests) > 1:
            raise InvariantError(
                "I02", "inconsistent self artifact identities "
                       f"{sorted(d[:12] for d in self_digests)}: "
                       "artifact/summary/output digests must agree "
                       "(REV012-002/IV-017)")
        self_by_record.append(self_digests)
    # Cross-record: evidence self identity must equal output self
    # identity whenever both declare one (any self prefix, IV-017).
    out_self = self_by_record[0]
    for ev_self in self_by_record[1:]:
        if out_self and ev_self and out_self != ev_self:
            raise InvariantError(
                "I02", "evidence artifact identity does not equal output "
                       "artifact identity: inconsistent output/evidence/"
                       "actual-artifact identities (REV012-002/IV-017)")
    for item in ev:
        failure = artifact_failure(item, artifact_base)
        if failure:
            raise InvariantError("I02", f"evidence artifact: {failure}")
    # Transitive dependency closure (IV-017): a corrupted grandparent
    # artifact invalidates the dependent, not only direct deps.
    dep_digests, seen, stack = set(), set(), list(task.get("deps", []) or [])
    while stack:
        dep_id = stack.pop()
        if dep_id in seen:
            continue
        seen.add(dep_id)
        dep = state.get("tasks", {}).get(dep_id)
        if dep is None:
            continue
        stack.extend(dep.get("deps", []) or [])
        failure = artifact_failure(dep.get("output"), artifact_base)
        if failure:
            raise InvariantError(
                "I02", f"dependency {dep_id} artifact invalidated: "
                       f"{failure} (dependents cannot verify on a "
                       "corrupted upstream artifact, REV012-001/IV-017)")
        for item in dep.get("evidence") or []:
            failure = artifact_failure(item, artifact_base)
            if failure:
                raise InvariantError(
                    "I02", f"dependency {dep_id} evidence artifact "
                           f"invalidated: {failure}")
        dep_digests |= _task_artifact_digests(dep)
    def _is_source(prefix):
        return _is_source_prefix(prefix)
    # REV015-001: an explicit source file declaration (path+digest,
    # digest-validated above) is a legitimate source binding for
    # trusted recomputation even without a dependency task; a bare
    # source digest with neither dependency nor file still fails.
    _explicit_source_digests = {
        digest for record in [out] + list(ev)
        for pre, _path, digest, _data, _parsed in
        _declared_artifact_files(record, artifact_base)
        if _is_source(pre)}
    # REV017-001: the contract-bound source digest is a known
    # identity, so a digest-only declaration of it reaches the
    # exact measurement_source_digest_only attribution instead of
    # a generic linkage failure
    _contract_for_linkage, _integrity_for_linkage = \
        _effective_contract(task)
    if _contract_for_linkage:
        for _metric, _spec in _contract_source_specs(
                _contract_for_linkage):
            _digest = _spec.get("source_sha256") \
                or _spec.get("input_sha256")
            if _is_sha256(_digest):
                _explicit_source_digests.add(_digest.lower())
    for record in [out] + list(ev):
        for _pre, _path, _d, _data, _parsed in \
                _declared_artifact_files(record, artifact_base):
            if _parsed is not None:
                _explicit_source_digests |= {
                    digest for pre, digest, has_path in
                    _embedded_digest_claims(_parsed)
                    if _is_source(pre) and has_path}
    for record in [out] + list(ev):
        for prefix, digest in _declared_digest_occurrences(record):
            if _is_source(prefix):
                if digest.lower() not in dep_digests \
                        and digest.lower() not in _explicit_source_digests:
                    raise InvariantError(
                        "I02", f"summary linkage broken: declared "
                               f"{prefix}_sha256 {digest.lower()[:12]}... "
                               "does not match any dependency artifact "
                               "digest (REV012-002/IV-017)",
                        reason="summary_linkage_broken",
                        task_id=task.get("id"))
    # REV014-002/REV012-002 remaining: a summary must have its OWN
    # distinct output artifact. Reusing the upstream analysis file as
    # the summary artifact, or supplying only the upstream digest
    # with no output file, never qualifies.
    out_source = {d.lower() for pre, d in _declared_digest_occurrences(out)
                  if _is_source(pre)}
    out_self_files = {(pre, d.lower()) for pre, _path, d, _c
                      in _artifact_declarations(out) if _self(pre)}
    out_self = {d for _pre, d in out_self_files}
    if task.get("deps") and out_self & dep_digests:
        raise InvariantError(
            "I02", "summary reuses the upstream artifact as its own "
                   "output artifact: a distinct output artifact is "
                   "required (REV014-002)",
            reason="required_output_not_distinct",
            task_id=task.get("id"))
    if out_source:
        if not out_self_files:
            raise InvariantError(
                "I02", "summary supplies only the upstream digest "
                       "without its own output artifact file "
                       "(REV014-002)",
                reason="required_output_missing",
                task_id=task.get("id"))
        if out_self & out_source:
            raise InvariantError(
                "I02", "summary output artifact digest equals the "
                       "upstream source digest: distinct output "
                       "artifact required (REV014-002)",
                reason="required_output_not_distinct",
                task_id=task.get("id"))
    # Embedded claims: a digest embedded in the artifact file's own
    # JSON content must equal the actual upstream artifact digest
    # (source claims) or the artifact's own digest (bare self claims);
    # a syntactically valid but incorrect embedded digest never
    # supports qualification (REV014-002).
    for record in [out] + list(ev):
        for _pre, own_digest, parsed in _declared_artifact_contents(
                record, artifact_base):
            if parsed is None:
                continue
            for prefix, digest, has_path in _embedded_digest_claims(parsed):
                if _is_source(prefix):
                    if digest not in dep_digests \
                            and digest not in _explicit_source_digests:
                        raise InvariantError(
                            "I02", f"embedded {prefix}_sha256 "
                                   f"{digest[:12]}... in artifact "
                                   "content does not equal any actual "
                                   "upstream artifact digest "
                                   "(REV014-002)",
                            reason="embedded_source_digest_mismatch",
                            task_id=task.get("id"))
                elif _self(prefix) and digest != own_digest:
                    # IV-AURA-4: a sibling path to a different file
                    # does not excuse an embedded self digest that
                    # is not this artifact's own digest.
                    raise InvariantError(
                        "I02", f"embedded {prefix}_sha256 "
                               f"{digest[:12]}... does not equal the "
                               "artifact's actual digest (REV014-002)",
                        reason="embedded_self_digest_mismatch",
                        task_id=task.get("id"))
    # REV015-001 trusted measurement recomputation + REV015-003
    # pre-declared summary output contract, enforced at complete,
    # verify, status and audit alike.
    for _failure in (_measurement_failure(state, task, out, ev,
                                           artifact_base),
                     _contract_failure(state, task, out, ev,
                                       artifact_base, dep_digests)):
        if _failure:
            raise InvariantError("I02", _failure[1], reason=_failure[0],
                                 task_id=task.get("id"),
                                 from_status=task.get("status"))
    return True


def _evidence_core_hash(item):
    """Execution-identity core (IV-AURA-8): stale-evidence detection
    is over what was executed (result/mode/command/exit/success,
    provider identities, declared artifact digests, nested execution
    identity), NOT annotations. Relabelling stale evidence with a
    new id/note/timestamp therefore cannot restore verified after a
    criteria change; genuinely new execution evidence can."""
    if not isinstance(item, dict):
        return _hash(item)
    command = item.get("command")
    if isinstance(command, str):
        command = " ".join(command.strip().split()).rstrip(";")
    core = {"result": _norm_status(item.get("result")),
            "dependency_mode": item.get("dependency_mode").strip().lower()
            if isinstance(item.get("dependency_mode"), str) else None,
            "command": command,
            "exit_code": item.get("exit_code"),
            "success": item.get("success"),
            "providers": sorted({str(_provider_identity(prov))
                                 for prov in _record_providers(item)}),
            "artifact_digests": sorted(
                d.lower() for _pre, d in
                _declared_digest_occurrences(item) if _is_sha256(d))}
    execution = item.get("execution")
    if isinstance(execution, dict):
        core["execution"] = _evidence_core_hash(execution)
    return _hash(core)


def _legacy_evidence_core_hash(item):
    core = {k: v for k, v in item.items()
            if k not in EVIDENCE_BINDING_FIELDS}
    return _hash(core)


def _stamp_evidence(state, task, evidence, preserve_criteria=False):
    """Validate + server-stamp evidence bindings. Caller-supplied bindings
    that disagree with the task are rejected, never trusted."""
    evidence = list(evidence)
    if any(not isinstance(e, dict) for e in evidence):
        raise InvariantError("I02", "evidence items must be objects")
    stamped = []
    for item in evidence:
        e = copy.deepcopy(item)
        bindings = {"output_hash": task.get("output_hash"),
                    "contract_id": task.get("contract_id"),
                    "task_id": task.get("id"),
                    "attempt": task.get("attempts"),
                    "lease_generation": task.get("completed_lease_generation",
                                                  task.get("lease_generation"))}
        if not preserve_criteria or "criteria_hash" not in e:
            bindings["criteria_hash"] = state.get("criteria_hash")
        if not preserve_criteria or "criteria_version" not in e:
            bindings["criteria_version"] = state.get("criteria_version", 1)
        for key, want in bindings.items():
            if key in e and e[key] != want:
                raise InvariantError(
                    "I02", f"evidence {key} {e[key]!r} does not bind to "
                           f"this task/attempt ({want!r})")
            e[key] = want
        if "dependency_mode" not in e:
            e["dependency_mode"] = "unknown"
        stamped.append(e)
    return stamped


def _qualifying_evidence(state, task):
    """Evidence items that completely qualify this exact attempt."""
    stale = set(task.get("stale_evidence_hashes") or [])
    out = []
    for e in task.get("evidence", []) or []:
        if not isinstance(e, dict):
            continue
        if _norm_status(e.get("result")) not in PASS_STATES \
                or _execution_identity_failure(e):
            continue
        if not isinstance(e.get("dependency_mode"), str) \
                or e["dependency_mode"].strip().lower() not in ("real", "mock"):
            continue
        if e.get("output_hash") != task.get("output_hash"):
            continue
        if e.get("attempt") != task.get("attempts"):
            continue
        if e.get("lease_generation") != task.get("completed_lease_generation"):
            continue
        if e.get("contract_id") != task.get("contract_id"):
            continue
        if e.get("task_id") != task.get("id"):
            continue
        if e.get("criteria_hash") != state.get("criteria_hash"):
            continue
        if e.get("criteria_version") != state.get("criteria_version", 1):
            continue
        if _evidence_core_hash(e) in stale or \
                _legacy_evidence_core_hash(e) in stale:
            continue
        out.append(e)
    return out


def _validate_chain(state, task, chain, anchor):
    """REV008-003: evidence chain must be non-empty and complete: contiguous
    sequence, intact hash links, matching the anchored head/count (so
    truncation is detected), and containing submitted+claimed+completed
    events bound to this task, attempt, lease generation and output."""
    if not isinstance(chain, list) or not chain:
        raise InvariantError("I02", "evidence chain is empty; an emptied "
                                     "chain never qualifies")
    if not isinstance(anchor, dict) or not _is_int(anchor.get("count")) \
            or not isinstance(anchor.get("head_hash"), str):
        raise InvariantError("I02", "evidence chain anchor missing")
    prev = "0" * 64
    for i, entry in enumerate(chain, start=1):
        if not isinstance(entry, dict):
            raise InvariantError("I02", "evidence chain entry is not an object")
        body = {k: v for k, v in entry.items() if k != "hash"}
        if entry.get("seq") != i or entry.get("prev_hash") != prev \
                or _hash(body) != entry.get("hash"):
            raise InvariantError("I02", f"evidence chain broken at seq {i}")
        prev = entry["hash"]
    if anchor["count"] != len(chain) or anchor["head_hash"] != prev:
        raise InvariantError(
            "I02", "evidence chain truncated/extended: anchor "
                   f"count={anchor['count']} head={anchor['head_hash'][:12]} "
                   f"!= chain count={len(chain)} head={prev[:12]}")
    tid = task.get("id")
    submitted = claimed = completed = None
    for entry in chain:
        detail = entry.get("detail") or {}
        if entry.get("event") in ("workflow_submitted", "task_submitted") \
                and (entry.get("task_id") == task.get("contract_id")
                     or tid in (detail.get("tasks") or [])
                     or entry.get("task_id") == tid):
            submitted = entry
        if entry.get("task_id") != tid:
            continue
        if entry.get("event") == "claimed" \
                and detail.get("attempt") == task.get("attempts") \
                and detail.get("lease_generation") == \
                task.get("completed_lease_generation"):
            claimed = entry
        if entry.get("event") == "completed" \
                and detail.get("output_hash") == task.get("output_hash") \
                and detail.get("attempt") == task.get("attempts") \
                and detail.get("lease_generation") == \
                task.get("completed_lease_generation"):
            completed = entry
    if completed is not None:
        # Evidence identity across the I09 cycle (packet010): completed
        # hashes plus each later evidence_added event's hashes, in chain
        # order, must reconstruct exactly the task's current evidence.
        # Appending evidence outside the chain (or dropping it) fails.
        detail = completed.get("detail") or {}
        chain_hashes = list(detail.get("evidence_hashes") or [])
        for entry in chain:
            if entry.get("seq", 0) <= completed.get("seq", 0):
                continue
            if entry.get("task_id") == tid \
                    and entry.get("event") == "evidence_added":
                chain_hashes += list(
                    (entry.get("detail") or {}).get("evidence_hashes") or [])
        if chain_hashes != [_hash(e) for e in (task.get("evidence") or [])]:
            raise InvariantError(
                "I02", "evidence chain hashes do not reconstruct task "
                       "evidence (completed + evidence_added != current)")
        # A verified event blocks re-verification of this attempt unless
        # a later criteria_changed event invalidated it (I09); two
        # verified events with no intervening criteria change, and any
        # rejected/cancelled event, remain inconsistent.
        pending_verified = False
        for entry in chain:
            if entry.get("seq", 0) <= completed.get("seq", 0):
                continue
            if entry.get("event") in ("criteria_changed",
                                      "artifact_invalidated"):
                # REV015-004: a persisted invalidation event is what
                # permits a later fresh-review verified event for
                # the same attempt; without it, re-verification of
                # a verified attempt remains inconsistent.
                pending_verified = False
                continue
            detail = entry.get("detail") or {}
            if entry.get("task_id") == tid and entry.get("event") in (
                    "rejected", "cancelled", "verified") and detail.get(
                    "attempt", task.get("attempts")) == task.get("attempts"):
                if entry["event"] == "verified" and not pending_verified:
                    pending_verified = True
                    continue
                raise InvariantError(
                    "I02", f"evidence chain has later {entry['event']} event "
                           "for this attempt; state/chain inconsistent")
    if submitted is None or claimed is None or completed is None:
        raise InvariantError(
            "I02", "evidence chain incomplete for this attempt: submitted/"
                   "claimed/completed events bound to attempt, lease "
                   "generation and output hash are required")
    maker = identity_closure(state, task.get("assignee") or "",
                             task.get("maker_identities") or ())
    if _norm(claimed.get("agent_id") or "") not in maker \
            or _norm(completed.get("agent_id") or "") not in maker:
        raise InvariantError("I02", "evidence chain maker does not match "
                                     "task assignee principal")



def observe_artifact_invalidations(state, artifact_base=None):
    """REV015-004: artifact invalidation is persisted, never
    temporary. When a done/verified task's artifact (or a transitive
    dependency's) no longer matches its declared identity, record a
    persisted invalidation event, bump the task's invalidation and
    evidence generations, and return it to awaiting-fresh-review.
    Restoring the original bytes afterwards does NOT restore
    verified: only a fresh review (new decision bound to the new
    generation) can. Returns newly invalidated task ids."""
    failures = {}
    for task in list(state.get("tasks", {}).values()):
        if task.get("status") not in ("done", "verified"):
            continue
        try:
            validate_task_artifacts(state, task,
                                    artifact_base=artifact_base)
            _scf = _source_change_failure(state, task, artifact_base)
            if _scf:
                raise InvariantError("I02", _scf[1], reason=_scf[0],
                                     task_id=task.get("id"),
                                     from_status=task.get("status"))
        except InvariantError as e:
            failures[task.get("id")] = e
    newly = []
    for tid, error in failures.items():
        task = state["tasks"][tid]
        reason = getattr(error, "reason", None) or "artifact_invalidated"
        if task.get("stale_artifact") and task.get("status") == "done" \
                and task.get("invalidated_reason") == str(error):
            continue  # already persisted for this exact invalidation
        previous = task.get("status")
        task["invalidation_generation"] = \
            task.get("invalidation_generation", 0) + 1
        task["evidence_generation"] = \
            task.get("evidence_generation", 0) + 1
        task["stale_artifact"] = True
        task["invalidated_reason"] = str(error)
        if getattr(error, "reason", None) == \
                "source_changed_since_completion":
            task["invalidated_source_snapshot"] = _source_snapshot(
                state, task, task.get("output"),
                task.get("evidence") or [], artifact_base)
        task["recorded_status"] = previous
        if previous == "verified":
            task["status"] = "done"
            task["verdict"] = None
        task["compatibility_review"] = None
        event = {"task_id": tid,
                 "invalidation_generation":
                     task["invalidation_generation"],
                 "evidence_generation": task["evidence_generation"],
                 "previous_status": previous,
                 "code": getattr(error, "code", "I02"),
                 "reason": reason, "message": str(error)}
        state.setdefault("invalidation_events", []).append(event)
        newly.append(tid)
    return newly


# --- REV029-001 probe: pre-implementation confirmation gate -------
# Exact REV029-001 definition is pending intake and is NOT invented
# here. Adversarial probing of the previous convention (a "confirm"
# dependency task completed with arbitrary output, gated only by a
# driver-side file-existence check) found: empty/forged/rejected
# confirmation text and confirmation bound to a different contract
# hash all authorised implementation, and persisted across restart.
# The gate below is the class fix: when the immutable contract
# declares confirmation_required, implementation may be claimed,
# completed and approved only while a confirmation record exists
# that is (a) recorded by a registered human/approver principal
# (privileged registration needs admin authority), (b) explicitly
# confirmed=True with a non-empty statement, (c) bound to this
# task's contract hash and the CURRENT criteria hash+version, and
# (d) not made by the maker/claimer principal (alias-resolved).
# A criteria change therefore stales every prior confirmation and
# re-confirmation is required; a file on disk, a confirm-task
# output, or a boolean asserted by the maker never authorises.
# Identity is caller-asserted, as everywhere in AURA (verifier_id
# likewise); what is enforced is registration, role, separation,
# binding and persistence -- not human authentication.

def _confirmation_required(state, task):
    contract, integrity = _effective_contract(task)
    if integrity:
        return None, integrity
    return bool((contract or {}).get("confirmation_required")), None


def confirmation_failure(state, task, claimer_id=None):
    """None when the task may proceed; else (reason, message).
    Tasks whose contract does not declare the gate are unaffected
    (explicit opt-in, like human_approval_required)."""
    required, integrity = _confirmation_required(state, task)
    if integrity:
        return integrity
    if not required:
        return None
    records = state.get("confirmations")
    if records is None:
        records = {}
    if not isinstance(records, dict):
        return ("confirmation_malformed",
                "persisted confirmation records are malformed; "
                "failing closed (REV029-001 probe)")
    maker = identity_closure(
        state, task.get("assignee") or "",
        task.get("maker_identities") or ()) \
        if task.get("assignee") else set()
    if claimer_id is not None:
        maker = maker | identity_closure(state, claimer_id)
    saw_stale = False
    saw_self = False
    for rec in records.values():
        if not isinstance(rec, dict) \
                or rec.get("task_id") != task.get("id"):
            continue
        if rec.get("confirmed") is not True \
                or not isinstance(rec.get("statement"), str) \
                or not rec["statement"].strip() \
                or rec.get("statement_hash") != _hash(rec["statement"]) \
                or rec.get("task_contract_hash") \
                != task.get("task_contract_hash"):
            continue
        if rec.get("criteria_hash") != state.get("criteria_hash") \
                or rec.get("criteria_version") \
                != state.get("criteria_version", 1):
            saw_stale = True
            continue
        approver = rec.get("approver")
        info = state.get("agents", {}).get(
            _canon(state, approver)) if _identity_ok(approver) else None
        if not isinstance(info, dict) or info.get("revoked") \
                or not isinstance(info.get("role"), str) \
                or info["role"].strip().lower() not in HUMAN_ROLES:
            continue
        if identity_closure(state, approver) & maker:
            saw_self = True
            continue
        return None
    if saw_self and not saw_stale:
        return ("confirmation_self",
                "confirmation was made by the maker/claimer "
                "principal; self-confirmation never authorises "
                "implementation (REV029-001 probe)")
    if saw_stale:
        return ("confirmation_stale",
                "confirmation is bound to superseded criteria; "
                "re-confirmation under the current criteria "
                "hash+version is required before implementation "
                "(REV029-001 probe)")
    return ("confirmation_missing",
            "contract requires confirmation before implementation "
            "and no valid confirmation record bound to this "
            "contract hash and current criteria exists "
            "(REV029-001 probe)")


def record_confirmation(state, task_id, approver_id, statement,
                        confirmed=None,
                        expected_contract_hash=None,
                        expected_criteria_hash=None,
                        expected_criteria_version=None,
                        decision_id=None):
    """Record a bound confirmation; raises InvariantError and
    mutates nothing on any failure. Returns the record."""
    if not isinstance(task_id, str) or not task_id:
        raise InvariantError(
            "I03", f"malformed task id {task_id!r}",
            reason="confirmation_malformed",
            operation="record_confirmation")
    task = state.get("tasks", {}).get(task_id)
    if task is None:
        raise InvariantError(
            "I03", f"unknown task {task_id}",
            reason="confirmation_malformed",
            operation="record_confirmation", task_id=task_id)
    if task.get("status") in TERMINAL:
        raise InvariantError(
            "I05", f"task {task_id} is {task.get('status')} "
                   "(terminal); confirmation cannot authorise it",
            reason="confirmation_terminal",
            operation="record_confirmation", task_id=task_id)
    required, integrity = _confirmation_required(state, task)
    if integrity:
        raise InvariantError(
            "I02", integrity[1], reason=integrity[0],
            operation="record_confirmation", task_id=task_id)
    if not required:
        raise InvariantError(
            "I01", "task contract does not declare "
                   "confirmation_required; a confirmation record "
                   "cannot invent a gate the contract did not "
                   "declare (REV029-001 probe)",
            reason="confirmation_not_declared",
            operation="record_confirmation", task_id=task_id)
    if confirmed is not True:
        raise InvariantError(
            "I01", "confirmation requires confirmed=True exactly; "
                   "absent/false/rejected confirmation never "
                   "authorises implementation (REV029-001 probe)",
            reason="confirmation_not_confirmed",
            operation="record_confirmation", task_id=task_id)
    if not isinstance(statement, str) or not statement.strip():
        raise InvariantError(
            "I01", "confirmation statement must be non-empty; an "
                   "empty confirmation never authorises "
                   "implementation (REV029-001 probe)",
            reason="confirmation_empty",
            operation="record_confirmation", task_id=task_id)
    if not _is_sha256(expected_contract_hash) \
            or expected_contract_hash.lower() \
            != (task.get("task_contract_hash") or ""):
        raise InvariantError(
            "I02", "confirmation contract-hash binding mismatch: "
                   "confirmation for a different contract never "
                   "authorises this task (REV029-001 probe)",
            reason="confirmation_contract_mismatch",
            operation="record_confirmation", task_id=task_id)
    if expected_criteria_hash != state.get("criteria_hash") \
            or not _is_int(expected_criteria_version) \
            or expected_criteria_version \
            != state.get("criteria_version", 1):
        raise InvariantError(
            "I09", "confirmation criteria binding mismatch: "
                   "stale confirmation under superseded criteria "
                   "never authorises implementation "
                   "(REV029-001 probe)",
            reason="confirmation_stale",
            operation="record_confirmation", task_id=task_id)
    approver = _registered_role(
        state, approver_id, HUMAN_ROLES, what="confirmation approver")
    maker = identity_closure(
        state, task.get("assignee") or "",
        task.get("maker_identities") or ()) \
        if task.get("assignee") else set()
    if identity_closure(state, approver_id) & maker:
        raise InvariantError(
            "I01", "confirmation approver is the maker principal; "
                   "self-confirmation never authorises "
                   "implementation (REV029-001 probe)",
            reason="confirmation_self",
            operation="record_confirmation", task_id=task_id)
    if not _identity_ok(decision_id):
        raise InvariantError(
            "I02", "confirmation requires a unique decision_id",
            reason="confirmation_malformed",
            operation="record_confirmation", task_id=task_id)
    decision_id = _norm(decision_id)
    for registry in ("confirmations", "decisions", "human_decisions"):
        existing = state.get(registry)
        if existing is not None and not isinstance(existing, dict):
            raise InvariantError(
                "I01", f"persisted {registry} records malformed",
                reason="confirmation_malformed",
                operation="record_confirmation", task_id=task_id)
        if decision_id in {_norm(k) for k in (existing or {})}:
            raise InvariantError(
                "I02", f"decision_id {decision_id!r} already used; "
                       "confirmation identity must be unique",
                reason="confirmation_duplicate",
                operation="record_confirmation", task_id=task_id)
    record = {"decision_id": decision_id, "task_id": task_id,
              "contract_id": task.get("contract_id"),
              "task_contract_hash": task.get("task_contract_hash"),
              "criteria_hash": state.get("criteria_hash"),
              "criteria_version": state.get("criteria_version", 1),
              "approver": approver, "confirmed": True,
              "statement": statement,
              "statement_hash": _hash(statement)}
    state.setdefault("confirmations", {})[decision_id] = record
    return copy.deepcopy(record)


def accept_task(state, task_id, verifier_id, approve, reason="",
                expected_task_id=None, expected_contract_id=None,
                expected_output_hash=None, expected_attempt=None,
                expected_lease_generation=None,
                expected_criteria_hash=None, expected_criteria_version=None,
                expected_evidence_generation=None,
                human_approver=None, human_approved=None,
                human_approval_required=None, decision_id=None,
                evidence_chain=None, evidence_anchor=None,
                require_chain=False, now=None, artifact_base=None):
    """ONE authoritative atomic acceptance operation (REV008).

    Validates everything before mutating; on InvariantError the task is
    unchanged. Returns the task dict (live reference into state)."""
    if not isinstance(approve, bool):
        raise InvariantError("I01", "approve must be boolean, not "
                                    + repr(approve))
    if not isinstance(task_id, str) or not task_id:
        raise InvariantError(
            "I03", f"malformed task id {task_id!r}: task ids are "
                   "non-empty strings (REV024-002 adjacent)")
    task = state.get("tasks", {}).get(task_id)
    if task is None:
        raise InvariantError("I03", f"unknown task {task_id}")
    if task.get("status") == "cancelled":
        raise InvariantError("I05", f"task {task_id} is cancelled (terminal)")
    if task.get("status") != "done":
        raise InvariantError("I02", f"task not awaiting verification: "
                                    f"{task.get('status')}")
    # --- task/contract/attempt/output/lease binding: ALWAYS ---
    # REV009-001: a review binding captured for one task/contract can never
    # be reused for another, even with identical output/attempt/lease.
    if not isinstance(expected_task_id, str) or not expected_task_id.strip():
        raise InvariantError("I02", "binding required: expected_task_id "
                                     "must always be supplied")
    if expected_task_id != task_id:
        raise InvariantError("I02", "review binding is for a different task")
    if not isinstance(expected_contract_id, str) \
            or not expected_contract_id.strip():
        raise InvariantError("I02", "binding required: expected_contract_id "
                                     "must always be supplied")
    if expected_contract_id != task.get("contract_id"):
        raise InvariantError("I02", "review binding is for a different contract")
    if not isinstance(expected_output_hash, str) \
            or not expected_output_hash.strip():
        raise InvariantError("I02", "binding required: expected_output_hash "
                                     "must always be supplied")
    if not _is_int(expected_attempt):
        raise InvariantError("I02", "binding required: expected_attempt "
                                     "must always be supplied as an integer")
    if not _is_int(expected_lease_generation):
        raise InvariantError("I02", "binding required: "
                                     "expected_lease_generation must always "
                                     "be supplied as an integer")
    if expected_output_hash != task.get("output_hash"):
        raise InvariantError("I02", "obsolete review: output changed")
    if expected_attempt != task.get("attempts"):
        raise InvariantError("I02", "obsolete review: attempt changed")
    if expected_lease_generation != task.get("completed_lease_generation"):
        raise InvariantError("I02", "obsolete review: lease generation changed")
    if _hash(task.get("output")) != task.get("output_hash"):
        raise InvariantError("I02", "output hash tampered")
    # --- dependencies (I03) ---
    for dep_id in task.get("deps", []):
        dep = state.get("tasks", {}).get(dep_id)
        if dep is None or dep.get("status") != "verified":
            raise InvariantError("I03", f"dependency not verified: {dep_id}", reason="dependency_not_verified", operation="verify", task_id=task_id, from_status=task.get("status"), to_status="verified" if approve else "rejected")
    # --- contract/criteria binding ---
    contract_id = task.get("contract_id")
    if not isinstance(contract_id, str) or not contract_id.strip():
        raise InvariantError("I02", "task has no contract binding")
    version = state.get("criteria_version", 1)
    if not _is_int(version) or version < 1:
        raise InvariantError("I09", "criteria_version is not a positive "
                                     "integer (tampered?)")
    if state.get("criteria_hash") != _hash(state.get("criteria", [])):
        raise InvariantError("I09", "criteria hash does not match criteria")
    binding = state.get("criteria_binding")
    if binding is None and version > 1:
        raise InvariantError("I09", "criteria binding missing at version "
                                     f"{version} (deleted/tampered?)")
    if binding is not None and binding != _criteria_binding(
            state.get("criteria", []), version):
        raise InvariantError("I09", "criteria version tampered: binding "
                                     "mismatch")
    # GOV-EVIDENCE-011 / REV009-005: the COMPLETE binding is mandatory.
    # The legacy five-field binding (task/contract/output/attempt/lease)
    # must FAIL: criteria hash+version, evidence generation and a
    # unique decision_id are always required, for approve and reject.
    if not isinstance(expected_criteria_hash, str) \
            or not expected_criteria_hash.strip():
        raise InvariantError("I09", "binding required: "
                                     "expected_criteria_hash must always "
                                     "be supplied (five-field legacy "
                                     "binding is obsolete)")
    if expected_criteria_hash != state.get("criteria_hash"):
        raise InvariantError("I09", "criteria hash binding mismatch", reason="criteria_hash_binding_mismatch", operation="verify", task_id=task_id, from_status=task.get("status"), to_status="verified" if approve else "rejected")
    if not _is_int(expected_criteria_version):
        raise InvariantError("I09", "binding required: "
                                     "expected_criteria_version must "
                                     "always be supplied as an integer")
    if expected_criteria_version != version:
        raise InvariantError("I09", "criteria version binding mismatch", reason="criteria_version_binding_mismatch", operation="verify", task_id=task_id, from_status=task.get("status"), to_status="verified" if approve else "rejected")
    if not _is_int(expected_evidence_generation):
        raise InvariantError("I09", "binding required: "
                                     "expected_evidence_generation must "
                                     "always be supplied as an integer")
    if expected_evidence_generation != task.get("evidence_generation", 0):
        raise InvariantError(
            "I09", "obsolete decision: evidence generation changed "
                   "since review/human approval")
    if not _identity_ok(decision_id):
        raise InvariantError("I02", "binding required: a unique "
                                     "decision_id must always be supplied")
    # IV-018: decision identity is canonical (case/zero-width/unicode
    # variants are the SAME decision, never a fresh one).
    decision_id = _norm(decision_id)
    decisions = state.get("decisions")
    if decisions is not None and not isinstance(decisions, dict):
        raise InvariantError("I02", "persisted decision records malformed")
    if decision_id in {_norm(k) for k in (decisions or {})}:
        raise InvariantError(
            "I02", f"decision_id {decision_id!r} already used: decision "
                   "identity must be unique, reuse is rejected")
    human_decisions = state.get("human_decisions")
    if human_decisions is not None and not isinstance(human_decisions, dict):
        raise InvariantError("I01", "persisted human-decision records malformed")
    if decision_id in {_norm(k) for k in (human_decisions or {})}:
        raise InvariantError(
            "I01", f"decision_id {decision_id!r} already used by a "
                   "human decision: reuse is rejected")
    # IV-021: the anchored chain is an independent decision registry;
    # deleting decision records from state cannot resurrect an id
    # the chain already recorded (restart replay).
    for entry in evidence_chain or []:
        if not isinstance(entry, dict):
            continue
        detail = entry.get("detail") or {}
        recorded = [detail.get("decision_id")]
        for rec_key in ("decision_record", "human_decision_record"):
            rec = detail.get(rec_key)
            if isinstance(rec, dict):
                recorded.append(rec.get("decision_id"))
        if decision_id in {_norm(x) for x in recorded if _identity_ok(x)}:
            raise InvariantError(
                "I02", f"decision_id {decision_id!r} already recorded "
                       "in the evidence chain: reuse is rejected (IV-021)")
    # --- principal + independent review (001) ---
    # REV015-005 exact attribution: self-approval is checked before
    # reviewer-role authorisation, so a maker verifying their own
    # work is rejected for self-approval, never concealed behind a
    # same-family role rejection.
    maker_closure = identity_closure(state, task.get("assignee") or "",
                                     task.get("maker_identities") or ())
    verifier_closure = identity_closure(state, verifier_id)
    if verifier_closure & maker_closure:
        raise InvariantError("I01", "self-approval forbidden: verifier is "
                                     "the maker principal (alias-resolved)",
                             reason="self_approval", operation="verify",
                             task_id=task_id,
                             from_status=task.get("status"),
                             to_status="verified" if approve else "rejected")
    verifier = _registered_role(state, verifier_id, REVIEWER_ROLES)
    canons = set(_agent_sets(state))
    if len(verifier_closure & canons) > 1 or len(maker_closure & canons) > 1:
        raise InvariantError("I01", "alias collision in registry: principal "
                                     "identity is ambiguous")
    # --- human acceptance flags: one coordinate format (006) ---
    task_human_required = task.get("human_approval_required", False)
    if not isinstance(task_human_required, bool):
        raise InvariantError("I01", "task human_approval_required must be "
                                     "boolean")
    if human_approval_required is not None:
        if not isinstance(human_approval_required, bool):
            raise InvariantError("I01", "human_approval_required must be "
                                         "boolean")
        if human_approval_required != task_human_required:
            raise InvariantError("I01", "contradictory human-approval flags: "
                                         "caller requirement != task contract")
    if human_approved is not None and not isinstance(human_approved, bool):
        raise InvariantError("I01", "human_approved must be boolean")
    human = None
    if human_approver is not None:
        human = _registered_role(state, human_approver, HUMAN_ROLES,
                                 what="human approver")
        if identity_closure(state, human_approver) & maker_closure:
            raise InvariantError("I01", "human approver is the maker principal")
        if identity_closure(state, human_approver) & verifier_closure:
            raise InvariantError("I01", "human approver must be distinct "
                                         "from the independent reviewer")
    if approve:
        _conf_failure = confirmation_failure(state, task)
        if _conf_failure:
            raise InvariantError(
                "I01", _conf_failure[1], reason=_conf_failure[0],
                operation="verify", task_id=task_id,
                from_status=task.get("status"), to_status="verified")
        if human_approved is False:
            raise InvariantError("I01", "contradictory human-approval flags: "
                                         "human_approved=false cannot approve")
        if task_human_required:
            if human_approved is not True or human is None:
                raise InvariantError("I01", "human acceptance required: "
                                             "human_approved=true and a named "
                                             "human approver are required")
        elif human_approved is True and human is None:
            raise InvariantError("I01", "human_approved=true without a named "
                                         "human approver")
        elif human is not None and human_approved is not True:
            raise InvariantError("I01", "human approver named without "
                                         "human_approved=true")
        # --- qualifying execution (005) ---
        failure = output_failure(task.get("output"))
        if failure:
            raise InvariantError("I02", "provider-failure output cannot be "
                                         f"verified: {failure}")
        # --- artifact identity (REV012-001/002): re-validate the
        # actual files NOW, not the digest claimed at submission; a
        # corrupted/swapped artifact or corrupted dependency blocks
        # final verification and invalidates dependents.
        validate_task_artifacts(state, task, artifact_base=artifact_base)
        _scf = _source_change_failure(state, task, artifact_base)
        if _scf:
            raise InvariantError(
                "I02", _scf[1], reason=_scf[0], operation="verify",
                task_id=task_id, from_status=task.get("status"),
                to_status="verified")
        # REV013-005: all provider identities anywhere (output +
        # evidence, outer and nested) must agree and be real.
        _embedded = [parsed for record in
                     [task.get("output")] + list(task.get("evidence") or [])
                     for _pre, _own, parsed in
                     _declared_artifact_contents(record, artifact_base)
                     if parsed is not None]
        _pf = provider_agreement_failure(
            [task.get("output")] + list(task.get("evidence") or [])
            + _embedded)
        if _pf:
            raise InvariantError("I10", _pf)
        # --- evidence completeness (002/003) ---
        evidence = task.get("evidence") or []
        if require_chain:
            _validate_chain(state, task, evidence_chain, evidence_anchor)
        if evidence or not require_chain:
            if not evidence:
                raise InvariantError("I02", "verified requires evidence")
            for e in evidence:
                if not isinstance(e, dict):
                    raise InvariantError("I02", "evidence items must be objects")
                if _norm_status(e.get("result")) not in PASS_STATES:
                    raise InvariantError(
                        "I02", f"evidence result {e.get('result')!r} is "
                               "not a normalised pass state")
                _ef = _execution_identity_failure(e)
                if _ef:
                    raise InvariantError(
                        "I02", "contradictory/incomplete evidence cannot "
                               f"qualify (REV010-002): {_ef}",
                        reason=_execution_reason(_ef),
                        operation="verify", task_id=task_id,
                        from_status=task.get("status"),
                        to_status="verified")
                if e.get("output_hash") not in (None, task.get("output_hash")):
                    raise InvariantError("I02", "evidence bound to another output")
            qualifying = _qualifying_evidence(state, task)
            compat_ok = False
            if task.get("stale_criteria"):
                compat = task.get("compatibility_review") or {}
                compat_ok = (
                    compat.get("criteria_hash") == state.get("criteria_hash")
                    and compat.get("criteria_version") == version
                    and compat.get("attempt") == task.get("attempts")
                    and compat.get("output_hash") == task.get("output_hash")
                    and compat.get("lease_generation")
                    == task.get("completed_lease_generation")
                    and compat.get("evidence_generation")
                    == task.get("evidence_generation", 0)
                    and compat.get("evidence_hashes") == [
                        _hash(e) for e in (task.get("evidence") or [])]
                    and isinstance(compat.get("reason"), str)
                    and compat["reason"].strip()
                    and compat.get("by")
                    and not (identity_closure(state, compat["by"])
                             & maker_closure))
                if not qualifying and not compat_ok:
                    raise InvariantError(
                        "I09", "stale evidence cannot restore verified after "
                               "criteria change; add new criteria-bound "
                               "evidence or a non-maker compatibility review")
            if not qualifying and not compat_ok:
                raise InvariantError(
                    "I02", "no complete qualifying evidence bound to output, "
                           "attempt, lease generation, contract and criteria")
            if task.get("requires_real"):
                # REV010-002: real qualification is explicit and
                # complete -- full execution identity, dependency_mode
                # real, and provider never mock/synthetic (a mock
                # provider relabelled dependency_mode=real is still
                # mock). Compat-reviewed stale evidence must meet the
                # same bar; there is no bare-label fallback pool.
                pool = qualifying or [
                    e for e in evidence
                    if not _execution_identity_failure(e)
                    and isinstance(e.get("dependency_mode"), str)
                    and e["dependency_mode"].strip().lower() == "real"]
                if not any(isinstance(e.get("dependency_mode"), str)
                           and e["dependency_mode"].strip().lower() == "real"
                           and _provider_norm(e) not in ("mock", "synthetic")
                           for e in pool):
                    raise InvariantError(
                        "I10", "mock/synthetic evidence cannot satisfy "
                               "real requirement (REV010-002)",
                        reason="mock_evidence_cannot_satisfy_real",
                        operation="verify", task_id=task_id,
                        from_status=task.get("status"),
                        to_status="verified")
                out = task.get("output")
                if isinstance(out, dict) and _provider_norm(out) in \
                        ("mock", "synthetic"):
                    raise InvariantError(
                        "I10", "mock/synthetic provider cannot satisfy "
                               "real requirement (REV010-002)")
                # IV-020: mocklike provider ANYWHERE (nested execution,
                # steps, output sub-records) never satisfies real.
                for record in list(pool) + [out]:
                    if any(_provider_is_mocklike(prov)
                           for prov in _record_providers(record)):
                        raise InvariantError(
                            "I10", "mock/synthetic provider (nested or "
                                   "adjacent form) cannot satisfy real "
                                   "requirement (IV-020)")
                # REV013-005 task-specific execution relevance: a
                # generic no-op command proves nothing real, and a
                # kernel-build task requires a relevant kernel-build
                # command in its qualifying evidence.
                _commands = [cmd for e in pool
                             for cmd in _record_commands(e)]
                if not any(not _is_noop_command(c) for c in _commands):
                    raise InvariantError(
                        "I10", "generic no-op command cannot satisfy "
                               "real requirement (REV013-005)",
                        reason="noop_command_cannot_satisfy_real",
                        operation="verify", task_id=task_id,
                        from_status=task.get("status"),
                        to_status="verified")
                if _task_is_kernel_build(task) or (
                        _task_is_compilation(task) and any(
                            _is_inspection_command(c)
                            for e in pool for c in _record_commands(e))):
                    _kf = _kernel_provenance_failure(
                        state, task, pool, artifact_base)
                    if _kf:
                        raise InvariantError(
                            "I10", _kf[1], reason=_kf[0],
                            operation="verify", task_id=task_id,
                            from_status=task.get("status"),
                            to_status="verified")
        else:
            # Engine path: the complete hash-chained log is the evidence;
            # a real requirement still needs real task evidence.
            if task.get("requires_real"):
                raise InvariantError(
                    "I10", "real requirement needs real evidence, chain alone "
                           "does not qualify")
            if task.get("stale_criteria"):
                raise InvariantError("I09", "criteria-stale task cannot be "
                                             "verified on chain evidence alone")
    if approve and (_task_is_kernel_build(task) or (
            _task_is_compilation(task) and any(
                _is_inspection_command(c)
                for e in (task.get("evidence") or [])
                if isinstance(e, dict)
                for c in _record_commands(e)))) \
            and not task.get("requires_real"):
        _kf = _kernel_provenance_failure(
            state, task, task.get("evidence") or [], artifact_base)
        if _kf:
            raise InvariantError(
                "I10", _kf[1], reason=_kf[0], operation="verify",
                task_id=task_id, from_status=task.get("status"),
                to_status="verified")
    # --- all validation passed: mutate atomically ---
    # REV010-004/REV009-005: independently persisted unique decision
    # record bound to the full snapshot; when human approval is
    # required (or a human approver is named) a separate human-decision
    # record is persisted too. Engine mirrors both into the chain.
    snapshot = {"decision_id": decision_id, "task_id": task_id,
                "contract_id": contract_id,
                "criteria_hash": state.get("criteria_hash"),
                "criteria_version": version,
                "evidence_generation": task.get("evidence_generation", 0),
                "output_hash": task.get("output_hash"),
                "attempt": task.get("attempts"),
                "lease_generation":
                    task.get("completed_lease_generation"),
                "verifier": verifier, "approve": approve,
                "invalidation_generation":
                    task.get("invalidation_generation", 0),
                "human_approver": human,
                "human_approved": human_approved if approve else None,
                "human_approval_required": task_human_required}
    state.setdefault("decisions", {})[decision_id] = dict(snapshot)
    if approve and (task_human_required or human is not None):
        state.setdefault("human_decisions", {})[decision_id] = {
            **snapshot, "human": human}
    task["status"] = "verified" if approve else "rejected"
    if not approve:
        task["rejected_output_hash"] = task.get("output_hash")
    task["verdict"] = {"by": verifier, "approve": approve, "reason": reason,
                       "task_id": task_id,
                       "evidence_generation":
                           task.get("evidence_generation", 0),
                       "attempt": task.get("attempts"),
                       "output_hash": task.get("output_hash"),
                       "lease_generation":
                           task.get("completed_lease_generation"),
                       "contract_id": contract_id,
                       "criteria_hash": state.get("criteria_hash"),
                       "criteria_version": version,
                       "human_approver": human,
                       "decision_id": decision_id,
                       "human_approved": human_approved if approve else None,
                       "invalidation_generation":
                           task.get("invalidation_generation", 0)}
    task["criteria_version"] = version
    task["criteria_hash"] = state.get("criteria_hash")
    if approve:
        task["stale_criteria"] = False
        task["stale_evidence_hashes"] = []
        # REV015-004: fresh review after a persisted invalidation
        # clears the stale flag; the generation stays as history and
        # the decision record above is bound to it.
        task["stale_artifact"] = False
        task["invalidated_reason"] = None
        # REV016-003: fresh review re-binds the source snapshot to
        # the source bytes it actually reviewed.
        if task.get("source_snapshot") is not None:
            task["source_snapshot"] = _source_snapshot(
                state, task, task.get("output"),
                task.get("evidence") or [], artifact_base)
        task["invalidated_source_snapshot"] = None
    return task


def _validate_criteria(criteria):
    """IV-023: criteria is a list/tuple of non-empty strings; a bare
    string is type confusion, never iterated into characters."""
    if criteria is None:
        return []
    if isinstance(criteria, str) or not isinstance(criteria, (list, tuple)):
        raise InvariantError("I09", "criteria must be a list of strings")
    out = []
    for item in criteria:
        if not _identity_ok(item):
            raise InvariantError(
                "I09", "criteria items must be non-empty strings")
        out.append(item)
    return out


def new_state(budget_limit=0, criteria=None, admin_id="admin"):
    criteria = _validate_criteria(criteria)
    state = {
        "tasks": {}, "agents": {}, "idempotency": {},
        "decisions": {}, "human_decisions": {}, "confirmations": {},
        "budget_limit": budget_limit, "budget_used": 0,
        "criteria": criteria, "criteria_hash": _hash(criteria),
        "criteria_version": 1,
        "criteria_binding": _criteria_binding(criteria, 1),
    }
    ensure_admin(state, admin_id)
    return state


class InvariantMachine:
    def __init__(self, state=None, clock=time.time, admin_id="admin",
                 artifact_base=None):
        self.state = state if state is not None else new_state(
            admin_id=admin_id)
        self.clock = clock
        self.artifact_base = artifact_base
        # Admin authority is bootstrapped only at init (REV010-005).
        self.admin_id = ensure_admin(self.state, admin_id)
        self.state.setdefault("decisions", {})
        self.state.setdefault("human_decisions", {})
        self.state.setdefault("confirmations", {})

    # -- persistence (I07/I08/I09 survive restart) -------------------------
    def to_dict(self):
        return copy.deepcopy(self.state)

    @classmethod
    def from_dict(cls, data, clock=time.time):
        state = copy.deepcopy(data)
        for key, default in new_state().items():
            state.setdefault(key, default)
        if "criteria_binding" not in data \
                and state.get("criteria_version", 1) == 1:
            # Legacy migration only at version 1; a deleted binding at
            # version > 1 is tamper evidence and is never recomputed
            # (IV-009), so accept/check_state flag it.
            state["criteria_binding"] = _criteria_binding(
                state.get("criteria", []), 1)
        elif "criteria_binding" not in data:
            state.pop("criteria_binding", None)
        return cls(state, clock=clock)

    # -- helpers ------------------------------------------------------------
    def _task(self, task_id):
        if not isinstance(task_id, str) or not task_id:
            raise InvariantError(
                "I03", f"malformed task id {task_id!r}: task ids "
                       "are non-empty strings (REV024-002 adjacent)")
        t = self.state["tasks"].get(task_id)
        if t is None:
            raise InvariantError("I03", f"unknown task {task_id}")
        return t

    def _check_deps(self, t):
        for d in t["deps"]:
            dep = self.state["tasks"].get(d)
            if dep is None or dep["status"] != "verified":
                raise InvariantError("I03", f"dependency not verified: {d}", reason="dependency_not_verified", operation="claim", task_id=t.get("id"), from_status=t.get("status"), to_status="running")

    def _check_not_cancelled(self, t):
        if t["status"] == "cancelled":
            raise InvariantError("I05", f"task {t['id']} is cancelled (terminal)")

    # -- transitions ----------------------------------------------------------
    def register_agent(self, agent_id, aliases=(), role=None,
                       authority=None):
        return register_principal(self.state, agent_id, aliases, role,
                                  authority=authority)

    def revoke_agent(self, agent_id, authority=None):
        return revoke_principal(self.state, agent_id, authority=authority)

    def _require_registered(self, agent_id, roles=None):
        return _registered_role(self.state, agent_id, roles)

    def submit(self, task_id, role, deps=(), idempotency_key=None,
               requires_real=None, contract_id=None,
               human_approval_required=None, required_outputs=None,
               output_contract=None, measurement=None, title=None,
               task_type=None, outcome=None, task_contract=None,
               acceptance_criteria=None, confirmation_required=None):
        if (requires_real is not None
                and not isinstance(requires_real, bool)) \
                or (human_approval_required is not None
                    and not isinstance(human_approval_required,
                                       bool)) \
                or (confirmation_required is not None
                    and not isinstance(confirmation_required, bool)):
            raise InvariantError(
                "I02", "requires_real/human_approval_required/"
                       "confirmation_required must be boolean")
        if not _identity_ok(task_id) or not _identity_ok(role):
            raise InvariantError(
                "I02", "task_id and role must be non-empty identities "
                       "(IV-018/023)")
        if isinstance(deps, str) or not isinstance(deps, (list, tuple)) \
                or any(not _identity_ok(d) for d in deps):
            raise InvariantError(
                "I03", "deps must be a list of task ids (IV-023)")
        if len(deps) != len(set(deps)) or task_id in deps:
            raise InvariantError(
                "I03", "deps must not contain duplicates or the "
                       "task itself; self/duplicate dependency "
                       "never qualifies",
                reason="dependency_malformed", operation="submit",
                task_id=task_id, to_status="pending")
        if contract_id is not None and not _identity_ok(contract_id):
            raise InvariantError("I02", "contract_id must be a non-empty identity")
        contract_id = contract_id or task_id
        # REV015-003/001: output contract + measurement spec are
        # pre-declared at submit time and bound into idempotency.
        if required_outputs is not None and output_contract is not None \
                and required_outputs != output_contract:
            raise InvariantError(
                "I02", "contradictory required_outputs/output_contract "
                       "declarations (REV015-003)",
                reason="output_contract_conflict", operation="submit",
                task_id=task_id, to_status="pending")
        # REV017-001/002: build the immutable pre-execution task
        # contract now (task_type + required outputs + source-bound
        # measurement); vocabulary only hints that it is required.
        contract = _build_task_contract(
            task_id=task_id, title=title,
            task_type=task_type if task_type is not None else outcome,
            required_outputs=required_outputs
            if required_outputs is not None else output_contract,
            measurement=measurement, task_contract=task_contract,
            artifact_base=self.artifact_base, operation="submit",
            deps=list(deps),
            acceptance_criteria=acceptance_criteria,
            requires_real=requires_real,
            human_approval_required=human_approval_required,
            confirmation_required=confirmation_required)
        required_outputs = contract["required_outputs"]
        measurement = contract["measurement"]
        requires_real = contract["requires_real"]
        human_approval_required = contract["human_approval_required"]
        acceptance_criteria = contract["acceptance_criteria"]
        confirmation_required = bool(
            contract.get("confirmation_required"))
        payload = {"task_id": task_id, "role": role, "deps": list(deps),
                   "requires_real": requires_real,
                   "contract_id": contract_id,
                   "human_approval_required": human_approval_required,
                   "title": title,
                   "acceptance_criteria": acceptance_criteria,
                   "task_contract": contract,
                   "required_outputs": required_outputs,
                   "measurement": measurement}
        if confirmation_required:
            # Only when declared: legacy idempotency payloads
            # (no gate declared) keep their exact hash.
            payload["confirmation_required"] = True
        if idempotency_key is not None:
            seen = self.state["idempotency"].get(idempotency_key)
            if seen is not None:
                if seen["payload_hash"] != _hash(payload):
                    raise InvariantError(
                        "I08", f"idempotency key {idempotency_key} reused "
                               "with a different payload",
                        reason="idempotency_payload_conflict",
                        operation="submit", task_id=task_id,
                        to_status="pending")
                return copy.deepcopy(self.state["tasks"][seen["task_id"]])
        if task_id in self.state["tasks"]:
            raise InvariantError("I08", f"duplicate task {task_id}")
        for d in deps:
            if d not in self.state["tasks"]:
                raise InvariantError("I03", f"unknown dependency {d}")
        t = {"id": task_id, "role": role, "deps": list(deps),
             "status": "pending", "assignee": None, "output": None,
             "output_hash": None, "evidence": [], "attempts": 0,
             "lease_expires": None, "lease_generation": 0,
             "completed_lease_generation": None, "maker_identities": [],
             "contract_id": contract_id,
             "criteria_hash": self.state.get("criteria_hash"),
             "criteria_version": self.state.get("criteria_version", 1),
             "human_approval_required": human_approval_required,
             "confirmation_required": confirmation_required,
             "requires_real": requires_real,
             "acceptance_criteria": acceptance_criteria,
             "rejected_output_hash": None, "reassessment": None,
             "title": title,
             "task_type": contract["task_type"],
             "task_contract": copy.deepcopy(contract),
             "task_contract_hash": _hash(contract),
             "required_outputs": required_outputs,
             "measurement": measurement,
             "invalidation_generation": 0, "stale_artifact": False,
             "invalidated_reason": None,
             "source_snapshot": None,
             "invalidated_source_snapshot": None,
             "verdict": None, "stale_criteria": False,
             "stale_evidence_hashes": [], "compatibility_review": None,
             "evidence_generation": 0}
        self.state["tasks"][task_id] = t
        if idempotency_key is not None:
            self.state["idempotency"][idempotency_key] = {
                "payload_hash": _hash(payload), "task_id": task_id}
        return copy.deepcopy(t)

    def record_confirmation(self, task_id, approver_id, statement,
                            **binding):
        return record_confirmation(
            self.state, task_id, approver_id, statement, **binding)

    def claim(self, task_id, agent_id, role, lease_seconds=300,
              reassessment=None):
        observe_artifact_invalidations(self.state, self.artifact_base)
        t = self._task(task_id)
        self._check_not_cancelled(t)
        if t["role"] != role:
            raise InvariantError("I04", f"role mismatch: need {t['role']}")
        # IV-005: finite positive lease; maker must be a registered
        # principal whose registered role matches the task role.
        if isinstance(lease_seconds, bool) \
                or not isinstance(lease_seconds, (int, float)) \
                or not math.isfinite(lease_seconds) or lease_seconds <= 0:
            raise InvariantError("I04", "lease_seconds must be finite positive")
        maker = _registered_role(self.state, agent_id, {t["role"]},
                                 code="I04", what="maker")
        reviewer = self.state.get("criteria_reviewed_by")
        if reviewer and identity_closure(self.state, agent_id) & \
                identity_closure(self.state, reviewer):
            raise InvariantError(
                "I09", "criteria-change reviewer cannot make work under "
                       "the criteria they reviewed (IV-007)")
        self._check_deps(t)
        _conf = confirmation_failure(self.state, t, claimer_id=agent_id)
        if _conf:
            raise InvariantError(
                "I01", _conf[1], reason=_conf[0], operation="claim",
                task_id=t.get("id"), from_status=t.get("status"),
                to_status="running")
        # REV012-001: a corrupted dependency artifact invalidates
        # dependents before work even starts on them.
        for dep_id in t["deps"]:
            dep = self.state["tasks"][dep_id]
            failure = artifact_failure(dep.get("output"),
                                       self.artifact_base)
            if failure:
                raise InvariantError(
                    "I02", f"dependency {dep_id} artifact invalidated: "
                           f"{failure}")
        now = self.clock()
        status = t["status"]
        expired = status == "running" and t.get("lease_expires") is not None \
            and isinstance(t["lease_expires"], (int, float)) \
            and math.isfinite(t["lease_expires"]) and t["lease_expires"] < now
        if expired:
            status = "ready"
        if status == "rejected" and (not reassessment
                                     or reassessment == t.get("reassessment")):
            raise InvariantError(
                "I06", "rejected task requires a new reassessment "
                       "before re-claim")
        if status not in CLAIMABLE:
            raise InvariantError("I04", f"task not claimable: {t['status']}")
        # all validation passed: mutate
        if expired:
            t["lease_generation"] = t.get("lease_generation", 0) + 1
        if status == "rejected":
            t["reassessment"] = reassessment
        t["status"] = "running"
        t["assignee"] = maker
        t["maker_identities"] = sorted(identity_closure(self.state, agent_id))
        t["attempts"] += 1
        t["lease_generation"] = t.get("lease_generation", 0) + 1
        t["completed_lease_generation"] = None
        t["compatibility_review"] = None
        t["source_snapshot"] = None
        t["invalidated_source_snapshot"] = None
        t["contract_id"] = t.get("contract_id") or task_id
        t["criteria_hash"] = self.state.get("criteria_hash")
        t["criteria_version"] = self.state.get("criteria_version", 1)
        # A fresh attempt claimed under the current criteria is not
        # haunted by the previous attempt's criteria invalidation
        # (lease-expired/rejected stale task reclaimed after its
        # dependency re-verified); a later change_criteria while
        # running re-marks it stale.
        t["stale_criteria"] = False
        t["stale_evidence_hashes"] = []
        t["lease_expires"] = now + lease_seconds
        return copy.deepcopy(t)

    def _validate_completion(self, t, agent_id, lease_generation):
        if t["status"] != "running":
            raise InvariantError("I05", f"stale completion: task is {t['status']}")
        if not _is_int(lease_generation) \
                or lease_generation != t.get("lease_generation"):
            raise InvariantError(
                "I04", "lease generation mismatch: expired/superseded "
                       "worker cannot complete this attempt")
        maker = identity_closure(self.state, t.get("assignee") or "",
                                 t.get("maker_identities") or ())
        if _norm(agent_id) not in maker:
            raise InvariantError("I04", "only assignee may complete")
        assignee_info = self.state.get("agents", {}).get(
            _canon(self.state, t.get("assignee") or ""))
        if isinstance(assignee_info, dict) and assignee_info.get("revoked"):
            raise InvariantError("I04", "revoked maker cannot complete")
        exp = t.get("lease_expires")
        if exp is not None and (isinstance(exp, bool)
                                or not isinstance(exp, (int, float))
                                or not math.isfinite(exp)
                                or exp < self.clock()):
            raise InvariantError("I04", "lease expired/invalid", reason="lease_expired", operation="complete", task_id=t.get("id"), from_status=t.get("status"), to_status="done")

    def heartbeat(self, task_id, agent_id, lease_generation=None,
                  extend_seconds=300):
        if isinstance(extend_seconds, bool) \
                or not isinstance(extend_seconds, (int, float)) \
                or not math.isfinite(extend_seconds) or extend_seconds <= 0:
            raise InvariantError("I04", "extend_seconds must be finite positive")
        t = self._task(task_id)
        self._check_not_cancelled(t)
        self._validate_completion(t, agent_id, lease_generation)
        t["lease_expires"] = self.clock() + extend_seconds
        return copy.deepcopy(t)

    def complete(self, task_id, agent_id, output, evidence=(),
                 lease_generation=None):
        observe_artifact_invalidations(self.state, self.artifact_base)
        t = self._task(task_id)
        self._check_not_cancelled(t)
        self._validate_completion(t, agent_id, lease_generation)
        self._check_deps(t)
        _conf = confirmation_failure(self.state, t)
        if _conf:
            raise InvariantError(
                "I01", _conf[1], reason=_conf[0],
                operation="complete", task_id=t.get("id"),
                from_status=t.get("status"), to_status="done")
        if t.get("rejected_output_hash") is not None \
                and _hash(output) == t["rejected_output_hash"]:
            raise InvariantError(
                "I06", "resubmitted output is identical to rejected output")
        # IV-006: stamp/validate evidence BEFORE mutating the task, so a
        # failure leaves the running attempt untouched.
        probe = dict(t, output_hash=_hash(output),
                     completed_lease_generation=t.get("lease_generation"))
        stamped = _stamp_evidence(self.state, probe, list(evidence))
        # REV012-001/002: declared artifact identity must match the
        # actual bytes at complete; summary linkage must match the
        # dependency artifact. Failure leaves the attempt untouched.
        validate_task_artifacts(self.state, t, output=output,
                                evidence=stamped,
                                artifact_base=self.artifact_base)
        # REV016-003: stamp the completion-time source snapshot
        # server-side; the maker cannot declare it away.
        t["source_snapshot"] = _source_snapshot(
            self.state, t, output, stamped, self.artifact_base)
        t["invalidated_source_snapshot"] = None
        t["output"] = copy.deepcopy(output)
        t["output_hash"] = probe["output_hash"]
        t["completed_lease_generation"] = t.get("lease_generation")
        t["evidence"] = stamped
        t["evidence_generation"] = t.get("evidence_generation", 0) + 1
        t["compatibility_review"] = None
        if t.get("stale_criteria") \
                or t.get("criteria_hash") != self.state.get("criteria_hash") \
                or t.get("criteria_version") != \
                self.state.get("criteria_version", 1):
            # REV010-001/REV009-005: produced under superseded criteria.
            # Adjacent probe: a running task invalidated by
            # change_criteria carries stale_criteria with no stale
            # evidence snapshot yet; evidence stamped at complete
            # under the new criteria must not qualify by itself --
            # fresh evidence or a compatibility review is required.
            t["stale_criteria"] = True
            t["stale_evidence_hashes"] = [
                _evidence_core_hash(e) for e in stamped]
            t["verdict"] = None
        t["status"] = "done"
        t["lease_expires"] = None
        return copy.deepcopy(t)

    def verify(self, task_id, verifier_id, approve, reason="", **binding):
        """Delegates to the authoritative atomic accept_task (REV008).
        REV015-004: observed artifact invalidation is persisted
        before acceptance, so a binding captured before the
        invalidation is obsolete and restoring bytes cannot restore
        verified without this fresh review."""
        observe_artifact_invalidations(self.state, self.artifact_base)
        binding["artifact_base"] = self.artifact_base
        try:
            task = accept_task(self.state, task_id, verifier_id, approve,
                               reason=reason, **binding)
        except InvariantError as e:
            e.operation = e.operation or "verify"
            e.task_id = e.task_id or task_id
            raise
        return copy.deepcopy(task)

    accept = verify

    def add_evidence(self, task_id, agent_id, evidence):
        """Maker adds (new) evidence to a done task, e.g. after I09
        invalidation. Whether it qualifies is decided at verify()."""
        t = self._task(task_id)
        self._check_not_cancelled(t)
        if t["status"] != "done":
            raise InvariantError("I02", f"task not awaiting verification: {t['status']}")
        maker = identity_closure(self.state, t.get("assignee") or "",
                                 t.get("maker_identities") or ())
        if _norm(agent_id) not in maker:
            raise InvariantError("I04", "only assignee may add evidence")
        evidence = list(evidence)
        if not evidence or any(not isinstance(e, dict) for e in evidence):
            raise InvariantError("I02", "evidence must be a non-empty list of objects")
        # IV-AURA-8: criteria binding is always server-stamped at
        # submission; a caller-supplied criteria hash/version that
        # disagrees with current criteria is rejected, never
        # preserved as trusted.
        stamped = _stamp_evidence(self.state, t, evidence)
        validate_task_artifacts(self.state, t,
                                evidence=list(t.get("evidence") or [])
                                + stamped,
                                artifact_base=self.artifact_base)
        # REV016-003: new evidence may add source materials, but it
        # never re-stamps an existing source digest: a source that
        # changed since completion stays changed.
        _snap = _snapshot_map(t.get("source_snapshot")) or {}
        for _entry in _source_snapshot(
                self.state, t, t.get("output"),
                list(t.get("evidence") or []) + stamped,
                self.artifact_base):
            _snap.setdefault(_entry["path"], _entry["sha256"])
        t["source_snapshot"] = [
            {"path": _path, "sha256": _snap[_path]}
            for _path in sorted(_snap)]
        t.setdefault("evidence", []).extend(stamped)
        # REV013-001: fresh evidence stamped under the CURRENT
        # criteria rebinds the task snapshot to that criteria, so the
        # ordinary acceptance_binding(task) helper produces the
        # correct binding automatically (a binding captured before
        # the revision stays stale and is still rejected).
        if any(e.get("criteria_hash") == self.state.get("criteria_hash")
               and e.get("criteria_version")
               == self.state.get("criteria_version", 1) for e in stamped):
            t["criteria_hash"] = self.state.get("criteria_hash")
            t["criteria_version"] = self.state.get("criteria_version", 1)
        t["evidence_generation"] = t.get("evidence_generation", 0) + 1
        # REV009-005: fresh evidence obsoletes any prior criteria decision.
        t["compatibility_review"] = None
        return copy.deepcopy(t)

    def compatibility_review(self, task_id, reviewer_id, reason=""):
        """Authorised non-maker review that existing output/evidence is
        compatible with the CURRENT criteria (I09 alternative to new
        evidence). Bound to criteria, attempt, output and lease generation;
        a later criteria change or retry voids it. Does not itself verify."""
        t = self._task(task_id)
        self._check_not_cancelled(t)
        if t["status"] != "done" or not t.get("stale_criteria"):
            raise InvariantError("I09", "compatibility review only for a "
                                         "criteria-invalidated done task")
        reviewer = self._require_registered(reviewer_id, roles=REVIEWER_ROLES)
        maker = identity_closure(self.state, t.get("assignee") or "",
                                 t.get("maker_identities") or ())
        if identity_closure(self.state, reviewer_id) & maker:
            raise InvariantError("I09", "compatibility reviewer is the maker")
        if not _identity_ok(reason):
            raise InvariantError("I09", "compatibility review requires a reason")
        t["compatibility_review"] = {
            "by": reviewer, "reason": reason.strip(),
            "criteria_hash": self.state.get("criteria_hash"),
            "criteria_version": self.state.get("criteria_version", 1),
            "attempt": t.get("attempts"),
            "output_hash": t.get("output_hash"),
            "lease_generation": t.get("completed_lease_generation"),
            "contract_id": t.get("contract_id"),
            "evidence_generation": t.get("evidence_generation", 0),
            "evidence_hashes": [_hash(e) for e in (t.get("evidence") or [])]}
        # REV013-001: compatibility review under current criteria
        # rebinds the task snapshot for the ordinary helper.
        t["criteria_hash"] = self.state.get("criteria_hash")
        t["criteria_version"] = self.state.get("criteria_version", 1)
        return copy.deepcopy(t)

    def cancel(self, task_id, agent_id="orchestrator"):
        t = self._task(task_id)
        if t["status"] in TERMINAL:
            raise InvariantError("I05", f"cannot cancel terminal task: {t['status']}")
        t["status"] = "cancelled"
        t["lease_expires"] = None
        t["lease_generation"] = t.get("lease_generation", 0) + 1
        t["verdict"] = {"by": _canon(self.state, agent_id),
                        "approve": False, "reason": "cancelled"}
        return copy.deepcopy(t)

    def spend(self, amount):
        if isinstance(amount, bool) or not isinstance(amount, (int, float)) \
                or not math.isfinite(amount):
            raise InvariantError("I07", "budget spend must be a finite number")
        if amount < 0:
            raise InvariantError("I07", "budget spend cannot be negative")
        for k in ("budget_used", "budget_limit"):
            val = self.state.get(k)
            if isinstance(val, bool) or not isinstance(val, (int, float)) \
                    or not math.isfinite(val):
                raise InvariantError("I07", f"{k} is not a finite number")
        if self.state["budget_used"] + amount > self.state["budget_limit"]:
            raise InvariantError("I07", "budget exceeded; stop/escalate", reason="budget_exceeded", operation="spend")
        self.state["budget_used"] += amount
        return self.state["budget_used"]

    def change_criteria(self, new_criteria, reviewed_by=None, weakened=False, implementer=None):
        new_criteria = _validate_criteria(new_criteria)
        if not isinstance(weakened, bool):
            raise InvariantError("I09", "weakened must be boolean (IV-023)")
        if _hash(new_criteria) == self.state["criteria_hash"]:
            return self.state["criteria_version"]  # no-op, not a change
        if reviewed_by is not None and not _identity_ok(reviewed_by):
            raise InvariantError("I09", "criteria reviewer must be a named identity")
        if implementer is not None and not _identity_ok(implementer):
            raise InvariantError("I09", "implementer must be a named identity")
        reviewer = self._require_registered(reviewed_by, roles=REVIEWER_ROLES) if reviewed_by else None
        if not reviewer:
            raise InvariantError(
                "I09", "criteria change requires independent review")
        makers = set()
        for t in self.state["tasks"].values():
            if t.get("assignee"):
                makers |= identity_closure(self.state, t["assignee"],
                                           t.get("maker_identities") or ())
        if implementer:
            makers |= identity_closure(self.state, implementer)
        if identity_closure(self.state, reviewed_by) & makers:
            raise InvariantError(
                "I09", "criteria reviewer is the implementer/assignee")
        self.state["criteria"] = new_criteria
        self.state["criteria_hash"] = _hash(new_criteria)
        self.state["criteria_version"] += 1
        self.state["criteria_binding"] = _criteria_binding(
            new_criteria, self.state["criteria_version"])
        self.state["criteria_weakened"] = bool(weakened)
        self.state["criteria_reviewed_by"] = reviewer
        # Material change invalidates prior verification. Snapshot evidence
        # core hashes so the same stale evidence cannot restore verified;
        # compatibility reviews are voided.
        for t in self.state["tasks"].values():
            if t["status"] == "running":
                t["stale_criteria"] = True
                t["compatibility_review"] = None
                t["verdict"] = None
            if t["status"] in ("verified", "done"):
                t["status"] = "done"; t["verdict"] = None
                t["stale_criteria"] = True
                t["stale_evidence_hashes"] = [
                    _evidence_core_hash(e) for e in t.get("evidence", [])
                    if isinstance(e, dict)]
                t["compatibility_review"] = None
        return self.state["criteria_version"]

    def check(self, now=None):
        # REV015-004: auditing observes and persists invalidation.
        observe_artifact_invalidations(self.state, self.artifact_base)
        return check_state(self.state,
                           now=self.clock() if now is None else now,
                           artifact_base=self.artifact_base)


def check_state(state, now=None, artifact_base=None):
    """Pure invariant audit over a state dict; returns [(code, message)]."""
    now = time.time() if now is None else now
    v = []
    if not isinstance(state, dict):
        return [("I02", "state is not an object")]
    tasks = state.get("tasks", {})
    # IV-019: registry audit -- exactly one canonical admin matching
    # admin_id, no malformed/empty principal records.
    agents = state.get("agents", {})
    if not isinstance(agents, dict):
        v.append(("I01", "agent registry is malformed"))
        agents = {}
    admins = []
    for canon, info in agents.items():
        if not _identity_ok(canon) or _norm(canon) != canon:
            v.append(("I01", f"principal id {canon!r} is not canonical"))
        if not isinstance(info, dict):
            v.append(("I01", f"principal {canon!r} record is malformed"))
            continue
        if info.get("aliases") is not None and not isinstance(
                info.get("aliases"), (list, tuple)):
            v.append(("I01", f"principal {canon!r} aliases are malformed"))
        if isinstance(info.get("role"), str) \
                and info["role"].strip().lower() == ADMIN_ROLE:
            admins.append(canon)
            if info.get("revoked"):
                v.append(("I01", "bootstrapped admin is revoked"))
    if agents and len(admins) != 1:
        v.append(("I01", f"exactly one admin principal required, "
                         f"found {len(admins)} (IV-019)"))
    if admins and state.get("admin_id") is not None \
            and _norm(state["admin_id"]) != admins[0]:
        v.append(("I01", "state admin_id does not match admin principal"))
    # REV008-001: alias collision anywhere in the registry
    owner = {}
    for canon, ids in _agent_sets(state).items():
        for ident in ids:
            if ident in owner and owner[ident] != canon:
                v.append(("I01", f"alias collision: {ident} owned by "
                                 f"{owner[ident]} and {canon}"))
            owner.setdefault(ident, canon)
    for t in tasks.values():
        tid = t.get("id")
        status = t.get("status")
        verdict = t.get("verdict") or {}
        maker = identity_closure(state, t.get("assignee") or "",
                                 t.get("maker_identities") or ()) \
            if t.get("assignee") else set()
        maker_snapshot = ({_norm(t["assignee"])} if t.get("assignee") else set()) \
            | {_norm(x) for x in (t.get("maker_identities") or [])
               if isinstance(x, str)}
        for canon, ids in _agent_sets(state).items():
            if maker_snapshot and ids & maker_snapshot \
                    and canon not in maker_snapshot:
                v.append(("I01", f"{tid} maker identity claimed as alias "
                                 f"by principal {canon}"))
        # REV017-001/002: the pre-execution task contract is
        # immutable; a mutated/deleted contract audits as tamper at
        # any status, never as a weaker requirement.
        _contract, _integrity = _effective_contract(t)
        if _integrity:
            v.append(("I02", f"{tid} {_integrity[1]}"))
        # I01
        if status == "verified":
            if not verdict.get("by"):
                v.append(("I01", f"{tid} verified without a named verifier"))
            elif identity_closure(state, verdict["by"]) & maker:
                v.append(("I01", f"{tid} verified by its maker principal"))
            # atomic acceptance binding must be recorded and current
            if verdict.get("attempt") != t.get("attempts") \
                    or verdict.get("output_hash") != t.get("output_hash") \
                    or verdict.get("lease_generation") \
                    != t.get("completed_lease_generation"):
                v.append(("I02", f"{tid} verified without attempt/output/"
                                 "lease-generation binding"))
            if verdict.get("task_id") not in (None, tid):
                v.append(("I02", f"{tid} verified by review bound to "
                                 f"task {verdict.get('task_id')}"))
            if verdict.get("contract_id") != t.get("contract_id") \
                    or not t.get("contract_id"):
                v.append(("I02", f"{tid} verified without contract binding"))
            if verdict.get("criteria_version") \
                    != state.get("criteria_version", 1) \
                    or t.get("criteria_version") \
                    != state.get("criteria_version", 1):
                v.append(("I09", f"{tid} verified under stale/tampered "
                                 "criteria version"))
            if output_failure(t.get("output")):
                v.append(("I02", f"{tid} verified with provider-failure output"))
            # IV-021: verifier/human must be registered principals in
            # authorised roles; a forged ghost identity never audits.
            for who, roles, label in (
                    (verdict.get("by"), REVIEWER_ROLES, "verifier"),
                    (verdict.get("human_approver"), HUMAN_ROLES, "human")):
                if who is None and label == "human" \
                        and not t.get("human_approval_required"):
                    continue
                info = agents.get(_canon(state, who)) \
                    if _identity_ok(who) else None
                if not isinstance(info, dict) or not isinstance(
                        info.get("role"), str) or info["role"].strip(
                        ).lower() not in roles:
                    v.append(("I01", f"{tid} {label} {who!r} is not a "
                                     "registered authorised principal "
                                     "(IV-021)"))
            _conf = confirmation_failure(state, t)
            if _conf:
                v.append(("I01", f"{tid} verified without a current "
                                 f"bound confirmation: {_conf[1]}"))
            if t.get("human_approval_required"):
                human = verdict.get("human_approver")
                if verdict.get("human_approved") is not True or not human \
                        or identity_closure(state, human) & maker:
                    v.append(("I01", f"{tid} verified without independent "
                                     "human acceptance"))
            # REV010-004: independently persisted unique decision record
            # (and human-decision record when required) bound to this
            # exact snapshot must exist; a verdict alone is not a record.
            decision_id = verdict.get("decision_id")
            decisions = state.get("decisions") or {}
            record = decisions.get(decision_id) \
                if isinstance(decisions, dict) else None
            if not isinstance(decision_id, str) or not decision_id.strip() \
                    or not isinstance(record, dict) \
                    or record.get("task_id") != tid \
                    or record.get("contract_id") != t.get("contract_id") \
                    or record.get("output_hash") != t.get("output_hash") \
                    or record.get("attempt") != t.get("attempts") \
                    or record.get("lease_generation") \
                    != t.get("completed_lease_generation") \
                    or record.get("evidence_generation") \
                    != t.get("evidence_generation", 0) \
                    or record.get("criteria_hash") \
                    != state.get("criteria_hash") \
                    or record.get("criteria_version") \
                    != state.get("criteria_version", 1) \
                    or record.get("approve") is not True \
                    or record.get("verifier") != verdict.get("by") \
                    or record.get("human_approver") != verdict.get("human_approver") \
                    or _norm(record.get("decision_id") or "") != _norm(decision_id or ""):
                v.append(("I02", f"{tid} verified without a persisted "
                                 "unique decision record bound to the "
                                 "full snapshot (REV010-004/IV-021)"))
            if t.get("human_approval_required"):
                human_records = state.get("human_decisions") or {}
                hrec = human_records.get(decision_id) \
                    if isinstance(human_records, dict) else None
                if not isinstance(hrec, dict) \
                        or hrec.get("human") != verdict.get("human_approver") \
                        or hrec.get("human_approver") != verdict.get("human_approver") \
                        or hrec.get("task_id") != tid \
                        or hrec.get("contract_id") != t.get("contract_id") \
                        or hrec.get("output_hash") != t.get("output_hash") \
                        or hrec.get("attempt") != t.get("attempts") \
                        or hrec.get("lease_generation") \
                        != t.get("completed_lease_generation") \
                        or hrec.get("criteria_hash") != state.get("criteria_hash") \
                        or hrec.get("criteria_version") \
                        != state.get("criteria_version", 1) \
                        or hrec.get("evidence_generation") \
                        != t.get("evidence_generation", 0) \
                        or hrec.get("approve") is not True:
                    v.append(("I01", f"{tid} verified without a persisted "
                                     "unique human-decision record "
                                     "(REV010-004/IV-021)"))
            # evidence completeness: chain-only engine tasks carry no task
            # evidence; those are audited via the anchored chain instead.
            if t.get("evidence") is not None and "evidence" in t \
                    and t.get("evidence"):
                if not _qualifying_evidence(state, t) \
                        and not t.get("compatibility_review"):
                    v.append(("I02", f"{tid} verified without complete "
                                     "qualifying evidence"))
        if status == "verified" and "evidence" in t and not t.get("evidence") \
                and not t.get("chain_evidence"):
            v.append(("I02", f"{tid} verified with no evidence"))
        if status in ("done", "verified") and t.get("output") is not None \
                and _hash(t["output"]) != t.get("output_hash"):
            v.append(("I02", f"{tid} output hash mismatch"))
        # REV012-001: post-verification artifact modification is
        # audit-visible on reload/audit.
        if status in ("done", "verified"):
            try:
                validate_task_artifacts(state, t,
                                        artifact_base=artifact_base)
            except InvariantError as e:
                v.append(("I02", f"{tid} artifact identity audit failed: "
                                 f"{e}"))
        # I03
        if status in ("running", "done", "verified") and not (
                status == "done" and t.get("stale_artifact")) \
                and not (status in ("done", "running")
                         and t.get("stale_criteria")):
            # REV015-004: an invalidated done task awaiting fresh
            # review legitimately has an invalidated dependency;
            # verify order (dependency first) is enforced at accept.
            # REV026-001: likewise a criteria-invalidated done/
            # running task legitimately has a criteria-invalidated
            # (not yet re-verified) dependency after change_criteria
            # invalidates a verified chain. That persisted state
            # must load safely on restart, never brick the workflow;
            # execution stays fail-closed because claim/complete/
            # verify each re-check dependency-verified (I03) and
            # stale evidence cannot re-verify (I09). A verified
            # task is never exempt: verified+stale_criteria still
            # audits as I09 tamper below.
            for d in t.get("deps", []):
                dep = tasks.get(d)
                if dep is None or dep.get("status") != "verified":
                    v.append(("I03", f"{tid} active but dep {d} not verified"))
        # I04
        if status == "running":
            if not t.get("assignee"):
                v.append(("I04", f"{tid} running with no assignee"))
            if not _is_int(t.get("lease_generation")):
                v.append(("I04", f"{tid} running without lease generation"))
            exp = t.get("lease_expires")
            if exp is not None and (isinstance(exp, bool)
                                    or not isinstance(exp, (int, float))
                                    or not math.isfinite(exp) or exp < now):
                v.append(("I04", f"{tid} running with expired/invalid lease"))
        # I05
        if status == "cancelled" and verdict.get("approve"):
            v.append(("I05", f"{tid} cancelled but approved"))
        # I06
        if status == "verified" and t.get("rejected_output_hash") is not None \
                and t.get("output_hash") == t["rejected_output_hash"]:
            v.append(("I06", f"{tid} verified with previously rejected output"))
        # I10
        if status == "verified" and t.get("requires_real") and not any(
                e.get("dependency_mode") == "real" and not execution_failure(e)
                for e in t.get("evidence", []) if isinstance(e, dict)):
            v.append(("I10", f"{tid} real requirement met only by mock"))
        if status == "verified":
            _embedded = [parsed for record in
                         [t.get("output")] + list(t.get("evidence") or [])
                         for _pre, _own, parsed in
                         _declared_artifact_contents(record, artifact_base)
                         if parsed is not None]
            _pf = provider_agreement_failure(
                [t.get("output")] + list(t.get("evidence") or [])
                + _embedded)
            if _pf:
                v.append(("I10", f"{tid} {_pf}"))
            if t.get("requires_real") and not any(
                    not _is_noop_command(c)
                    for e in (t.get("evidence") or [])
                    if isinstance(e, dict) for c in _record_commands(e)):
                v.append(("I10", f"{tid} real requirement met only by "
                                 "a generic no-op command (REV013-005)"))
            _scf = _source_change_failure(state, t, artifact_base)
            if _scf:
                v.append(("I02", f"{tid} {_scf[1]}"))
            if _task_is_kernel_build(t) or (
                    _task_is_compilation(t) and any(
                        _is_inspection_command(c)
                        for e in (t.get("evidence") or [])
                        if isinstance(e, dict)
                        for c in _record_commands(e))):
                _kf = _kernel_provenance_failure(
                    state, t, t.get("evidence") or [], artifact_base)
                if _kf:
                    v.append(("I10", f"{tid} kernel-build verified: "
                                     f"{_kf[1]}"))
            # REV015-004: verified while a persisted invalidation is
            # outstanding, or with a decision bound to an older
            # invalidation generation, is tamper/restore-without-
            # fresh-review, never PASS.
            if t.get("stale_artifact"):
                v.append(("I02", f"{tid} verified with outstanding "
                                 "persisted artifact invalidation "
                                 f"generation "
                                 f"{t.get('invalidation_generation', 0)} "
                                 "without fresh review (REV015-004)"))
            _inv_gen = t.get("invalidation_generation", 0)
            if _inv_gen:
                _dec = (state.get("decisions") or {}).get(
                    (t.get("verdict") or {}).get("decision_id")) or {}
                if _dec.get("invalidation_generation", 0) != _inv_gen:
                    v.append(("I02", f"{tid} verified decision is not "
                                     "bound to invalidation generation "
                                     f"{_inv_gen}; restoring artifact "
                                     "bytes does not restore verified "
                                     "without fresh review "
                                     "(REV015-004)"))
    seen_decisions = {}
    for t in tasks.values():
        did = (t.get("verdict") or {}).get("decision_id")
        if did:
            did = _norm(did)  # IV-018 canonical decision identity
            if did in seen_decisions and seen_decisions[did] != t.get("id"):
                v.append(("I02", f"decision_id {did!r} reused across "
                                 f"{seen_decisions[did]} and {t.get('id')}"))
            seen_decisions[did] = t.get("id")
    # I07
    for k in ("budget_used", "budget_limit"):
        val = state.get(k, 0)
        if isinstance(val, bool) or not isinstance(val, (int, float)) \
                or not math.isfinite(val):
            v.append(("I07", f"{k} is not a finite number"))
    if isinstance(state.get("budget_used"), (int, float)) \
            and isinstance(state.get("budget_limit"), (int, float)) \
            and state.get("budget_used", 0) > state.get("budget_limit", 0):
        v.append(("I07", "budget_used exceeds budget_limit"))
    if state.get("budget_used", 0) < 0:
        v.append(("I07", "budget_used is negative"))
    # I08
    seen = {}
    for key, rec in state.get("idempotency", {}).items():
        other = seen.setdefault(rec.get("task_id"), key)
        if other != key:
            v.append(("I08", f"task {rec.get('task_id')} bound to two keys"))
    # I09 criteria + version binding (tampered criteria-version audit)
    version = state.get("criteria_version", 1)
    if not _is_int(version) or version < 1:
        v.append(("I09", "criteria_version is not a positive integer"))
    if "criteria" in state and state.get("criteria_hash") != _hash(state["criteria"]):
        v.append(("I09", "criteria hash does not match criteria (unreviewed change)"))
    if "criteria_binding" not in state and _is_int(version) and version > 1:
        v.append(("I09", "criteria binding missing at version > 1"))
    if "criteria_binding" in state and _is_int(version) \
            and state.get("criteria_binding") != _criteria_binding(
                state.get("criteria", []), version):
        v.append(("I09", "criteria version tampered: binding mismatch"))
    for t in tasks.values():
        if t.get("status") == "verified" and t.get("criteria_hash") not in (None, state.get("criteria_hash")):
            v.append(("I09", f"{t.get('id')} verified under stale criteria"))
        if t.get("status") == "verified" and t.get("stale_criteria"):
            v.append(("I09", f"{t.get('id')} verified while criteria-stale"))
        if t.get("status") == "verified":
            compat = t.get("compatibility_review") or {}
            if compat.get("by") and t.get("assignee") and \
                    identity_closure(state, compat["by"]) & identity_closure(
                        state, t["assignee"], t.get("maker_identities") or ()):
                v.append(("I09", f"{t.get('id')} compatibility review by maker"))
    return v

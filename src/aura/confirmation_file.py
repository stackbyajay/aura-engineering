"""Structured confirmation-file gate for practical drivers.

REV029-001: the supplied practical assignment drivers checked only
that a confirmation file existed, so an empty file -- and even a
file containing "REJECTED -- do not implement" -- authorised
verified implementation.  This module is the single validation
path every driver now uses, so the check is identical everywhere:

- the file must be a strict JSON object with exactly the known
  keys (duplicate keys, extra keys, malformed JSON and empty
  files all fail closed);
- ``decision`` must be exactly ``"APPROVED"`` -- REJECTED, absent,
  lowercase or any other value never authorises;
- ``approver`` must be exactly the registered approver identity
  the driver declares, distinct from the maker and the verifier,
  and (checked against engine state in ``record_from_file``) a
  registered, non-revoked human/approver principal;
- ``simulated`` must be exactly ``True`` and the non-empty
  ``statement`` must label the approver SIMULATED and not Ajay:
  these drivers have a simulated approver only, and human
  authentication is NOT established by this file or this gate;
- ``task_id``, ``contract_file``, ``contract_digest`` (sha256 of
  the current contract file bytes) and ``criteria_digest``
  (sha256 of the canonical JSON of the current contract criteria,
  same hashing as ``aura.invariants._hash``) must match the
  current contract exactly -- a stale confirmation bound to a
  superseded contract/criteria never authorises;
- ``decision_id`` must be exactly the id the driver expects, so a
  confirmation minted for another gate cannot be replayed here
  (the engine additionally enforces decision-id uniqueness).

On success ``record_from_file`` wires the file into the engine
gate added in packet028: the implement task declares
``confirmation_required`` in its immutable contract and the
confirmation is recorded with ``Engine.record_confirmation``,
bound to the task contract hash and the current criteria
hash+version and anchored in the evidence chain.  A file on disk
alone never authorises the engine; claim/complete/verify check
the recorded confirmation.  Any failure raises
``ConfirmationBlocked`` before the driver completes the confirm
task or claims implementation, and the driver exits 3 BLOCKED
with no state advance.

REV031-001 (exact): that check ran only at confirm time, so
modifying (or deleting) the referenced external contract
document after a valid confirmation still allowed the
implementation claim (PRACTICAL-021/027), restart + reclaim +
complete + verify (021/027 finish), and the v2 claim/complete/
verify + restart (PRACTICAL-024).  ``revalidate_recorded_
confirmation`` is the shared freeze check every driver now runs
before claiming, completing, verifying and restarting (before
constructing ``Engine``, whose load performs lease recovery, so
a blocked restart advances no state): the current contract file
digest and criteria digest must still equal the digests
approved in the recorded confirmation -- the engine confirmation
record (decision/task/approver/statement, task-contract hash,
criteria hash+version) plus the confirm task's anchored output
(``contract_digest``/``criteria_digest``, itself checked
against the task ``output_hash``) -- and the confirmation file
must still validate against the current contract exactly.
Changing the contract, deleting it, changing the criteria, or
rewriting the confirmation file to match a changed contract all
raise ``ConfirmationBlocked``; the driver exits 3 BLOCKED with
no state advance.  The approver remains SIMULATED (not Ajay);
human authentication is NOT established by any of this.

Packet032 approval-binding probe (parent named REV033-001 but
supplied no exact definition; none is invented here and closure
is NOT claimed): the chain above bound the confirmation to the
contract document and the driver-supplied criteria, but not to
the agent's restatement that preceded approval, nor to the
criteria actually frozen in engine state.  Reproduced in temp
copies at 4e43e7d (evidence/approval-binding-failing-before.txt):
restate, then change the contract document and confirm with the
updated contract digest, and confirmation succeeded in all three
drivers (021/027 confirm, 024 reconfirm-v2) -- implementation
was authorised against a contract that was never restated;
weakening the driver criteria constant after restatement (021/
027) or the engine global criteria (027, confirmation recorded
under the weakened criteria, then a traceback) likewise passed
the gate.  The confirmation therefore now also carries
``restatement_digest`` -- the canonical hash of the verified
clarify/restate task output, which itself records
``restated_goal``, ``acceptance_criteria``, ``contract_digest``
and ``criteria_digest`` -- and every gate (confirm via
``validate_restatement_binding``/``record_from_file``, and
claim/complete/verify/restart via
``revalidate_recorded_confirmation``) revalidates the triple
binding restatement digest + contract digest + criteria digest
against the verified, chain-anchored restatement output and
against the criteria frozen in engine state (global criteria
when set, else the implement task's acceptance criteria, which
must be a subset of the approved criteria).  Any mismatch --
contract or criteria changed after restatement, confirmation
rewritten to match, restatement output tampered, task/global
criteria diverged -- raises ``ConfirmationBlocked``; the driver
exits 3 BLOCKED with no state advance, and a fresh restatement
plus fresh approval is required.  This is a digest binding, not
a semantic check that restated prose faithfully paraphrases the
contract document; that judgement remains the (simulated)
approver's, and human authentication is NOT established.
"""
import hashlib
import json
import pathlib

APPROVER = "simulated-approver"
HUMAN_ROLES = {"human", "approver"}
# Packet032 approval-binding probe tag.  REV033-001 was named by
# the parent task with no exact definition supplied; do not
# present this tag as that finding or as its closure.
BINDING_TAG = "packet032 approval-binding"
_KEYS = {"decision", "approver", "simulated", "statement",
         "task_id", "contract_file", "contract_digest",
         "criteria_digest", "restatement_digest", "decision_id"}


class ConfirmationBlocked(Exception):
    """Confirmation file/record invalid; driver must exit 3."""

    def __init__(self, reason, message):
        super().__init__(message)
        self.reason = reason


def _blocked(reason, message, tag="REV029-001"):
    raise ConfirmationBlocked(
        reason, f"{message} ({tag})")


def criteria_digest(criteria):
    """Canonical criteria digest (same hash as invariants._hash)."""
    return hashlib.sha256(
        json.dumps(list(criteria), sort_keys=True).encode()
    ).hexdigest()


def _canonical_hash(obj):
    """Same hashing as aura.invariants._hash (stdlib only here)."""
    return hashlib.sha256(
        json.dumps(obj, sort_keys=True).encode()).hexdigest()


def restatement_digest(output):
    """Digest binding a confirmation to one exact restatement.

    The canonical hash of the clarify/restate task output (the
    same value the engine stores as that task's ``output_hash``),
    so approving a restatement approves its exact restated goal,
    acceptance criteria, contract digest and criteria digest.
    """
    return _canonical_hash(output)


def _strict_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate key {key!r}")
        obj[key] = value
    return obj


def load_confirmation(path, *, task_id, contract_path, criteria,
                      decision_id, approver=APPROVER,
                      maker_ids=(), verifier_ids=(),
                      expected_restatement_digest=None):
    """Validate a confirmation file against the current contract.

    Pure file check: touches no engine state, so a driver can run
    it before creating/advancing any state.  ``restatement_
    digest`` must be present and well-formed (a confirmation
    minted before the approval-binding fix, bound to no
    restatement, never authorises); when the driver supplies
    ``expected_restatement_digest`` -- recomputed from the
    restatement it would record for the current contract and
    criteria -- the file must match it exactly, so a contract or
    criteria change after restatement blocks here even before
    engine state is read.  Returns the parsed confirmation dict;
    raises ConfirmationBlocked otherwise.
    """
    path = pathlib.Path(path)
    contract_path = pathlib.Path(contract_path)
    if not path.is_file():
        _blocked("confirmation_missing",
                 f"BLOCKED: {path.name} absent; implementation "
                 "not authorised")
    raw = path.read_bytes()
    if not raw.strip():
        _blocked("confirmation_empty",
                 f"BLOCKED: {path.name} is empty; an empty "
                 "confirmation never authorises implementation")
    try:
        data = json.loads(raw.decode("utf-8"),
                          object_pairs_hook=_strict_object)
    except (UnicodeDecodeError, ValueError) as exc:
        _blocked("confirmation_malformed",
                 f"BLOCKED: {path.name} is not a structured JSON "
                 f"confirmation ({exc}); free-text confirmation "
                 "never authorises implementation")
    if not isinstance(data, dict) or set(data) != _KEYS:
        _blocked("confirmation_malformed",
                 f"BLOCKED: {path.name} must be a JSON object "
                 f"with exactly the keys {sorted(_KEYS)}")
    if data["decision"] != "APPROVED":
        _blocked("confirmation_not_approved",
                 f"BLOCKED: confirmation decision is "
                 f"{data['decision']!r}, not exactly 'APPROVED'; "
                 "a rejected/absent decision never authorises "
                 "implementation")
    if data["approver"] != approver:
        _blocked("confirmation_unauthorised",
                 f"BLOCKED: confirmation approver is "
                 f"{data['approver']!r}, not the registered "
                 f"approver {approver!r}")
    forbidden = {str(m).strip().lower()
                 for m in (*maker_ids, *verifier_ids)}
    if approver.strip().lower() in forbidden:
        _blocked("confirmation_self",
                 "BLOCKED: approver must be distinct from the "
                 "maker and the verifier")
    if data["simulated"] is not True:
        _blocked("confirmation_malformed",
                 "BLOCKED: confirmation must declare "
                 "simulated=true exactly; this driver has a "
                 "simulated approver only and human "
                 "authentication is not established")
    statement = data["statement"]
    if not isinstance(statement, str) or not statement.strip() \
            or "SIMULATED" not in statement \
            or "not Ajay" not in statement:
        _blocked("confirmation_malformed",
                 "BLOCKED: confirmation statement must be "
                 "non-empty and label the approver SIMULATED, "
                 "not Ajay")
    if data["task_id"] != task_id:
        _blocked("confirmation_wrong_task",
                 f"BLOCKED: confirmation is for task "
                 f"{data['task_id']!r}, not {task_id!r}")
    if data["contract_file"] != contract_path.name:
        _blocked("confirmation_stale",
                 f"BLOCKED: confirmation names contract "
                 f"{data['contract_file']!r}, not the current "
                 f"contract {contract_path.name!r}")
    if not contract_path.is_file():
        _blocked("contract_missing",
                 f"BLOCKED: contract {contract_path.name} is "
                 "missing/deleted; a confirmation for a contract "
                 "that no longer exists never authorises "
                 "implementation")
    current_digest = hashlib.sha256(
        contract_path.read_bytes()).hexdigest()
    if data["contract_digest"] != current_digest:
        _blocked("confirmation_stale",
                 "BLOCKED: confirmation contract_digest does "
                 "not match the current contract; a stale "
                 "confirmation for a superseded contract never "
                 "authorises implementation")
    if data["criteria_digest"] != criteria_digest(criteria):
        _blocked("confirmation_stale",
                 "BLOCKED: confirmation criteria_digest does "
                 "not match the current contract criteria; a "
                 "stale confirmation under superseded criteria "
                 "never authorises implementation")
    if data["decision_id"] != decision_id:
        _blocked("confirmation_malformed",
                 f"BLOCKED: confirmation decision_id is "
                 f"{data['decision_id']!r}, not the expected "
                 f"{decision_id!r} for this gate")
    digest = data["restatement_digest"]
    if not isinstance(digest, str) or len(digest) != 64 \
            or any(c not in "0123456789abcdef" for c in digest):
        _blocked("restatement_mismatch",
                 "BLOCKED: confirmation restatement_digest is "
                 "missing/malformed; a confirmation bound to no "
                 "restated requirements never authorises "
                 "implementation", tag=BINDING_TAG)
    if expected_restatement_digest is not None \
            and digest != expected_restatement_digest:
        _blocked("restatement_mismatch",
                 "BLOCKED: confirmation restatement_digest does "
                 "not match the restatement of the current "
                 "contract+criteria; the contract or criteria "
                 "changed after restatement (or the confirmation "
                 "approves a different restatement) -- a fresh "
                 "restatement and fresh approval are required",
                 tag=BINDING_TAG)
    return data


def _validate_criteria_state(state, task_id, criteria):
    """Driver criteria vs criteria frozen in engine state.

    The criteria a confirmation approves must be exactly the
    engine global criteria when those are set (024/027), else
    exactly the implement task's acceptance criteria (021), and
    the implement task's own acceptance criteria must be drawn
    from the approved criteria -- a driver constant, task state
    and contract document that have diverged from each other
    never authorise implementation.
    """
    tasks = state.get("tasks") or {}
    task = tasks.get(task_id)
    if not isinstance(task, dict):
        _blocked("confirmation_malformed",
                 f"BLOCKED: implement task {task_id!r} not in "
                 "engine state", tag=BINDING_TAG)
    task_criteria = task.get("acceptance_criteria")
    if not isinstance(task_criteria, list) or not task_criteria \
            or not all(isinstance(c, str) and c.strip()
                       for c in task_criteria):
        _blocked("criteria_mismatch",
                 f"BLOCKED: implement task {task_id!r} has no "
                 "substantive acceptance criteria in engine "
                 "state", tag=BINDING_TAG)
    if not set(task_criteria) <= set(criteria):
        _blocked("criteria_mismatch",
                 "BLOCKED: implement task acceptance criteria in "
                 "engine state diverge from the criteria being "
                 "approved; fresh restatement and approval under "
                 "one criteria set are required", tag=BINDING_TAG)
    global_criteria = state.get("criteria")
    if global_criteria:
        if list(criteria) != list(global_criteria) \
                or state.get("criteria_hash") \
                != criteria_digest(criteria):
            _blocked("criteria_mismatch",
                     "BLOCKED: criteria being approved diverge "
                     "from the criteria frozen in engine state "
                     "(global criteria changed after restatement "
                     "or driver criteria weakened); fresh "
                     "restatement and approval are required",
                     tag=BINDING_TAG)
    elif list(criteria) != list(task_criteria):
        _blocked("criteria_mismatch",
                 "BLOCKED: criteria being approved diverge from "
                 "the implement task acceptance criteria frozen "
                 "in engine state; fresh restatement and "
                 "approval are required", tag=BINDING_TAG)


def _validate_restatement(state, *, restatement_task_id,
                          contract_digest_value,
                          criteria_digest_value,
                          expected_restatement_digest):
    """Verified restatement output vs the approved triple digest."""
    tasks = state.get("tasks") or {}
    task = tasks.get(restatement_task_id)
    if not isinstance(task, dict) \
            or task.get("status") != "verified":
        _blocked("restatement_mismatch",
                 f"BLOCKED: restatement task "
                 f"{restatement_task_id!r} is not verified in "
                 "engine state; approval must follow a verified "
                 "restatement of requirements", tag=BINDING_TAG)
    output = task.get("output")
    if not isinstance(output, dict) \
            or task.get("output_hash") != _canonical_hash(output) \
            or task.get("output_hash") \
            != expected_restatement_digest:
        _blocked("restatement_mismatch",
                 "BLOCKED: recorded restatement does not match "
                 "the restatement_digest being approved (the "
                 "restatement was changed/tampered after it was "
                 "verified, or the confirmation approves a "
                 "different restatement); a fresh restatement "
                 "and fresh approval are required",
                 tag=BINDING_TAG)
    goal = output.get("restated_goal")
    if not isinstance(goal, str) or not goal.strip() \
            or output.get("contract_digest") \
            != contract_digest_value \
            or output.get("criteria_digest") \
            != criteria_digest_value \
            or not isinstance(output.get("acceptance_criteria"),
                              list) \
            or criteria_digest(output["acceptance_criteria"]) \
            != criteria_digest_value:
        _blocked("restatement_mismatch",
                 "BLOCKED: restated requirements/acceptance "
                 "criteria do not match the contract+criteria "
                 "being approved (contract or criteria changed "
                 "after restatement); a fresh restatement and "
                 "fresh approval are required", tag=BINDING_TAG)
    return output


def record_from_file(engine, path, *, task_id, contract_path,
                     criteria, decision_id, restatement_task_id,
                     approver=APPROVER, maker_ids=(),
                     verifier_ids=(), evidence_path=None):
    """Validate the file, then record it in the engine gate.

    The file check runs first and touches no state.  Before
    anything is recorded, the approval-binding triple is checked
    against live engine state: the verified restatement task's
    anchored output must hash to the confirmation's
    ``restatement_digest`` and record exactly the current
    contract digest + criteria digest being approved, and those
    criteria must equal the criteria frozen in engine state.
    The approver must then be a registered, non-revoked
    human/approver in engine state, and
    ``Engine.record_confirmation`` binds the record to the task
    contract hash + current criteria hash+version in the
    anchored chain.  Returns ``(confirmation_dict,
    engine_record)``; raises ConfirmationBlocked (no
    confirmation recorded, confirm task not completed by the
    caller) on any failure.
    """
    data = load_confirmation(
        path, task_id=task_id, contract_path=contract_path,
        criteria=criteria, decision_id=decision_id,
        approver=approver, maker_ids=maker_ids,
        verifier_ids=verifier_ids)
    status = engine.status()
    _validate_criteria_state(status, task_id, criteria)
    _validate_restatement(
        status, restatement_task_id=restatement_task_id,
        contract_digest_value=data["contract_digest"],
        criteria_digest_value=data["criteria_digest"],
        expected_restatement_digest=data["restatement_digest"])
    if evidence_path is not None:
        _check_chain_anchor(
            evidence_path, None, decision_id, None, None,
            restatement_task_id=restatement_task_id,
            restatement_digest_value=data["restatement_digest"],
            tag=BINDING_TAG)
    info = (status.get("agents") or {}).get(approver)
    if not isinstance(info, dict) or info.get("revoked") \
            or str(info.get("role", "")).strip().lower() \
            not in HUMAN_ROLES:
        _blocked("confirmation_unauthorised",
                 f"BLOCKED: approver {approver!r} is not a "
                 "registered, non-revoked human/approver "
                 "principal in engine state")
    task = (status.get("tasks") or {}).get(task_id)
    if not isinstance(task, dict):
        _blocked("confirmation_malformed",
                 f"BLOCKED: implement task {task_id!r} not in "
                 "engine state")
    try:
        record = engine.record_confirmation(
            task_id, approver, data["statement"], confirmed=True,
            expected_contract_hash=task.get("task_contract_hash"),
            expected_criteria_hash=status.get("criteria_hash"),
            expected_criteria_version=status.get(
                "criteria_version", 1),
            decision_id=decision_id)
    except Exception as exc:  # EngineError: fail closed, exit 3
        _blocked(getattr(exc, "reason", None)
                 or "confirmation_rejected",
                 f"BLOCKED: engine rejected the confirmation "
                 f"record: {exc}")
    return data, record


def _load_state(state, tag="REV031-001"):
    """State dict from a dict or a state.json path, read-only.

    Reading the file directly (never constructing Engine, whose
    load performs lease recovery) is what lets a driver
    revalidate before restart with no state advance on BLOCKED.
    """
    if isinstance(state, dict):
        return state
    path = pathlib.Path(state)
    if not path.is_file():
        _blocked("confirmation_missing",
                 "BLOCKED: no recorded confirmation (engine "
                 f"state {path.name} absent); implementation "
                 "not authorised", tag=tag)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        _blocked("confirmation_malformed",
                 f"BLOCKED: engine state {path.name} unreadable "
                 f"({exc}); recorded confirmation cannot be "
                 "revalidated", tag=tag)
    if not isinstance(data, dict):
        _blocked("confirmation_malformed",
                 f"BLOCKED: engine state {path.name} is not an "
                 "object; recorded confirmation cannot be "
                 "revalidated", tag=tag)
    return data


def _check_chain_anchor(evidence_path, recorded, decision_id,
                        confirm_task_id, output_hash,
                        restatement_task_id=None,
                        restatement_digest_value=None,
                        tag="REV031-001"):
    path = pathlib.Path(evidence_path)
    if not path.is_file():
        _blocked("confirmation_missing",
                 "BLOCKED: evidence chain absent; recorded "
                 "confirmation cannot be anchored", tag=tag)
    chain_record = None
    chain_output_hash = None
    chain_restatement_hash = None
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
        for line in lines:
            if not line.strip():
                continue
            event = json.loads(line)
            if not isinstance(event, dict):
                continue
            detail = event.get("detail") or {}
            if event.get("event") == "confirmation_recorded":
                rec = detail.get("confirmation_record")
                if isinstance(rec, dict) \
                        and rec.get("decision_id") == decision_id:
                    chain_record = rec
            elif event.get("event") == "completed" \
                    and event.get("task_id") == confirm_task_id:
                chain_output_hash = detail.get("output_hash")
            elif event.get("event") == "completed" \
                    and restatement_task_id is not None \
                    and event.get("task_id") \
                    == restatement_task_id:
                chain_restatement_hash = detail.get("output_hash")
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        _blocked("confirmation_malformed",
                 f"BLOCKED: evidence chain unreadable ({exc}); "
                 "recorded confirmation cannot be anchored",
                 tag=tag)
    if recorded is not None and chain_record != recorded:
        _blocked("confirmation_stale",
                 "BLOCKED: recorded confirmation does not match "
                 "the confirmation anchored in the evidence "
                 "chain", tag=tag)
    if confirm_task_id is not None \
            and chain_output_hash != output_hash:
        _blocked("confirmation_stale",
                 "BLOCKED: confirm task output does not match "
                 "the output hash anchored in the evidence "
                 "chain; tampered anchored digests never "
                 "authorise implementation", tag=tag)
    if restatement_task_id is not None \
            and chain_restatement_hash \
            != restatement_digest_value:
        _blocked("restatement_mismatch",
                 "BLOCKED: restatement output does not match "
                 "the output hash anchored in the evidence "
                 "chain; a tampered restatement (hash "
                 "recomputed in state) never authorises "
                 "implementation", tag=BINDING_TAG)


def validate_restatement_binding(
        state, confirmation_path, *, task_id,
        restatement_task_id, contract_path, criteria,
        decision_id, approver=APPROVER, maker_ids=(),
        verifier_ids=(), evidence_path=None,
        expected_restatement_digest=None):
    """Pre-approval binding check, read-only (packet032).

    Drivers run this before constructing ``Engine`` in the
    confirm phase, so a restatement/contract/criteria mismatch
    exits 3 BLOCKED with state bytes unchanged (no lease
    recovery, no confirmation recorded, confirm task not
    advanced): the confirmation file must validate against the
    current contract+criteria, those criteria must equal the
    criteria frozen in engine state, and the verified,
    chain-anchored restatement output must hash to the
    confirmation's ``restatement_digest`` while recording
    exactly the contract+criteria digests being approved.
    ``record_from_file`` repeats the state checks against live
    engine status before recording.  Returns the confirmation
    dict.
    """
    data = load_confirmation(
        confirmation_path, task_id=task_id,
        contract_path=contract_path, criteria=criteria,
        decision_id=decision_id, approver=approver,
        maker_ids=maker_ids, verifier_ids=verifier_ids,
        expected_restatement_digest=expected_restatement_digest)
    data_state = _load_state(state, tag=BINDING_TAG)
    _validate_criteria_state(data_state, task_id, criteria)
    _validate_restatement(
        data_state, restatement_task_id=restatement_task_id,
        contract_digest_value=data["contract_digest"],
        criteria_digest_value=data["criteria_digest"],
        expected_restatement_digest=data["restatement_digest"])
    if evidence_path is not None:
        _check_chain_anchor(
            evidence_path, None, decision_id, None, None,
            restatement_task_id=restatement_task_id,
            restatement_digest_value=data["restatement_digest"],
            tag=BINDING_TAG)
    return data


def revalidate_recorded_confirmation(
        state, confirmation_path, *, task_id, confirm_task_id,
        restatement_task_id, contract_path, criteria,
        decision_id, approver=APPROVER, maker_ids=(),
        verifier_ids=(), evidence_path=None):
    """Freeze + approval-binding check (REV031-001 + packet032).

    ``state`` is the engine state dict or the state.json path
    (read-only; call before constructing Engine so a blocked
    restart/claim advances no state, and again immediately
    before every claim/complete/verify).  When ``evidence_path``
    is given, the recorded confirmation, the confirm task's
    anchored output hash and the restatement task's anchored
    output hash must also match the evidence chain
    (``confirmation_recorded`` / ``completed`` events), so
    tampering with a state output and recomputing its hash
    still blocks.  Raises
    ConfirmationBlocked -- driver exits 3 BLOCKED, no state
    advance -- when the contract file was modified or deleted
    after confirmation, the criteria changed, the recorded
    confirmation or its anchored confirm-task output is missing/
    tampered, the confirmation file no longer matches the
    recorded approval (including rewriting it to match a changed
    contract), or the restatement/criteria binding no longer
    holds: the verified restatement output must still hash to
    the approved ``restatement_digest`` (recorded in both the
    confirmation file and the confirm task's anchored output)
    and record exactly the current contract+criteria digests,
    and those criteria must still equal the criteria frozen in
    engine state.  Returns the validated confirmation dict.
    """
    contract_path = pathlib.Path(contract_path)
    if not contract_path.is_file():
        _blocked("contract_missing",
                 f"BLOCKED: contract {contract_path.name} was "
                 "deleted after confirmation; the approved "
                 "contract no longer exists, implementation not "
                 "authorised", tag="REV031-001")
    current_digest = hashlib.sha256(
        contract_path.read_bytes()).hexdigest()
    current_criteria = criteria_digest(criteria)
    data_state = _load_state(state)
    recorded = (data_state.get("confirmations") or {}).get(
        decision_id)
    if not isinstance(recorded, dict):
        _blocked("confirmation_missing",
                 f"BLOCKED: no recorded confirmation "
                 f"{decision_id!r} in engine state; a "
                 "confirmation file alone never authorises "
                 "implementation", tag="REV031-001")
    tasks = data_state.get("tasks") or {}
    confirm_task = tasks.get(confirm_task_id)
    output = (confirm_task.get("output")
              if isinstance(confirm_task, dict) else None)
    if not isinstance(output, dict) \
            or confirm_task.get("output_hash") \
            != _canonical_hash(output):
        _blocked("confirmation_missing",
                 f"BLOCKED: confirm task {confirm_task_id!r} "
                 "has no intact anchored output recording the "
                 "approved contract/criteria digests",
                 tag="REV031-001")
    if output.get("decision_id") != decision_id:
        _blocked("confirmation_malformed",
                 "BLOCKED: anchored confirm output is for "
                 f"decision {output.get('decision_id')!r}, not "
                 f"{decision_id!r}", tag="REV031-001")
    if output.get("contract_digest") != current_digest:
        _blocked("contract_changed",
                 f"BLOCKED: contract {contract_path.name} "
                 "changed after confirmation (current digest "
                 "does not match the approved digest recorded "
                 "at confirmation); re-confirmation of the "
                 "changed contract is required before claiming, "
                 "completing or restarting", tag="REV031-001")
    if output.get("criteria_digest") != current_criteria:
        _blocked("contract_changed",
                 "BLOCKED: criteria changed after confirmation "
                 "(current criteria digest does not match the "
                 "approved digest recorded at confirmation); "
                 "re-confirmation under the current criteria is "
                 "required", tag="REV031-001")
    try:
        data = load_confirmation(
            confirmation_path, task_id=task_id,
            contract_path=contract_path, criteria=criteria,
            decision_id=decision_id, approver=approver,
            maker_ids=maker_ids, verifier_ids=verifier_ids)
    except ConfirmationBlocked as exc:
        raise ConfirmationBlocked(
            exc.reason,
            str(exc).replace("(REV029-001)",
                             "(REV031-001)")) from exc
    if data["contract_digest"] != output["contract_digest"] \
            or data["criteria_digest"] \
            != output["criteria_digest"]:
        _blocked("contract_changed",
                 "BLOCKED: confirmation file digests do not "
                 "match the digests recorded at confirmation; "
                 "rewriting the confirmation to match a changed "
                 "contract never authorises implementation",
                 tag="REV031-001")
    if output.get("restatement_digest") \
            != data["restatement_digest"]:
        _blocked("restatement_mismatch",
                 "BLOCKED: confirmation file restatement_digest "
                 "does not match the restatement recorded at "
                 "confirmation; rewriting the confirmation to "
                 "approve a different restatement never "
                 "authorises implementation", tag=BINDING_TAG)
    _validate_criteria_state(data_state, task_id, criteria)
    _validate_restatement(
        data_state, restatement_task_id=restatement_task_id,
        contract_digest_value=current_digest,
        criteria_digest_value=current_criteria,
        expected_restatement_digest=data["restatement_digest"])
    if evidence_path is not None:
        _check_chain_anchor(
            evidence_path, recorded, decision_id,
            confirm_task_id, confirm_task.get("output_hash"),
            restatement_task_id=restatement_task_id,
            restatement_digest_value=data["restatement_digest"])
    task = tasks.get(task_id)
    if recorded.get("confirmed") is not True \
            or recorded.get("task_id") != task_id \
            or recorded.get("approver") != approver \
            or recorded.get("statement") != data["statement"] \
            or output.get("approver") != approver \
            or output.get("simulated") is not True \
            or not isinstance(task, dict) \
            or recorded.get("task_contract_hash") \
            != task.get("task_contract_hash") \
            or recorded.get("criteria_hash") \
            != data_state.get("criteria_hash") \
            or recorded.get("criteria_version") \
            != data_state.get("criteria_version", 1):
        _blocked("confirmation_stale",
                 "BLOCKED: recorded confirmation no longer "
                 "matches the task contract, current criteria "
                 "hash+version, approver or statement it was "
                 "recorded under; re-confirmation is required",
                 tag="REV031-001")
    return data

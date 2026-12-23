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
"""
import hashlib
import json
import pathlib

APPROVER = "simulated-approver"
HUMAN_ROLES = {"human", "approver"}
_KEYS = {"decision", "approver", "simulated", "statement",
         "task_id", "contract_file", "contract_digest",
         "criteria_digest", "decision_id"}


class ConfirmationBlocked(Exception):
    """Confirmation file/record invalid; driver must exit 3."""

    def __init__(self, reason, message):
        super().__init__(message)
        self.reason = reason


def _blocked(reason, message):
    raise ConfirmationBlocked(
        reason, f"{message} (REV029-001)")


def criteria_digest(criteria):
    """Canonical criteria digest (same hash as invariants._hash)."""
    return hashlib.sha256(
        json.dumps(list(criteria), sort_keys=True).encode()
    ).hexdigest()


def _strict_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate key {key!r}")
        obj[key] = value
    return obj


def load_confirmation(path, *, task_id, contract_path, criteria,
                      decision_id, approver=APPROVER,
                      maker_ids=(), verifier_ids=()):
    """Validate a confirmation file against the current contract.

    Pure file check: touches no engine state, so a driver can run
    it before creating/advancing any state.  Returns the parsed
    confirmation dict; raises ConfirmationBlocked otherwise.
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
    return data


def record_from_file(engine, path, *, task_id, contract_path,
                     criteria, decision_id, approver=APPROVER,
                     maker_ids=(), verifier_ids=()):
    """Validate the file, then record it in the engine gate.

    The file check runs first and touches no state.  The approver
    must then be a registered, non-revoked human/approver in
    engine state, and ``Engine.record_confirmation`` binds the
    record to the task contract hash + current criteria
    hash+version in the anchored chain.  Returns
    ``(confirmation_dict, engine_record)``; raises
    ConfirmationBlocked (no confirmation recorded, confirm task
    not completed by the caller) on any failure.
    """
    data = load_confirmation(
        path, task_id=task_id, contract_path=contract_path,
        criteria=criteria, decision_id=decision_id,
        approver=approver, maker_ids=maker_ids,
        verifier_ids=verifier_ids)
    status = engine.status()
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

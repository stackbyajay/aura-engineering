#!/usr/bin/env python3
"""REV016-004 durable independent-review intake checker,
hardened for REV018-001..003 (GOV-REV-018, 77/100).

REV018-001 authenticity: an intake record cannot authenticate
itself. The canonical score, stored-report sha256, and every
finding's severity (floor) and definition sha256 are pinned in
CANONICAL_INTAKE_PINS in this checker code. Coordinated
substitution of report + definitions + digests inside
reviews/intake/ therefore fails: accepting a new or changed
review requires a deliberate, separately reviewed edit of the
pin constant here, never just new intake files. An intake for a
review with no pin fails closed. (Trust boundary, stated
honestly: a change that also rewrites the pin constant in the
same commit is visible in that diff and is a code-review trust
decision; no in-repo checker can authenticate its own code.)

REV018-002 mandatory independent-review requirements: the
canonical minimum set MIR-001..MIR-005 is pinned below. Every
intake record must carry all of them structurally
(mandatory_independent_review_requirements: [{id, mandatory,
enabled}]) with mandatory/enabled exactly True. Disabling,
emptying, omitting or weakening them -- or smuggling an unknown
field such as independent_review_required=false (unknown fields
fail closed) -- fails the gate.

REV018-003 containment + malformed records: intake paths must
resolve inside reviews/intake/<GOV-REV-nnn>/ with no symlink
components below the repo root, no extra files, and the report
is exactly report.md. Records are strict JSON (duplicate keys
and non-finite constants rejected), exact key sets, exact types;
malformed input yields failures, never a crash and never a pass.

REV020-001 registry definition/closure binding: registry
definitions are bound by registry_baseline.json (per-finding
definition sha256) and the whole registry + baseline files are
bound by registry_anchor.json digests, all verified here.
Replacing a registry definition with arbitrary text, or
changing a status (e.g. to CLOSED), without the coordinator
regenerating baseline+anchor therefore fails. Closure itself
is not an implementation-agent action: statuses are restricted
to OPEN / OPEN_DESIGN / FIXED_PENDING_VERIFICATION, so CLOSED /
VERIFIED_CLOSED (or any other promotion) fails closed at
checker level even with a regenerated anchor; closing a finding
requires a deliberate, separately reviewed checker change
establishing closure authority. (Same trust boundary as the
pins: a coordinated registry+baseline+anchor+checker edit is
visible in that diff.)

REV020-004 registry containment + malformed records: every
component of reviews/, reviews/findings/ and reviews/intake/
below the repo root must be a real directory/file, never a
symlink (an ancestor-directory symlink escaping the repo
fails). Registry records are strict: canonical finding ids,
severity P0-P3 present, non-empty definition/source/regression,
exact known key sets, strict JSON (non-finite numbers such as
1e999 rejected in registry, baseline and anchor alike).

REV022-001 coordinated registry substitution: registry data
cannot authenticate itself. The exact registry_anchor.json and
REGISTRY.md bytes are pinned in CANONICAL_REGISTRY_PINS in this
checker code (the anchor in turn binds registry.json and
registry_baseline.json bytes). Coordinated replacement of a
definition/status/fixture_refs with regenerated baseline+anchor
therefore fails without a deliberate, separately reviewed
checker-code pin update -- which is the coordinator registry-sync
step, never an implementation-agent edit. Fixture references are
additionally structural (repo AURA/KRI, canonical relative path)
and AURA references must exist in a full repo root.

Registry files are read-only here (coordinator-owned); a lone
aggregate REV<nnn> placeholder is accepted only while exact-id
sync is pending -- a partial exact sync fails. Exit 0 = PASS,
1 = FAIL, 2 = ERROR (malformed input).

REV024-001 history pin: every history_note is digest-pinned, in
order, in CANONICAL_HISTORY_NOTE_PINS in this checker code;
registry history_notes must carry that exact prefix (append-only
-- rewriting, deleting, reordering or duplicating a pinned note
fails even when the coordinator anchor/MD pins are updated in the
same sync). Baseline __record_hashes__/__history_record_hashes__
are verified against the full canonical record, never merely
shape-checked, so superseded-history fields beyond the definition
are bound too.

REV024-002 malformed IDs: duplicate superseded_history ids fail
explicitly (they previously collapsed in set comparison), as
does an id live in both findings and superseded_history
without self-canonical supersession (adjacent probe);
registry/intake canonical-id rules above are unchanged. Label-registered severity/source/regression/
fixture_refs are not yet pin-bound (only definition+status);
LABEL_REGISTERED_PENDING_INTAKE expanded to full-record
digest in GOV-EVIDENCE-026 coordinator sync.

REV026-003 registry sync: exact findings registered from a label
only (exact reviewer definition unavailable, not invented) are
pinned individually in LABEL_REGISTERED_PENDING_INTAKE with their
definition sha256. Only those exact ids, with exactly the pinned
definition and FIXED_PENDING_VERIFICATION status, are exempt
from the reviewer-intake coverage gate; no intake receipt is
fabricated for them, and any other exact REV>=016 finding without
intake still fails. When the real review is intaken, the
coordinator replaces the label registration with the exact
definition + CANONICAL_INTAKE_PINS entry and removes the label
pin in the same separately reviewed change.
"""
import argparse
import hashlib
import json
import math
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
INTAKE_REQUIRED_FROM = 16  # GOV-REV-016: first intaken review
_FINDING_RE = re.compile(r"^REV(\d{3})-(\d{3})$")
_AGGREGATE_RE = re.compile(r"^REV(\d{3})$")
_REVIEW_RE = re.compile(r"^GOV-REV-(\d{3})$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_SEVERITIES = ("P0", "P1", "P2", "P3")
# REV020-004: canonical finding ids only (exact forms in use;
# lowercase/whitespace/underscore/fullwidth variants fail).
_CANONICAL_ID_RE = re.compile(
    r"^(?:(?:DEF|NEW|ALT)\d{3}|IV-\d{3}|REV\d{3}(?:-\d{3})?)$")
# REV020-001: closure authority is not the implementer's; no
# closed/promoted status is accepted by this checker.
_ALLOWED_STATUSES = ("OPEN", "OPEN_DESIGN",
                     "FIXED_PENDING_VERIFICATION")
_REGISTRY_CORE_KEYS = {"id", "definition", "severity", "status",
                       "regression", "source"}
_REGISTRY_KEYS = _REGISTRY_CORE_KEYS | {"fixture_refs",
                                        "disposition_reason"}
_SUPERSEDED_KEYS = _REGISTRY_KEYS | {"superseded_by",
                                     "superseded_reason"}
_BASELINE_META_KEYS = {"__record_hashes__",
                       "__history_record_hashes__",
                       "__superseded_history__"}

# REV018-002 canonical minimum mandatory independent-review
# requirements (structural ids; prose in reviews/intake/README.md
# and each stored report). Intake records may add requirements
# but may never disable, empty or drop any of these.
CANONICAL_MANDATORY_REQUIREMENTS = (
    "MIR-001",  # independent adversarial review mandatory at
                # significant checkpoints; implementer != reviewer
    "MIR-002",  # exact finding definitions stored at intake,
                # never redefined / reconstructed from context
    "MIR-003",  # remediation claim requires stored report +
                # digest + inventory matching registry REV ids,
                # checked by this checker in engineering-check
    "MIR-004",  # evidence before claims; NOT_TESTED/UNVERIFIED/
                # BLOCKED never PASS; failing-before recorded
    "MIR-005",  # registry sync is coordinator-owned; packets do
                # not edit registry files to close own findings
)

# REV018-001 canonical pins: review_id -> score, stored-report
# sha256, finding id -> (severity floor, definition sha256).
# Updated only deliberately, in a separately reviewed change,
# when a new independent review is intaken.
CANONICAL_INTAKE_PINS = {
    "GOV-REV-016": {"score": 78,
        "report_sha256": "a16324a52d66bfc09b496e478e6016d1553c0dc342bc0cb2671f316fe8714050",
        "findings": {
            "REV016-001": ("P0", "24ccd7e9f6c083b57e77b7f998e86aa36196291a7c0f50d689537206c19d1f23"),
            "REV016-002": ("P0", "a054392d48144e037773d6eedca567bcbc138ffd1fcd01832960bae5cd42a353"),
            "REV016-003": ("P0", "2b4be982661934ef008bfa85952469fc2afd09f31d0bcece820451d22c7934ea"),
            "REV016-004": ("P1", "b0bdfe2dd308f0e7817f899ea1d43e04d2aa32e0bdadcd7a22414384c1048bbd"),
        }},
    "GOV-REV-017": {"score": 80,
        "report_sha256": "c5ddad713e8104f4c4741d8067b126e6f115ea34d248cb880508cf035cc05ef8",
        "findings": {
            "REV017-001": ("P0", "942f9c7769bdc20d0c60db4a7d4b1d059bb57ecca11adcfc9c1166fcc4a9df52"),
            "REV017-002": ("P0", "38eb8621b8e1614c515688e1644690bef08b34903121b8b9d2ad075f6863e4d0"),
            "REV017-003": ("P1", "0689c8302d837124063ffc671c1e99953bf8347b56a209ee8332afca56d02bc2"),
        }},
    "GOV-REV-018": {"score": 77,
        "report_sha256": "453cc6816240289369d4fd7fc100a3e4a29fb3ea63bdd6b015b655e77d4e5353",
        "findings": {
            "REV018-001": ("P0", "ba30cb75174d2947eae80698e6eda847c0aff00fceaa69c1589fb642a9b50ab4"),
            "REV018-002": ("P0", "e9d32c4a707be56e4aa2ad43bbc506abe6a1bf429020a30001555370368e6aaa"),
            "REV018-003": ("P1", "0d476d77338433f727fb0332a76b3ab6fc2f55a91ad1db87c7f5fdafbcb1e9bf"),
        }},
    "GOV-REV-019": {"score": 79,
        "report_sha256": "39bfe1df663a336397078c57c61d625cec991d7b82eefa37eef6683194677a01",
        "findings": {
            "REV019-001": ("P1", "f20742bc0357b201cd33e3f1b578f632d1f64d2c4c9b2324fd2abba4d19ad629"),
            "REV019-002": ("P0", "74a52d898d1ba057a6b00a56b0f52cb0d2c533cde4db0616f39f82838e7fd218"),
            "REV019-003": ("P0", "478afa1eeaf9ecde30fc9e75e86cb9380c1a77f624328a7f5685aaec7382be13"),
        }},
    "GOV-REV-020": {"score": 81,
        "report_sha256": "9d5125702af5b5ee6bd286709531ad403d4d74096439f5f0b34d22227e4d3e20",
        "findings": {
            "REV020-001": ("P0", "fe5f05676b91a88b246814d9b9a2df52e1e3ff084b99748a3edf4c53f85885ce"),
            "REV020-002": ("P0", "4a59bb0d6504207d12d1d1c8f8bb566216d71e83845862dd6ba433c2c528692a"),
            "REV020-003": ("P1", "35c0ce0cf61e0ca8445fa27a4cc630bf5a220cb2c9580c2368f13379b63bd816"),
            "REV020-004": ("P1", "df078616a3360f403043b71056b9bdf0f7df95f64f65119a9811506f2a0a7134"),
        }},
    "GOV-REV-021": {"score": 82,
        "report_sha256": "72c22168b29f491715b813872b7763fb490c08fda6ba856d01d3d648a5e3d986",
        "findings": {
            "REV021-001": ("P1", "e9dfef25f371001afe5a54d3dd2af9e09e8f2f3f03719f437dea636c0aa756ad"),
            "REV021-002": ("P1", "1751258a8836ff6e6d42a84f112c4a1334cbc1d4166437a5305f467bbabb0b42"),
            "REV021-003": ("P0", "63515845032da5ee4d2d03e0d7da784ff657d789a1a1a0e0eae935a5d0860a4a"),
            "REV021-004": ("P0", "648813b0d87d10de18b3e5146876ca84a0bc7ad9ccaf0d59346ef4dd08d13ac8"),
        }},
    "GOV-REV-022": {"score": 83,
        "report_sha256": "c4bda9c03b462601ab178c9963c1d1efb69c3a13839762b27672a48ebe6d0c1c",
        "findings": {
            "REV022-001": ("P0", "4d44921d0d1164bec5d4fa739a37b15a3c699bff5773279b48a5f9215ccc0490"),
            "REV022-002": ("P0", "f07f0920a09fe46f515dc521b3ad3ee87e62ae655cbfe4f9e1d87d2ec900cb51"),
            "REV022-003": ("P1", "bf0fc1268ad7f14d4bfa7a88003b4df1920c1e12af1d45308828f52b7e211a5a"),
            "REV022-004": ("P0", "1b7132929e2e2b5afdbbc9d10c53f281d2107764c5d646a4a0b51d1c7d105c58"),
            "REV022-005": ("P0", "838710982df94d595819d4372c4f76bc5209c2be5bddd6d3b5987dbf448d63ac"),
            "REV022-006": ("P1", "e1426ff5ee3f618221df34add975b26e7909fc22cca8067530e407be31a7f065"),
        }},
}

# REV022-001 canonical registry pins: sha256 of the exact
# registry_anchor.json / REGISTRY.md bytes. Updated only
# deliberately, in a separately reviewed coordinator sync, when
# the registry itself is synced. A coordinated data-only
# substitution (definition/status/fixture_refs + regenerated
# baseline + anchor) cannot update these.
CANONICAL_REGISTRY_PINS = {
    "registry_anchor.json":
        "4859068cc7fd5eb8754e446802ecf26bb1cbc8885353b861bc946ff63442122d",
    "REGISTRY.md":
        "7c96bc5c383292b2a162c4d1a7be18cfb12b893243a71c96cd8b30552495414d",
}

# REV024-001 canonical history-note pins: ordered sha256 of each
# registry history_note. Append-only: a sync may append a note
# and its digest here; it may never rewrite/delete/reorder a
# pinned note. Updated only deliberately in a coordinator sync.
# GOV-EVIDENCE-025 deliberate pin update: canonical history is
# shared prefix + KRI-side note + AURA-side note + sync note
# (17 notes); the KRI-side note is inserted before the previously
# pinned AURA-side note, so this tuple was rewritten deliberately
# in the coordinator sync commit, no note text changed/deleted.
CANONICAL_HISTORY_NOTE_PINS = (
    "062f4baea53da3a352f267819cc91d75119508fb8c778c38f105bd3781453573",
    "0c8bbfb207f866d27b267a30d6337188a7a506f851807e6c7d1fb3468a617f6b",
    "3b0d9ced5de76b3978c6ab87e35988cb0b308307a34d42e892c5e62055084577",
    "dd7babb4a322a9c0032720f8176a1c66a3ca5a9b23414fa5846e9a1b19bfc2c3",
    "c035b745a7152f9fee76a60e680a3ab650ff86fcdc623abb9aadf490e996395d",
    "6add87ac8aa086110463c9797317acf6aa5a63fc0d6c4471590d7ac2248f7228",
    "c6471f8ebc5469bd14fc0aa1b4040b1f485ec3156d2adce4c50dac14db099577",
    "0a3277cce722e12613063d1f2306d56c49878e58d2efff4a44b58db861873100",
    "df41336e2397c8cd9c560ac1ccfbee558d6a5410d204a3df972320547b6f8255",
    "6d5523012e0fe196658ce0476e4f8a61fd45eb861b819d349031c80777ee92e8",
    "a2be58c8f06571867b8e84d20efcf7355fe5ed1f2ca75f344daa6362d35a5e4e",
    "bd737c0d86952fa01a4ffbe1df2ddc670b6f28ba5aa4a0610609ad0863a27e5c",
    "2b398803f70b76b4b627c334d59ce288c1ef8d44468aa6ac5f39a1b71b1bca53",
    "4ca5a45191e070dcf93f4c4a6b6d92a3d6f4043063fa9999339283c8620fca23",
    "57e50c9427843fd02abef87c61ace43be7d3dbb4f28a690017647a5978f3e59a",
    "fcdf56e556b716f81f08eb328512cfc4836b848870a91bf5ff7924409676bed2",
    "23c66c10827272181d708a4df09a8070e5bd84cda17807dc3280e53336964676",
    "bae3216711d608a86703b7d5e37a614885dd5ac5d88066cb06f0ed9731b540e8",  # GOV-EVIDENCE-026 sync note
    "b01b9dad9be5abcfeea91e22f775fc3704f1526a78add05505d9c995c99475fa",  # GOV-EVIDENCE-027 sync note
    "b54011a21b92133404e1e2745b1481c373765b4eb1b6875571e2168a24f079b2",  # GOV-EVIDENCE-029 sync note
    "f27ae519a8c5dd377e0f807ea9c3ad6f72c6d6dddce692bd0da0e3e96144dd02",  # GOV-EVIDENCE-030 sync note
    "49f5b409761ef79f68978e760d7f96b3b9b3f1965eee09da1d014a88f8b1d2c6",  # GOV-EVIDENCE-031 sync note
    "b8a3f3a881404480e2053cfa487e5b272dc5ee8e272fc82cfdcf00a9ca7e5eb1",  # GOV-EVIDENCE-032 sync note
    "cc14bf3bbf7fecd69ffa7f791f1ddb4f8c92b0493e151df803ef2082bba5e033",  # GOV-EVIDENCE-033 sync note
    "9fd09030d015d7f7a2cd4ca4c62d826b8fb570b212b45026a080125e243b022d",  # GOV-EVIDENCE-034 sync note
    # MUSE-EXEC-036 lane C registry sync note.
    "18c4532d0688999cc1c5ede72c5ba964e491d1085c56e56e9a63d3160742b080",
)

# REV026-003 label-registered findings pending reviewer intake:
# finding id -> full-record digest (record_digest) of the
# registered label finding (GOV-EVIDENCE-026: expanded from
# definition-only so severity/source/regression/fixture_refs
# substitution also fails). Exact reviewer definitions were
# unavailable for these labels and are not invented; no intake
# receipt exists for them. Only these ids/definitions are exempt
# from intake coverage (see module docstring).
LABEL_REGISTERED_PENDING_INTAKE = {
    "REV024-001": "9ae80d54226fa75752ceb7d46c24aa020de69215823e2c44acac9586096bd52d",
    "REV024-002": "45877a7f716df103e00672739591cce853722cc55024bf69ab6171701a780c6e",
    "REV025-001": "68672a6326934269dc5b419eace79f2420b630e066b00ff5b0f4f782191d66dd",
    "REV026-001": "9e8304311decd2a7a9a48c771be84836ac26e2d128fddb63c612a979cdb6e499",
    "REV026-002": "a7318fda8dd12df7381df1e078e2c12ce08f3e57d937e9e98749673f3d09bfd9",
    "REV026-003": "c0011ad8e17494693b08ed310da0696a889bcba35b9f8e27dd9b3075490390aa",
    "REV028-001": "0a085658928a21aa49c22d76cc013a7c82c9f0211a29fe5da5e433061771669f",
    "REV028-002": "83b7e23b9bf8ba39a61cf27fbd64dedb5bc7ef63996f35cb9a198a663483bdc8",
    # GOV-EVIDENCE-029: REV029-001 exact definition, durable intake
    # receipt pending; REV030-001 label only, exact definition pending.
    "REV029-001": "3a6fac30f107b9e51b538e8907d05add450648368de33582bb92e6fb1f77affa",
    # GOV-EVIDENCE-030: REV030-001 exact definition replaces label.
    # GOV-EVIDENCE-031: REV031-001 exact external-contract definition
    # replaces label; REV030-001 adjacent-prose residuals recorded.
    "REV030-001": "b0420ff5a20db09ca2001d7903cfb1992d437df5c8ab12c075e97c81d6582567",
    "REV031-001": "2916d35f720625e04b61bb12834eb5309d80e99c35fa71809f7c97542c666fe4",
    # GOV-EVIDENCE-032: REV033-001 label only, exact definition
    # not supplied; REV030-001 structured/Sashiko residuals.
    "REV033-001": "bab62587ce39b93cde8a2c37c3728022504204f0d170ff42a01449821b291e21",
    # GOV-EVIDENCE-033: REV034-001 exact definition supplied by
    # parent, durable intake receipt pending.
    "REV034-001": "4a255325fe10e439a4821c2cf6fde960dae4b9e9bd497f24a864fe1b90edc7a7",
    # GOV-EVIDENCE-034: REV035-001 label only, exact definition
    # not supplied; REV034-001 residuals recorded.
    "REV035-001": "0137035b3010a76e5188acd038fb052799132ee5990ffef9570c20f17c5bc3f2",
}


def record_digest(record):
    """REV024-001 canonical full-record digest bound in the
    baseline __record_hashes__/__history_record_hashes__ maps."""
    return hashlib.sha256(json.dumps(
        record, sort_keys=True, ensure_ascii=False,
        separators=(",", ":")).encode("utf-8")).hexdigest()


_INTAKE_KEYS = {"review_id", "score", "report", "report_sha256",
                "findings", "mandatory_independent_review_requirements"}
_FINDING_KEYS = {"id", "severity", "definition"}
_REQUIREMENT_KEYS = {"id", "mandatory", "enabled"}


def _strict_json_loads(text):
    """Strict JSON (REV018-003): duplicate keys, NaN/Infinity and
    non-finite floats are rejected, never silently collapsed."""
    def _pairs(pairs):
        out = {}
        for key, val in pairs:
            if key in out:
                raise ValueError(f"duplicate JSON key {key!r}")
            out[key] = val
        return out
    def _constant(name):
        raise ValueError(f"non-finite JSON constant {name}")
    def _float(raw):
        val = float(raw)
        if not math.isfinite(val):
            raise ValueError(f"non-finite JSON number {raw}")
        return val
    return json.loads(text, object_pairs_hook=_pairs,
                      parse_constant=_constant, parse_float=_float)


def _contained(path, parent_resolved):
    """True iff path is not a symlink and resolves directly
    inside parent_resolved (REV018-003 path containment)."""
    return (not path.is_symlink()
            and path.resolve().parent == parent_resolved)


def _contained_components(root, parts):
    """REV020-004: every component root/parts[0]/... below the
    repo root is a real (non-symlink) entry resolving exactly to
    its in-repo location. An ancestor-directory symlink that
    escapes the repository (e.g. reviews/findings -> /elsewhere)
    fails even when the final file itself is not a symlink."""
    current = root
    for i, part in enumerate(parts):
        current = current / part
        if current.is_symlink() or not current.exists() \
                or current.resolve() != root.joinpath(*parts[:i + 1]):
            return False
    return True


def _nonempty_str(value):
    return isinstance(value, str) and bool(value.strip()) \
        and value == value.strip()


_FIXTURE_PATH_RE = re.compile(
    r"^(?:tests|reviews|src|tools|docs|evidence)/"
    r"[A-Za-z0-9_][A-Za-z0-9_.\-/]*$")


def _validate_registry_record(entry, failures, superseded=False,
                              root=None):
    """REV020-001/004 strict registry record. Returns id or None."""
    label = "superseded registry" if superseded else "registry"
    if not isinstance(entry, dict):
        failures.append(
            f"{label} finding entries must be objects "
            "(REV020-004 malformed record)")
        return None
    allowed = _SUPERSEDED_KEYS if superseded else _REGISTRY_KEYS
    required = _REGISTRY_CORE_KEYS | (
        {"superseded_by", "superseded_reason"} if superseded
        else set())
    if not required <= set(entry) <= allowed:
        failures.append(
            f"{label} finding {entry.get('id')!r} fields must "
            f"include {sorted(required)} and only "
            f"{sorted(allowed)}, found {sorted(entry)} "
            "(REV020-004 malformed record; closure/authority "
            "fields such as closed_by are not accepted, "
            "REV020-001)")
    fid = entry.get("id")
    if not isinstance(fid, str) or not _CANONICAL_ID_RE.match(fid):
        failures.append(
            f"{label} finding id {fid!r} is not a canonical "
            "finding id (REV020-004 malformed record)")
        return None
    if entry.get("severity") not in _SEVERITIES:
        failures.append(
            f"{fid}: registry severity "
            f"{entry.get('severity')!r} missing or not P0-P3 "
            "(REV020-004 malformed record)")
    if not _nonempty_str(entry.get("definition")):
        failures.append(
            f"{fid}: registry definition must be a non-empty "
            "string without surrounding whitespace (REV020-004)")
    status = entry.get("status")
    if status not in _ALLOWED_STATUSES:
        failures.append(
            f"{fid}: registry status {status!r} is not one of "
            f"{list(_ALLOWED_STATUSES)}; closure/promotion "
            "(e.g. CLOSED) is not an implementation-agent action "
            "and fails closed (REV020-001 closure authority)")
    for key in ("regression", "source") + (
            ("superseded_by", "superseded_reason")
            if superseded else ()):
        if not _nonempty_str(entry.get(key)):
            failures.append(
                f"{fid}: registry {key} must be a non-empty "
                "string (REV020-004 malformed record)")
    refs = entry.get("fixture_refs")
    # REV022-001: fixture references are structural, never free
    # text -- exactly {repo: AURA|KRI, path: canonical relative
    # path}, no duplicates, and an AURA reference must name a
    # real non-symlink file in a full repo root (a partial
    # reviews-only copy is still bound by the registry pin).
    def _ref_ok(r):
        if not (isinstance(r, dict) and set(r) == {"repo", "path"}
                and r.get("repo") in ("AURA", "KRI")
                and isinstance(r.get("path"), str)
                and _FIXTURE_PATH_RE.match(r["path"])
                and ".." not in r["path"].split("/")
                and "//" not in r["path"]
                and not r["path"].endswith("/")):
            return False
        if r["repo"] == "AURA" and root is not None \
                and (root / "tests").is_dir():
            target = root / r["path"]
            if target.is_symlink() or not target.is_file() \
                    or target.resolve().parent != \
                    (root / r["path"]).parent.resolve() \
                    or root.resolve() not in \
                    target.resolve().parents:
                return False
            # REV028-001 (label only, definition pending): an
            # AURA test fixture reference must resolve to a file
            # that actually contains test methods, not merely an
            # existing (possibly empty/stub) file. KRI references
            # are explicitly cross-repo and cannot be resolved
            # from this repo; they are counted in the audit test.
            if r["path"].startswith("tests/") \
                    and r["path"].endswith(".py"):
                try:
                    text = target.read_text(encoding="utf-8")
                except (OSError, UnicodeDecodeError):
                    return False
                if not re.search(r"^\s*def test\w*\s*\(",
                                 text, re.M):
                    return False
        return True
    if refs is not None and (not isinstance(refs, list)
                             or any(not _ref_ok(r) for r in refs)
                             or len({json.dumps(r, sort_keys=True)
                                     for r in refs
                                     if isinstance(r, dict)})
                             != len(refs)):
        failures.append(
            f"{fid}: registry fixture_refs must be a list of "
            "unique {repo: AURA|KRI, path: canonical relative "
            "path} references naming real AURA files; fabricated "
            "fixture references are rejected "
            "(REV020-004/REV022-001)")
    if "disposition_reason" in entry and not _nonempty_str(
            entry.get("disposition_reason")):
        failures.append(
            f"{fid}: registry disposition_reason must be a "
            "non-empty string (REV020-004)")
    return fid


def _check_mandatory_requirements(review_id, value, failures):
    """REV018-002: canonical minimum present, mandatory, enabled."""
    if not isinstance(value, list) or not value:
        failures.append(
            f"{review_id}: mandatory independent-review requirements "
            "must be a non-empty list; disabling/emptying them is "
            "not accepted (REV018-002)")
        return
    seen = {}
    for entry in value:
        if not isinstance(entry, dict) \
                or set(entry) != _REQUIREMENT_KEYS:
            failures.append(
                f"{review_id}: mandatory requirement entries must be "
                "objects with exactly id/mandatory/enabled "
                "(REV018-002)")
            continue
        rid = entry.get("id")
        if not isinstance(rid, str) or not rid.strip():
            failures.append(
                f"{review_id}: mandatory requirement id must be a "
                "non-empty string (REV018-002)")
            continue
        if rid in seen:
            failures.append(
                f"{review_id}: duplicate mandatory requirement {rid}")
        seen[rid] = entry
        if entry.get("mandatory") is not True \
                or entry.get("enabled") is not True:
            failures.append(
                f"{review_id}: mandatory independent-review "
                f"requirement {rid} is disabled/weakened "
                f"(mandatory={entry.get('mandatory')!r}, "
                f"enabled={entry.get('enabled')!r}); explicit "
                "disabling is not accepted (REV018-002)")
    missing = [r for r in CANONICAL_MANDATORY_REQUIREMENTS
               if r not in seen]
    if missing:
        failures.append(
            f"{review_id}: mandatory independent-review requirements "
            f"{missing} missing; the canonical minimum "
            f"{list(CANONICAL_MANDATORY_REQUIREMENTS)} cannot be "
            "emptied or weakened (REV018-002)")


def check(root=ROOT):
    """Return list of failure strings; empty means intake is sound.
    Malformed input fails closed: failures, never an exception."""
    try:
        return _check(Path(root))
    except Exception as e:  # REV018-003: never crash, never pass
        return [f"malformed intake/registry input: "
                f"{type(e).__name__}: {e} (REV018-003)"]


def _check(root):
    failures = []
    root = root.resolve()

    # ---- registry (read-only, coordinator-owned) ----
    # REV020-001/004: containment of every ancestor component,
    # strict records, baseline definition binding, anchor file
    # binding, closure-status allowlist.
    registry_path = root / "reviews/findings/registry.json"
    baseline_path = root / "reviews/findings/registry_baseline.json"
    anchor_path = root / "reviews/findings/registry_anchor.json"
    registry_severity = {}
    registry_ids = []
    pending_aggregates = set()
    registry_bytes = baseline_bytes = None
    baseline = None
    for path, parts in (
            (registry_path,
             ("reviews", "findings", "registry.json")),
            (baseline_path,
             ("reviews", "findings", "registry_baseline.json")),
            (anchor_path,
             ("reviews", "findings", "registry_anchor.json"))):
        if not _contained_components(root, parts) \
                or not path.is_file():
            failures.append(
                f"registry file {'/'.join(parts)} missing or "
                "escapes the repo via a symlink component "
                "(REV020-004 path containment); canonical "
                "registry definitions/closure are bound by "
                "baseline+anchor (REV020-001)")
    if failures:
        return failures
    try:
        registry_bytes = registry_path.read_bytes()
        registry = _strict_json_loads(
            registry_bytes.decode("utf-8"))
        baseline_bytes = baseline_path.read_bytes()
        baseline = _strict_json_loads(
            baseline_bytes.decode("utf-8"))
        anchor_bytes = anchor_path.read_bytes()
        anchor = _strict_json_loads(
            anchor_bytes.decode("utf-8"))
    except Exception as e:
        return [f"cannot read registry/baseline/anchor "
                f"(strict JSON, non-finite numbers rejected): {e} "
                "(REV020-004 malformed record)"]
    # REV022-001: registry data cannot authenticate itself; the
    # anchor (binding registry+baseline) and REGISTRY.md bytes
    # are pinned in checker code. Coordinated definition/status/
    # fixture substitution with regenerated baseline+anchor
    # fails here without a deliberate checker pin update.
    if hashlib.sha256(anchor_bytes).hexdigest() != \
            CANONICAL_REGISTRY_PINS["registry_anchor.json"]:
        failures.append(
            "registry_anchor.json bytes do not match the "
            "canonical registry pin in checker code; coordinated "
            "registry data substitution without a deliberate, "
            "separately reviewed pin update is rejected "
            "(REV022-001)")
    registry_md_path = root / "reviews/findings/REGISTRY.md"
    if not _contained_components(
            root, ("reviews", "findings", "REGISTRY.md")) \
            or not registry_md_path.is_file() \
            or hashlib.sha256(
                registry_md_path.read_bytes()).hexdigest() != \
            CANONICAL_REGISTRY_PINS["REGISTRY.md"]:
        failures.append(
            "REGISTRY.md missing, escaping, or not matching the "
            "canonical registry pin in checker code; coordinated "
            "registry data substitution is rejected "
            "(REV022-001)")
    # REV028-002 (label only, definition pending): arbitrary
    # prose appended/substituted/deleted in REGISTRY.md already
    # fails the byte pin above (verified by probe); the adjacent
    # bypass was extra prose files beside the registry, which
    # passed. reviews/findings/ must contain exactly the four
    # canonical registry files -- no extra files, directories or
    # symlinks carrying unpinned registry prose.
    findings_dir = root / "reviews/findings"
    try:
        findings_entries = sorted(
            p.name for p in findings_dir.iterdir())
        findings_clean = all(
            not (findings_dir / name).is_symlink()
            and (findings_dir / name).is_file()
            for name in findings_entries)
    except OSError:
        findings_entries, findings_clean = [], False
    # Extra entries only: a missing canonical file already fails
    # the containment/pin checks above.
    if set(findings_entries) - {"REGISTRY.md", "registry.json",
                                "registry_anchor.json",
                                "registry_baseline.json"} \
            or not findings_clean:
        failures.append(
            "reviews/findings/ must contain only REGISTRY.md, "
            "registry.json, registry_anchor.json and "
            f"registry_baseline.json, found {findings_entries}; "
            "extra registry prose files/directories are rejected "
            "(REV028-002 registry prose)")
    if not isinstance(registry, dict) or set(registry) != {
            "registry_version", "findings", "superseded_history",
            "history_notes"} \
            or not isinstance(registry.get("registry_version"), int) \
            or isinstance(registry.get("registry_version"), bool) \
            or registry["registry_version"] < 1 \
            or not isinstance(registry.get("findings"), list) \
            or not registry["findings"] \
            or not isinstance(registry.get("superseded_history"),
                              list) \
            or not isinstance(registry.get("history_notes"), list) \
            or any(not _nonempty_str(n)
                   for n in registry.get("history_notes", [])):
        return ["registry must be an object with exactly "
                "registry_version/findings/superseded_history/"
                "history_notes, a non-empty findings list and "
                "string history notes (REV020-004 malformed "
                "record)"]
    # REV024-001 history pin: pinned notes are an exact ordered
    # prefix (append-only); duplicates never qualify.
    _note_digests = [hashlib.sha256(n.encode()).hexdigest()
                     for n in registry["history_notes"]]
    if _note_digests[:len(CANONICAL_HISTORY_NOTE_PINS)] != \
            list(CANONICAL_HISTORY_NOTE_PINS) \
            or len(set(_note_digests)) != len(_note_digests):
        failures.append(
            "registry history_notes do not carry the canonical "
            "pinned history prefix in order; rewriting, deleting, "
            "reordering or duplicating a pinned history note is "
            "rejected even with regenerated baseline/anchor and "
            "updated registry pins (REV024-001 history pin)")
    # anchor binds the exact registry + baseline bytes
    if not isinstance(anchor, dict) or set(anchor) != {
            "anchor_version", "baseline_sha256", "note",
            "registry_sha256"} \
            or anchor.get("anchor_version") != 1 \
            or isinstance(anchor.get("anchor_version"), bool) \
            or not _nonempty_str(anchor.get("note")):
        failures.append(
            "registry_anchor.json must carry exactly "
            "anchor_version=1, note, registry_sha256 and "
            "baseline_sha256 (REV020-001/004)")
    else:
        if anchor.get("registry_sha256") != hashlib.sha256(
                registry_bytes).hexdigest():
            failures.append(
                "registry.json bytes do not match "
                "registry_anchor.json registry_sha256; a registry "
                "definition/status/severity change without "
                "coordinator anchor regeneration is rejected "
                "(REV020-001 canonical registry binding)")
        if anchor.get("baseline_sha256") != hashlib.sha256(
                baseline_bytes).hexdigest():
            failures.append(
                "registry_baseline.json bytes do not match "
                "registry_anchor.json baseline_sha256 "
                "(REV020-001 canonical registry binding)")
    if not isinstance(baseline, dict) or not baseline:
        failures.append(
            "registry_baseline.json must be a non-empty object "
            "binding every registry definition by sha256 "
            "(REV020-001)")
        baseline = {}
    for key, val in baseline.items():
        if key in _BASELINE_META_KEYS:
            if not isinstance(val, dict) or any(
                    not isinstance(k, str)
                    or not _CANONICAL_ID_RE.match(k)
                    or not isinstance(v, str)
                    or not _SHA256_RE.match(v)
                    for k, v in val.items()):
                failures.append(
                    f"registry baseline {key} must map canonical "
                    "finding ids to sha256 digests (REV020-004)")
        elif not _CANONICAL_ID_RE.match(key) \
                or not isinstance(val, str) \
                or not _SHA256_RE.match(val):
            failures.append(
                f"registry baseline entry {key!r} must be a "
                "canonical finding id mapping to a sha256 "
                "definition digest (REV020-001/004)")
    definitions = {}
    for entry in registry["findings"]:
        fid = _validate_registry_record(entry, failures, root=root)
        if fid is None:
            continue
        registry_ids.append(fid)
        definitions[fid] = entry.get("definition")
        if entry.get("severity") in _SEVERITIES:
            registry_severity[fid] = entry["severity"]
        if str(entry.get("definition", "")).startswith(
                "DEFINITION_PENDING") \
                and entry.get("status") == "OPEN":
            pending_aggregates.add(fid)
        # REV020-001: definition bound by baseline digest
        bound = baseline.get(fid)
        if bound is None:
            failures.append(
                f"{fid}: no registry baseline definition digest; "
                "canonical registry definitions must be bound "
                "(REV020-001)")
        elif _nonempty_str(entry.get("definition")) and bound != \
                hashlib.sha256(
                    entry["definition"].encode()).hexdigest():
            failures.append(
                f"{fid}: registry definition does not match its "
                "baseline definition sha256; replacing a "
                "canonical registry definition with arbitrary "
                "text is rejected (REV020-001)")
    extra_baseline = sorted(
        k for k in baseline
        if k not in _BASELINE_META_KEYS and k not in definitions)
    if extra_baseline:
        failures.append(
            f"registry baseline binds unknown finding ids "
            f"{extra_baseline} (REV020-001)")
    superseded_ids = []
    superseded_bound = baseline.get("__superseded_history__") \
        if isinstance(baseline, dict) else None
    for entry in registry["superseded_history"]:
        fid = _validate_registry_record(entry, failures,
                                        superseded=True, root=root)
        if fid is None:
            continue
        superseded_ids.append(fid)
        if not isinstance(superseded_bound, dict) \
                or superseded_bound.get(fid) != hashlib.sha256(
                    str(entry.get("definition", ""))
                    .encode()).hexdigest():
            failures.append(
                f"{fid}: superseded registry definition is not "
                "bound by the baseline __superseded_history__ "
                "digest (REV020-001)")
    if isinstance(superseded_bound, dict) and set(
            superseded_bound) != set(superseded_ids):
        failures.append(
            "registry baseline __superseded_history__ ids do not "
            "match superseded_history records (REV020-001)")
    registry_set = set(registry_ids)
    if len(registry_set) != len(registry_ids):
        failures.append("registry contains duplicate finding ids")
    # REV024-002: duplicate superseded ids fail explicitly; they
    # must not collapse in the baseline set comparison.
    if len(set(superseded_ids)) != len(superseded_ids):
        failures.append(
            "registry superseded_history contains duplicate "
            "finding ids (REV024-002 malformed IDs)")
    # Adjacent probe: an id live in BOTH findings and
    # superseded_history is an ambiguous duplicate identity,
    # even with regenerated baseline/anchor and a pin update --
    # except the established self-canonical supersession
    # pattern (REV010-*: superseded_by "<id> (canonical)"),
    # where the superseded record is the prior definition of
    # the same finding.
    _cross_list = sorted(
        x["id"] for x in registry["superseded_history"]
        if isinstance(x, dict) and x.get("id") in registry_set
        and x.get("superseded_by")
        != f"{x.get('id')} (canonical)")
    if _cross_list:
        failures.append(
            f"registry finding ids {_cross_list} appear in both "
            "findings and superseded_history without "
            "self-canonical supersession; duplicate identity "
            "across registry lists is rejected (REV024-002 "
            "malformed IDs)")
    # REV024-001: baseline record hashes bind the FULL canonical
    # record (every field), for findings and superseded history
    # alike; missing/garbage/partial maps fail closed.
    for _meta, _records, _label in (
            ("__record_hashes__", registry["findings"], "finding"),
            ("__history_record_hashes__",
             registry["superseded_history"], "superseded")):
        _bound = baseline.get(_meta) \
            if isinstance(baseline, dict) else None
        _want = {x["id"]: record_digest(x) for x in _records
                 if isinstance(x, dict)
                 and isinstance(x.get("id"), str)}
        if not isinstance(_bound, dict) or _bound != _want:
            failures.append(
                f"registry baseline {_meta} does not bind every "
                f"{_label} record by its full canonical record "
                "digest; unverified/garbage/deleted record hashes "
                "are rejected (REV024-001 history pin)")
    # REV026-003: label-registered definitions are pinned; a
    # substituted definition/status for a label id fails even
    # with regenerated baseline/anchor/pins.
    for _entry in registry["findings"]:
        if not isinstance(_entry, dict):
            continue
        _pin = LABEL_REGISTERED_PENDING_INTAKE.get(
            _entry.get("id"))
        if _pin is not None and (
                not _nonempty_str(_entry.get("definition"))
                or record_digest(_entry) != _pin
                or _entry.get("status")
                != "FIXED_PENDING_VERIFICATION"):
            failures.append(
                f"{_entry.get('id')}: label-registered finding "
                "definition/status does not match its pinned "
                "label+reproduced-behaviour definition; "
                "substitution is rejected and closure requires "
                "reviewer intake (REV026-003)")

    # ---- intake tree containment (REV018-003) ----
    intake_root = root / "reviews/intake"
    if not _contained_components(root, ("reviews", "intake")) \
            or not intake_root.is_dir():
        return failures + [
            "reviews/intake/ missing or escapes the repo via "
            "symlink (REV018-003 path containment); stored reviewer "
            "report + digest + finding inventory are mandatory "
            "(REV016-004)"]
    intake_dirs = []
    for entry in sorted(intake_root.iterdir()):
        if entry.name == "README.md" and entry.is_file() \
                and not entry.is_symlink():
            continue
        if entry.is_symlink() or not entry.is_dir() \
                or not _contained(entry, intake_root.resolve()) \
                or not _REVIEW_RE.match(entry.name):
            failures.append(
                f"reviews/intake/{entry.name}: unexpected or "
                "escaping intake entry; only GOV-REV-<nnn>/ "
                "directories and README.md are allowed "
                "(REV018-003 path containment)")
            continue
        intake_dirs.append(entry)
    if not intake_dirs:
        failures.append(
            "no review intake records under reviews/intake/ "
            "(REV016-004: stored reviewer report + digest + finding "
            "inventory are mandatory)")

    covered = {}           # finding id -> review_id
    intake_by_review = {}  # review number -> {finding ids}
    for review_dir in intake_dirs:
        review_id = review_dir.name
        review_num = int(_REVIEW_RE.match(review_id).group(1))
        if review_num < INTAKE_REQUIRED_FROM:
            failures.append(
                f"{review_id}: intake epoch starts at "
                f"GOV-REV-{INTAKE_REQUIRED_FROM:03d}")
        # exact file set, no symlinks, contained (REV018-003)
        names = sorted(p.name for p in review_dir.iterdir())
        if names != ["intake.json", "report.md"]:
            failures.append(
                f"{review_id}: intake directory must contain exactly "
                f"intake.json and report.md, found {names} "
                "(REV018-003)")
        intake_path = review_dir / "intake.json"
        report_path = review_dir / "report.md"
        for path in (intake_path, report_path):
            if path.is_symlink() or not path.is_file() \
                    or not _contained(path, review_dir.resolve()):
                failures.append(
                    f"{review_id}: {path.name} missing, not a regular "
                    "file, or escapes the intake directory via "
                    "symlink/traversal (REV018-003 path containment)")
        if failures and (not intake_path.is_file()
                         or intake_path.is_symlink()):
            intake_by_review[review_num] = set()
            continue
        try:
            intake = _strict_json_loads(intake_path.read_text())
        except Exception as e:
            failures.append(
                f"{intake_path}: malformed intake.json: {e} "
                "(REV018-003)")
            intake_by_review[review_num] = set()
            continue
        if not isinstance(intake, dict):
            failures.append(f"{intake_path}: intake must be an object")
            intake_by_review[review_num] = set()
            continue
        if set(intake) != _INTAKE_KEYS:
            failures.append(
                f"{review_id}: intake fields must be exactly "
                f"{sorted(_INTAKE_KEYS)}, found {sorted(intake)}; "
                "unknown/missing fields fail closed (REV018-002/"
                "REV018-003)")
        if intake.get("review_id") != review_id:
            failures.append(
                f"{review_id}: review_id {intake.get('review_id')!r} "
                "does not match its intake directory")
        if review_num in intake_by_review:
            failures.append(f"duplicate intake for {review_id}")
        score = intake.get("score")
        if not isinstance(score, int) or isinstance(score, bool) \
                or not 0 <= score <= 100:
            failures.append(
                f"{review_id}: score {score!r} must be an integer "
                "0-100 (REV018-003 malformed record)")
        _check_mandatory_requirements(
            review_id,
            intake.get("mandatory_independent_review_requirements"),
            failures)

        # stored reviewer report: exactly report.md, contained,
        # digest-bound (REV018-003 containment, REV016-004 digest)
        report_text = None
        digest = None
        if intake.get("report") != "report.md":
            failures.append(
                f"{review_id}: report {intake.get('report')!r} must "
                "be exactly 'report.md' inside the intake directory; "
                "traversal/absolute/alternate paths are rejected "
                "(REV018-003 path containment)")
        elif report_path.is_file() and not report_path.is_symlink():
            data = report_path.read_bytes()
            digest = hashlib.sha256(data).hexdigest()
            declared = intake.get("report_sha256")
            if not isinstance(declared, str) \
                    or not _SHA256_RE.match(declared):
                failures.append(
                    f"{review_id}: report_sha256 {declared!r} must be "
                    "a lowercase sha256 hex digest (REV018-003)")
            elif declared != digest:
                failures.append(
                    f"{review_id}: report_sha256 {declared!r} != "
                    f"actual stored report digest {digest} "
                    "(report changed without re-intake)")
            try:
                report_text = data.decode("utf-8")
            except UnicodeDecodeError as e:
                failures.append(
                    f"{review_id}: stored report is not valid UTF-8: "
                    f"{e} (REV018-003 malformed record)")

        findings = intake.get("findings")
        if not isinstance(findings, list) or not findings:
            failures.append(
                f"{review_id}: findings inventory must be a "
                "non-empty list")
            findings = []
        ids = set()
        for finding in findings:
            if not isinstance(finding, dict) \
                    or set(finding) != _FINDING_KEYS:
                failures.append(
                    f"{review_id}: finding inventory entries must be "
                    "objects with exactly id/severity/definition "
                    "(REV018-003 malformed record)")
                continue
            fid = finding.get("id")
            fmatch = _FINDING_RE.match(fid) \
                if isinstance(fid, str) else None
            if not fmatch or int(fmatch.group(1)) != review_num:
                failures.append(
                    f"{review_id}: finding id {fid!r} does not "
                    f"belong to this review (REV{review_num:03d}-nnn)")
                continue
            if fid in covered:
                failures.append(
                    f"finding {fid} intaken twice "
                    f"({covered[fid]} and {review_id})")
            covered[fid] = review_id
            ids.add(fid)
            if finding.get("severity") not in _SEVERITIES:
                failures.append(
                    f"{fid}: severity {finding.get('severity')!r} "
                    "is not P0-P3")
            definition = finding.get("definition")
            if not isinstance(definition, str) \
                    or not definition.strip() \
                    or definition != definition.strip():
                failures.append(
                    f"{fid}: definition must be a non-empty string "
                    "without surrounding whitespace (REV018-003)")
            if report_text is not None and (
                    fid not in report_text
                    or str(finding.get("severity")) not in report_text):
                failures.append(
                    f"{fid}: stored reviewer report does not carry "
                    "this finding id/severity; inventory and report "
                    "disagree")
            # registry severity is coordinator-owned: an intake
            # downgrade that disagrees with it fails (REV018-001)
            reg_sev = registry_severity.get(fid)
            if reg_sev is not None \
                    and finding.get("severity") != reg_sev:
                failures.append(
                    f"{fid}: intake severity "
                    f"{finding.get('severity')!r} != registry "
                    f"severity {reg_sev!r}; severity downgrade "
                    "rejected (REV018-001)")
        intake_by_review[review_num] = ids

        # ---- REV018-001 canonical pin authenticity ----
        pin = CANONICAL_INTAKE_PINS.get(review_id)
        if pin is None:
            failures.append(
                f"{review_id}: no canonical pin in "
                "review_intake_check.CANONICAL_INTAKE_PINS; an "
                "unpinned intake cannot authenticate itself -- "
                "pinning a new review is a deliberate, separately "
                "reviewed checker change (REV018-001)")
            continue
        if score != pin["score"]:
            failures.append(
                f"{review_id}: score {score!r} != canonical pinned "
                f"score {pin['score']} (REV018-001 substitution)")
        if digest is not None and digest != pin["report_sha256"]:
            failures.append(
                f"{review_id}: stored report digest {digest} != "
                "canonical pinned report digest "
                f"{pin['report_sha256']}; coordinated report+digest "
                "substitution rejected (REV018-001)")
        if ids != set(pin["findings"]):
            failures.append(
                f"{review_id}: finding inventory {sorted(ids)} != "
                f"canonical pinned findings "
                f"{sorted(pin['findings'])} (REV018-001)")
        for finding in findings:
            if not isinstance(finding, dict):
                continue
            fid = finding.get("id")
            if fid not in pin["findings"]:
                continue
            pin_sev, pin_def = pin["findings"][fid]
            if finding.get("severity") != pin_sev:
                failures.append(
                    f"{fid}: severity {finding.get('severity')!r} "
                    f"!= canonical pinned severity {pin_sev!r}; "
                    "downgrading a pinned finding is rejected "
                    "(REV018-001)")
            definition = finding.get("definition")
            if isinstance(definition, str) and hashlib.sha256(
                    definition.encode()).hexdigest() != pin_def:
                failures.append(
                    f"{fid}: definition does not match the canonical "
                    "pinned definition digest; arbitrary replacement "
                    "definitions are rejected (REV018-001)")

    # every pinned review must still be present (deleting a pinned
    # intake is substitution by omission, REV018-001)
    for pinned_id in sorted(CANONICAL_INTAKE_PINS):
        num = int(_REVIEW_RE.match(pinned_id).group(1))
        if num not in intake_by_review:
            failures.append(
                f"{pinned_id}: canonical pinned intake record is "
                "missing (REV018-001)")

    # inventory <-> registry matching per review
    for review_num, ids in sorted(intake_by_review.items()):
        exact = {rid for rid in registry_set
                 if _FINDING_RE.match(rid)
                 and int(_FINDING_RE.match(rid).group(1)) == review_num}
        aggregate = f"REV{review_num:03d}"
        if exact:
            if exact != ids:
                failures.append(
                    f"GOV-REV-{review_num:03d}: intake inventory "
                    f"{sorted(ids)} does not match registry REV ids "
                    f"{sorted(exact)}")
        elif aggregate not in registry_set:
            failures.append(
                f"GOV-REV-{review_num:03d}: intake findings "
                f"{sorted(ids)} have no registry REV ids and no "
                f"aggregate {aggregate} placeholder pending sync")

    # gate: every registry REV finding from the intake epoch onward
    # must be covered by an intake record.
    for rid in sorted(registry_set):
        exact = _FINDING_RE.match(rid)
        aggregate = _AGGREGATE_RE.match(rid)
        if exact and int(exact.group(1)) >= INTAKE_REQUIRED_FROM:
            if rid not in covered and rid not in \
                    LABEL_REGISTERED_PENDING_INTAKE:
                # REV026-003: only pinned label-registered ids
                # (definition-bound above) are exempt pending
                # reviewer intake; every other exact finding
                # without intake fails closed.
                failures.append(
                    f"registry finding {rid} lacks a review intake "
                    "record (REV016-004)")
        elif aggregate and int(aggregate.group(1)) \
                >= INTAKE_REQUIRED_FROM:
            if rid in pending_aggregates:
                pass  # OPEN, no definitions exist to intake yet
            elif int(aggregate.group(1)) not in intake_by_review:
                failures.append(
                    f"registry finding {rid} lacks a review intake "
                    "record (REV016-004)")
    return failures


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Independent-review intake check "
                    "(REV016-004, REV018-001..003)")
    parser.add_argument("--root", default=str(ROOT))
    args = parser.parse_args(argv)
    failures = check(Path(args.root))
    if failures:
        print("review-intake-check: FAIL")
        for failure in failures:
            print(f"  [REV018] {failure}")
        return 1
    print("review-intake-check: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())

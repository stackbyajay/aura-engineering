# Finding Registry — canonical (identical in KRI and AURA; IDs never redefined)
Source: GOV-REV-003/004, canonical REV010 per GOV-REV-011/012, REV012 GOV-EVIDENCE-011, IV-017..IV-023 GOV-EVIDENCE-012, exact REV013-001..005 + REV014-001..003 GOV-EVIDENCE-013. Status FIXED_PENDING_VERIFICATION until independent re-score; OPEN = fix not yet present/verified or definition pending.
| ID | Definition (exact) | Severity | Status | Regression |
|---|---|---|---|---|
| DEF001 | verdict-only/empty GO; all-N/A GO, unjustified mandatory N/A | P0 | FIXED_PENDING_VERIFICATION | test_def001* |
| DEF002 | evidence commit/exit_code stripped | P0 | FIXED_PENDING_VERIFICATION | test_def002* |
| DEF003 | wrong project/task/contract/criteria-version evidence | P0 | FIXED_PENDING_VERIFICATION | test_def003* |
| DEF004 | mandatory-default drift KRI/AURA | P0 | FIXED_PENDING_VERIFICATION | test_def004* |
| DEF005 | AURA I09 stale verified + maker criteria reviewer | P0 | FIXED_PENDING_VERIFICATION | test_def005*, TestDEF005I09 (AURA) |
| NEW001 | integration_level case regression: mock L4/L5/L7 accepted | P0 | FIXED_PENDING_VERIFICATION | test_new001_mock_l4_any_case |
| NEW002 | malformed nested evidence ids crash validator | P1 | FIXED_PENDING_VERIFICATION | test_new002_malformed_nested_ids_no_crash |
| NEW003 | whitespace-only reviewer accepted | P1 | FIXED_PENDING_VERIFICATION | test_new003_whitespace_reviewer |
| NEW004 | completed review NO-GO not blocking GO | P1 | FIXED_PENDING_VERIFICATION | test_new004_review_nogo_blocks_go |
| ALT001 | review not bound project/task/criteria (was mislabelled NEW001 in packet003) | P1 | FIXED_PENDING_VERIFICATION | test_new001_review_unbound |
| ALT002 | PASS evidence without command (was NEW002) | P1 | FIXED_PENDING_VERIFICATION | test_new002_pass_no_command |
| ALT003 | criteria change self-review (was NEW003) | P1 | FIXED_PENDING_VERIFICATION | test_new003_criteria_self_review |
| ALT004 | VERIFIED_CLOSED without bound PASS evidence (was NEW004) | P1 | FIXED_PENDING_VERIFICATION | test_new004_closed_without_evidence |
| NEW005 | null/non-bool mandatory/real_required/review_required silently optional; non-string N/A justification | P0 | FIXED_PENDING_VERIFICATION | test_new005_mandatory_non_bool |
| NEW006 | missing/CONDITIONAL/unknown/rejecting-variant review decision supports GO; decision masks verdict | P0 | FIXED_PENDING_VERIFICATION | test_new006_review_decision_variants |
| NEW007 | list/blank identity (approvals/implementer/aliases/change_reviewed_by/closed_by/accepted_by) evades self-approval | P1 | FIXED_PENDING_VERIFICATION | test_new007_identity_type_confusion |
| NEW008 | mock/synthetic level L4+ (no integration_level) satisfies real/deployment levels; L4+ PASS without dependency_mode=real; invalid integration_level | P0 | FIXED_PENDING_VERIFICATION | test_new008_mock_levels |
| NEW009 | stripped contract/criteria binding on evidence/review; blank/non-string project/task/commit/criteria/contract identity | P0 | FIXED_PENDING_VERIFICATION | test_new009_contract_criteria_binding |
| NEW010 | malformed typed fields crash validator or bypass (severity/kind/level list, string numerics/timestamps/artifact) | P1 | FIXED_PENDING_VERIFICATION | test_new010_malformed_types_no_crash |
| NEW011 | GO with all mandatory N/A (justified) + only optional PASS; no mandatory PASS | P1 | FIXED_PENDING_VERIFICATION | test_new011_no_mandatory_pass |
| REV007-001 | unregistered AURA reviewer approves work | P0 | FIXED_PENDING_VERIFICATION | test_rev007 test_001 |
| REV007-002 | approve="false" string approves via truthiness | P0 | FIXED_PENDING_VERIFICATION | test_002 |
| REV007-003 | obsolete review of output V1 approves V2 | P0 | FIXED_PENDING_VERIFICATION | test_003 expected_output_hash/attempt |
| REV007-004 | workflow runner RESULT PASS despite failed evidence chain | P0 | FIXED_PENDING_VERIFICATION | scripts/workflow_runner.py --tamper exit1 |
| REV007-005 | provider reporting misidentifies mock as Ollama | P1 | FIXED_PENDING_VERIFICATION | test_005 provider forced |
| REV008-001 | alias collision defeats maker independence (same principal under alias verifies own work) | P0 | FIXED_PENDING_VERIFICATION | test_rev008 test_001_* |
| REV008-002 | old approval survives identical-output retry when attempt binding omitted | P0 | FIXED_PENDING_VERIFICATION | test_rev008 test_002_* |
| REV008-003 | emptied/truncated evidence chain qualifies | P0 | FIXED_PENDING_VERIFICATION | test_rev008 test_003_* |
| REV008-004 | expired worker completes reassigned attempt under same identity (no lease generation) | P0 | FIXED_PENDING_VERIFICATION | test_rev008 test_004_* |
| REV008-005 | provider-failure output becomes verified | P0 | FIXED_PENDING_VERIFICATION | test_rev008 test_005_* |
| REV008-006 | contradictory human-approval flags (validator + acceptance coordinate format) | P0 | FIXED_PENDING_VERIFICATION | test_rev008 test_006_* |
| REV008-007 | mock/Ollama subclass reports provider ollama | P1 | FIXED_PENDING_VERIFICATION | test_rev008 test_mock_subclass_* |
| REV008-008 | tampered criteria-version not audit-visible | P1 | FIXED_PENDING_VERIFICATION | test_rev008 test_tampered_criteria_version_audited |
| REV008-009 | mutation classification conflates KILLED/SURVIVED/ERROR/INVALID/TIMEOUT/NOT_RUN | P1 | FIXED_PENDING_VERIFICATION | test_rev008 test_mutation_classification_* |
| REV009-001 | review binding reused across different tasks/contracts | P0 | FIXED_PENDING_VERIFICATION | test_rev009 test_001_* (AURA+KRI validator) |
| REV009-002 | failed subprocess/NOT_TESTED/success=False execution can satisfy a real-required task | P0 | FIXED_PENDING_VERIFICATION | test_rev009 test_002_* (AURA+KRI validator) |
| REV009-003 | runner accepts deletion of the final evidence event | P0 | FIXED_PENDING_VERIFICATION | test_rev009 test_003_* |
| REV009-004 | evidence append and state persistence are not atomic, leaving persistent inconsistency after a save failure | P0 | FIXED_PENDING_VERIFICATION | test_rev009 test_004_* |
| REV009-005 | obsolete criteria decision survives after fresh evidence is added | P0 | FIXED_PENDING_VERIFICATION | test_rev009 test_005_* (AURA+KRI validator) + test_gov011_rev009_005_five_field_binding |
| REV009-006 | mutation classifier credits a RuntimeError containing AssertionError text as a killed mutant | P1 | FIXED_PENDING_VERIFICATION | test_rev009 test_006_* (AURA+KRI) |
| REV009-007 | existing principal roles can still be reassigned through ordinary registration | P0 | FIXED_PENDING_VERIFICATION | test_rev009 test_007_* |
| REV009-008 | idempotency key reuse with different workflow requirements silently returns the original workflow | P1 | FIXED_PENDING_VERIFICATION | test_rev009 test_008_* |
| IV-001 | unicode identity collision (fullwidth/zero-width maker as verifier) | P0 | FIXED_PENDING_VERIFICATION | test_iv test_iv001_* (AURA+KRI gate) |
| IV-002 | Engine bypasses I06 (reject->claim->complete identical output verifies) | P0 | FIXED_PENDING_VERIFICATION | test_iv test_iv002_* |
| IV-003 | Engine task-id colon collision overwrites | P1 | FIXED_PENDING_VERIFICATION | test_iv test_iv003_* |
| IV-004 | budget NaN/bool/string spend validation | P1 | FIXED_PENDING_VERIFICATION | test_iv test_iv004_* |
| IV-005 | NaN lease + unregistered maker claim | P0 | FIXED_PENDING_VERIFICATION | test_iv test_iv005_* |
| IV-006 | complete() partial mutation on failure | P1 | FIXED_PENDING_VERIFICATION | test_iv test_iv006_* |
| IV-007 | criteria change reviewed by future maker | P1 | FIXED_PENDING_VERIFICATION | test_iv test_iv007_* |
| IV-008 | role type confusion crash instead of InvariantError | P1 | FIXED_PENDING_VERIFICATION | test_iv test_iv008_* |
| IV-009 | persistence tamper on reload (anchor None re-blesses truncation; criteria binding deletion recomputed) | P0 | FIXED_PENDING_VERIFICATION | test_iv test_iv009_* |
| IV-010 | design-level finding (definition held in verifier packet; not redefined here) | P1 | OPEN_DESIGN | none - design decision required |
| IV-011 | chain rejection event ignored in _validate_chain | P1 | FIXED_PENDING_VERIFICATION | test_iv test_iv011_* |
| IV-012 | AURA gate mock L6/L8 satisfies real (real levels L4-L8 both gates) | P0 | FIXED_PENDING_VERIFICATION | test_iv012_* (AURA+KRI gate) |
| IV-013 | KRI gate contradictory criteria hash/human approver declarations | P1 | FIXED_PENDING_VERIFICATION | test_iv013_* (AURA+KRI gate) |
| IV-014 | gate type-confusion crashes instead of violations | P1 | FIXED_PENDING_VERIFICATION | test_iv014_* (AURA+KRI gate) |
| IV-015 | design-level finding (definition held in verifier packet; not redefined here) | P1 | OPEN_DESIGN | none - design decision required |
| IV-016 | metrics passed>executed, progress percent mismatch, duplicate finding ids | P1 | FIXED_PENDING_VERIFICATION | test_iv016_* (AURA+KRI gate) |
| REV010-001 | execution evidence incomplete: command success=True without exit_code, spaced "NOT TESTED"/"IN PROGRESS" statuses, exit-zero without meaningful execution identity verify | P0 | FIXED_PENDING_VERIFICATION | test_gov011_001_* (KRI validator; AURA execution identity sibling) |
| REV010-002 | contradictory provider identity: failed+successful collection / real-required evidence provider=mock verifies | P0 | FIXED_PENDING_VERIFICATION | test_gov011_002_* (KRI validator; AURA collection sibling) |
| REV010-003 | persistence: combined directory-sync + rollback-replacement failure leaves Engine restart failing | P0 | FIXED_PENDING_VERIFICATION | test_gov_evidence_011 journal recovery (AURA) |
| REV010-004 | human approval: stale generation rejected in manifest but no independently persisted unique human-decision record mandatory operationally | P0 | FIXED_PENDING_VERIFICATION | test_gov011_004_* (KRI) + AURA human-decision record tests |
| REV010-005 | privileged principal: new privileged verifier registered via ordinary interface approves work; no separate administrative authority/revocation | P0 | FIXED_PENDING_VERIFICATION | AURA admin authority/revocation tests test_gov_evidence_011.py |
| REV010-006 | mutation: unrelated assertion PROBE_ASSERT:wrong credited KILLED; exact assertion identity not enforced | P1 | FIXED_PENDING_VERIFICATION | test_gov011_006_mutation_exact_assertion (KRI; AURA sibling) |
| REV010-007 | independent verifier: reports successful qualification when fixture preparation fails before protected operation | P1 | FIXED_PENDING_VERIFICATION | AURA probe_rev010 fixture-fail self-test |
| REV012-001 | corrupted analysis artifact still final verification+PASS; no schema/content/linkage/dependent invalidation | P0 | FIXED_PENDING_VERIFICATION | test_gov011_rev012_001_* (KRI) + AURA artifact identity tests |
| REV012-002 | summary declares analysis digest as own artifact_sha256; Engine accepts inconsistent output/evidence/actual artifact identities | P0 | FIXED_PENDING_VERIFICATION | test_gov011_rev012_002_* (KRI) + AURA artifact identity tests |
| REV012-003 | canonical restoration claimed despite unchanged rejected registry | P1 | FIXED_PENDING_VERIFICATION | test_gov011_registry_* + registry_anchor.json (both repos) |
| IV-017 | artifact declaration evasion: nested/alt-key/bare-path/duplicate declarations, grandparent dependency corruption, symlink/traversal/URL escape, unchecked size/digest forms bypass artifact identity (AURA Engine+gate, KRI gate) | P0 | FIXED_PENDING_VERIFICATION | test_gov_evidence_012.py (both repos, IV-017..IV-023) |
| IV-018 | invisible/mismatched identity: zero-width-only agent/human/task ids and decision replay variants (AURA); declared artifact digest with no evidence digest, review digest mismatch, malformed output digest unchecked (KRI) | P0 | FIXED_PENDING_VERIFICATION | test_gov_evidence_012.py (both repos, IV-017..IV-023) |
| IV-019 | admin spoofing: forged second admin, revoked-admin remint, planted admin alias, malformed agent crash (AURA); mock-synonym providers, noop commands, contradictory outcome fields pass (KRI) | P0 | FIXED_PENDING_VERIFICATION | test_gov_evidence_012.py (both repos, IV-017..IV-023) |
| IV-020 | execution/provider adjacent forms: fake/stub/simulated providers, punctuation/zero-width/fullwidth failure statuses, nested contradictory steps qualify (AURA); decision reuse variants, nested self-approval, stale/negative generation (KRI) | P0 | FIXED_PENDING_VERIFICATION | test_gov_evidence_012.py (both repos, IV-017..IV-023) |
| IV-021 | record forgery: decision deletion replay, forged verifier in state, ghost-verifier audit pass, stale approvals criteria (AURA); registry status/severity/fixture/MD tamper semantics (KRI) | P0 | FIXED_PENDING_VERIFICATION | test_gov_evidence_012.py (both repos, IV-017..IV-023) |
| IV-022 | journal/backup rollback point, non-dict journal crash, deleted state resurrection (AURA); mutation classify type confusion credited KILLED (KRI) | P1 | FIXED_PENDING_VERIFICATION | test_gov_evidence_012.py (both repos, IV-017..IV-023) |
| IV-023 | type confusion: criteria/deps string iteration, non-bool weakened, malformed specs (AURA); validator crashes, silently ignored malformed fields, duplicate JSON keys/NaN accepted (KRI) | P1 | FIXED_PENDING_VERIFICATION | test_gov_evidence_012.py (both repos, IV-017..IV-023) |
| REV013-001 | ordinary fresh helper binding still rejected after criteria revision plus fresh evidence and restart (global criteria version 2 vs task version 1); manually corrected binding accepted; original five-field/full V1 bindings correctly rejected | P1 | FIXED_PENDING_VERIFICATION | test_gov_evidence_013.py (both repos, REV013-001..005 + REV014-001..003) |
| REV013-002 | registry regeneration non-idempotent: first regeneration reproduces submitted registry, second generation changes registry/anchor because the GOV-EVIDENCE-012 history note is appended repeatedly | P1 | FIXED_PENDING_VERIFICATION | test_gov_evidence_013.py (both repos, REV013-001..005 + REV014-001..003) |
| REV013-003 | AURA mutation runner: unrelated assertion inside mutated implementation carrying expected marker returned KILLED | P1 | FIXED_PENDING_VERIFICATION | test_gov_evidence_013.py (both repos, REV013-001..005 + REV014-001..003) |
| REV013-004 | unrelated invariant failure (I99) during protected operation produced ALL BLOCKED AS EXPECTED | P1 | FIXED_PENDING_VERIFICATION | test_gov_evidence_013.py (both repos, REV013-001..005 + REV014-001..003) |
| REV013-005 | contradictory outer Ollama / inner Gemini provider identities verified on a real-required task; generic command=true still verified for kernel-build task | P0 | FIXED_PENDING_VERIFICATION | test_gov_evidence_013.py (both repos, REV013-001..005 + REV014-001..003) |
| REV014-001 | duplicate JSON keys and non-finite artifact values (NaN) qualify with workflow PASS; AURA lacks strict JSON protections; invalid artifacts {functions:-1}, {}, [], null verified with matching digests; post-verification modification still shows verified immediately | P0 | FIXED_PENDING_VERIFICATION | test_gov_evidence_013.py (both repos, REV013-001..005 + REV014-001..003) |
| REV014-002 | syntactically valid incorrect embedded source digest supports summary qualification; summary reusing upstream analysis file or supplying only upstream digest without output file PASS | P0 | FIXED_PENDING_VERIFICATION | test_gov_evidence_013.py (both repos, REV013-001..005 + REV014-001..003) |
| REV014-003 | repeated migration appends duplicate history entries, the specific remaining cause of REV013-002 | P1 | FIXED_PENDING_VERIFICATION | test_gov_evidence_013.py (both repos, REV013-001..005 + REV014-001..003) |
## Superseded history (erroneous submitted REV010 mapping, preserved verbatim — REV012-003)
The GOV-EVIDENCE-010 packet wrongly mapped REV010-001/005/006/007 and expanded REV010-002; canonical restoration was then claimed despite the unchanged rejected registry (REV012-003). The erroneous entries below are preserved, not deleted; the table above carries the canonical definitions.
- SUPERSEDED REV010-001: "previous review approves after criteria revision" (P0, was FIXED_PENDING_VERIFICATION, regression: test_rev010 test_001_* (AURA+KRI validator)) — erroneous REV010 mapping submitted in the GOV-EVIDENCE-010 packet (001/005/006/007 wrongly mapped, 002 expanded); canonical definition restored per GOV-REV-011/012 and REV012-003; preserved verbatim, not deleted
- SUPERSEDED REV010-002: "contradictory or incomplete execution evidence can qualify a real-required task, including null exit code, pending status and failed-plus-successful evidence together" (P0, was FIXED_PENDING_VERIFICATION, regression: test_rev010 test_002_* (AURA+KRI validator)) — erroneous REV010 mapping submitted in the GOV-EVIDENCE-010 packet (001/005/006/007 wrongly mapped, 002 expanded); canonical definition restored per GOV-REV-011/012 and REV012-003; preserved verbatim, not deleted
- SUPERSEDED REV010-003: "persistence failure after state replacement can leave the Engine unable to restart, including directory-synchronisation failure" (P0, was FIXED_PENDING_VERIFICATION, regression: test_rev010 test_003_*) — erroneous REV010 mapping submitted in the GOV-EVIDENCE-010 packet (001/005/006/007 wrongly mapped, 002 expanded); canonical definition restored per GOV-REV-011/012 and REV012-003; preserved verbatim, not deleted
- SUPERSEDED REV010-004: "outdated human approval generation supports GO" (P0, was FIXED_PENDING_VERIFICATION, regression: test_rev010 test_004_* (AURA+KRI validator)) — erroneous REV010 mapping submitted in the GOV-EVIDENCE-010 packet (001/005/006/007 wrongly mapped, 002 expanded); canonical definition restored per GOV-REV-011/012 and REV012-003; preserved verbatim, not deleted
- SUPERSEDED REV010-005: "unrelated assertion inside a mutant is credited as KILLED" (P1, was FIXED_PENDING_VERIFICATION, regression: test_rev010 test_005_* (AURA+KRI)) — erroneous REV010 mapping submitted in the GOV-EVIDENCE-010 packet (001/005/006/007 wrongly mapped, 002 expanded); canonical definition restored per GOV-REV-011/012 and REV012-003; preserved verbatim, not deleted
- SUPERSEDED REV010-006: "independent-verifier artefacts have drifted and no longer exercise intended behaviour" (P1, was FIXED_PENDING_VERIFICATION, regression: test_rev010 test_006_* + reviews/independent/probe_rev010.py) — erroneous REV010 mapping submitted in the GOV-EVIDENCE-010 packet (001/005/006/007 wrongly mapped, 002 expanded); canonical definition restored per GOV-REV-011/012 and REV012-003; preserved verbatim, not deleted
- SUPERSEDED REV010-007: "historical registry definitions have been rewritten" (P1, was FIXED_PENDING_VERIFICATION, regression: test_rev010 test_007_* + registry_baseline.json) — erroneous REV010 mapping submitted in the GOV-EVIDENCE-010 packet (001/005/006/007 wrongly mapped, 002 expanded); canonical definition restored per GOV-REV-011/012 and REV012-003; preserved verbatim, not deleted

## Registry history (append-only)
- NEW001 original definition (packet003, af38278/9f3ad2c): "review not bound project/task/criteria" (P1); NEW002 original: "PASS evidence without command"; NEW003 original: "criteria change self-review"; NEW004 original: "VERIFIED_CLOSED without bound PASS evidence". These were rewritten in c432af6/86e2d5f to the canonical GOV-REV-004 definitions now in the table, and the originals demoted to ALT001-ALT004. That rewrite is recorded here permanently; definitions must never be rewritten again -- corrections append a new ID and a history entry.
- DEF001/DEF003 definitions were expanded and DEF005 reworded in the same commit.
- IV-010/IV-015: OPEN_DESIGN — canonical definitions are unavailable in this repo (held in a verifier packet) and are not invented here; awaiting reviewer-issued text.
- registry_baseline.json pins sha256(definition) per ID plus per-record hashes (definition/severity/regression/fixture_refs) and superseded-history hashes; registry_anchor.json pins sha256 of registry.json and registry_baseline.json; the KRI registry test pins sha256 of the anchor as a separate constant. Deletion of a finding or history record, coordinated definition+baseline substitution, and nonexistent-fixture substitution all fail validation. New findings append rows + baseline entries + anchor update only.
| REV013 | aggregate DEFINITION_PENDING placeholder (GOV-EVIDENCE-012), superseded by exact REV013-001..005 in GOV-EVIDENCE-013 | P0 | SUPERSEDED | none |

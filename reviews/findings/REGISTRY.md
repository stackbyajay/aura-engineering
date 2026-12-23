# Finding Registry — canonical (identical in KRI and AURA; IDs never redefined)
Source: GOV-REV-003/004. Status FIXED_PENDING_VERIFICATION until independent re-score.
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

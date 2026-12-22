# Kernel review evidence (from KRI Workbench)

Summarised 2026-12-22 from the KRI repo at `~/workspace/kri/workbench`:
`TEST_STATUS.md` (live lore validation, 2026-12-19), the on-disk run reports
under `runs/*/report.json`, and `evidence/public-audioreach/`. Run artifacts
themselves stay in the KRI workspace; nothing is copied here, and nothing
below was re-run for this summary. This is evidence that AURA's kernel-review
work reuses a tool already exercised on real upstream series, not a claim
that AURA itself reviewed them.

## Live lore validation, 2026-12-19

Environment per `TEST_STATUS.md`: b4 0.15.0 in `.venv`, no full kernel tree;
exact declared bases fetched partial (`blob:none`) into the per-run KRI cache
and applied in a sparse disposable checkout; `scripts/checkpatch.pl` pinned
to the selected base. Suite after fixes: 381 tests OK, 0 skipped. Nothing was
posted upstream.

| Series (public lore) | Declared base | Apply on base | Base-pinned checkpatch | linux-next |
| --- | --- | --- | --- | --- |
| wcd9378 defer SCP init, 1 patch (`20261203-ak-gt-wcd9378-defer-scp-init-v1-1-33d834e8d307@oss.qualcomm.com`) | `d138596e9f82` | PASS | PASS, 0 findings | PASS on next-20261218 (`1c7085b7b1c1`) |
| Shikra machine v2, 5 patches (`20260910-shikra-machine-v2-v2-0-9bf6bad589d8@oss.qualcomm.com`) | `c68a982815dc` | PASS 5/5 | FAIL, 17 warnings, 0 errors | not requested |
| Shikra machine v4, 5 patches (`20261201-shikra-machine-v4-0-5c7261806dae@oss.qualcomm.com`) | `8cb402ec2c74` | PASS 5/5 | FAIL, 11 warnings, 0 errors | not requested |
| Shikra audio DTS v6, 5 patches (`20261217-shikra_audio_dts-v6-0-d316a60a2e4e@oss.qualcomm.com`), run `20261219T063715Z-uwxrp7ny` | `7689e5ba871e` | PASS 5/5 | FAIL, 7 warnings, 0 errors (all "Duplicate signature") | PASS on next-20261218 |
| AudioReach v6, 25 patches (`20261216080323.19893-1-srinivas.kandagatla@oss.qualcomm.com`) | `6acc849bd56d` | PASS 25/25 | FAIL, 41 warnings, 0 errors | not requested |
| aw88461 v3, 2 patches (`20261201060310.2982169-1-xiaqinghuan@mail.ustc.edu.cn`) | none declared | NOT TESTED | NOT TESTED (no base to pin) | FAIL on next-20261218, binding yaml conflict; internal observation only |
| ADSP restart v2, 3 patches (thread incl. reply `e6afc75e-c599-412f-890c-649049abcf32@oss.qualcomm.com`) | none declared | NOT TESTED | NOT TESTED | not requested |

Checkpatch "FAIL" above means warnings were reported for human assessment,
not that the series is wrong; every series checked had 0 checkpatch errors.

## Guard behaviour observed on real threads

- Requesting an older AudioReach link while b4 prepared the newer v6: the
  requested-link binding gate correctly suppressed review (NOT TESTED)
  instead of reviewing the wrong revision (run `20261219T053428Z-6tgm6noq`).
- Requesting `--version 3` from the Shikra v2 thread, which contains no v3:
  reported identity NOT TESTED, 0 patches prepared (run
  `20261219T053653Z-8trd9893`).
- Series with no declared base (aw88461, ADSP restart) were not given a
  guessed base: apply/checkpatch stayed NOT TESTED.

## Revision comparison evidence

`evidence/public-audioreach/`: direct b4 comparison of public AudioReach
v5 (24 patches) vs v6 (25 patches) on 2026-12-17, generating
`range-diff.txt` on inferred base `92c8b08bb15f`. PASS means the comparison
was generated; base provenance, lineage, archive completeness and
prior-comment resolution were explicitly not proven.

## Limits / NOT TESTED

- No kernel build, boot, or hardware test of any series; apply + checkpatch
  only. Technical correctness and maintainer judgement remain human review.
- Archive completeness, cross-thread lineage and whether prior reviewer
  comments were addressed are not proven by these runs (KRI marks them
  NOT TESTED by design).
- Results are pinned to the bases/snapshot above (Dec 2026); they say
  nothing about applicability to later trees.
- Scheduled lore discovery still needs lei/Lima, which was not present;
  plain lore HTTP is bot-blocked (per `TEST_STATUS.md`).

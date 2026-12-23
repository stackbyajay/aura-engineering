# Lessons Learned
Format: defect id, symptom, root cause, why checks missed it, corrective change, preventive mechanism,
regression test, related components, verification evidence. Prefer deterministic checks over reminders.
- KRI dashboard queued-job invisible: UI burial/no refresh; prevention = regression tests + verdict-first UI.
- KRI builds NOT_TESTED: toolchain/config absent in prod image; prevention = L7 smoke, honest N/A metrics.
- Carousel text-dump boring: quantity over clarity; prevention = sample-first visual QC gate.

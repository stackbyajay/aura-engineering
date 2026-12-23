# Quality Gates
Mandatory: evidence present+current-commit, required levels met, no unresolved P0/P1 for GO,
independent review COMPLETED when required, no self-approval, honest metrics, deployment needs L7.
Gate: tools/engineering/quality_gate.py (exit 0/1/2, --json). Failure cannot be hidden by unrelated passes.
Gate v1.1.0 covers F01-F30 (see ENGINEERING_FRAMEWORK.md); dependency-check and mutation-check are mandatory parts of `make engineering-check`.

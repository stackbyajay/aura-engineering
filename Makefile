setup:
	python3 -m py_compile src/aura/*.py

docter: doctor
doctor:
	PYTHONPATH=src python3 -m aura doctor
demo:
	PYTHONPATH=src python3 -m aura demo
test:
	PYTHONPATH=src python3 -m unittest discover -s tests -v

engineering-check: dependency-check review-intake-check mutation-check practical-evidence-check
	python3 -m unittest discover -s tests/engineering -v
dependency-check:
	python3 tools/engineering/dependency_check.py .
mutation-check:
	python3 tools/engineering/mutation_check.py
review-intake-check:
	python3 tools/engineering/review_intake_check.py
practical-evidence-check:
	python3 tools/engineering/practical_evidence_check.py .
quality-gate:
	python3 tools/engineering/quality_gate.py $(MANIFEST)
evidence-check: quality-gate

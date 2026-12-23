setup:
	python3 -m py_compile src/aura/*.py

docter: doctor
doctor:
	PYTHONPATH=src python3 -m aura doctor
demo:
	PYTHONPATH=src python3 -m aura demo
test:
	PYTHONPATH=src python3 -m unittest discover -s tests -v

engineering-check:
	python3 -m unittest discover -s tests/engineering -v
quality-gate:
	python3 tools/engineering/quality_gate.py $(MANIFEST)
evidence-check: quality-gate

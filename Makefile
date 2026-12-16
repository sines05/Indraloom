PYTHON ?= .venv/bin/python
WORKERS ?= 8

.PHONY: test-fast test test-full test-changed test-portable test-inventory bench-test lint format-check verify

test-fast:
	$(PYTHON) scripts/test_runner.py fast -j $(WORKERS)

test:
	$(PYTHON) scripts/test_runner.py standard -j $(WORKERS)

test-portable:
	$(PYTHON) scripts/test_runner.py portable -j $(WORKERS)

# Review the inventory diff before committing intentional test additions/removals.
test-inventory:
	$(PYTHON) scripts/test_runner.py inventory > tests/test_inventory.txt.tmp
	mv tests/test_inventory.txt.tmp tests/test_inventory.txt

test-full:
	$(PYTHON) scripts/test_runner.py full -j $(WORKERS)

test-changed:
	$(PYTHON) scripts/test_runner.py changed -j $(WORKERS)

bench-test:
	$(PYTHON) scripts/test_runner.py bench -j $(WORKERS)

lint:
	uvx ruff@0.17.7 check --config pyproject.toml src tests examples scripts

format-check:
	uvx ruff@0.17.7 format --config pyproject.toml --check src tests examples scripts

verify:
	$(PYTHON) -m indraloom verify -j 4

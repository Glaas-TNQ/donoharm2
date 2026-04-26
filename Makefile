PY ?= python
PYTHONPATH := src

.PHONY: install test demo verify lint clean docker docker-sift

install:
	$(PY) -m pip install -e ".[dev]"

test:
	PYTHONPATH=$(PYTHONPATH) $(PY) -m pytest tests/ -q

demo:
	rm -rf runs/CASE-EVIL-001
	PYTHONPATH=$(PYTHONPATH) $(PY) examples/run_investigation.py

verify:
	PYTHONPATH=$(PYTHONPATH) $(PY) -m donoharm.cli verify --case CASE-EVIL-001

lint:
	$(PY) -m ruff check src tests

clean:
	rm -rf runs build dist *.egg-info .pytest_cache .ruff_cache .mypy_cache
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true

docker:
	docker build --target donoharm -t donoharm:latest .

docker-sift:
	docker build --target donoharm-sift -t donoharm:sift .

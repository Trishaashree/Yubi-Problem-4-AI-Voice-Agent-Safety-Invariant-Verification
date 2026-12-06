PYTHON ?= python3
VENV_DIR ?= .venv
IMAGE_NAME ?= yubi-voice-invariant:latest

.PHONY: setup test run docker-build docker-run clean

setup:
	$(PYTHON) -m venv $(VENV_DIR)
	$(VENV_DIR)/bin/python -m pip install --no-cache-dir ".[dev]"

test:
	$(PYTHON) -m pytest -v

run:
	$(PYTHON) -m pytest -q
	$(PYTHON) -m src.cli

docker-build:
	docker build -t $(IMAGE_NAME) .

docker-run:
	docker run --rm $(IMAGE_NAME)

clean:
	rm -rf .pytest_cache artifacts __pycache__ src/__pycache__ tests/__pycache__

.PHONY: install install-dev test lint format ui-build help

PYTHON := python
UV     := uv run --project .

help:
	@echo "mcpwarden-gate developer shortcuts"
	@echo ""
	@echo "  make install      pip install -e . && pip install -e ui/"
	@echo "  make install-dev  install + dev extras (pytest, mcp)"
	@echo "  make test         run the full test suite"
	@echo "  make lint         ruff check + format check"
	@echo "  make format       ruff format (auto-fix)"
	@echo "  make ui-build     rebuild the frontend (requires node)"
	@echo ""

install:
	pip install -e .
	pip install -e ui/

install-dev:
	pip install -e ".[dev]"
	pip install -e ui/

test:
	$(PYTHON) -m pytest -q -p no:cacheprovider -ra --durations=15

lint:
	ruff check src/ ui/src/
	ruff format --check src/ ui/src/

format:
	ruff format src/ ui/src/

ui-build:
	cd ui/frontend && npm ci && npm run build:install

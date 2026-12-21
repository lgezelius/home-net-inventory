

.PHONY: test cov cov-html lock upgrade sync dev matter-vendors

# Run the full test suite

test:
	pytest -q

# Print coverage summary and list missing lines

cov:
	pytest -q --cov=app --cov-report=term-missing

# Generate an HTML coverage report in ./htmlcov/

cov-html:
	pytest -q --cov=app --cov-report=html
	@echo "Open htmlcov/index.html"

# Run the app locally at http://localhost:8000/ui/devices, reloading on code changes.
# Uses data/inventory.db (git-ignored) and turns off network scanning.
# Another port: make dev PORT=8001

PORT ?= 8000

dev:
	mkdir -p data
	INVENTORY_DB_URL=sqlite+pysqlite:///data/inventory.db \
	INVENTORY_SCAN_CIDRS= \
	ENABLE_MDNS=false \
	.venv/bin/uvicorn app.main:app --reload --port $(PORT)

# Dependency lock files (requirements.txt for prod, requirements-dev.txt for dev).
# Both are resolved for Python 3.14, the version the Docker image uses.

PY_VERSION := 3.14
COMPILE := uv pip compile pyproject.toml --universal --python-version $(PY_VERSION) -q

# Re-resolve the lock files after editing pyproject.toml, keeping current versions where possible

lock:
	$(COMPILE) -o requirements.txt
	$(COMPILE) --extra dev -c requirements.txt -o requirements-dev.txt

# Upgrade every library to its latest version, then install the result into .venv

upgrade:
	$(COMPILE) --upgrade -o requirements.txt
	$(COMPILE) --extra dev -c requirements.txt --upgrade -o requirements-dev.txt
	$(MAKE) sync

# Make .venv match requirements-dev.txt exactly, plus the app in editable mode

sync:
	uv pip sync --python .venv/bin/python requirements-dev.txt
	uv pip install --python .venv/bin/python --no-deps -e .

# Refresh the Matter vendor-ID -> name list from the CSA's public registry (DCL)

matter-vendors:
	.venv/bin/python scripts/update_matter_vendors.py

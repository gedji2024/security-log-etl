# One command: make reproduce   (needs Python 3.12, Docker, about 3 GB of free disk)
PYTHON ?= python3.12
RUN = set -a; [ ! -f .env ] || . ./.env; set +a;

.PHONY: reproduce setup server test stop

reproduce: setup server
	.venv/bin/python scripts/download_data.py
	$(RUN) .venv/bin/python -m securitylog reproduce

setup: .venv/.done
.venv/.done: requirements.txt pyproject.toml
	$(PYTHON) -m venv .venv
	.venv/bin/pip install -q -r requirements.txt
	.venv/bin/pip install -q --no-deps -e .
	touch $@

server: setup
	bash scripts/start_sqlserver.sh

test: setup server
	$(RUN) .venv/bin/pytest -q

stop:
	$${DOCKER:-docker} rm -f seclog-mssql

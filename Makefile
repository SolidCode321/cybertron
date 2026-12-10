# CyberTron — developer & ops entry points.  Run `make` (or `make help`) for the list.
SHELL := /bin/bash
.DEFAULT_GOAL := help

COMPOSE  ?= docker compose -f deploy/docker-compose.yml
PYTHON   ?= 3.12
CONSOLE_URL ?= http://localhost
DEV_AGENT_DIR ?= .dev-agent
AWS_ARGS ?=

.PHONY: help env up down logs ps migrate seed test test-console test-agent lint \
        dev-agent e2e aws-deploy aws-destroy

help: ## Show this help
	@awk 'BEGIN {FS = ":.*?## "} /^[a-zA-Z_-]+:.*?## / {printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}' $(MAKEFILE_LIST)

env: ## Create deploy/.env with random secrets (never overwrites)
	@./deploy/gen-env.sh

up: env ## Build and start the console stack (http://localhost)
	$(COMPOSE) up -d --build

down: ## Stop the stack (keeps data volumes)
	$(COMPOSE) down

logs: ## Follow logs of all services
	$(COMPOSE) logs -f --tail=100

ps: ## Show service status
	$(COMPOSE) ps

migrate: ## Apply database migrations (also done automatically at api start)
	$(COMPOSE) exec api alembic upgrade head

seed: ## Seed demo data
	$(COMPOSE) exec api python -m app.seed

test: test-console test-agent ## Run console + agent unit tests (uv venvs, Python 3.12)

test-console:
	cd console && uv venv --allow-existing --python $(PYTHON) .venv \
	  && uv pip install --python .venv -r requirements.txt -r requirements-dev.txt \
	  && .venv/bin/python -m pytest -q

test-agent:
	cd agent && uv venv --allow-existing --python $(PYTHON) .venv \
	  && uv pip install --python .venv -e ".[dev]" \
	  && .venv/bin/python -m pytest -q

lint: ## Ruff (console + agent) and shellcheck (if installed)
	uvx ruff check console agent
	@if command -v shellcheck >/dev/null 2>&1; then \
	  shellcheck deploy/*.sh deploy/aws/*.sh agent/install.sh scripts/*.sh; \
	else echo "shellcheck not installed - skipping shell lint"; fi

dev-agent: ## Enroll + run a synthetic agent against the local console: make dev-agent TOKEN=cte_...
	@if [ ! -f $(DEV_AGENT_DIR)/agent.json ]; then \
	  if [ -z "$(TOKEN)" ]; then echo "Usage: make dev-agent TOKEN=cte_...  (create one in the dashboard: Add device)"; exit 1; fi; \
	  cd agent && uv venv --allow-existing --python $(PYTHON) .venv && uv pip install --python .venv -e . ; cd ..; \
	  mkdir -p $(DEV_AGENT_DIR); \
	  agent/.venv/bin/cybertron-agent enroll --console $(CONSOLE_URL) --token $(TOKEN) \
	    --name dev-synthetic --config $(DEV_AGENT_DIR)/agent.json || exit 1; \
	  python3 -c 'import json,sys,os; p=sys.argv[1]; c=json.load(open(p)); c["buffer_path"]=os.path.abspath(sys.argv[2]); json.dump(c,open(p,"w"),indent=2)' \
	    $(DEV_AGENT_DIR)/agent.json $(DEV_AGENT_DIR)/buffer.db; \
	fi
	agent/.venv/bin/cybertron-agent run --synthetic --config $(DEV_AGENT_DIR)/agent.json

e2e: ## End-to-end test against the running stack (make up first; uses PUBLIC_URL from deploy/.env)
	./scripts/e2e.sh "$$(sed -n 's/^PUBLIC_URL=//p' deploy/.env 2>/dev/null | head -n1 | grep . || echo http://localhost)"

aws-deploy: ## Deploy the console to AWS (CloudFormation); pass AWS_ARGS="--region eu-west-3 --domain ..."
	./deploy/aws/deploy.sh $(AWS_ARGS)

aws-destroy: ## Delete the AWS stack
	./deploy/aws/deploy.sh --destroy $(AWS_ARGS)

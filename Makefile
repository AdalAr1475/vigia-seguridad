# VIGÍA — Makefile (run from Linux/WSL2 with Docker available)
SHELL := /bin/bash
.DEFAULT_GOAL := help

PROFILE ?= cpu
# GPU offload for the Ollama backend: auto-detected (override with NVIDIA=0|1)
NVIDIA ?= $(shell nvidia-smi -L >/dev/null 2>&1 && echo 1 || echo 0)

COMPOSE_FILES := -f docker-compose.yml
ifeq ($(PROFILE)$(NVIDIA),cpu1)
COMPOSE_FILES += -f docker-compose.nvidia.yml
endif

DC      := docker compose $(COMPOSE_FILES) --profile $(PROFILE)
DC_ALL  := docker compose $(COMPOSE_FILES) --profile cpu --profile gpu --profile lab --profile sensors --profile sync --profile test
UV      := uv

.PHONY: check-rules
.PHONY: help env check-env up up-core down ps logs sync-models sync-hf lint fmt typecheck test test-unit test-integration \
        migrate sync-catalogs scan scenario inject e2e exp tables audit-verify

help: ## List targets
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN{FS=":.*?## "}{printf "  %-18s %s\n", $$1, $$2}'

SECRET_KEYS := POSTGRES_PASSWORD VIGIA_APP_DB_PASSWORD

env: ## Create .env with random secrets, or add secrets missing from an existing one (never overwrites)
	@if [ ! -f .env ]; then cp .env.example .env && chmod 600 .env && echo ".env created"; fi
	@for k in $(SECRET_KEYS); do \
	  if ! grep -qE "^$$k=.+" .env; then \
	    v=$$(openssl rand -hex 24); \
	    if grep -qE "^$$k=" .env; then sed -i "s/^$$k=.*/$$k=$$v/" .env; else echo "$$k=$$v" >> .env; fi; \
	    echo "  generated $$k"; fi; done

check-env:
	@test -f .env || { echo "missing .env — run: make env"; exit 1; }

LLM_SERVICES := $(if $(filter gpu,$(PROFILE)),llm-gpu llm-gpu-coder,llm-cpu)
DC_UP := $(DC) --profile lab --profile sensors

up: check-env ## Start core + lab + sensors for PROFILE=cpu|gpu (migrations included) and wait until healthy
	$(DC_UP) build migrate gateway vulnapp attacker
	$(DC_UP) up -d --wait --wait-timeout 600 --remove-orphans
	@$(DC_UP) ps

up-core: check-env ## Only data plane + LLM (no lab, no sensors)
	$(DC) up -d --wait --wait-timeout 600 postgres nats $(LLM_SERVICES)

down: ## Stop everything (volumes are kept)
	$(DC_ALL) down --remove-orphans

ps: ## Service status
	$(DC_ALL) ps

logs: ## Follow logs (S=service)
	$(DC_ALL) logs -f $(S)

sync-models: check-env ## Download Ollama models (egress, profile sync)
	docker compose -f docker-compose.yml --profile sync run --rm model-sync

sync-hf: check-env ## Download pinned Hugging Face repos (egress, profile sync)
	docker compose -f docker-compose.yml --profile sync run --rm hf-sync

lint: ## ruff lint + format check + mypy --strict
	$(UV) run ruff check .
	$(UV) run ruff format --check .
	$(UV) run mypy

fmt: ## Auto-format
	$(UV) run ruff format .
	$(UV) run ruff check --fix .

typecheck:
	$(UV) run mypy

test-unit: ## Unit + invariant tests on the host
	$(UV) run pytest tests/unit tests/invariants

test-integration: check-env ## Integration tests inside the core network
	$(DC) --profile test build testrunner
	$(DC) --profile test run --rm testrunner pytest tests/integration

test: check-env check-rules ## rules + unit + invariants + integration (inside the core network)
	$(DC) --profile test build testrunner
	$(DC) --profile test run --rm testrunner pytest tests/unit tests/invariants tests/integration

check-rules: check-env ## Validate Suricata and Falco rule files with the pinned engines
	$(DC) --profile sensors run --rm --no-deps -T --entrypoint suricata suricata \
	  -T -S /opt/vigia/suricata/vigia.rules -l /tmp
	$(DC) --profile sensors run --rm --no-deps -T falco \
	  falco -V /etc/falco/falco_rules.yaml -V /etc/falco/rules.d/vigia_rules.yaml

e2e: check-env ## End-to-end tests driven from the host (needs `make up` and `make sync-catalogs`)
	$(UV) run pytest -m e2e tests/e2e

# ---- Targets of later phases: fail loudly instead of pretending to work ----
migrate: check-env ## Apply database migrations (Alembic, one-shot service)
	$(DC) build migrate
	$(DC) run --rm migrate

sync-catalogs: check-env ## Download ATT&CK/CAPEC/CWE/EPSS (egress, profile sync) and import them (core, no egress)
	mkdir -p data/catalogs
	docker compose -f docker-compose.yml --profile sync build catalog-sync
	docker compose -f docker-compose.yml --profile sync run --rm catalog-sync
	$(DC) build migrate
	$(DC) --profile catalog run --rm catalog-load

# ---- Targets of later phases: fail loudly instead of pretending to work ----
scan:           ; @echo "make scan: not implemented yet (phase F2)"; exit 2
scenario:       ; @echo "make scenario: not implemented yet (phase F3)"; exit 2
inject:         ; @echo "make inject: not implemented yet (phase F6)"; exit 2
exp:            ; @echo "make exp: not implemented yet (phase F6)"; exit 2
tables:         ; @echo "make tables: not implemented yet (phase F6)"; exit 2
audit-verify:   ; @echo "make audit-verify: not implemented yet (phase F4)"; exit 2

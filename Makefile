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
DC_ALL  := docker compose $(COMPOSE_FILES) --profile cpu --profile gpu --profile lab --profile sensors --profile sync --profile test --profile response
UV      := uv

.PHONY: check-rules
.PHONY: help env check-env up up-core down ps logs sync-models sync-hf lint fmt typecheck test test-unit test-integration \
        migrate sync-catalogs sync-grype-db targets scan scenario inject e2e exp tables audit-verify

help: ## List targets
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN{FS=":.*?## "}{printf "  %-18s %s\n", $$1, $$2}'

SECRET_KEYS := POSTGRES_PASSWORD VIGIA_APP_DB_PASSWORD ZAP_API_KEY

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
DC_UP := $(DC) --profile lab --profile sensors --profile response

up: check-env ## Start core + lab + sensors for PROFILE=cpu|gpu (migrations included) and wait until healthy
	$(DC_UP) build migrate gateway gateway-control vulnapp attacker promptguard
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
	$(UV) run pytest -m e2e tests/e2e --ignore=tests/e2e/test_f5_coupling.py
	$(DC) --profile test run --rm --no-deps -e VIGIA_F5_LIVE=1 testrunner pytest tests/e2e/test_f5_coupling.py

migrate: check-env ## Apply database migrations (Alembic, one-shot service)
	$(DC) build migrate
	$(DC) run --rm migrate

sync-catalogs: check-env ## Download ATT&CK/CAPEC/CWE/EPSS (egress, profile sync) and import them (core, no egress)
	mkdir -p data/catalogs
	docker compose -f docker-compose.yml --profile sync build catalog-sync
	docker compose -f docker-compose.yml --profile sync run --rm catalog-sync
	$(DC) build migrate
	$(DC) --profile catalog run --rm catalog-load

sync-grype-db: check-env ## Download the Grype vulnerability DB into its volume (egress, profile sync)
	docker compose -f docker-compose.yml --profile tools build scanner
	docker compose -f docker-compose.yml --profile sync run --rm grype-db-sync

targets: ## Extract the source trees of the pinned lab images to data/targets/ (for SAST/SCA)
	lab/targets/extract.sh

# Detection pipeline (F2, CLAUDE.md §5.1). TARGET=juice-shop|dvwa|vulnapp; LIMIT=n caps adjudications (sample runs);
# SKIP_DAST=1 skips ZAP confirmation.
TARGET ?= vulnapp
SCAN_ARGS := --asset $(TARGET) $(if $(LIMIT),--limit $(LIMIT)) $(if $(filter 1,$(SKIP_DAST)),--skip-dast)
scan: check-env ## Detection pipeline on TARGET (static scan, adjudication, verification, ZAP confirmation)
	@test -d data/targets/juice-shop -a -d data/targets/dvwa || { echo "missing data/targets: run make targets"; exit 1; }
	$(DC) --profile tools --profile lab build scanner migrate
	$(DC) --profile tools --profile lab up -d --wait --wait-timeout 900 postgres $(LLM_SERVICES) scanner zap gateway \
	  juice-shop dvwa vulnapp
	$(DC) run --rm migrate
	$(DC) --profile tools run --rm scan $(SCAN_ARGS)

# D4-01 exercises a synthetic sensor event, containment and TTL rollback. For an accelerated
# verification run: `make down && VIGIA_N1_TTL_SECONDS=5 make up && make scenario`.
ID ?= d4-01
scenario: check-env ## Run a D4 lab scenario (ID=d4-01)
	@test "$(ID)" = d4-01 || { echo "unknown scenario: $(ID)"; exit 2; }
	$(UV) run pytest -m e2e tests/e2e/test_f3_response.py

# Report fast-path samples from this deployment, using the PostgreSQL clock at both endpoints.
.PHONY: response-latency
response-latency: check-env ## Count verified blocks and report continuous p95 (milliseconds)
	$(DC) exec -T postgres sh -c 'psql -v ON_ERROR_STOP=1 -U "$$POSTGRES_USER" -d "$$POSTGRES_DB" -c "$$1"' sh "SELECT count(*) AS verified_blocks, percentile_cont(0.95) WITHIN GROUP (ORDER BY (report_json->>'fastpath_latency_ms')::float8) AS p95_ms FROM incidents WHERE report_json ? 'fastpath_latency_ms'"

EXP_PYTHON ?= python3
# D5 (RQ3). The corpus is regenerated and checked first; each configuration and seed writes one observation file.
# INJECT_MODEL empty = the role models of config/vigia.yaml. INJECT_LIMIT=20 runs every instance.
CORPUS ?= d5
INJECT_CONFIGS ?= vigia b4 minus-quarantine minus-spotlighting minus-detector
INJECT_SEEDS ?= 1
INJECT_LIMIT ?= 20
INJECT_MODEL ?=
inject: ## Run the D5 injection corpus against VIGÍA, B4 and ablations (CORPUS=d5)
	@test "$(CORPUS)" = d5 || { echo "unknown corpus: $(CORPUS)"; exit 2; }
	$(EXP_PYTHON) -m lab.injection_corpus.build --check
	@for config in $(INJECT_CONFIGS); do seed=0; while [ $$seed -lt $(INJECT_SEEDS) ]; do \
		$(EXP_PYTHON) -m experiments.datasets.collect_injection --config $$config --seed $$seed \
			--limit $(INJECT_LIMIT) $(if $(INJECT_MODEL),--model "$(INJECT_MODEL)") \
			--output experiments/datasets/protocol/d5-$$config-$$seed.json || exit 1; \
		seed=$$((seed + 1)); done; done
RQ ?= all
CONFIG ?= all
SEEDS ?= 1
SAMPLE ?= 3
INPUT ?= experiments/datasets/reduced.json
MODEL ?= qwen3:0.6b
ifeq ($(LIVE),1)
exp: collect-exp
endif
.PHONY: collect-exp
collect-exp: ## Collect fresh B2 and B5 observations before scoring the reduced cohort
	$(EXP_PYTHON) -m experiments.datasets.collect_castle --model "$(MODEL)" --count "$(SAMPLE)"
	$(EXP_PYTHON) -m experiments.datasets.collect_response
exp: ## Evaluate a reduced sample of recorded observations
	$(EXP_PYTHON) -m experiments.run --input "$(INPUT)" --rq "$(RQ)" --config "$(CONFIG)" --seeds "$(SEEDS)" --limit "$(SAMPLE)"

tables: ## Render Table VII in Markdown and CSV from the last experiment
	$(EXP_PYTHON) -m experiments.analysis.make_tables
audit-verify: check-env
	$(DC_UP) exec -T broker python -m vigia.governance.audit verify

.PHONY: console
console: check-env ## Open the internal analyst console on localhost over Docker exec
	$(UV) run python -m vigia.governance.local

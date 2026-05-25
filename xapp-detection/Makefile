.PHONY: all build up up-core down logs install \
        quick-test standard-test full-test eval \
        ric e2-nodes detection dashboard \
        status xapps-list \
        run-qoe run-detector

COMPOSE  = docker compose
PYTHON   = python3
RIC_URL  = http://localhost:8001
DET_URL  = http://localhost:8003

# ── Docker ────────────────────────────────────────────────────────────────────

## Build all images for ARM64 (Mac M1 / Apple Silicon)
build:
	$(COMPOSE) build --platform linux/arm64

## Start the full stack in detached mode
up:
	$(COMPOSE) up -d

## Start only RIC + E2 nodes + detection engine (no dashboard/monitoring)
up-core:
	$(COMPOSE) up -d ric-platform e2-nodes detection-engine

## Tear down all containers
down:
	$(COMPOSE) down

## Follow logs for all services
logs:
	$(COMPOSE) logs -f

## Follow logs for a single service: make logs-ric
logs-%:
	$(COMPOSE) logs -f $*

## Remove containers, networks, images, and volumes
clean:
	$(COMPOSE) down --rmi local --volumes --remove-orphans

# ── Local experiments (no Docker) ────────────────────────────────────────────

## Install Python dependencies into the active environment
install:
	pip install -r requirements.txt

## Quick smoke test: 10 xApps (6 benign + 4 malicious), 60 s
quick-test:
	$(PYTHON) scripts/run_experiment.py --mode quick

## Standard evaluation: 35 xApps (20 benign + 15 malicious), 300 s
standard-test:
	$(PYTHON) scripts/run_experiment.py --mode standard

## Full benchmark: 50 xApps (30 benign + 20 malicious), 600 s
full-test:
	$(PYTHON) scripts/run_experiment.py --mode full

## Run ablation study + overhead profiling
eval:
	$(PYTHON) scripts/run_evaluation.py --ablation --overhead

# ── Service startup (local, no Docker) ───────────────────────────────────────

## Start the Near-RT RIC Platform (uvicorn, hot-reload)
ric:
	cd ric-platform && uvicorn main:app --port 8001 --reload

## Start the E2 Node simulator
e2-nodes:
	cd e2-nodes && uvicorn main:app --port 8002 --reload

## Start the Detection Engine
detection:
	cd detection-engine && uvicorn main:app --port 8003 --reload

## Start the web dashboard
dashboard:
	$(PYTHON) dashboard/app.py

# ── Health checks ─────────────────────────────────────────────────────────────

## Check health of RIC Platform and Detection Engine
status:
	@echo "=== RIC Platform ===" && \
	  curl -s $(RIC_URL)/health | python3 -m json.tool; \
	echo "=== Detection Engine ===" && \
	  curl -s $(DET_URL)/health | python3 -m json.tool

## List all registered xApps
xapps-list:
	@curl -s $(RIC_URL)/xapps | python3 -m json.tool

## Show detection alerts from the engine
alerts:
	@curl -s $(DET_URL)/alerts | python3 -m json.tool

# ── xApp runners (run a specific xApp locally) ───────────────────────────────

## Run the QoE Optimizer xApp as a standalone service
run-qoe:
	$(PYTHON) -m xapps.services.qoe_optimizer

## Spawn benign + malicious xApps against the live RIC (default: 10 benign, 5 malicious, 120 s)
run-detector:
	$(PYTHON) scripts/run_xapps.py \
	  --benign 10 --malicious 5 --duration 120

## Help: list all targets
help:
	@grep -E '^## ' $(MAKEFILE_LIST) | sed 's/## //'

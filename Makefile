# uv handles the environment. No venv activation needed: `uv run` resolves and
# syncs before executing, so every target works from a clean clone.
#
#   curl -LsSf https://astral.sh/uv/install.sh | sh   (first time only)

.PHONY: help install sync lock test demo run fetch freeze corpus lint fmt clean

UV ?= uv
# dev (pytest, ruff) is a PEP 735 dependency-group, which uv syncs by default,
# so it needs no flag here. Only real optional features are listed.
EXTRAS := --extra analysis

help:           ## list targets
	@grep -E '^[a-z-]+:.*?##' $(MAKEFILE_LIST) | sed 's/:.*##/\t/' | expand -t 16

install: sync   ## alias for sync

sync:           ## create .venv and install the project, dev tools and analysis extras
	$(UV) sync $(EXTRAS)

lock:           ## refresh uv.lock after changing dependencies in pyproject.toml
	$(UV) lock

test:           ## run the test suite, offline
	$(UV) run pytest -q

demo:           ## offline end-to-end run, stub model, no network or API key
	$(UV) run python -m crisp.cli demo --runs 3

walkthrough:    ## paced demo for a live meeting
	$(UV) run bash scripts/demo.sh

run:            ## real pipeline: live feeds and a real model. NAME=pilot RUNS=5
	$(UV) run python -m crisp.cli run --name $(or $(NAME),run) --runs $(or $(RUNS),1)

fetch:          ## refresh KEV and EPSS into data/cache
	$(UV) run python -m crisp.cli fetch

freeze:         ## snapshot the cache with today's date, before an experiment run
	$(UV) run python -m crisp.cli fetch --freeze

corpus:         ## chunk counts per regulatory source, flags empty ones
	$(UV) run python -m crisp.cli corpus-report

lint:
	$(UV) run ruff check src tests

fmt:
	$(UV) run ruff format src tests

clean:          ## remove caches and build artifacts, keep data/cache and outputs
	rm -rf .pytest_cache .ruff_cache **/__pycache__ src/*.egg-info

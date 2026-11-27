# Securing the Software Supply Chain - demo runner
# Usage: make demo            (everything, before + after)
#        make step VARIANT=secure  (one variant end to end)
SHELL   := /bin/bash
VARIANT ?= secure
export VARIANT
export PATH := $(CURDIR)/bin:$(PATH)

.PHONY: help tools warmup registry build sbom scan sign verify report demo demo-live step pin-base open clean

help:  ## show targets
	@grep -E '^[a-z-]+:.*##' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  \033[36m%-12s\033[0m %s\n", $$1, $$2}'

tools:  ## install pinned, checksum-verified trivy/syft/cosign into ./bin
	@./scripts/00-tools.sh

warmup:  ## pre-download Trivy DB + base images (do this BEFORE the talk)
	trivy image --download-db-only
	trivy image --download-java-db-only || true
	trivy config --quiet . >/dev/null 2>&1 || true
	docker pull python:3.9-slim-bullseye
	docker pull python:3.13-slim
	docker pull registry:3

registry:  ## start local registry on :5000
	@./scripts/01-registry.sh
build:  ## build + push $(VARIANT), record digest
	@./scripts/02-build.sh
sbom:   ## SBOM (CycloneDX + SPDX) with Syft
	@./scripts/03-sbom.sh
scan:   ## Trivy image + SBOM + Dockerfile scan, then policy gate
	@./scripts/04-scan.sh
sign:   ## Cosign sign + attest SBOM and scan
	@./scripts/05-sign.sh
verify: ## Cosign verify + tamper test
	@./scripts/06-verify.sh
report: ## build reports/index.html
	@python3 report/build_report.py

step: registry build sbom scan sign verify report  ## run one VARIANT end to end

demo:  ## full before/after demo, non-interactive
	@./scripts/demo.sh

demo-live:  ## full demo, pauses before every command (press Enter)
	@DEMO_PAUSE=1 ./scripts/demo.sh

pin-base:  ## print the digest-pinned base image line for the Dockerfile
	@docker buildx imagetools inspect python:3.13-slim --format '{{json .Manifest}}' | jq -r '"ARG BASE_IMAGE=python:3.13-slim@" + .digest'

open:  ## open the HTML report
	@(command -v open >/dev/null && open reports/index.html) || xdg-open reports/index.html

clean:  ## remove reports (keeps keys and registry)
	rm -rf reports

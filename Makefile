SHELL := /bin/bash
.DEFAULT_GOAL := help

.PHONY: help setup install infra infra-down dev build lint format typecheck test test-integration verify

help: ## Show available commands
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "%-16s %s\n", $$1, $$2}'

setup: ## Create .env (if missing), install dependencies, generate Prisma client
	bash scripts/bootstrap.sh

install: ## Install workspace dependencies
	npm install

infra: ## Start PostgreSQL and Redis
	docker compose up -d postgres redis

infra-down: ## Stop local infrastructure containers
	docker compose down

dev: ## Run the control API and event processor together
	npm run dev

build: ## Build shared packages and backend applications
	npm run build

lint: ## Lint TypeScript/JavaScript
	npm run lint

format: ## Format TypeScript, JavaScript, JSON, Markdown and YAML
	npm run format

typecheck: ## Type-check every TypeScript workspace
	npm run typecheck

test: ## Run backend tests
	npm test

test-integration: ## Run the local health smoke test against a running API
	npm run test:integration

verify: ## Run the main local verification suite
	npm run lint && npm run typecheck && npm test

.PHONY: help install dev api web cli test lint format clean docker-up docker-down

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | awk 'BEGIN {FS = ":.*?## "}; {printf "\033[36m%-20s\033[0m %s\n", $$1, $$2}'

install: ## Install all dependencies
	pip install -e ".[dev,browser]"
	cd apps/web && npm install

dev: ## Start API and Web in development mode
	@echo "Starting SentinelScope development servers..."
	@make api &
	@make web

api: ## Start FastAPI development server
	uvicorn apps.api.main:app --reload --host 0.0.0.0 --port 8000

web: ## Start frontend development server
	cd apps/web && npm run dev

cli: ## Run CLI help
	python -m apps.cli.main --help

test: ## Run all tests
	python -m pytest tests/ -v --tb=short

test-cov: ## Run tests with coverage
	python -m pytest tests/ -v --cov=packages --cov=apps --cov-report=html --cov-report=term

lint: ## Run linter
	ruff check .
	ruff format --check .

format: ## Format code
	ruff check --fix .
	ruff format .

clean: ## Clean generated files
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	find . -type d -name .pytest_cache -exec rm -rf {} + 2>/dev/null || true
	rm -rf htmlcov .coverage reports/*.html reports/*.json reports/*.md

docker-up: ## Start all services with Docker
	docker-compose up --build -d

docker-down: ## Stop all Docker services
	docker-compose down

demo: ## Start the vulnerable demo app for testing
	cd examples/vulnerable-demo && python app.py

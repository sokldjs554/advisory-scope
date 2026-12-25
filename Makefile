.PHONY: install lint type test test-all up down

install:
	uv sync

lint:
	uv run ruff check .
	uv run ruff format --check .

type:
	uv run mypy

# DB 없이 도는 테스트
test:
	uv run pytest -m "not integration"

# DB가 떠 있어야 하는 테스트까지 (make up 이후)
test-all:
	RULEPROOF_DATABASE_URL=postgresql://ruleproof_app:dev-app@127.0.0.1:5432/ruleproof \
	RULEPROOF_READONLY_DATABASE_URL=postgresql://ruleproof_ro:dev-readonly@127.0.0.1:5432/ruleproof \
	uv run pytest

up:
	docker compose up -d --build --wait

down:
	docker compose down -v

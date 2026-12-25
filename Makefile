.PHONY: install lint type test test-all up down crosscheck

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

# 공식 검사 도구와의 대조를 다시 돌려 커밋된 보고서와 비교한다
crosscheck:
	uv run python -m ruleproof.data.fetch sigma evtx-sigma-checker baseline-win7-x86
	mkdir -p data/cache/extracted
	tar -xzf data/cache/baseline-win7-x86/win7-x86.tgz -C data/cache/extracted
	uv run python scripts/crosscheck.py --sigma data/cache/sigma \
		--checker data/cache/evtx-sigma-checker/evtx-sigma-checker \
		--baseline data/cache/extracted/win7-x86 \
		--out data/cache/crosscheck-result.json --check-against reports/crosscheck.json

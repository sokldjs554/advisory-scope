#!/bin/bash
# 앱 역할(읽기·쓰기)과 조회 전용 역할을 만든다.
# 조회 전용 역할은 에이전트의 도구가 쓰는 연결이다. 도구가 읽기만 한다는 것은
# 도구 설명이 아니라 이 권한으로 강제한다.
set -euo pipefail
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
  -v app_pw="$RULEPROOF_APP_PASSWORD" -v ro_pw="$RULEPROOF_RO_PASSWORD" <<'SQL'
CREATE ROLE ruleproof_app LOGIN PASSWORD :'app_pw';
CREATE ROLE ruleproof_ro  LOGIN PASSWORD :'ro_pw';
GRANT CONNECT ON DATABASE ruleproof TO ruleproof_app, ruleproof_ro;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE, CREATE ON SCHEMA public TO ruleproof_app;
GRANT USAGE ON SCHEMA public TO ruleproof_ro;
ALTER DEFAULT PRIVILEGES FOR ROLE ruleproof_app IN SCHEMA public
  GRANT SELECT ON TABLES TO ruleproof_ro;
ALTER ROLE ruleproof_ro SET default_transaction_read_only = on;
SQL

"""`migrations/`의 SQL 파일을 이름 순서로 한 번씩만 적용한다."""

from importlib import resources

import psycopg

from ruleproof.config import get_settings
from ruleproof.db.connection import connect


def _migrations() -> list[tuple[str, str]]:
    root = resources.files("ruleproof.db") / "migrations"
    files = sorted((p for p in root.iterdir() if p.name.endswith(".sql")), key=lambda p: p.name)
    return [(p.name, p.read_text(encoding="utf-8")) for p in files]


def migrate(conn: psycopg.Connection) -> list[str]:
    """아직 적용되지 않은 마이그레이션을 적용하고 그 이름을 돌려준다."""
    conn.execute(
        "CREATE TABLE IF NOT EXISTS schema_migration ("
        " name text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())"
    )
    done = {row[0] for row in conn.execute("SELECT name FROM schema_migration")}
    applied: list[str] = []
    for name, sql in _migrations():
        if name in done:
            continue
        with conn.transaction():
            conn.execute(sql.encode())
            conn.execute("INSERT INTO schema_migration (name) VALUES (%s)", (name,))
        applied.append(name)
    conn.commit()
    return applied


def main() -> None:
    with connect(get_settings().database_url) as conn:
        applied = migrate(conn)
    print(f"applied: {applied or 'nothing (up to date)'}")


if __name__ == "__main__":
    main()

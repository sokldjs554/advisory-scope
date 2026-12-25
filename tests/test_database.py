import psycopg
import pytest

from ruleproof.db.connection import connect
from ruleproof.db.migrate import migrate

pytestmark = pytest.mark.integration

ROW = (
    "t",
    "file",
    "https://example.invalid/t",
    "v1",
    "0" * 64,
    "Apache-2.0",
)
INSERT = (
    "INSERT INTO data_source (name, kind, url, version, sha256, license, fetched_at)"
    " VALUES (%s, %s, %s, %s, %s, %s, now())"
)


@pytest.fixture
def migrated(app_db_url: str) -> str:
    with connect(app_db_url) as conn:
        migrate(conn)
    return app_db_url


def test_migrations_apply_once(migrated: str) -> None:
    with connect(migrated) as conn:
        assert migrate(conn) == []


def test_readonly_role_can_read(migrated: str, readonly_db_url: str) -> None:
    with connect(readonly_db_url) as conn:
        assert conn.execute("SELECT count(*) FROM data_source").fetchone() is not None


def test_readonly_role_cannot_insert(migrated: str, readonly_db_url: str) -> None:
    with connect(readonly_db_url) as conn, pytest.raises(psycopg.Error):
        conn.execute(INSERT, ROW)


def test_readonly_role_cannot_insert_even_after_leaving_readonly_mode(
    migrated: str, readonly_db_url: str
) -> None:
    # 세션 설정은 클라이언트가 바꿀 수 있다. 그래도 테이블 권한이 막아야 한다.
    with connect(readonly_db_url) as conn:
        conn.execute("SET default_transaction_read_only = off")
        conn.commit()
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute(INSERT, ROW)


def test_readonly_role_cannot_create_tables(migrated: str, readonly_db_url: str) -> None:
    with connect(readonly_db_url) as conn:
        conn.execute("SET default_transaction_read_only = off")
        conn.commit()
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute("CREATE TABLE sneaky (x int)")


def test_app_role_can_write(migrated: str) -> None:
    with connect(migrated) as conn:
        conn.execute(INSERT, ROW)
        conn.rollback()

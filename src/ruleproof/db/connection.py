import psycopg


class DatabaseNotConfigured(RuntimeError):
    """연결 주소가 설정되지 않았다."""


def connect(url: str | None, *, timeout: int = 5) -> psycopg.Connection:
    if not url:
        raise DatabaseNotConfigured("database url is not set")
    return psycopg.connect(url, connect_timeout=timeout)


def ping(url: str | None) -> tuple[bool, str]:
    """DB에 실제로 질의해 본다. (성공 여부, 사유)를 돌려준다."""
    try:
        with connect(url, timeout=2) as conn:
            conn.execute("SELECT 1")
    except DatabaseNotConfigured:
        return False, "not_configured"
    except psycopg.Error as exc:
        return False, type(exc).__name__
    return True, "ok"

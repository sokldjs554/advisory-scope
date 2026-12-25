import pytest
from fastapi.testclient import TestClient

from ruleproof.api.app import app


def test_health_reports_degraded_when_database_is_not_configured(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("RULEPROOF_DATABASE_URL", raising=False)
    response = TestClient(app).get("/healthz")
    assert response.status_code == 503
    assert response.json()["status"] == "degraded"
    assert response.json()["db"] == "not_configured"


def test_health_reports_degraded_when_database_is_unreachable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 아무도 듣지 않는 포트. 연결 실패를 "ok"로 보고하면 안 된다.
    monkeypatch.setenv("RULEPROOF_DATABASE_URL", "postgresql://x:y@127.0.0.1:1/none")
    response = TestClient(app).get("/healthz")
    assert response.status_code == 503
    assert response.json()["db"] != "ok"


@pytest.mark.integration
def test_health_is_ok_with_a_real_database(
    app_db_url: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("RULEPROOF_DATABASE_URL", app_db_url)
    response = TestClient(app).get("/healthz")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "db": "ok", "version": response.json()["version"]}

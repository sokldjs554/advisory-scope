from fastapi import FastAPI, Response

from ruleproof import __version__
from ruleproof.config import get_settings
from ruleproof.db.connection import ping

app = FastAPI(title="ruleproof", version=__version__)


@app.get("/healthz")
def healthz(response: Response) -> dict[str, str]:
    """프로세스와 DB 상태. DB에 실제로 질의한 결과만 보고한다."""
    ok, reason = ping(get_settings().database_url)
    if not ok:
        response.status_code = 503
    return {"status": "ok" if ok else "degraded", "db": reason, "version": __version__}

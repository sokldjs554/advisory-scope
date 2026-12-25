"""실행 결과를 PostgreSQL에 남긴다.

같은 (룰 판본, 로그 묶음, 실행기 버전)은 한 번만 기록된다. 다시 기록하려 하면
새 줄을 만들지 않고 기존 기록을 돌려준다. 다만 이전 기록과 결과가 다르면
조용히 넘어가지 않고 예외를 낸다. 같은 입력에서 다른 결과가 나왔다는 뜻이기 때문이다.
"""

from dataclasses import dataclass
from typing import Literal

import psycopg
from psycopg.types.json import Jsonb

from ruleproof.sigma.runner import RunResult, Status, rule_digest

Origin = Literal["sigmahq", "user", "agent", "test"]
LogsetKind = Literal["attack", "benign", "synthetic", "upload"]


class NondeterministicResult(RuntimeError):
    """같은 입력에 대해 이전 기록과 다른 결과가 나왔다."""


@dataclass(frozen=True)
class Recorded:
    run_id: int
    created: bool  # False면 이미 있던 기록이다


def record_rule_version(
    conn: psycopg.Connection,
    body: str,
    *,
    origin: Origin,
    result: RunResult | None = None,
    parent_sha256: str | None = None,
) -> int:
    digest = rule_digest(body)
    row = conn.execute(
        "INSERT INTO rule_version (sha256, sigma_id, title, level, body, origin, parent_sha256)"
        " VALUES (%s, %s, %s, %s, %s, %s, %s)"
        " ON CONFLICT (sha256) DO UPDATE SET sha256 = EXCLUDED.sha256 RETURNING id",
        (
            digest,
            result.rule_id if result else None,
            result.rule_title if result else None,
            result.rule_level if result else None,
            body,
            origin,
            parent_sha256,
        ),
    ).fetchone()
    assert row is not None
    return int(row[0])


def record_logset(conn: psycopg.Connection, meta: dict[str, str], *, kind: LogsetKind) -> int:
    """`meta`는 이벤트 저장소의 meta 표(`read_meta`)다."""
    row = conn.execute(
        "INSERT INTO logset (sha256, name, kind, events, unreadable, normalizer_version)"
        " VALUES (%s, %s, %s, %s, %s, %s)"
        " ON CONFLICT (sha256) DO UPDATE SET sha256 = EXCLUDED.sha256 RETURNING id, kind",
        (
            meta["logset_sha256"],
            meta["name"],
            kind,
            int(meta["events"]),
            int(meta["unreadable"]),
            meta["normalizer_version"],
        ),
    ).fetchone()
    assert row is not None
    if row[1] != kind:
        raise ValueError(f"log set already recorded as {row[1]!r}, not {kind!r}")
    return int(row[0])


def record_run(
    conn: psycopg.Connection, rule_version_id: int, logset_id: int, result: RunResult
) -> Recorded:
    with conn.transaction():
        existing = conn.execute(
            "SELECT id, status, match_count FROM rule_run"
            " WHERE rule_version_id = %s AND logset_id = %s AND engine_version = %s FOR UPDATE",
            (rule_version_id, logset_id, result.engine_version),
        ).fetchone()
        if existing is not None:
            run_id, status, match_count = existing
            if status != Status.ERROR.value:
                # 시간 초과 같은 실패는 결과가 아니므로 비교 대상에서 뺀다.
                if result.status is not Status.ERROR and (
                    status != result.status.value or match_count != result.match_count
                ):
                    raise NondeterministicResult(
                        f"run {run_id}: recorded {status}/{match_count},"
                        f" now {result.status.value}/{result.match_count}"
                    )
                return Recorded(int(run_id), created=False)
            if result.status is Status.ERROR:
                return Recorded(int(run_id), created=False)
            # 실패 기록만 있었고 이번에 제대로 실행됐다. 실패 기록을 대체한다.
            conn.execute("DELETE FROM rule_run WHERE id = %s", (run_id,))

        row = conn.execute(
            "INSERT INTO rule_run (rule_version_id, logset_id, engine_version, status, reason,"
            " scope_events, match_count, fields, missing_fields, scopes, duration_ms)"
            " VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING id",
            (
                rule_version_id,
                logset_id,
                result.engine_version,
                result.status.value,
                result.reason,
                result.scope_events,
                result.match_count,
                Jsonb(list(result.fields)),
                Jsonb(list(result.missing_fields)),
                Jsonb(list(result.scopes)),
                result.duration_ms,
            ),
        ).fetchone()
        assert row is not None
        run_id = int(row[0])
        with conn.cursor() as cur:
            cur.executemany(
                "INSERT INTO rule_run_match (run_id, event_row, file_sha256, file_name,"
                " record_id, scope) VALUES (%s, %s, %s, %s, %s, %s)",
                [
                    (run_id, m.event_row, m.file_sha256, m.file_name, m.record_id, m.scope)
                    for m in result.matches
                ],
            )
        return Recorded(run_id, created=True)

import dataclasses
from pathlib import Path

import psycopg
import pytest

from ruleproof.db.connection import connect
from ruleproof.db.ledger import (
    NondeterministicResult,
    record_logset,
    record_rule_version,
    record_run,
)
from ruleproof.db.migrate import migrate
from ruleproof.logs.store import open_readonly, read_meta
from ruleproof.sigma.runner import RunResult, Status, run_rule
from tests.logs_helper import make_store, process, rule

pytestmark = pytest.mark.integration


@pytest.fixture
def conn(app_db_url: str):  # type: ignore[no-untyped-def]
    with connect(app_db_url) as connection:
        migrate(connection)
        yield connection
        connection.rollback()  # 테스트가 남긴 기록은 지운다


@pytest.fixture
def run(tmp_path: Path) -> tuple[str, dict[str, str], RunResult]:
    store = make_store(
        tmp_path,
        [process("C:\\w\\whoami.exe", f"whoami {tmp_path.name}", 1), process("C:\\b.exe", "b", 2)],
    )
    body = rule(f"  sel:\n    Image|endswith: '\\whoami.exe'\n  condition: sel # {tmp_path.name}")
    with open_readonly(store) as db:
        meta = read_meta(db)
    return body, meta, run_rule(body, store)


def _ids(
    conn: psycopg.Connection, body: str, meta: dict[str, str], result: RunResult
) -> tuple[int, int]:
    return (
        record_rule_version(conn, body, origin="test", result=result),
        record_logset(conn, meta, kind="attack"),
    )


def test_run_and_its_matches_are_recorded(conn, run) -> None:  # type: ignore[no-untyped-def]
    body, meta, result = run
    rule_id, logset_id = _ids(conn, body, meta, result)
    recorded = record_run(conn, rule_id, logset_id, result)
    assert recorded.created
    row = conn.execute(
        "SELECT status, match_count, scope_events FROM rule_run WHERE id = %s", (recorded.run_id,)
    ).fetchone()
    assert row == ("ok", 1, 2)
    matches = conn.execute(
        "SELECT record_id, scope FROM rule_run_match WHERE run_id = %s", (recorded.run_id,)
    ).fetchall()
    assert matches == [(1, "process_creation via sysmon")]


def test_recording_the_same_run_twice_does_not_duplicate(conn, run) -> None:  # type: ignore[no-untyped-def]
    body, meta, result = run
    first = record_run(conn, *_ids(conn, body, meta, result), result)
    second = record_run(conn, *_ids(conn, body, meta, result), result)
    assert (second.run_id, second.created) == (first.run_id, False)
    count = conn.execute(
        "SELECT count(*) FROM rule_run r JOIN rule_version v ON v.id = r.rule_version_id"
        " WHERE v.sha256 = %s",
        (result.rule_sha256,),
    ).fetchone()
    assert count == (1,)


def test_a_different_result_for_the_same_input_is_an_error(conn, run) -> None:  # type: ignore[no-untyped-def]
    body, meta, result = run
    ids = _ids(conn, body, meta, result)
    record_run(conn, *ids, result)
    changed = dataclasses.replace(result, matches=())
    with pytest.raises(NondeterministicResult):
        record_run(conn, *ids, changed)


def test_a_failed_run_is_replaced_by_a_later_real_result(conn, run) -> None:  # type: ignore[no-untyped-def]
    body, meta, result = run
    ids = _ids(conn, body, meta, result)
    failed = dataclasses.replace(result, status=Status.ERROR, reason="timed out", matches=())
    first = record_run(conn, *ids, failed)
    second = record_run(conn, *ids, result)
    assert second.created and second.run_id != first.run_id
    rows = conn.execute(
        "SELECT status FROM rule_run WHERE rule_version_id = %s AND logset_id = %s", ids
    ).fetchall()
    assert rows == [("ok",)]
    # 이미 제대로 된 결과가 있으면 뒤늦은 실패가 그것을 덮지 않는다.
    third = record_run(conn, *ids, failed)
    assert (third.run_id, third.created) == (second.run_id, False)


def test_a_log_set_cannot_change_from_real_to_synthetic(conn, run) -> None:  # type: ignore[no-untyped-def]
    _, meta, _ = run
    record_logset(conn, meta, kind="attack")
    with pytest.raises(ValueError, match="already recorded"):
        record_logset(conn, meta, kind="synthetic")


def test_readonly_role_can_read_runs_but_not_change_them(conn, run, readonly_db_url: str) -> None:  # type: ignore[no-untyped-def]
    body, meta, result = run
    recorded = record_run(conn, *_ids(conn, body, meta, result), result)
    conn.commit()
    try:
        with connect(readonly_db_url) as ro:
            assert ro.execute(
                "SELECT match_count FROM rule_run WHERE id = %s", (recorded.run_id,)
            ).fetchone() == (1,)
            ro.execute("SET default_transaction_read_only = off")
            ro.commit()
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                ro.execute("UPDATE rule_run SET match_count = 0 WHERE id = %s", (recorded.run_id,))
    finally:
        conn.execute("DELETE FROM rule_run WHERE id = %s", (recorded.run_id,))
        conn.execute("DELETE FROM rule_version WHERE sha256 = %s", (result.rule_sha256,))
        conn.execute("DELETE FROM logset WHERE sha256 = %s", (meta["logset_sha256"],))
        conn.commit()

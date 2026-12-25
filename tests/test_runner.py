import sqlite3
import time
from pathlib import Path

import pytest

from ruleproof.sigma.runner import Status, _authorizer, run_rule
from tests.logs_helper import event_xml, make_store, process, rule

WHOAMI = rule("  sel:\n    Image|endswith: '\\whoami.exe'\n  condition: sel")


@pytest.fixture
def store(tmp_path: Path) -> Path:
    return make_store(
        tmp_path,
        [
            process("C:\\Windows\\System32\\whoami.exe", "whoami /all", 1),
            process("C:\\Windows\\System32\\WHOAMI.EXE", "WHOAMI", 2),
            process("C:\\Windows\\System32\\cmd.exe", "cmd /c echo whoami.exe", 3),
            event_xml(3, {"Image": "C:\\x\\whoami.exe", "DestinationIp": "10.1.2.3"}, record_id=4),
            event_xml(
                4688,
                {"NewProcessName": "C:\\Windows\\System32\\whoami.exe", "CommandLine": "whoami"},
                channel="Security",
                record_id=5,
            ),
        ],
    )


def records(result: object) -> list[int | None]:
    return [m.record_id for m in result.matches]  # type: ignore[attr-defined]


def test_matches_only_events_from_the_rules_log_source(store: Path) -> None:
    result = run_rule(WHOAMI, store)
    assert result.status is Status.OK
    # 1, 2: Sysmon 프로세스 생성(대소문자 무시). 5: Security 4688, 필드 이름이 다르다.
    # 3: 이미지가 다르다. 4: 네트워크 이벤트라 프로세스 생성 룰의 대상이 아니다.
    assert records(result) == [1, 2, 5]
    assert {m.scope for m in result.matches} == {
        "process_creation via sysmon",
        "process_creation via security",
    }
    assert result.scope_events == 4


def test_same_input_gives_same_result(store: Path) -> None:
    first, second = run_rule(WHOAMI, store), run_rule(WHOAMI, store)
    assert first.matches == second.matches
    assert (first.rule_sha256, first.logset_sha256) == (second.rule_sha256, second.logset_sha256)
    assert len(first.rule_sha256) == 64 and len(first.logset_sha256) == 64


def test_condition_on_missing_field_is_false_and_its_negation_is_true(store: Path) -> None:
    # ParentImage는 어느 이벤트에도 없다. "없는 필드에 대한 조건"은 거짓이므로
    # 그 부정은 참이어야 한다. SQL의 NULL 그대로면 행이 사라진다.
    text = rule(
        "  sel:\n    Image|endswith: '\\whoami.exe'\n"
        "  filter:\n    ParentImage|endswith: '\\explorer.exe'\n"
        "  condition: sel and not filter"
    )
    result = run_rule(text, store)
    assert records(result) == [1, 2, 5]
    assert result.missing_fields == ("ParentImage",)


def test_reports_ok_with_zero_matches_when_the_rule_ran(store: Path) -> None:
    result = run_rule(rule("  sel:\n    Image|endswith: '\\mimikatz.exe'\n  condition: sel"), store)
    assert (result.status, result.match_count) == (Status.OK, 0)


def test_unverifiable_when_log_set_has_no_events_of_that_kind(store: Path) -> None:
    text = rule(
        "  sel:\n    TargetObject|contains: 'Run'\n  condition: sel",
        "{product: windows, category: registry_set}",
    )
    result = run_rule(text, store)
    assert result.status is Status.UNVERIFIABLE
    assert result.scope_events == 0 and result.match_count == 0


def test_unverifiable_when_none_of_the_rules_fields_exist(store: Path) -> None:
    text = rule(
        "  sel:\n    Hashes|contains: 'SHA256=AB'\n    IntegrityLevel: System\n  condition: sel"
    )
    result = run_rule(text, store)
    assert result.status is Status.UNVERIFIABLE
    assert result.missing_fields == ("Hashes", "IntegrityLevel")


@pytest.mark.parametrize(
    "text",
    [
        "title: [unclosed",
        "- just\n- a list",
        "title: no detection\nlogsource: {product: windows}",
        rule("  sel:\n    Image: a"),  # condition 없음
        rule("  sel:\n    Image: a\n  condition: other"),  # 없는 이름을 가리킴
        rule("  sel:\n    Image|nosuchmodifier: a\n  condition: sel"),
        rule("  sel:\n    Image|re: 'a(?=b)'\n  condition: sel"),  # RE2가 받지 않는 정규식
        WHOAMI + "---\n" + WHOAMI,
        "",
    ],
)
def test_invalid_rules_are_rejected_before_running(text: str, store: Path) -> None:
    result = run_rule(text, store)
    assert result.status is Status.INVALID_RULE
    assert result.reason and result.match_count == 0


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (rule("  sel:\n    a: b\n  condition: sel", "{product: linux, service: auditd}"), "linux"),
        (rule("  sel:\n    a: b\n  condition: sel", "{product: windows, category: nope}"), "nope"),
        (rule("  sel:\n    Image: a\n  condition: sel | count() > 3"), "pipe syntax"),
        (
            rule("  sel:\n    CommandLine|expand: '%x%'\n  condition: sel"),
            "laceholder",
        ),
        (
            "title: c\ncorrelation:\n  type: event_count\n  rules: [x]\n  timespan: 1h\n"
            "  group-by: [User]\n  condition: {gte: 3}\n",
            "correlation",
        ),
    ],
)
def test_rules_the_runner_cannot_execute_say_so(text: str, expected: str, store: Path) -> None:
    result = run_rule(text, store)
    # "걸린 것 없음"으로 조용히 넘어가면 안 된다.
    assert result.status is Status.UNSUPPORTED
    assert expected in result.reason


def test_keyword_search_looks_at_every_value(store: Path) -> None:
    text = rule("  keywords:\n    - 'echo whoami'\n  condition: keywords")
    assert records(run_rule(text, store)) == [3]


def test_regex_runs_and_cannot_be_made_to_backtrack(tmp_path: Path) -> None:
    store = make_store(tmp_path, [process("C:\\a.exe", "a" * 5000 + "!", 1)])
    text = rule("  sel:\n    CommandLine|re: '^(a+)+$'\n  condition: sel")
    started = time.monotonic()
    result = run_rule(text, store)
    # 역추적 방식의 엔진이면 이 입력에서 끝나지 않는다.
    assert (result.status, result.match_count) == (Status.OK, 0)
    assert time.monotonic() - started < 5


def test_values_with_sql_syntax_are_matched_literally(tmp_path: Path) -> None:
    nasty = "x' OR '1'='1"
    store = make_store(tmp_path, [process("C:\\a.exe", nasty, 1), process("C:\\b.exe", "b", 2)])
    text = rule(f'  sel:\n    CommandLine: "{nasty}"\n  condition: sel')
    assert records(run_rule(text, store)) == [1]


def test_field_names_with_sql_syntax_cannot_change_the_query(tmp_path: Path) -> None:
    store = make_store(tmp_path, [process("C:\\a.exe", "a", 1)])
    before = store.read_bytes()
    text = rule(
        "  sel:\n    Image: 'C:\\a.exe'\n"
        "    'x\" FROM event; DROP TABLE event; --': y\n  condition: sel"
    )
    result = run_rule(text, store)
    assert result.status is Status.OK and result.match_count == 0
    assert store.read_bytes() == before


def test_generated_sql_may_only_read() -> None:
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE t (a)")
    db.set_authorizer(_authorizer)
    assert db.execute("SELECT count(*) FROM t").fetchone() == (0,)
    for statement in (
        "INSERT INTO t VALUES (1)",
        "DROP TABLE t",
        "ATTACH DATABASE ':memory:' AS other",
        "PRAGMA writable_schema = 1",
        "CREATE TABLE u (a)",
    ):
        with pytest.raises(sqlite3.DatabaseError):
            db.execute(statement)


def test_time_limit_is_reported_as_an_error_not_as_no_match(tmp_path: Path) -> None:
    events = [process("C:\\a.exe", f"cmd {i}", i) for i in range(1, 4001)]
    store = make_store(tmp_path, events)
    text = rule("  sel:\n    CommandLine|contains: 'zzz'\n  condition: sel")
    result = run_rule(text, store, timeout_s=-1)
    assert result.status is Status.ERROR
    assert result.reason == "timed out"

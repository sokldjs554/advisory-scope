"""Sigma 룰 하나를 로그 묶음 하나에 돌린다.

결과는 다섯 가지 가운데 하나다. "걸린 것 없음"은 룰이 실제로 실행됐을 때만 나온다.
실행하지 못했거나 이 로그로는 평가할 수 없으면 그렇게 따로 보고한다.
"""

import hashlib
import sqlite3
import time
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any

import re2
import yaml
from sigma.backends.sqlite import sqliteBackend
from sigma.exceptions import SigmaConditionError, SigmaError
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import FieldMappingTransformation
from sigma.rule import SigmaDetection, SigmaDetectionItem, SigmaRule
from sigma.types import SigmaFieldReference

from ruleproof.logs.store import open_readonly, read_meta
from ruleproof.sigma.logsource import Scope, resolve

ENGINE_VERSION = "1"
ROW_ID = "_rp_id"
FULLTEXT = "_rp_text"  # 필드를 지정하지 않은 키워드 검색이 보는 열: 이벤트의 모든 값
# 로그 소스 대응이 덧붙이는 필드. 룰 고유의 필드와 구분한다.
SYSTEM_FIELDS = frozenset({"Channel", "EventID"})


class Status(StrEnum):
    OK = "ok"  # 실행됨. 걸린 이벤트는 0건일 수도 있다.
    INVALID_RULE = "invalid_rule"  # 룰이 Sigma 문법에 맞지 않는다.
    UNSUPPORTED = "unsupported"  # 올바른 룰이지만 이 실행기가 돌리지 못한다.
    UNVERIFIABLE = "unverifiable"  # 이 로그 묶음으로는 룰을 평가할 수 없다.
    ERROR = "error"  # 실행 중 실패(시간 초과 포함).


@dataclass(frozen=True)
class Match:
    event_row: int
    file_sha256: str
    file_name: str
    record_id: int | None
    scope: str


@dataclass(frozen=True)
class RunResult:
    status: Status
    reason: str = ""
    rule_sha256: str = ""
    rule_id: str | None = None
    rule_title: str | None = None
    rule_level: str | None = None
    logset_sha256: str = ""
    engine_version: str = ENGINE_VERSION
    fields: tuple[str, ...] = ()
    missing_fields: tuple[str, ...] = ()
    scope_events: int = 0
    scopes: tuple[str, ...] = ()
    matches: tuple[Match, ...] = ()
    notes: tuple[str, ...] = ()
    duration_ms: int = 0

    @property
    def match_count(self) -> int:
        return len(self.matches)


@dataclass
class _Plan:
    scope: Scope
    queries: list[str]
    fields: set[str] = field(default_factory=set)
    keyword_search: bool = False


def rule_digest(rule_yaml: str) -> str:
    return hashlib.sha256(rule_yaml.encode("utf-8")).hexdigest()


def _json_path(name: str) -> str:
    escaped = name.replace("\\", "\\\\").replace('"', '\\"')
    return "'$.\"" + escaped.replace("'", "''") + "\"'"


def _ident(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _collect_fields(rule: SigmaRule) -> set[str]:
    found: set[str] = set()

    def walk(detection: SigmaDetection) -> None:
        for item in detection.detection_items:
            if isinstance(item, SigmaDetection):
                walk(item)
            elif isinstance(item, SigmaDetectionItem):
                if item.field is not None:
                    found.add(item.field)
                for value in item.value:
                    if isinstance(value, SigmaFieldReference):
                        found.add(value.field)

    for detection in rule.detection.detections.values():
        walk(detection)
    return found


def _has_keyword_search(rule: SigmaRule) -> bool:
    def walk(detection: SigmaDetection) -> bool:
        for item in detection.detection_items:
            if isinstance(item, SigmaDetection):
                if walk(item):
                    return True
            elif isinstance(item, SigmaDetectionItem) and item.field is None:
                return True
        return False

    return any(walk(d) for d in rule.detection.detections.values())


def _parse(rule_yaml: str) -> tuple[SigmaRule | None, Status, str]:
    """룰을 읽는다. 읽지 못하면 문법 오류인지, 지원하지 않는 종류인지를 가려 돌려준다."""
    try:
        documents = [d for d in yaml.safe_load_all(rule_yaml) if d is not None]
    except yaml.YAMLError as exc:
        return None, Status.INVALID_RULE, f"not valid YAML: {exc}".splitlines()[0]
    if len(documents) != 1 or not isinstance(documents[0], dict):
        return (
            None,
            Status.INVALID_RULE,
            f"expected exactly one rule document, found {len(documents)}",
        )
    if "correlation" in documents[0]:
        return None, Status.UNSUPPORTED, "correlation rule; only single-event rules are supported"
    try:
        rule = SigmaRule.from_dict(documents[0])
        for condition in rule.detection.parsed_condition:
            try:
                _ = condition.parsed
            except SigmaConditionError as exc:
                if "|" in condition.condition:
                    return None, Status.UNSUPPORTED, f"aggregation with the pipe syntax: {exc}"
                raise
    except SigmaError as exc:
        return None, Status.INVALID_RULE, f"{type(exc).__name__}: {exc}"
    return rule, Status.OK, ""


def _convert(rule_yaml: str, scope: Scope) -> _Plan:
    """범위 하나에 맞춰 룰을 SQL로 바꾼다. 필드 대응이 룰을 바꾸므로 매번 새로 읽는다."""
    rule, _, _ = _parse(rule_yaml)
    assert rule is not None
    items = []
    if scope.field_mapping:
        items.append(
            ProcessingItem(
                identifier="ruleproof_field_mapping",
                transformation=FieldMappingTransformation(dict(scope.field_mapping)),
            )
        )
    backend = sqliteBackend(
        processing_pipeline=ProcessingPipeline(name="ruleproof", items=items),
        collate_nocase=True,
        prefilter_bounds=False,
        fulltext_field=FULLTEXT,
    )
    queries = [str(q) for q in backend.convert_rule(rule)]
    return _Plan(
        scope=scope,
        queries=queries,
        fields=_collect_fields(rule),
        keyword_search=_has_keyword_search(rule),
    )


def _scope_filter(scope: Scope) -> tuple[str, list[Any]]:
    clauses: list[str] = []
    params: list[Any] = []
    if scope.channels is not None:
        clauses.append(f"e.channel IN ({','.join('?' * len(scope.channels))})")
        params.extend(scope.channels)
    if scope.event_ids is not None:
        clauses.append(f"e.event_id IN ({','.join('?' * len(scope.event_ids))})")
        params.extend(scope.event_ids)
    for name, values in scope.other_conditions:
        clauses.append(
            f"json_extract(e.data, {_json_path(name)}) COLLATE NOCASE"
            f" IN ({','.join('?' * len(values))})"
        )
        params.extend(values)
    return (" AND ".join(clauses) or "1"), params


def _regexp(pattern: str, value: object) -> bool:
    if value is None:
        return False
    return re2.search(pattern, str(value)) is not None


_ALLOWED_ACTIONS = {sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ, sqlite3.SQLITE_FUNCTION}
if hasattr(sqlite3, "SQLITE_RECURSIVE"):
    _ALLOWED_ACTIONS.add(sqlite3.SQLITE_RECURSIVE)


def _authorizer(action: int, arg1: Any, arg2: Any, db_name: Any, source: Any) -> int:
    """룰에서 만들어진 SQL은 읽기와 함수 호출만 할 수 있다."""
    if action in _ALLOWED_ACTIONS and not (
        action == sqlite3.SQLITE_FUNCTION and str(arg2).lower() == "load_extension"
    ):
        return sqlite3.SQLITE_OK
    return sqlite3.SQLITE_DENY


def _scope_stats(db: sqlite3.Connection, scope: Scope) -> tuple[int, set[str]]:
    """범위 안의 이벤트 수와 그 이벤트들에 실제로 있는 필드 이름."""
    where: list[str] = []
    params: list[Any] = []
    if scope.channels is not None:
        where.append(f"channel IN ({','.join('?' * len(scope.channels))})")
        params.extend(scope.channels)
    if scope.event_ids is not None:
        where.append(f"event_id IN ({','.join('?' * len(scope.event_ids))})")
        params.extend(scope.event_ids)
    clause = " AND ".join(where) or "1"
    count = db.execute(f"SELECT coalesce(sum(n), 0) FROM scope_count WHERE {clause}", params)
    present = db.execute(f"SELECT DISTINCT field FROM field_presence WHERE {clause}", params)
    return int(count.fetchone()[0]), {row[0] for row in present}


def run_rule(rule_yaml: str, store: Path, *, timeout_s: float = 60.0) -> RunResult:
    started = time.monotonic()
    digest = rule_digest(rule_yaml)

    def done(status: Status, reason: str = "", **extra: Any) -> RunResult:
        return RunResult(
            status=status,
            reason=reason,
            rule_sha256=digest,
            duration_ms=int((time.monotonic() - started) * 1000),
            **extra,
        )

    rule, parse_status, problem = _parse(rule_yaml)
    if rule is None:
        return done(parse_status, problem)
    info: dict[str, Any] = {
        "rule_id": str(rule.id) if rule.id else None,
        "rule_title": rule.title,
        "rule_level": rule.level.name.lower() if rule.level else None,
    }

    resolution = resolve(rule.logsource.product, rule.logsource.category, rule.logsource.service)
    if resolution.unmapped_reason:
        return done(Status.UNSUPPORTED, resolution.unmapped_reason, **info)

    plans: list[_Plan] = []
    try:
        for scope in resolution.scopes:
            plans.append(_convert(rule_yaml, scope))
    except SigmaError as exc:
        return done(Status.UNSUPPORTED, f"{type(exc).__name__}: {exc}", **info)

    with open_readonly(store) as db:
        meta = read_meta(db)
        info["logset_sha256"] = meta["logset_sha256"]
        info["scopes"] = tuple(p.scope.label for p in plans)
        info["notes"] = resolution.notes

        # 필드가 "없다"는 것은 룰이 쓴 이름 기준으로, 평가 대상인 어느 범위에도 없다는 뜻이다.
        # 범위마다 실제 이름이 다를 수 있다(Image는 Security 로그에서 NewProcessName이다).
        scope_events = 0
        seen: set[str] = set()
        rule_fields: set[str] = set()
        for plan in plans:
            count, fields_present = _scope_stats(db, plan.scope)
            scope_events += count
            original = {mapped: name for name, mapped in plan.scope.field_mapping}
            for mapped in plan.fields:
                name = original.get(mapped, mapped)
                rule_fields.add(name)
                if mapped in fields_present:
                    seen.add(name)
        own_fields = sorted(rule_fields - SYSTEM_FIELDS)
        missing = tuple(f for f in own_fields if f not in seen)
        info.update(
            fields=tuple(sorted(rule_fields)), missing_fields=missing, scope_events=scope_events
        )

        if scope_events == 0:
            return done(
                Status.UNVERIFIABLE,
                "the log set has no events from the rule's log source",
                **info,
            )
        keyword_search = any(p.keyword_search for p in plans)
        if own_fields and len(missing) == len(own_fields) and not keyword_search:
            return done(
                Status.UNVERIFIABLE,
                "none of the fields the rule tests exist in the log set",
                **info,
            )

        deadline = started + timeout_s
        db.create_function("regexp", 2, _regexp, deterministic=True)
        db.set_progress_handler(lambda: 1 if time.monotonic() > deadline else 0, 20000)
        db.set_authorizer(_authorizer)
        matched: dict[int, str] = {}
        try:
            for plan in plans:
                where, params = _scope_filter(plan.scope)
                columns = [
                    f"e.id AS {_ident(ROW_ID)}",
                    'e.channel AS "Channel"',
                    'CAST(e.event_id AS TEXT) AS "EventID"',
                ]
                columns += [
                    f"CAST(json_extract(e.data, {_json_path(name)}) AS TEXT) AS {_ident(name)}"
                    for name in sorted(plan.fields - SYSTEM_FIELDS)
                ]
                if plan.keyword_search:
                    columns.append(
                        "(SELECT group_concat(j.value, char(10)) FROM json_each(e.data) j)"
                        f" AS {_ident(FULLTEXT)}"
                    )
                # 키워드 검색은 같은 열을 키워드 수만큼 읽는다. 열을 매번 다시 만들지 않게
                # 한 번 만들어 둔다.
                hint = "MATERIALIZED " if plan.keyword_search else ""
                cte = f"WITH logs AS {hint}(SELECT {', '.join(columns)} FROM event e WHERE {where})"
                for query in plan.queries:
                    sql = f"{cte} SELECT {_ident(ROW_ID)} FROM ({query})"
                    for (row_id,) in db.execute(sql, params):
                        matched.setdefault(row_id, plan.scope.label)
        except sqlite3.OperationalError as exc:
            reason = "timed out" if "interrupt" in str(exc).lower() else f"sqlite: {exc}"
            return done(Status.ERROR, reason, **info)
        except sqlite3.DatabaseError as exc:
            return done(Status.ERROR, f"sqlite: {exc}", **info)
        finally:
            db.set_authorizer(None)
            db.set_progress_handler(None, 0)

        matches = []
        for row_id in sorted(matched):
            file_sha, file_name, record_id = db.execute(
                "SELECT f.sha256, f.name, e.record_id FROM event e"
                " JOIN source_file f ON f.id = e.file_id WHERE e.id = ?",
                (row_id,),
            ).fetchone()
            matches.append(Match(row_id, file_sha, file_name, record_id, matched[row_id]))
    return done(Status.OK, matches=tuple(matches), **info)

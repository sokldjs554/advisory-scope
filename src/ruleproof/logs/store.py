"""읽은 이벤트를 SQLite 파일 하나에 담는다.

로그 묶음 하나가 파일 하나다. 한 번 만들면 고치지 않고, 묶음의 정체는 원본
파일들의 해시로 정한다. 같은 룰을 같은 묶음에 다시 돌리면 같은 결과가 나와야
하기 때문이다.
"""

import hashlib
import json
import sqlite3
from collections import Counter
from collections.abc import Iterable, Sequence
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path

from ruleproof.data.manifest import sha256_of
from ruleproof.logs.events import NORMALIZER_VERSION
from ruleproof.logs.readers import ReadReport, detect_format, read_log

SCHEMA = """
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE source_file (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size INTEGER NOT NULL,
    format TEXT NOT NULL,
    events INTEGER NOT NULL,
    unreadable INTEGER NOT NULL,
    problems TEXT NOT NULL
);
CREATE TABLE event (
    id INTEGER PRIMARY KEY,
    file_id INTEGER NOT NULL REFERENCES source_file(id),
    record_id INTEGER,
    channel TEXT NOT NULL COLLATE NOCASE,
    event_id INTEGER NOT NULL,
    ts TEXT,
    data TEXT NOT NULL
);
CREATE INDEX event_scope ON event (channel, event_id);
-- (채널, 이벤트 ID)마다 어떤 필드가 몇 건에 있었는지. "이 로그로 이 룰을 평가할 수
-- 있는가"를 이벤트를 다시 훑지 않고 답하려고 둔다.
CREATE TABLE field_presence (
    channel TEXT NOT NULL COLLATE NOCASE,
    event_id INTEGER NOT NULL,
    field TEXT NOT NULL,
    n INTEGER NOT NULL,
    PRIMARY KEY (channel, event_id, field)
);
CREATE TABLE scope_count (
    channel TEXT NOT NULL COLLATE NOCASE,
    event_id INTEGER NOT NULL,
    n INTEGER NOT NULL,
    PRIMARY KEY (channel, event_id)
);
"""


@dataclass(frozen=True)
class LogsetSummary:
    path: Path
    logset_sha256: str
    files: int
    events: int
    unreadable: int


def logset_digest(file_hashes: Iterable[str]) -> str:
    """파일 이름이나 순서와 무관하게, 내용과 변환 규칙 버전으로만 정해진다."""
    digest = hashlib.sha256(f"normalizer={NORMALIZER_VERSION}\n".encode())
    for file_hash in sorted(file_hashes):
        digest.update(file_hash.encode() + b"\n")
    return digest.hexdigest()


def build_store(sources: Iterable[Path], target: Path, *, name: str) -> LogsetSummary:
    """로그 파일들을 읽어 `target`에 새 저장소를 만든다. 이미 있으면 실패한다."""
    if target.exists():
        raise FileExistsError(target)
    target.parent.mkdir(parents=True, exist_ok=True)
    partial = target.with_suffix(target.suffix + ".part")
    partial.unlink(missing_ok=True)

    presence: Counter[tuple[str, int, str]] = Counter()
    scope: Counter[tuple[str, int]] = Counter()
    hashes: list[str] = []
    total = unreadable = 0
    files = sorted(sources)
    if not files:
        raise ValueError("no log files given")

    with closing(sqlite3.connect(partial)) as db:
        db.executescript("PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF;" + SCHEMA)
        for path in files:
            fmt = detect_format(path)
            file_hash = sha256_of(path)
            hashes.append(file_hash)
            report = ReadReport()
            file_id = db.execute(
                "INSERT INTO source_file (name, sha256, size, format, events, unreadable, problems)"
                " VALUES (?, ?, ?, ?, 0, 0, '[]')",
                (path.name, file_hash, path.stat().st_size, fmt),
            ).lastrowid
            rows = []
            for event in read_log(path, report):
                key = (event.channel.lower(), event.event_id)
                scope[key] += 1
                for field_name in event.fields:
                    presence[(*key, field_name)] += 1
                rows.append(
                    (
                        file_id,
                        event.record_id,
                        event.channel,
                        event.event_id,
                        event.timestamp,
                        json.dumps(event.fields, ensure_ascii=False, separators=(",", ":")),
                    )
                )
                if len(rows) >= 5000:
                    _insert(db, rows)
                    rows.clear()
            _insert(db, rows)
            db.execute(
                "UPDATE source_file SET events = ?, unreadable = ?, problems = ? WHERE id = ?",
                (report.events, report.unreadable, json.dumps(report.problems), file_id),
            )
            total += report.events
            unreadable += report.unreadable

        db.executemany(
            "INSERT INTO scope_count VALUES (?, ?, ?)", [(*k, n) for k, n in scope.items()]
        )
        db.executemany(
            "INSERT INTO field_presence VALUES (?, ?, ?, ?)", [(*k, n) for k, n in presence.items()]
        )
        digest = logset_digest(hashes)
        db.executemany(
            "INSERT INTO meta VALUES (?, ?)",
            [
                ("name", name),
                ("logset_sha256", digest),
                ("normalizer_version", NORMALIZER_VERSION),
                ("events", str(total)),
                ("unreadable", str(unreadable)),
            ],
        )
        db.commit()
    partial.rename(target)
    return LogsetSummary(target, digest, len(files), total, unreadable)


def _insert(db: sqlite3.Connection, rows: Sequence[tuple[object, ...]]) -> None:
    db.executemany(
        "INSERT INTO event (file_id, record_id, channel, event_id, ts, data)"
        " VALUES (?, ?, ?, ?, ?, ?)",
        rows,
    )


def open_readonly(path: Path) -> sqlite3.Connection:
    """저장소를 읽기 전용으로 연다. 룰을 실행하는 쪽은 이 연결만 쓴다."""
    if not path.is_file():
        raise FileNotFoundError(path)
    return sqlite3.connect(f"file:{path.resolve().as_posix()}?mode=ro&immutable=1", uri=True)


def read_meta(db: sqlite3.Connection) -> dict[str, str]:
    return dict(db.execute("SELECT key, value FROM meta"))

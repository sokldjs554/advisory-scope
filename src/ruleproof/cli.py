"""명령줄 도구.

python -m ruleproof.cli ingest --name t1003 --out t1003.sqlite 로그파일...
python -m ruleproof.cli run 룰.yml t1003.sqlite [--record attack]
"""

import argparse
import dataclasses
import json
import sys
from pathlib import Path

from ruleproof.config import get_settings
from ruleproof.logs.readers import UnsupportedLogFormat
from ruleproof.logs.store import build_store, open_readonly, read_meta
from ruleproof.sigma.runner import Status, run_rule


def _ingest(args: argparse.Namespace) -> int:
    files: list[Path] = []
    for source in args.sources:
        files.extend(
            sorted(p for p in source.rglob("*") if p.is_file()) if source.is_dir() else [source]
        )
    try:
        summary = build_store(files, args.out, name=args.name)
    except (UnsupportedLogFormat, FileExistsError, ValueError) as exc:
        print(f"ingest failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    print(json.dumps({**dataclasses.asdict(summary), "path": str(summary.path)}, indent=2))
    return 0


def _run(args: argparse.Namespace) -> int:
    body = args.rule.read_text(encoding="utf-8")
    result = run_rule(body, args.store, timeout_s=args.timeout)
    out = dataclasses.asdict(result)
    out["match_count"] = result.match_count
    if not args.matches:
        out.pop("matches")
    if args.record:
        from ruleproof.db.connection import connect
        from ruleproof.db.ledger import record_logset, record_rule_version, record_run
        from ruleproof.db.migrate import migrate

        with open_readonly(args.store) as db:
            meta = read_meta(db)
        with connect(get_settings().database_url) as conn:
            migrate(conn)
            recorded = record_run(
                conn,
                record_rule_version(conn, body, origin=args.origin, result=result),
                record_logset(conn, meta, kind=args.record),
                result,
            )
            conn.commit()
        out["recorded"] = dataclasses.asdict(recorded)
    print(json.dumps(out, indent=2, ensure_ascii=False))
    # 실행하지 못한 것을 성공처럼 끝내지 않는다.
    return 0 if result.status is Status.OK else 3


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="ruleproof")
    commands = parser.add_subparsers(dest="command", required=True)

    ingest = commands.add_parser("ingest", help="로그 파일을 읽어 이벤트 저장소를 만든다")
    ingest.add_argument("sources", nargs="+", type=Path, help="EVTX·XML 파일 또는 폴더")
    ingest.add_argument("--name", required=True)
    ingest.add_argument("--out", required=True, type=Path)
    ingest.set_defaults(func=_ingest)

    run = commands.add_parser("run", help="룰 하나를 이벤트 저장소에 돌린다")
    run.add_argument("rule", type=Path)
    run.add_argument("store", type=Path)
    run.add_argument("--timeout", type=float, default=60.0)
    run.add_argument("--matches", action="store_true", help="걸린 이벤트 목록도 출력")
    run.add_argument(
        "--record",
        choices=["attack", "benign", "synthetic", "upload"],
        help="결과를 DB에 남긴다. 값은 로그 묶음의 종류",
    )
    run.add_argument("--origin", choices=["sigmahq", "user", "agent", "test"], default="user")
    run.set_defaults(func=_run)

    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())

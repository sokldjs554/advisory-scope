"""reports/crosscheck.json의 숫자를 docs/runner.md의 표로 옮긴다.

uv run python scripts/render_crosscheck.py          # 문서를 고친다
uv run python scripts/render_crosscheck.py --check  # 문서가 보고서와 다르면 실패한다
"""

import json
import sys
from pathlib import Path

REPORT = Path("reports/crosscheck.json")
DOC = Path("docs/runner.md")
BEGIN, END = "<!-- crosscheck:begin -->", "<!-- crosscheck:end -->"


def render(report: dict) -> str:
    s = report["samples"]
    lines = [
        f"Sigma 룰은 커밋 `{report['sigma_commit'][:7]}`,"
        f" 실행기 버전은 {report['engine_version']}이다.",
        "",
        "**공격 샘플** (룰마다 딸린, 그 룰이 잡아야 하는 로그)",
        "",
        "| 항목 | 값 |",
        "|---|---|",
        f"| 샘플 | {s['samples']} |",
        f"| 우리 실행기에서 해당 룰이 걸린 샘플 | {s['ours_fired']} |",
        f"| 공식 도구에서 해당 룰이 걸린 샘플 | {s['official_fired']} |",
        f"| 걸린 건수가 공식 도구와 같은 샘플 | {s['ours_equals_official']} |",
        f"| 기대 건수가 적혀 있는 샘플 | {s['declared_available']} |",
        f"| 그중 우리 결과가 기대 건수와 같은 샘플 | {s['ours_equals_declared']} |",
        f"| 그중 공식 도구 결과가 기대 건수와 같은 샘플 | {s['official_equals_declared']} |",
        "",
        "**정상 로그** (모든 룰을 돌려, 룰마다 걸린 이벤트의 집합이 같은지 비교)",
        "",
        "| 로그 묶음 | 이벤트 | 읽지 못한 레코드 | 비교한 룰 | 걸린 이벤트가 같은 룰 | 다른 룰 |"
        " 공식 도구에서 걸린 룰 | 우리가 돌리지 못한 룰 (그중 공식 도구에서 걸린 룰) |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for b in report["baselines"]:
        skipped = b["not_run_not_compared"]
        lines.append(
            f"| {b['logset']} | {b['events']:,} | {b['unreadable']:,} | {b['rules_compared']:,} |"
            f" {b['rules_with_identical_matches']:,} | {len(b['disagreements'])} |"
            f" {b['official_rules_fired']} | {skipped['rules']} ({skipped['official_fired']}) |"
        )
    informational = report["baselines"][0]["informational_not_compared"]["rules"]
    lines += [
        "",
        f"비교한 룰에는 공식 도구가 평가하지 않는 `informational` 등급 룰 {informational}개와"
        " 우리가 돌리지 못한 룰이 들어 있지 않다.",
    ]
    first = report["baselines"][0]
    statuses = first["statuses"]
    lines += [
        "",
        f"**룰 {first['rules']:,}개의 실행 결과** ({first['logset']} 기준)",
        "",
        "| 결과 | 룰 수 |",
        "|---|---|",
        f"| 실행됨 (`ok`) | {statuses.get('ok', 0):,} |",
        f"| 이 로그로는 평가 불가 (`unverifiable`) | {statuses.get('unverifiable', 0):,} |",
        f"| 실행 못 함 (`unsupported`) | {statuses.get('unsupported', 0):,} |",
        f"| 문법 오류 (`invalid_rule`) | {statuses.get('invalid_rule', 0):,} |",
        f"| 실행 중 실패 (`error`) | {statuses.get('error', 0):,} |",
        "",
        "실행하지 못한 이유:",
        "",
    ]
    lines += [f"- {reason}: {count}" for reason, count in first["not_run_reasons"].items()]
    different = sorted({d["rule"] for b in report["baselines"] for d in b["disagreements"]})
    lines += ["", "정상 로그에서 결과가 다른 룰:", ""]
    lines += [f"- `{rule}`" for rule in different] or ["- 없음"]
    return "\n".join(lines)


def main() -> int:
    report = json.loads(REPORT.read_text("utf-8"))
    text = DOC.read_text("utf-8")
    head, rest = text.split(BEGIN, 1)
    _, tail = rest.split(END, 1)
    updated = f"{head}{BEGIN}\n{render(report)}\n{END}{tail}"
    if "--check" in sys.argv:
        if updated != text:
            print(f"{DOC} does not match {REPORT}; run scripts/render_crosscheck.py")
            return 1
        print(f"{DOC} matches {REPORT}")
        return 0
    DOC.write_text(updated, "utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

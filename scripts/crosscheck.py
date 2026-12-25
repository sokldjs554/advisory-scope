"""우리 실행기의 결과를 SigmaHQ의 검사 도구와 대조한다.

두 가지를 본다.
  1. 공격 샘플: 룰마다 딸린 샘플에서 그 룰이 걸리는가. 샘플에 적힌 기대 건수와도 비교한다.
  2. 정상 로그: 모든 Windows 룰을 정상 로그 묶음에 돌려, 룰마다 걸린 이벤트가 같은가.

    uv run python scripts/crosscheck.py --sigma data/cache/sigma \
        --checker data/cache/evtx-sigma-checker/evtx-sigma-checker \
        --baseline data/cache/extracted/win7-x86 data/cache/extracted/win10-client \
        --out reports/crosscheck.json
"""

import argparse
import json
import re
import subprocess
import tempfile
from collections import Counter, defaultdict
from pathlib import Path

import yaml

from ruleproof.logs.store import build_store
from ruleproof.sigma.runner import ENGINE_VERSION, RunResult, Status, run_rule

RULE_DIRS = ("rules/windows", "rules-emerging-threats", "rules-threat-hunting")
RECORD_ID = re.compile(r"EventRecordID: (\d+)")


def official(checker: Path, sigma: Path, evtx_dir: Path, rule_dirs: list[Path]) -> list[dict]:
    """공식 도구를 돌려 걸린 건을 돌려준다."""
    cmd = [
        str(checker),
        "--log-source",
        str(sigma / "tests" / "thor.yml"),
        "--evtx-path",
        str(evtx_dir),
    ]
    for rule_dir in rule_dirs:
        cmd += ["--rule-path", str(rule_dir)]
    done = subprocess.run(cmd, capture_output=True, text=True, errors="replace", check=False)
    if done.returncode != 0:
        raise SystemExit(f"checker failed ({done.returncode}): {done.stderr[-400:]}")
    return [json.loads(line) for line in done.stdout.splitlines() if line.strip()]


def official_key(finding: dict) -> tuple[str, int | None]:
    found = RECORD_ID.search(finding["Event"])
    return Path(finding["File"]).name, int(found.group(1)) if found else None


def our_keys(result: RunResult) -> set[tuple[str, int | None]]:
    return {(m.file_name, m.record_id) for m in result.matches}


def rule_files(sigma: Path) -> dict[str, Path]:
    by_id: dict[str, Path] = {}
    for rule_dir in RULE_DIRS:
        for path in sorted((sigma / rule_dir).rglob("*.yml")):
            try:
                doc = yaml.safe_load(path.read_text(encoding="utf-8"))
            except yaml.YAMLError:
                continue
            if isinstance(doc, dict) and doc.get("id"):
                by_id[str(doc["id"])] = path
    return by_id


def check_samples(sigma: Path, checker: Path, rules: dict[str, Path], work: Path) -> dict:
    rule_dirs = [sigma / d for d in RULE_DIRS]
    findings = official(checker, sigma, sigma / "regression_data", rule_dirs)
    official_by_file: dict[str, Counter[str]] = defaultdict(Counter)
    for finding in findings:
        official_by_file[Path(finding["File"]).name][finding["RuleId"]] += 1

    rows = []
    for info_path in sorted((sigma / "regression_data").rglob("info.yml")):
        info = yaml.safe_load(info_path.read_text(encoding="utf-8"))
        rule_id = str(info["rule_metadata"][0]["id"])
        for test in info.get("regression_tests_info") or []:
            if test.get("type") != "evtx":
                continue
            evtx = sigma / test["path"]
            row = {
                "rule_id": rule_id,
                "sample": test["path"],
                "declared": test.get("match_count"),
                "official": official_by_file[evtx.name].get(rule_id, 0),
            }
            if rule_id not in rules or not evtx.is_file():
                row.update(ours=None, status="missing_rule_or_sample")
            else:
                store = work / f"{evtx.stem}.sqlite"
                build_store([evtx], store, name=evtx.stem)
                result = run_rule(rules[rule_id].read_text(encoding="utf-8"), store)
                row.update(
                    ours=result.match_count if result.status is Status.OK else None,
                    status=result.status.value,
                    reason=result.reason,
                    rule=str(rules[rule_id].relative_to(sigma)),
                )
                store.unlink()
            rows.append(row)
    return {
        "samples": len(rows),
        "ours_fired": sum(1 for r in rows if r["ours"]),
        "official_fired": sum(1 for r in rows if r["official"]),
        "ours_equals_official": sum(1 for r in rows if r["ours"] == r["official"]),
        "ours_equals_declared": sum(
            1 for r in rows if r["declared"] is not None and r["ours"] == r["declared"]
        ),
        "declared_available": sum(1 for r in rows if r["declared"] is not None),
        "official_equals_declared": sum(
            1 for r in rows if r["declared"] is not None and r["official"] == r["declared"]
        ),
        "disagreements": [r for r in rows if r["ours"] != r["official"]],
    }


def check_baseline(
    sigma: Path, checker: Path, rules: dict[str, Path], baseline: Path, work: Path
) -> dict:
    rule_dirs = [sigma / d for d in RULE_DIRS]
    official_by_rule: dict[str, set] = defaultdict(set)
    for finding in official(checker, sigma, baseline, rule_dirs):
        official_by_rule[finding["RuleId"]].add(official_key(finding))

    store = work / "baseline.sqlite"
    summary = build_store(sorted(baseline.rglob("*.evtx")), store, name=baseline.name)
    statuses: Counter[str] = Counter()
    reasons: Counter[str] = Counter()
    rows = []
    agree = compared = 0
    informational: Counter[str] = Counter(rules=0, official_fired=0, ours_fired=0)
    not_run: Counter[str] = Counter(rules=0, official_fired=0)
    for rule_id, path in sorted(rules.items()):
        result = run_rule(path.read_text(encoding="utf-8"), store)
        statuses[result.status.value] += 1
        ours = our_keys(result) if result.status is Status.OK else set()
        theirs = official_by_rule.get(rule_id, set())
        if result.status not in (Status.OK, Status.UNVERIFIABLE):
            reasons[re.sub(r"'[^']*'|\d+", "…", result.reason)[:90]] += 1
        if result.rule_level == "informational":
            # 공식 도구는 informational 등급 룰을 평가하지 않는다. 비교에서 빼고 따로 센다.
            informational["rules"] += 1
            informational["official_fired"] += bool(theirs)
            informational["ours_fired"] += bool(ours)
            continue
        if result.status not in (Status.OK, Status.UNVERIFIABLE):
            # 우리가 돌리지 못한 룰은 "일치"로 세지 않는다. 공식 도구에서 걸렸으면 따로 적는다.
            not_run["rules"] += 1
            not_run["official_fired"] += bool(theirs)
            if not theirs:
                continue
        else:
            compared += 1
        if ours == theirs and result.status in (Status.OK, Status.UNVERIFIABLE):
            agree += 1
        else:
            rows.append(
                {
                    "rule_id": rule_id,
                    "rule": str(path.relative_to(sigma)),
                    "status": result.status.value,
                    "reason": result.reason,
                    "ours": len(ours),
                    "official": len(theirs),
                    "only_ours": sorted(ours - theirs, key=str)[:5],
                    "only_official": sorted(theirs - ours, key=str)[:5],
                    "missing_fields": list(result.missing_fields),
                }
            )
    store.unlink()
    return {
        "logset": baseline.name,
        "logset_sha256": summary.logset_sha256,
        "events": summary.events,
        "unreadable": summary.unreadable,
        "rules": len(rules),
        "statuses": dict(statuses),
        "not_run_reasons": dict(reasons.most_common()),
        "informational_not_compared": dict(informational),
        "not_run_not_compared": dict(not_run),
        "rules_compared": compared,
        "rules_with_identical_matches": agree,
        "official_rules_fired": len(official_by_rule),
        "disagreements": rows,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--sigma", type=Path, required=True)
    parser.add_argument("--checker", type=Path, required=True)
    parser.add_argument("--baseline", type=Path, nargs="*", default=[])
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument(
        "--check-against",
        type=Path,
        help="커밋된 보고서. 이번 결과가 그 보고서와 다르면 실패한다",
    )
    args = parser.parse_args()

    args.checker.chmod(0o755)
    rules = rule_files(args.sigma)
    commit = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=args.sigma, check=True, capture_output=True, text=True
    ).stdout.strip()
    report: dict = {"sigma_commit": commit, "engine_version": ENGINE_VERSION}
    with tempfile.TemporaryDirectory() as tmp:
        report["samples"] = check_samples(args.sigma, args.checker, rules, Path(tmp))
        report["baselines"] = [
            check_baseline(args.sigma, args.checker, rules, baseline, Path(tmp))
            for baseline in args.baseline
        ]
    if args.check_against:
        problems = compare(report, json.loads(args.check_against.read_text("utf-8")))
        for problem in problems:
            print("MISMATCH:", problem)
        if problems:
            args.out.write_text(
                json.dumps(report, indent=1, ensure_ascii=False, default=str), "utf-8"
            )
            raise SystemExit(1)
        print("matches the committed report")
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(
        json.dumps(report, indent=1, ensure_ascii=False, default=str) + "\n", "utf-8"
    )
    for section in [report["samples"], *report["baselines"]]:
        print({k: v for k, v in section.items() if k != "disagreements"})
        print("  disagreements:", len(section["disagreements"]))


def compare(report: dict, expected: dict) -> list[str]:
    """이번 결과가 커밋된 보고서와 다른 점. 이번에 돌리지 않은 정상 로그는 비교하지 않는다."""
    current = json.loads(json.dumps(report, default=str))
    problems = []
    for key in ("sigma_commit", "engine_version", "samples"):
        if current[key] != expected[key]:
            problems.append(f"{key} differs from the committed report")
    committed = {b["logset"]: b for b in expected["baselines"]}
    for baseline in current["baselines"]:
        if committed.get(baseline["logset"]) != baseline:
            problems.append(f"baseline {baseline['logset']} differs from the committed report")
    return problems


if __name__ == "__main__":
    main()

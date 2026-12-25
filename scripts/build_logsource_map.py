"""SigmaHQ의 로그 소스 대응표(tests/thor.yml)에서 Windows 부분만 뽑아 우리 형식으로 쓴다.

SigmaHQ가 CI에서 룰을 검사할 때 쓰는 대응표와 같은 대응을 쓰려는 것이다.
대응표가 바뀌면 이 스크립트를 다시 돌리고 결과의 차이를 검토한다.

    uv run python scripts/build_logsource_map.py data/cache/sigma
"""

import subprocess
import sys
from pathlib import Path

import yaml

OUT = Path("src/ruleproof/sigma/windows_logsources.yml")


def as_list(value: object) -> list[object]:
    return list(value) if isinstance(value, list) else [value]


def main(sigma_dir: Path) -> None:
    commit = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=sigma_dir, check=True, capture_output=True, text=True
    ).stdout.strip()
    entries = yaml.safe_load((sigma_dir / "tests" / "thor.yml").read_text(encoding="utf-8"))[
        "logsources"
    ]

    services: dict[str, list[str]] = {}
    categories: dict[str, list[dict[str, object]]] = {}
    for entry in entries.values():
        sources = [s for s in entry.get("sources", []) if s.startswith("WinEventLog:")]
        if "service" in entry and entry.get("product") == "windows" and sources:
            channels = services.setdefault(entry["service"], [])
            channels.extend(s.removeprefix("WinEventLog:") for s in sources)
        rewrite = entry.get("rewrite")
        if "category" in entry and rewrite and rewrite.get("product") == "windows":
            alternative: dict[str, object] = {"service": rewrite["service"]}
            if entry.get("conditions"):
                alternative["conditions"] = {
                    field: as_list(value) for field, value in entry["conditions"].items()
                }
            if entry.get("fieldmappings"):
                alternative["field_mapping"] = dict(entry["fieldmappings"])
            if entry.get("product") is None:
                alternative["any_product"] = True
            categories.setdefault(entry["category"], []).append(alternative)

    missing = {a["service"] for alts in categories.values() for a in alts} - services.keys()
    if missing:
        raise SystemExit(f"categories point at services without channels: {sorted(missing)}")

    header = (
        "# Windows 로그 소스 대응표. 손으로 고치지 않는다.\n"
        "# 출처: https://github.com/SigmaHQ/sigma tests/thor.yml\n"
        f"# 커밋: {commit}\n"
        "# 생성: scripts/build_logsource_map.py\n"
    )
    body = yaml.safe_dump(
        {"source_commit": commit, "services": services, "categories": categories},
        sort_keys=True,
        allow_unicode=True,
    )
    OUT.write_text(header + body, encoding="utf-8")
    print(f"{OUT}: {len(services)} services, {len(categories)} categories")


if __name__ == "__main__":
    main(Path(sys.argv[1]))

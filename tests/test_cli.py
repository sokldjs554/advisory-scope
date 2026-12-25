import json
from pathlib import Path

import pytest

from ruleproof.cli import main
from tests.logs_helper import process, rule


def test_ingest_then_run(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    log = tmp_path / "a.xml"
    log.write_text(process("C:\\w\\whoami.exe", "whoami"), encoding="utf-8")
    store = tmp_path / "a.sqlite"
    assert main(["ingest", str(log), "--name", "a", "--out", str(store)]) == 0
    assert json.loads(capsys.readouterr().out)["events"] == 1

    rule_file = tmp_path / "r.yml"
    rule_file.write_text(
        rule("  sel:\n    Image|endswith: '\\whoami.exe'\n  condition: sel"), encoding="utf-8"
    )
    assert main(["run", str(rule_file), str(store), "--matches"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert (out["status"], out["match_count"]) == ("ok", 1)
    assert out["matches"][0]["record_id"] == 1


def test_run_exits_nonzero_when_the_rule_did_not_run(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    log = tmp_path / "a.xml"
    log.write_text(process("C:\\a.exe", "a"), encoding="utf-8")
    store = tmp_path / "a.sqlite"
    main(["ingest", str(log), "--name", "a", "--out", str(store)])
    rule_file = tmp_path / "r.yml"
    rule_file.write_text("title: broken\n", encoding="utf-8")
    assert main(["run", str(rule_file), str(store)]) == 3
    assert json.loads(capsys.readouterr().out.split("\n}\n", 1)[1])["status"] == "invalid_rule"


def test_ingest_refuses_files_that_are_not_logs(tmp_path: Path) -> None:
    (tmp_path / "x.txt").write_text("nope", encoding="utf-8")
    assert (
        main(
            ["ingest", str(tmp_path / "x.txt"), "--name", "x", "--out", str(tmp_path / "x.sqlite")]
        )
        == 1
    )
    assert not (tmp_path / "x.sqlite").exists()

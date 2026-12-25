import sqlite3
from pathlib import Path

import pytest

from ruleproof.logs.events import UnreadableEvent, normalize
from ruleproof.logs.readers import ReadReport, UnsupportedLogFormat, read_log
from ruleproof.logs.store import build_store, open_readonly, read_meta
from tests.logs_helper import event_xml, make_store, process


def test_normalize_flattens_system_attributes_and_event_data() -> None:
    event = normalize(
        {
            "Event": {
                "System": {
                    "Provider": {"#attributes": {"Name": "P", "Guid": "{g}"}},
                    "EventID": {"#attributes": {"Qualifiers": 0}, "#text": 4688},
                    "Channel": "Security",
                    "EventRecordID": 7,
                    "TimeCreated": {"#attributes": {"SystemTime": "2026-01-01T00:00:00Z"}},
                },
                "EventData": {"NewProcessName": "C:\\a.exe", "TokenElevationType": None},
            }
        }
    )
    assert (event.channel, event.event_id, event.record_id) == ("Security", 4688, 7)
    assert event.fields["Provider_Name"] == "P"
    assert event.fields["NewProcessName"] == "C:\\a.exe"
    assert event.timestamp == "2026-01-01T00:00:00Z"
    # 값이 없는 필드는 빈 문자열로 만들지 않고 뺀다.
    assert "TokenElevationType" not in event.fields


def test_normalize_removes_spaces_from_field_names() -> None:
    event = normalize(
        {
            "Event": {
                "System": {"EventID": 5007, "Channel": "Defender"},
                "EventData": {"New Value": "x", "Old Value": "y"},
            }
        }
    )
    assert event.fields["NewValue"] == "x" and "New Value" not in event.fields


def test_normalize_lifts_user_data_one_level() -> None:
    event = normalize(
        {
            "Event": {
                "System": {"EventID": 104, "Channel": "System"},
                "UserData": {"LogFileCleared": {"#attributes": {"xmlns": "u"}, "Channel": "App"}},
            }
        }
    )
    # System의 Channel이 우선이고, UserData 안의 같은 이름이 덮어쓰지 않는다.
    assert event.channel == "System" and event.fields["Channel"] == "System"


@pytest.mark.parametrize(
    "raw",
    [
        {},
        {"Event": {"EventData": {}}},
        {"Event": {"System": {"EventID": 1}}},
        {"Event": {"System": {"EventID": "abc", "Channel": "x"}}},
    ],
)
def test_normalize_rejects_records_that_are_not_events(raw: dict[str, object]) -> None:
    with pytest.raises(UnreadableEvent):
        normalize(raw)


def test_xml_reader_counts_what_it_could_not_read(tmp_path: Path) -> None:
    log = tmp_path / "a.xml"
    log.write_text(
        "\n".join(
            [
                process("C:\\a.exe", "a"),
                "<Event><System><EventID>1</EventID></System></Event>",  # 채널 없음
                "<Event><System><Broken></System></Event>",  # XML 오류
                process("C:\\b.exe", "b", record_id=2),
                "<Event><System>",  # 끝나지 않은 조각
            ]
        ),
        encoding="utf-8",
    )
    report = ReadReport()
    events = list(read_log(log, report))
    assert [e.fields["Image"] for e in events] == ["C:\\a.exe", "C:\\b.exe"]
    assert (report.events, report.unreadable) == (2, 3)
    assert len(report.problems) == 3


def test_xml_reader_does_not_expand_entities(tmp_path: Path) -> None:
    bomb = (
        '<!DOCTYPE x [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;">]>'
        "<Event><System><EventID>1</EventID><Channel>&b;</Channel></System></Event>"
    )
    log = tmp_path / "a.xml"
    log.write_text("<Event " + bomb.split("<Event", 1)[1], encoding="utf-8")
    report = ReadReport()
    assert list(read_log(log, report)) == []
    assert report.unreadable == 1

    log.write_text(bomb.replace("<!DOCTYPE", "<Event><!DOCTYPE", 1), encoding="utf-8")
    report = ReadReport()
    assert all("aaaaaaaaaa" not in e.channel for e in read_log(log, report))


def test_unknown_file_type_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "notes.txt"
    path.write_text("hello", encoding="utf-8")
    with pytest.raises(UnsupportedLogFormat):
        list(read_log(path, ReadReport()))
    with pytest.raises(UnsupportedLogFormat):
        build_store([path], tmp_path / "s.sqlite", name="s")
    assert not (tmp_path / "s.sqlite").exists()


def test_store_identity_depends_on_content_not_on_file_names(tmp_path: Path) -> None:
    events = [process("C:\\a.exe", "a"), process("C:\\b.exe", "b", record_id=2)]
    first = make_store(tmp_path, events, "first")
    second = make_store(tmp_path, events, "renamed")
    changed = make_store(tmp_path, [*events, process("C:\\c.exe", "c", record_id=3)], "changed")
    with open_readonly(first) as a, open_readonly(second) as b, open_readonly(changed) as c:
        assert read_meta(a)["logset_sha256"] == read_meta(b)["logset_sha256"]
        assert read_meta(a)["logset_sha256"] != read_meta(c)["logset_sha256"]
        assert read_meta(c)["events"] == "3"


def test_store_records_which_fields_exist_per_event_type(tmp_path: Path) -> None:
    store = make_store(
        tmp_path,
        [process("C:\\a.exe", "a"), event_xml(3, {"DestinationIp": "10.0.0.1"}, record_id=2)],
    )
    with open_readonly(store) as db:
        rows = db.execute(
            "SELECT event_id, field FROM field_presence WHERE field IN ('Image','DestinationIp')"
        ).fetchall()
    assert sorted(rows) == [(1, "Image"), (3, "DestinationIp")]


def test_store_is_not_overwritten_and_opens_read_only(tmp_path: Path) -> None:
    store = make_store(tmp_path, [process("C:\\a.exe", "a")])
    with pytest.raises(FileExistsError):
        build_store([tmp_path / "store.xml"], store, name="again")
    with open_readonly(store) as db, pytest.raises(sqlite3.OperationalError):
        db.execute("DELETE FROM event")

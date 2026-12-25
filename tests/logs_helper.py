"""테스트용 Windows 이벤트 XML을 만든다. 실제 로그가 아니라 손으로 쓴 합성 자료다."""

from pathlib import Path
from xml.sax.saxutils import escape, quoteattr

from ruleproof.logs.store import build_store

SYSMON = "Microsoft-Windows-Sysmon/Operational"
NS = "http://schemas.microsoft.com/win/2004/08/events/event"


def event_xml(
    event_id: int,
    data: dict[str, str | None],
    *,
    channel: str = SYSMON,
    record_id: int = 1,
    provider: str = "Microsoft-Windows-Sysmon",
) -> str:
    fields = "".join(
        f"<Data Name={quoteattr(name)}/>"
        if value is None
        else f"<Data Name={quoteattr(name)}>{escape(value)}</Data>"
        for name, value in data.items()
    )
    return (
        f"<Event xmlns='{NS}'><System><Provider Name={quoteattr(provider)}/>"
        f"<EventID>{event_id}</EventID><TimeCreated SystemTime='2026-01-01T00:00:00Z'/>"
        f"<EventRecordID>{record_id}</EventRecordID><Channel>{escape(channel)}</Channel>"
        f"<Computer>test-host</Computer></System><EventData>{fields}</EventData></Event>"
    )


def process(image: str, command_line: str, record_id: int = 1, **extra: str) -> str:
    return event_xml(1, {"Image": image, "CommandLine": command_line, **extra}, record_id=record_id)


def make_store(tmp_path: Path, events: list[str], name: str = "store") -> Path:
    log = tmp_path / f"{name}.xml"
    log.write_text("\n".join(events) + "\n", encoding="utf-8")
    target = tmp_path / f"{name}.sqlite"
    build_store([log], target, name=name)
    return target


def rule(detection: str, logsource: str = "{product: windows, category: process_creation}") -> str:
    return (
        "title: test rule\nid: 11111111-1111-4111-8111-111111111111\nlevel: high\n"
        f"logsource: {logsource}\ndetection:\n{detection}\n"
    )

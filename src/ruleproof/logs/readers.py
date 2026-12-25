"""로그 파일을 읽어 `Event`를 낸다. 읽지 못한 레코드는 버리지 않고 센다."""

import json
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from defusedxml import ElementTree
from defusedxml.common import DefusedXmlException

from ruleproof.logs.events import Event, UnreadableEvent, normalize

EVENT_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"


class UnsupportedLogFormat(ValueError):
    pass


@dataclass
class ReadReport:
    """파일 하나를 읽은 결과. 문제는 처음 몇 건만 남긴다."""

    events: int = 0
    unreadable: int = 0
    problems: list[str] = field(default_factory=list)

    def reject(self, reason: str) -> None:
        self.unreadable += 1
        if len(self.problems) < 5:
            self.problems.append(reason)


def detect_format(path: Path) -> str:
    with path.open("rb") as fh:
        head = fh.read(64)
    if head.startswith(b"ElfFile\x00"):
        return "evtx"
    if head.lstrip(b"\xef\xbb\xbf \t\r\n").startswith(b"<Event"):
        return "xml"
    raise UnsupportedLogFormat(f"{path.name}: neither an EVTX file nor Windows event XML")


def read_evtx(path: Path, report: ReadReport) -> Iterator[Event]:
    from evtx import PyEvtxParser  # 네이티브 모듈이라 쓸 때 불러온다

    try:
        parser = PyEvtxParser(str(path))
        records = parser.records_json()
    except (RuntimeError, OSError) as exc:
        raise UnsupportedLogFormat(f"{path.name}: {exc}") from exc
    while True:
        try:
            record = next(records)
        except StopIteration:
            return
        except RuntimeError as exc:  # 손상된 레코드
            report.reject(f"record: {exc}")
            continue
        try:
            event = normalize(json.loads(record["data"]))
        except (UnreadableEvent, json.JSONDecodeError) as exc:
            report.reject(f"record {record.get('event_record_id')}: {exc}")
            continue
        report.events += 1
        yield event


def _element_to_raw(element: Any) -> dict[str, Any]:
    """XML 이벤트 하나를 pyevtx가 주는 것과 같은 모양의 dict로 바꾼다."""

    def local(tag: str) -> str:
        return tag.removeprefix(EVENT_NS)

    system: dict[str, Any] = {}
    payloads: dict[str, Any] = {}
    for section in element:
        name = local(section.tag)
        if name == "System":
            for child in section:
                value: dict[str, Any] = {}
                if child.attrib:
                    value["#attributes"] = dict(child.attrib)
                if child.text is not None:
                    value["#text"] = child.text
                system[local(child.tag)] = value
        elif name == "EventData":
            data: dict[str, Any] = {}
            unnamed: list[str] = []
            for child in section:
                key = child.attrib.get("Name")
                if key is None:
                    if child.text is not None:
                        unnamed.append(child.text)
                else:
                    data[key] = child.text
            if unnamed:
                data["Data"] = unnamed
            payloads["EventData"] = data
        elif name == "UserData":
            payloads["UserData"] = _user_data(section, local)
    return {"Event": {"System": system, **payloads}}


def _user_data(section: Any, local: Any) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for child in section:
        if len(child):
            out[local(child.tag).split("}")[-1]] = _user_data(child, local)
        else:
            out[local(child.tag).split("}")[-1]] = child.text
    return out


def read_xml(path: Path, report: ReadReport) -> Iterator[Event]:
    """`<Event>…</Event>`가 이어져 있는 텍스트 로그를 읽는다."""
    buffer = ""
    with path.open(encoding="utf-8", errors="replace") as fh:
        for line in fh:
            buffer += line
            while (end := buffer.find("</Event>")) != -1:
                chunk, buffer = buffer[: end + 8], buffer[end + 8 :]
                start = chunk.find("<Event")
                if start == -1:
                    report.reject("closing tag without an opening <Event")
                    continue
                try:
                    element = ElementTree.fromstring(chunk[start:])
                    event = normalize(_element_to_raw(element))
                except (ElementTree.ParseError, DefusedXmlException, UnreadableEvent) as exc:
                    report.reject(f"{type(exc).__name__}: {exc}")
                    continue
                report.events += 1
                yield event
    if buffer.strip():
        report.reject("trailing text that is not a complete event")


def read_log(path: Path, report: ReadReport) -> Iterator[Event]:
    fmt = detect_format(path)
    return read_evtx(path, report) if fmt == "evtx" else read_xml(path, report)

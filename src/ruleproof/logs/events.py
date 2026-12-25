"""Windows 이벤트를 하나의 평평한 형식으로 맞춘다.

필드 이름은 Sigma 룰이 쓰는 관례를 따른다. `EventData`의 이름 붙은 값은 그 이름
그대로(`CommandLine`, `Image`), `System`의 속성은 `요소_속성`(`Provider_Name`,
`TimeCreated_SystemTime`)이다. 이름에 든 공백은 뺀다(Defender의 `New Value`를 룰은
`NewValue`로 쓴다). 값은 전부 문자열로 바꾼다. 값이 없는 필드는 넣지
않는다. 룰에서 "필드가 없음"과 "빈 값"이 다르게 다뤄지기 때문이다.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

NORMALIZER_VERSION = "2"


class UnreadableEvent(ValueError):
    """이벤트로 볼 수 없는 레코드."""


@dataclass(frozen=True, slots=True)
class Event:
    channel: str
    event_id: int
    record_id: int | None
    timestamp: str | None
    fields: dict[str, str]


def _text(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, str):
        return value
    if isinstance(value, Mapping):
        # pyevtx는 속성이 있는 요소를 {"#attributes": ..., "#text": ...}로 준다.
        return _text(value.get("#text"))
    if isinstance(value, (list, tuple)):
        parts = [p for p in (_text(v) for v in value) if p is not None]
        return "\n".join(parts) if parts else None
    return str(value)


def _put(fields: dict[str, str], name: str, value: Any) -> None:
    name = "".join(name.split())
    text = _text(value)
    if text is not None and name not in fields:
        fields[name] = text


def _flatten_payload(fields: dict[str, str], payload: Any) -> None:
    """EventData나 UserData 안의 값을 필드로 올린다."""
    if not isinstance(payload, Mapping):
        if payload is not None:
            _put(fields, "Data", payload)
        return
    for name, value in payload.items():
        if name == "#attributes":
            continue
        if isinstance(value, Mapping) and "#text" not in value:
            # UserData는 한 단계 더 감싸여 있다: {"EventXML": {"Param1": ...}}
            _flatten_payload(fields, value)
        else:
            _put(fields, name, value)


def normalize(raw: Mapping[str, Any]) -> Event:
    """`{"Event": {"System": ..., "EventData": ...}}` 형태를 `Event`로 바꾼다."""
    event = raw.get("Event")
    if not isinstance(event, Mapping):
        raise UnreadableEvent("no Event element")
    system = event.get("System")
    if not isinstance(system, Mapping):
        raise UnreadableEvent("no System element")

    fields: dict[str, str] = {}
    for name, value in system.items():
        if isinstance(value, Mapping):
            for attr, attr_value in (value.get("#attributes") or {}).items():
                _put(fields, f"{name}_{attr}", attr_value)
            if "#text" in value:
                _put(fields, name, value["#text"])
        else:
            _put(fields, name, value)

    channel = fields.get("Channel")
    event_id_text = fields.get("EventID")
    if not channel or event_id_text is None:
        raise UnreadableEvent("missing Channel or EventID")
    try:
        event_id = int(event_id_text)
    except ValueError as exc:
        raise UnreadableEvent(f"EventID is not a number: {event_id_text!r}") from exc

    for section in ("EventData", "UserData"):
        if section in event:
            _flatten_payload(fields, event[section])

    record_text = fields.get("EventRecordID")
    record_id = int(record_text) if record_text and record_text.isdigit() else None
    return Event(
        channel=channel,
        event_id=event_id,
        record_id=record_id,
        timestamp=fields.get("TimeCreated_SystemTime"),
        fields=fields,
    )

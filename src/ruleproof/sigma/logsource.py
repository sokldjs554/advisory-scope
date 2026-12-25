"""Sigma 룰의 로그 소스를 실제 Windows 채널과 이벤트 ID로 바꾼다.

`category: process_creation`처럼 추상적으로 적힌 룰은 Sysmon 이벤트 1번과
Security 이벤트 4688번, 두 곳에서 평가해야 한다. 그런 선택지 하나하나를
`Scope`로 돌려준다.
"""

from dataclasses import dataclass, field
from functools import lru_cache
from importlib import resources

import yaml


@dataclass(frozen=True)
class Scope:
    """룰을 평가할 이벤트의 범위 하나."""

    channels: tuple[str, ...] | None  # None이면 모든 채널
    conditions: tuple[tuple[str, tuple[str, ...]], ...] = ()
    field_mapping: tuple[tuple[str, str], ...] = ()
    label: str = ""

    @property
    def event_ids(self) -> tuple[int, ...] | None:
        for name, values in self.conditions:
            if name == "EventID":
                return tuple(int(v) for v in values)
        return None

    @property
    def other_conditions(self) -> tuple[tuple[str, tuple[str, ...]], ...]:
        return tuple(c for c in self.conditions if c[0] != "EventID")


@dataclass(frozen=True)
class Resolution:
    scopes: tuple[Scope, ...] = ()
    unmapped_reason: str | None = None
    notes: tuple[str, ...] = field(default=())


@lru_cache(maxsize=1)
def _table() -> dict[str, dict[str, object]]:
    text = (resources.files("ruleproof.sigma") / "windows_logsources.yml").read_text("utf-8")
    loaded = yaml.safe_load(text)
    assert isinstance(loaded, dict)
    return loaded


def source_commit() -> str:
    return str(_table()["source_commit"])


def resolve(product: str | None, category: str | None, service: str | None) -> Resolution:
    table = _table()
    services: dict[str, list[str]] = table["services"]  # type: ignore[assignment]
    categories: dict[str, list[dict[str, object]]] = table["categories"]  # type: ignore[assignment]

    if category is not None:
        alternatives = [
            a
            for a in categories.get(category, [])
            if product == "windows"
            or (product is None and a.get("any_product"))
            or (a.get("any_product") and product is not None)
        ]
        # 제품이 windows가 아닌데 any_product로만 걸린 경우는 Windows 로그로 평가할 수 없다.
        if product not in (None, "windows"):
            alternatives = []
        if not alternatives:
            return Resolution(
                unmapped_reason=f"log source category={category!r} product={product!r} has no"
                " Windows event mapping"
            )
        scopes = []
        for alt in alternatives:
            alt_service = str(alt["service"])
            if service is not None and service != alt_service:
                continue
            conditions = tuple(
                (name, tuple(str(v) for v in values))
                for name, values in sorted(dict(alt.get("conditions", {})).items())  # type: ignore[call-overload]
            )
            mapping = tuple(sorted(dict(alt.get("field_mapping", {})).items()))  # type: ignore[call-overload]
            scopes.append(
                Scope(
                    channels=tuple(services[alt_service]),
                    conditions=conditions,
                    field_mapping=mapping,
                    label=f"{category} via {alt_service}",
                )
            )
        if not scopes:
            return Resolution(
                unmapped_reason=f"category={category!r} is not produced by service={service!r}"
            )
        return Resolution(scopes=tuple(scopes))

    if product != "windows":
        return Resolution(unmapped_reason=f"product={product!r} is not a Windows log source")
    if service is None:
        return Resolution(
            scopes=(Scope(channels=None, label="any Windows channel"),),
            notes=("rule names no service or category; evaluated against every channel",),
        )
    if service not in services:
        return Resolution(unmapped_reason=f"service={service!r} has no known Windows channel")
    return Resolution(scopes=(Scope(channels=tuple(services[service]), label=service),))

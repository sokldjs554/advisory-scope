"""룰 수정안을 채택할지, 보류할지, 기각할지 정한다.

판정은 실행 결과(`Evidence`)와 여기 적힌 기준만으로 내린다. LLM은 관여하지 않는다.

`decide`는 사용자 과제 U1이다. 과제 설명은 docs/tasks/U1.md에 있다.
"""

from dataclasses import dataclass
from enum import StrEnum

from ruleproof.sigma.runner import Status


class Verdict(StrEnum):
    ADOPT = "adopt"  # 채택: 이 수정안으로 룰을 바꾼다
    HOLD = "hold"  # 보류: 지금 자료로는 정할 수 없다. 사람이 본다
    REJECT = "reject"  # 기각: 이 수정안은 쓰지 않는다


@dataclass(frozen=True)
class AttackCheck:
    """공격 로그 묶음 하나에 수정안을 돌린 결과."""

    name: str
    status: Status
    hits: int
    # 고치기 전 룰이 이 공격을 잡고 있었는가. 처음 보는 공격이면 False.
    detected_before: bool = False

    @property
    def detected(self) -> bool:
        return self.status is Status.OK and self.hits > 0


@dataclass(frozen=True)
class BenignCheck:
    """정상 로그 묶음 하나에 수정안을 돌린 결과."""

    name: str
    status: Status
    hits: int
    events: int
    # 고치기 전 룰이 같은 묶음에서 걸렸던 건수. 새 룰이면 None.
    hits_before: int | None = None


@dataclass(frozen=True)
class Evidence:
    # 이번에 놓쳐서 수정의 계기가 된 공격
    target: AttackCheck
    # 이전 회차까지 다뤘던 공격들
    earlier_attacks: tuple[AttackCheck, ...] = ()
    benign: tuple[BenignCheck, ...] = ()


@dataclass(frozen=True)
class Decision:
    verdict: Verdict
    # 사람이 읽을 사유. 어떤 측정값 때문에 이 판정이 나왔는지 적는다.
    reasons: tuple[str, ...]


def decide(evidence: Evidence) -> Decision:
    """[사용자 과제 U1] 측정 결과를 받아 채택·보류·기각과 그 사유를 돌려준다."""
    raise NotImplementedError("U1: docs/tasks/U1.md")

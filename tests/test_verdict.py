"""U1(채택·보류·기각 기준)이 지켜야 할 성질.

구체적인 기준값은 정하지 않는다. 어떤 기준을 고르든 어겨서는 안 되는 것만 적었다.
`decide`를 구현하기 전에는 xfail로 표시된다.
"""

import dataclasses

import pytest

from ruleproof.sigma.runner import Status
from ruleproof.verdict import AttackCheck, BenignCheck, Decision, Evidence, Verdict, decide

RANK = {Verdict.REJECT: 0, Verdict.HOLD: 1, Verdict.ADOPT: 2}


def judge(evidence: Evidence) -> Decision:
    try:
        return decide(evidence)
    except NotImplementedError:
        pytest.xfail("U1은 사용자 과제이고 아직 구현 전이다")


def attack(
    name: str = "target", *, hits: int = 3, status: Status = Status.OK, before: bool = False
) -> AttackCheck:
    return AttackCheck(name=name, status=status, hits=hits, detected_before=before)


def benign(
    name: str = "win10", *, hits: int = 0, status: Status = Status.OK, before: int | None = 0
) -> BenignCheck:
    return BenignCheck(name=name, status=status, hits=hits, events=100_000, hits_before=before)


CLEAN = Evidence(
    target=attack(),
    earlier_attacks=(attack("round-1", before=True), attack("round-2", before=True)),
    benign=(benign("win10"), benign("win2022")),
)


def test_clean_fix_is_adopted() -> None:
    # 놓친 공격을 잡고, 예전 공격도 전부 잡고, 정상 로그에서 한 건도 걸리지 않는다.
    assert judge(CLEAN).verdict is Verdict.ADOPT


def test_every_decision_explains_itself() -> None:
    for evidence in (CLEAN, dataclasses.replace(CLEAN, target=attack(hits=0))):
        decision = judge(evidence)
        assert decision.reasons and all(reason.strip() for reason in decision.reasons)


def test_fix_that_still_misses_the_attack_is_not_adopted() -> None:
    assert judge(dataclasses.replace(CLEAN, target=attack(hits=0))).verdict is not Verdict.ADOPT


def test_fix_that_breaks_an_earlier_detection_is_not_adopted() -> None:
    broken = (attack("round-1", before=True), attack("round-2", hits=0, before=True))
    assert judge(dataclasses.replace(CLEAN, earlier_attacks=broken)).verdict is not Verdict.ADOPT


@pytest.mark.parametrize("status", [Status.INVALID_RULE, Status.UNSUPPORTED])
def test_rule_that_cannot_run_is_rejected(status: Status) -> None:
    evidence = dataclasses.replace(CLEAN, target=attack(hits=0, status=status))
    assert judge(evidence).verdict is Verdict.REJECT


@pytest.mark.parametrize("status", [Status.UNVERIFIABLE, Status.ERROR])
def test_unverified_is_never_treated_as_passed(status: Status) -> None:
    # 검증하지 못한 것은 통과가 아니다.
    for evidence in (
        dataclasses.replace(CLEAN, target=attack(hits=0, status=status)),
        dataclasses.replace(CLEAN, benign=(benign(status=status),)),
        dataclasses.replace(
            CLEAN, earlier_attacks=(attack("round-1", hits=0, status=status, before=True),)
        ),
    ):
        assert judge(evidence).verdict is not Verdict.ADOPT


def test_no_benign_logs_means_false_positives_were_not_measured() -> None:
    assert judge(dataclasses.replace(CLEAN, benign=())).verdict is not Verdict.ADOPT


def test_more_benign_hits_never_improve_the_verdict() -> None:
    previous = RANK[judge(CLEAN).verdict]
    for hits in (1, 5, 50, 5000):
        evidence = dataclasses.replace(CLEAN, benign=(benign(hits=hits), benign("win2022")))
        current = RANK[judge(evidence).verdict]
        assert current <= previous, f"{hits} benign hits gave a better verdict than fewer hits"
        previous = current


def test_rule_that_fires_on_everything_is_not_adopted() -> None:
    evidence = dataclasses.replace(CLEAN, benign=(benign(hits=100_000), benign("win2022")))
    assert judge(evidence).verdict is not Verdict.ADOPT


def test_same_evidence_gives_same_decision() -> None:
    assert judge(CLEAN) == judge(CLEAN)

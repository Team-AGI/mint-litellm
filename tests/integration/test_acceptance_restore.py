"""내보내기 파일이 사라진 구성: 승인된 호출은 통과하고(가용성 우선) 표시와 원인 경보가 남는다.

끝나면 파일을 되돌려 표시 없이 허용되는 것까지 확인한다(다른 시험에 상태를 남기지 않는다).
"""

import pytest
import support

LATEST = "/var/lib/mint/export/integration/latest.json"


def worker_sh(script: str) -> str:
    done = support.compose("exec", "-T", "worker", "sh", "-c", script)
    return done.stdout


@pytest.fixture
def approved(world, evidence):
    evidence.positive_control()
    subject = world.subject()
    world.approve(subject, world.prepare(subject))
    return subject


def flagged(world, approved, want: bool):
    """승인된 호출이 통과했고 집행 미확인 표시가 ``want``와 같으면 그 결과."""
    outcome = world.call(approved)
    if not outcome.allowed:
        return None
    [event] = world.events(outcome.mark)
    return outcome if bool(event["payload"].get("enforcement_unverified")) is want else None


def open_alert(world, dedup_key: str):
    rows = world.query(
        "select subject from mint.alerts where dedup_key = %s and status <> 'resolved'",
        (dedup_key,),
    )
    return rows[0] if rows else None


def test_a_missing_latest_file_keeps_approved_calls_and_names_the_cause(world, approved):
    # docs/보장과-한계.md: 복원 판정이 막혀 있어도 승인된 대상의 호출은 통과시켜
    # 사건에 enforcement_unverified를 남기고 경보를 연다(원인은 경보에 남는다).
    support.wait_until(lambda: world.call(approved).allowed, timeout=120, interval=3, what="start")
    worker_sh(f"mv {LATEST} {LATEST}.held")
    try:
        outcome = support.wait_until(
            lambda: flagged(world, approved, True), timeout=180, interval=3,
            what="approved calls flagged after latest.json disappeared",
        )  # fmt: skip
        assert "export_missing" not in outcome.body  # 응답에는 원인을 싣지 않는다
        alert = support.wait_until(
            lambda: open_alert(world, "enforcement_unverified:restore:export_missing"),
            timeout=180, interval=3, what="enforcement_unverified alert naming export_missing",
        )  # fmt: skip
        assert alert["subject"]["cause"] == "export_missing"
    finally:
        worker_sh(f"mv {LATEST}.held {LATEST}")
    support.wait_until(
        lambda: flagged(world, approved, False), timeout=180, interval=3,
        what="calls verified again",
    )  # fmt: skip

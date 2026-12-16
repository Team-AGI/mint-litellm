"""조직 범위를 결정할 때 신청 원본과 다른 조직의 권한을 보존한다."""

import pytest
from ctl_fixtures import INSTANCE

from mint_litellm.console.api import IntakeDecisionBody
from mint_litellm.control import kit_key_sync
from mint_litellm.control.errors import ControlError
from mint_litellm.control.services import orgs
from mint_litellm.types.identity import SubjectType

from . import test_intakes as intake

world = intake.world


@pytest.mark.parametrize("scope", ["org", "all"])
def test_organization_decision_requires_no_extra_fields(scope):
    body = IntakeDecisionBody(state_version=1, decision="approve", scope_type=scope)
    assert body.scope_id is None and body.team_id is None


@pytest.mark.parametrize(
    ("scope", "target", "expected"),
    [("org", None, ["acme"]), ("org", "beta", ["beta"]), ("all", None, ["acme", "beta"])],
)
def test_org_scope_stores_the_real_relation_and_inherits_future_members(
    world, scope, target, expected
):
    world.call(lambda ctx: orgs.add(ctx, "beta", "두 번째"))
    request = intake.passed(world)
    world.decide(request, "approve", scope_type=scope, scope_id=target)
    assert world.intake(request)["org_id"] == "acme"
    rows = world.conn.execute(
        "SELECT a.scope_type, a.scope_id, r.org_id, a.basis->>'intake_id', a.status"
        " FROM mint.approvals a JOIN mint.usage_relations r ON a.relation_id = r.id"
        " ORDER BY a.scope_id"
    ).fetchall()
    assert rows == [("org", org, org, str(request), "pending") for org in expected]
    world.call(lambda ctx: orgs.add(ctx, "gamma", "새 조직"))
    if scope == "all":
        expected = [*expected, "gamma"]
    assert world.conn.execute("SELECT org_id FROM mint.approvals ORDER BY org_id").fetchall() == [
        (name,) for name in expected
    ]
    world.conn.execute("UPDATE mint.approvals SET status = 'active'")
    world.conn.execute("UPDATE mint.servers SET status = 'approved'")
    for group in ("acme", "beta", "gamma"):
        user = f"user-{group}"
        world.call(lambda ctx, g=group, u=user: orgs.bind(ctx, g, SubjectType.USER, u))
        servers, tools = kit_key_sync.desired_permission(world.conn, INSTANCE, user, "shared", "k")
        assert servers == (["srv-a"] if group in expected else [])
        assert tools == {}


def test_closed_org_keeps_the_request_decidable(world):
    world.call(lambda ctx: orgs.add(ctx, "other", "닫을 조직"))
    world.call(lambda ctx: orgs.close(ctx, "other"))
    request = intake.passed(world)
    with pytest.raises(ControlError, match="닫혀"):
        world.decide(request, "approve", scope_type="org", scope_id="other")
    assert world.intake(request)["status"] == "passed"
    assert world.conn.execute("SELECT count(*) FROM mint.approvals").fetchone()[0] == 0

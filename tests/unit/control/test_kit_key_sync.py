"""단말 게이트웨이 키의 서버 권한: 승인에서 계산해 키에 쓰고, 승인이 바뀌면 다시 맞춘다.

MINT_TEST_DATABASE_URL이 없으면 건너뛴다.
"""

import hashlib
import json

import pytest
from ctl_fixtures import INSTANCE

psycopg = pytest.importorskip("psycopg")

from mint_litellm.control import endpoint_kits, kit_key_sync  # noqa: E402
from mint_litellm.control.litellm_write import LiteLLMHttpError  # noqa: E402
from mint_litellm.control.services import orgs, relations  # noqa: E402
from mint_litellm.control.services import servers as services  # noqa: E402


class Issuer:
    def __init__(self):
        self.made = []

    def generate_kit_key(self, *, user_id, team_id, alias, permission=None):
        self.made.append((alias, permission))
        return f"sk-{alias}"

    def delete_kit_keys(self, aliases):
        pass


class Client:
    """LiteLLM 관리 클라이언트 대역: 키 하나와 팀 하나."""

    def __init__(self, team=None, user=None):
        self.key = {"object_permission": {}}
        self.team = team
        self.user = user
        self.written = []

    def get_key(self, token):
        return self.key

    def get_team(self, team_id):
        return self.team

    def get_user(self, user_id):
        return self.user

    def update_key_permission(self, token, servers, tools):
        self.written.append((token, servers, tools))
        self.key = {"object_permission": {"mcp_servers": servers, "mcp_tool_permissions": tools}}


def approve(conn, relation, scope_type, scope_id, tools=("echo",), status="active", days=30,
            basis=None):
    return conn.execute(
        "INSERT INTO mint.approvals (id, instance_id, org_id, relation_id, class, server_id,"
        " tools, scope_type, scope_id, valid_from, valid_until, basis, granted_by, requested_by,"
        " status) VALUES (gen_random_uuid(), %s, 'acme', %s, 'standard', 'ctl-everything',"
        " %s, %s, %s, now() - interval '10 days', now() + make_interval(days => %s), %s, 'root',"
        " 'someone', %s) RETURNING id",
        (INSTANCE, relation, list(tools), scope_type, scope_id, days,
         json.dumps(basis or {}), status),
    ).fetchone()[0]


def revoke(conn, approval):
    conn.execute(
        "UPDATE mint.approvals SET status = 'revoked', revoked_at = now(), revoke_reason = 'x'"
        " WHERE id = %s", (approval,),
    )


@pytest.fixture
def world(conn, ctx, litellm):
    orgs.add(ctx, "acme", "ACME")
    services.register(ctx, litellm, "ctl-everything", "http://upstream.test/mcp")
    relation = relations.add(ctx, "acme", "ctl-everything", "ops", None)
    conn.execute("UPDATE mint.servers SET status = 'approved' WHERE server_id = 'ctl-everything'")
    issuer = Issuer()
    kit_key = endpoint_kits.issue_key(
        conn, issuer, INSTANCE, user_id="u1", team_id="t1", issued_by="u1"
    )
    gateway = endpoint_kits.issue_gateway_key(
        conn, issuer, INSTANCE, user_id="u1", team_id="t1", kit_key=kit_key
    )
    return relation, issuer, hashlib.sha256(gateway.encode()).hexdigest()


def test_the_gateway_key_is_created_with_the_users_approvals_and_recorded_by_hash(conn, world):
    relation, issuer, token = world
    (alias, permission) = issuer.made[-1]
    assert alias.startswith("mint-kit-mcp-")
    assert permission == {"mcp_servers": [], "mcp_tool_permissions": {}}  # 승인 전에는 비어 있다
    stored = conn.execute("SELECT mcp_key_token FROM mint.endpoint_installs").fetchone()[0]
    assert stored == token


def test_user_team_and_key_scoped_approvals_all_reach_the_gateway_key(conn, world):
    relation, _, token = world
    assert kit_key_sync.desired_permission(conn, INSTANCE, "u1", "t1", token) == ([], {})
    approve(conn, relation, "user", "u1", ("a",))
    approve(conn, relation, "team", "t1", ("b",))
    approve(conn, relation, "user", "someone-else", ("zz",))
    servers, tools = kit_key_sync.desired_permission(conn, INSTANCE, "u1", "t1", token)
    assert servers == ["ctl-everything"] and tools == {"ctl-everything": ["a", "b"]}


def test_expired_pending_and_revoked_approvals_and_non_approved_servers_grant_nothing(conn, world):
    relation, _, token = world
    approve(conn, relation, "user", "u1", status="pending")
    approve(conn, relation, "user", "u1", days=-1)
    revoke(conn, approve(conn, relation, "user", "u1"))
    assert kit_key_sync.desired_permission(conn, INSTANCE, "u1", "t1", token) == ([], {})
    approve(conn, relation, "user", "u1")
    assert kit_key_sync.desired_permission(conn, INSTANCE, "u1", "t1", token)[0] == [
        "ctl-everything"
    ]
    # 중지된 원격 서버는 키에 남는다: LiteLLM이 먼저 막지 않고 MINT가 중지 사유로 막는다(D-014)
    conn.execute("UPDATE mint.servers SET status = 'suspended' WHERE server_id = 'ctl-everything'")
    assert kit_key_sync.desired_permission(conn, INSTANCE, "u1", "t1", token)[0] == [
        "ctl-everything"
    ]
    assert kit_key_sync.local_servers_for(conn, INSTANCE, "u1", "t1") == set()
    conn.execute("UPDATE mint.servers SET status = 'approved' WHERE server_id = 'ctl-everything'")
    conn.execute(
        "UPDATE mint.servers SET status = 'terminating' WHERE server_id = 'ctl-everything'"
    )
    assert kit_key_sync.desired_permission(conn, INSTANCE, "u1", "t1", token) == ([], {})


def test_the_sync_writes_changes_only_and_follows_a_revocation(conn, world):
    relation, _, token = world
    client = Client()
    assert kit_key_sync.sync_kit_keys(conn, INSTANCE, client) == 0  # 이미 같다
    approval = approve(conn, relation, "user", "u1")
    assert kit_key_sync.sync_kit_keys(conn, INSTANCE, client) == 1
    assert client.written == [(token, ["ctl-everything"], {"ctl-everything": ["echo"]})]
    assert kit_key_sync.sync_kit_keys(conn, INSTANCE, client) == 0
    revoke(conn, approval)
    assert kit_key_sync.sync_kit_keys(conn, INSTANCE, client) == 1
    assert client.written[-1] == (token, [], {})


def test_a_team_that_lists_servers_limits_the_key_to_them(conn, world):
    relation, _, token = world
    approve(conn, relation, "user", "u1")
    client = Client(team={"object_permission": {"mcp_servers": ["other"]}})
    kit_key_sync.sync_kit_keys(conn, INSTANCE, client)
    assert client.written == []  # 팀이 허용하지 않은 서버는 키에 쓰지 않는다


def test_team_scope_does_not_apply_to_another_team(conn, world):
    relation, _, token = world
    approve(conn, relation, "team", "t1")
    assert kit_key_sync.desired_permission(conn, INSTANCE, "u1", "t1", token)[0]
    assert kit_key_sync.desired_permission(conn, INSTANCE, "u1", "t2", token) == ([], {})


def test_open_tools_override_restrictions_in_either_order_without_reordering_servers():
    rows = [
        {"server_id": "b", "open_tools": False, "tools": ["read"]},
        {"server_id": "a", "open_tools": True, "tools": ["*"]},
        {"server_id": "c", "open_tools": False, "tools": ["z", "x"]},
        {"server_id": "b", "open_tools": True, "tools": ["read"]},
        {"server_id": "a", "open_tools": False, "tools": ["write"]},
        {"server_id": "c", "open_tools": False, "tools": ["x", "a"]},
    ]
    assert kit_key_sync.fold_permission(rows) == (["b", "a", "c"], {"c": ["a", "x", "z"]})


def test_key_receipt_is_recorded_once_after_permission_is_applied(conn, world, monkeypatch):
    relation, _, token = world
    intake = conn.execute("SELECT gen_random_uuid()").fetchone()[0]
    conn.execute(
        "INSERT INTO mint.intakes (id, instance_id, org_id, server_id, source)"
        " VALUES (%s, %s, 'acme', 'ctl-everything', 'operator')", (intake, INSTANCE),
    )
    conn.execute(
        "INSERT INTO mint.delivery_receipts (instance_id, intake_id, decision_version, stage)"
        " VALUES (%s, %s, 7, 'approved')", (INSTANCE, intake),
    )
    approve(conn, relation, "user", "u1", basis={"intake_id": str(intake)})
    conn.execute(
        "INSERT INTO mint.endpoint_apps (instance_id, user_id, team_id, install_key_token, name,"
        " key_alias, key_token, expires_at)"
        " VALUES (%s, 'u1', 't1', 'k', 'agent', 'alias', 'app', now() + interval '1 day')",
        (INSTANCE,),
    )
    statements = []

    class CountingCursor(psycopg.Cursor):
        def execute(self, query, *args, **kwargs):
            statements.append(query)
            return super().execute(query, *args, **kwargs)

    monkeypatch.setattr(conn, "cursor_factory", CountingCursor)
    client = Client()
    kit_key_sync.sync_kit_keys(conn, INSTANCE, client)
    kit_key_sync.sync_kit_keys(conn, INSTANCE, client)
    assert sum("FROM mint.approvals" in q for q in statements) == 4  # 키 2개 × 두 번
    assert sum("INSERT INTO mint.delivery_receipts" in q for q in statements) == 1
    assert conn.execute(
        "SELECT decision_version, target FROM mint.delivery_receipts"
        " WHERE intake_id = %s AND stage = 'key_applied'", (intake,),
    ).fetchall() == [(7, token)]


def test_key_receipts_use_the_decisions_seen_before_the_write(conn, world):
    relation, _, token = world
    intake = conn.execute(
        "INSERT INTO mint.intakes (id, instance_id, org_id, server_id, source)"
        " VALUES (gen_random_uuid(), %s, 'acme', 'ctl-everything', 'operator') RETURNING id",
        (INSTANCE,),
    ).fetchone()[0]

    def decide(version):
        conn.execute(
            "INSERT INTO mint.delivery_receipts (instance_id, intake_id, decision_version, stage)"
            " VALUES (%s, %s, %s, 'approved')", (INSTANCE, intake, version),
        )

    decide(3)
    approve(conn, relation, "user", "u1", basis={"intake_id": str(intake)})
    approve(conn, relation, "team", "t1", basis={"intake_id": str(intake)})

    class NewDecisionDuringWrite(Client):
        def update_key_permission(self, token, servers, tools):
            decide(5)
            super().update_key_permission(token, servers, tools)

    client = NewDecisionDuringWrite()
    receipts = ("SELECT decision_version, target FROM mint.delivery_receipts"
                " WHERE stage = 'key_applied' ORDER BY decision_version")
    client.team = {"object_permission": {"mcp_servers": ["other"]}}
    assert kit_key_sync.sync_kit_keys(conn, INSTANCE, client) == 0
    assert conn.execute(receipts).fetchall() == []
    client.team = None
    assert kit_key_sync.sync_kit_keys(conn, INSTANCE, client) == 1
    assert conn.execute(receipts).fetchall() == [(3, token)]
    assert kit_key_sync.sync_kit_keys(conn, INSTANCE, client) == 0
    assert conn.execute(receipts).fetchall() == [(3, token), (5, token)]


def test_the_installs_team_decides_the_team_approvals_on_the_key(conn, world):
    relation, _, token = world
    approve(conn, relation, "team", "t1", ("a",))
    client = Client()
    kit_key_sync.sync_kit_keys(conn, INSTANCE, client)
    assert client.written[-1][1] == ["ctl-everything"]
    # 명부 동기화가 팀을 나간 것을 반영
    conn.execute("UPDATE mint.endpoint_installs SET team_id = NULL")
    kit_key_sync.sync_kit_keys(conn, INSTANCE, client)
    assert client.written[-1] == (token, [], {})


def test_revoking_one_tool_approval_leaves_the_sibling_tool(conn, world):
    relation, _, token = world
    first = approve(conn, relation, "user", "u1", ("a",))
    approve(conn, relation, "user", "u1", ("b",))
    approve(conn, relation, "team", "t2", ("c",))
    revoke(conn, first)
    assert kit_key_sync.desired_permission(conn, INSTANCE, "u1", "t1", token)[1] == {
        "ctl-everything": ["b"]
    }


def test_device_reports_record_each_stage_once_on_the_latest_decision_version(conn, world):
    relation, _, token = world
    key_token = conn.execute("SELECT key_token FROM mint.endpoint_installs").fetchone()[0]
    intake = conn.execute("SELECT gen_random_uuid()").fetchone()[0]
    conn.execute(
        "INSERT INTO mint.intakes (id, instance_id, org_id, server_id, source)"
        " VALUES (%s, %s, 'acme', 'ctl-everything', 'operator')", (intake, INSTANCE),
    )
    for version in (3, 5):
        conn.execute(
            "INSERT INTO mint.delivery_receipts (instance_id, intake_id, decision_version, stage)"
            " VALUES (%s, %s, %s, 'approved')", (INSTANCE, intake, version),
        )
    approve(conn, relation, "user", "u1", basis={"intake_id": str(intake)})
    approve(conn, relation, "user", "u2", basis={"intake_id": str(intake)})
    for _ in range(2):
        for stage in ("device_received", "started", "discovered", "first_response"):
            conn.execute("SELECT mint.endpoint_record_delivery(%s, %s, %s, %s)",
                         (INSTANCE, key_token, stage, ["ctl-everything", "other"]))
    conn.execute("SELECT mint.endpoint_record_delivery(%s, %s, 'started', %s)",
                 (INSTANCE, key_token, ["other"]))
    assert conn.execute(
        "SELECT stage, decision_version, target FROM mint.delivery_receipts"
        " WHERE stage <> 'approved' ORDER BY stage").fetchall() == [
        ("device_received", 5, key_token), ("discovered", 5, key_token),
        ("first_response", 5, key_token), ("started", 5, key_token)]


def test_a_revoked_install_is_left_alone(conn, world):
    relation, issuer, _ = world
    approve(conn, relation, "user", "u1")
    conn.execute("UPDATE mint.endpoint_installs SET revoked_at = now()")
    client = Client()
    assert kit_key_sync.sync_kit_keys(conn, INSTANCE, client) == 0 and client.written == []


class VanishingClient(Client):
    """읽을 때는 있던 키가 쓰기 직전에 지워진다. ``route_404``이면 키는 그대로 두고 쓰기만 404."""

    def __init__(self, route_404=False):
        super().__init__()
        self.route_404 = route_404

    def update_key_permission(self, token, servers, tools):
        if not self.route_404:
            self.key = None
        raise LiteLLMHttpError("404", 404, {"detail": "Not Found"})

    def get_key(self, token):
        return self.key


def test_a_gateway_key_deleted_in_litellm_opens_one_alert_and_does_not_stop_the_sync(conn, world):
    relation, _, token = world
    approve(conn, relation, "user", "u1")
    client = VanishingClient()
    assert kit_key_sync.sync_kit_keys(conn, INSTANCE, client) == 0
    kit_key_sync.sync_kit_keys(conn, INSTANCE, client)
    rows = conn.execute(
        "SELECT dedup_key, status FROM mint.alerts WHERE kind = 'sync_target_missing'"
    ).fetchall()
    assert rows == [(f"sync_target_missing:key:{token}", "open")]


def test_a_gateway_key_write_404_for_another_reason_still_raises(conn, world):
    relation, _, _ = world
    approve(conn, relation, "user", "u1")
    with pytest.raises(LiteLLMHttpError):
        kit_key_sync.sync_kit_keys(conn, INSTANCE, VanishingClient(route_404=True))


def test_an_issued_user_key_gets_the_current_hook_routes_once(conn, world):
    from mint_litellm.endpoint.routes import KIT_KEY_ROUTES

    class RoutedClient(Client):
        def __init__(self, routes):
            super().__init__()
            self.routes = routes
            self.updated = []

        def get_key(self, token):
            return {"object_permission": {}, "allowed_routes": self.routes}

        def update_key_routes(self, token):
            self.updated.append(token)
            self.routes = list(KIT_KEY_ROUTES)

    stale = RoutedClient(["/mint/v1/decide"])
    assert kit_key_sync.sync_kit_keys(conn, INSTANCE, stale) >= 1
    assert len(stale.updated) == 1
    current = RoutedClient(list(KIT_KEY_ROUTES))
    kit_key_sync.sync_kit_keys(conn, INSTANCE, current)
    assert current.updated == []


def test_the_routes_write_is_limited_to_the_hook_routes():
    from mint_litellm.control.litellm_write import WriteRefused, check_kit_write, check_write
    from mint_litellm.endpoint.routes import KIT_KEY_ROUTES

    good = {"key": "sk-1", "allowed_routes": list(KIT_KEY_ROUTES)}
    check_write("POST", "/key/update", good)
    for bad in ({"key": "sk-1", "allowed_routes": ["/key/generate"]},
                {"key": "sk-1", "allowed_routes": list(KIT_KEY_ROUTES), "models": []}):
        with pytest.raises(WriteRefused):
            check_write("POST", "/key/update", bad)
    with pytest.raises(WriteRefused):
        check_kit_write("POST", "/key/update", good)


def test_key_scoped_approval_does_not_reach_other_install_of_same_user(conn, world):
    relation, issuer, first_gateway = world
    first_kit = conn.execute("SELECT key_token FROM mint.endpoint_installs").fetchone()[0]
    second_kit = endpoint_kits.issue_key(
        conn, issuer, INSTANCE, user_id="u1", team_id="t1", issued_by="u1"
    )
    second_gateway = endpoint_kits.issue_gateway_key(
        conn, issuer, INSTANCE, user_id="u1", team_id="t1", kit_key=second_kit
    )
    second_token = hashlib.sha256(second_gateway.encode()).hexdigest()
    # issue_key revokes older installs; restore it to model two concurrent devices.
    conn.execute(
        "UPDATE mint.endpoint_installs SET revoked_at = NULL WHERE key_token = %s", (first_kit,)
    )
    approve(conn, relation, "key", first_kit)
    assert kit_key_sync.desired_permission(conn, INSTANCE, "u1", "t1", first_gateway)[0]
    assert kit_key_sync.desired_permission(conn, INSTANCE, "u1", "t1", second_token) == ([], {})


def test_a_device_reply_with_its_decision_version_lands_on_that_version(conn, world):
    relation, _, _ = world
    key_token = conn.execute("SELECT key_token FROM mint.endpoint_installs").fetchone()[0]
    intake = conn.execute("SELECT gen_random_uuid()").fetchone()[0]
    conn.execute(
        "INSERT INTO mint.intakes (id, instance_id, org_id, server_id, source)"
        " VALUES (%s, %s, 'acme', 'ctl-everything', 'operator')", (intake, INSTANCE),
    )
    for version in (3, 5):
        conn.execute(
            "INSERT INTO mint.delivery_receipts (instance_id, intake_id, decision_version, stage)"
            " VALUES (%s, %s, %s, 'approved')", (INSTANCE, intake, version),
        )
    approve(conn, relation, "user", "u1", basis={"intake_id": str(intake)})
    assert conn.execute("SELECT * FROM mint.endpoint_decision_versions(%s, %s, %s)",
                        (INSTANCE, key_token, ["ctl-everything"])).fetchall() == [
        ("ctl-everything", 5)]
    pinned = '{"ctl-everything": 3}'
    conn.execute("SELECT mint.endpoint_record_delivery(%s, %s, 'started', %s, %s::jsonb)",
                 (INSTANCE, key_token, ["ctl-everything"], pinned))
    conn.execute("SELECT mint.endpoint_record_delivery(%s, %s, 'discovered', %s, NULL)",
                 (INSTANCE, key_token, ["ctl-everything"]))  # 옛 단말: 최신 버전
    assert conn.execute(
        "SELECT stage, decision_version FROM mint.delivery_receipts"
        " WHERE stage <> 'approved' ORDER BY stage").fetchall() == [
        ("discovered", 5), ("started", 3)]


def test_tool_limits_cannot_reopen_an_empty_grant_or_close_future_intake_tools():
    row = {"server_id": "s", "tools": ["a", "b"], "open_tools": False,
           "blocked_tools": ["a"]}
    assert kit_key_sync.fold_permission([row]) == (["s"], {"s": ["b"]})
    assert kit_key_sync.fold_permission([{**row, "tools": ["a"]}]) == ([], {})
    assert kit_key_sync.fold_permission([{**row, "open_tools": True}]) == (["s"], {})


def test_gateway_key_removes_a_user_block_and_reinstates_it_on_lift(conn, ctx, world):
    from mint_litellm.control.services import denials

    relation, _, token = world
    approve(conn, relation, "user", "u1", ("a", "b"))
    key = denials.deny(ctx, scope_type="user", scope_id="u1", server_id="ctl-everything",
                       tools=["a"], org_id=None, reason="관리자 차단")
    assert kit_key_sync.desired_permission(conn, INSTANCE, "u1", "t1", token)[1] == {
        "ctl-everything": ["b"]}
    denials.lift(ctx, key)
    assert kit_key_sync.desired_permission(conn, INSTANCE, "u1", "t1", token)[1] == {
        "ctl-everything": ["a", "b"]}


def test_org_move_and_suspension_refresh_an_existing_gateway_key(conn, ctx, world):
    from mint_litellm.control.services import denials
    from mint_litellm.types.identity import SubjectType

    relation, _, token = world
    client = Client()
    orgs.add(ctx, "beta", "두 번째 조직")
    orgs.bind(ctx, "acme", SubjectType.TEAM, "t1")
    orgs.bind(ctx, "acme", SubjectType.USER, "u1")
    approve(conn, relation, "org", "acme", ("*",))
    approve(conn, relation, "user", "u1")
    assert kit_key_sync.sync_kit_keys(conn, INSTANCE, client) == 1
    assert client.written[-1] == (token, ["ctl-everything"], {})
    binding = conn.execute(
        "SELECT id FROM mint.org_bindings WHERE subject_id='u1'"
    ).fetchone()[0]
    orgs.move(ctx, "beta", SubjectType.USER, "u1", str(binding))
    assert conn.execute("SELECT 1 FROM mint.jobs WHERE kind='kit_key_sync'").fetchone()
    assert kit_key_sync.sync_kit_keys(conn, INSTANCE, client) == 1
    assert client.written[-1] == (token, [], {})
    assert kit_key_sync.desired_permission(conn, INSTANCE, "u2", "t1", "other")[0]
    pause = denials.deny(ctx, scope_type="org", scope_id="acme", server_id="ctl-everything",
                         tools=None, org_id=None, reason="점검")
    orgs.unbind(ctx, SubjectType.USER, "u1")
    assert kit_key_sync.sync_kit_keys(conn, INSTANCE, client) == 0
    assert kit_key_sync.desired_permission(conn, INSTANCE, "u2", "t1", "other") == ([], {})
    denials.lift(ctx, pause)
    assert kit_key_sync.sync_kit_keys(conn, INSTANCE, client) == 1
    assert client.written[-1] == (token, ["ctl-everything"], {})
    active = conn.execute("SELECT count(*) FROM mint.approvals WHERE status='active'")
    assert active.fetchone() == (2,)


def test_failed_key_readback_is_not_counted_as_applied(conn, world):
    class DroppedWrite(Client):
        def update_key_permission(self, token, servers, tools):
            pass

    relation, _, _ = world
    approve(conn, relation, "user", "u1")
    assert kit_key_sync.sync_kit_keys(conn, INSTANCE, DroppedWrite()) == 0
    assert conn.execute("SELECT 1 FROM mint.alerts WHERE kind='sync_divergence'").fetchone()
    assert kit_key_sync.sync_kit_keys(conn, INSTANCE, Client()) == 1
    assert not conn.execute(
        "SELECT 1 FROM mint.alerts WHERE kind='sync_divergence' AND status <> 'resolved'"
    ).fetchone()

"""단말 신청(키로 올리는 로컬 서버 신청): 신청 함수의 불변조건, 키별 범위, 로컬 승인 전이.

실 Postgres와 mint_plugin_app 로그인으로 함수를 직접 부른다(DB 주소가 없으면 건너뜀).
"""

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from ctl_fixtures import INSTANCE, as_login
from psycopg.types.json import Jsonb

from mint_litellm.control.context import Operator
from mint_litellm.control.db.connection import fetchall, fetchone
from mint_litellm.control.errors import ControlError
from mint_litellm.control.services import intakes as svc
from mint_litellm.control.services import staff, staff_intakes
from mint_litellm.types.exec_contract import ExecContract

from . import test_intakes as base

world = base.world
strict = base.strict
HEX = "ab" * 32
USER, TEAM, KEY, GATEWAY = "emp-1", "team-1", "key-1", "gw-1"


def install(world, token=KEY, user=USER, team=TEAM, gateway=GATEWAY, **changes):
    values = {"revoked_at": None, "expires_at": None, **changes}
    ttl = None if values["expires_at"] is None else 30
    world.conn.execute(
        "INSERT INTO mint.endpoint_installs (instance_id, key_token, user_id, team_id, key_alias,"
        " issued_by, revoked_at, expires_at, ttl_days, mcp_key_token)"
        " VALUES (%s, %s, %s, %s, %s, 'root', %s, %s, %s, %s)",
        (INSTANCE, token, user, team, "alias-" + token, values["revoked_at"],
         values["expires_at"], ttl, gateway),
    )


def payload(**changes):
    body = {
        "server_id": "pyg", "purpose": "분석 보조", "data_grade": "internal",
        "resources": ["/data"],
        "spec": {"index": "pypi", "name": "pyghidra-mcp", "version": "0.3.1", "extras": [],
                 "command": "pyghidra-mcp", "argv": ["--stdio"]},
        "file_access": [{"path": "/data", "mode": "ro"}], "network": "none",
        "allowed_hosts": [], "env_names": [],
        "observed_tools": [{"name": "decompile"}, {"name": "list_functions"}],
    }
    return {**body, **changes}


def submit(world, body=None, token=KEY, request_id=None):
    request_id = request_id or uuid.uuid4()
    with as_login(world.url, "mint_plugin") as conn:
        row = conn.execute("SELECT mint.endpoint_submit_intake(%s, %s, %s)",
                           (token, request_id, Jsonb(body or payload()))).fetchone()
    return row[0]


def fails(world, match, body=None, token=KEY, request_id=None):
    with pytest.raises(Exception, match=match):
        submit(world, body, token, request_id)


def rows(world, table):
    return fetchall(world.conn, f"SELECT * FROM mint.{table}")


@pytest.fixture
def seeded(world):
    install(world)
    return world


# --- 신청 함수 ------------------------------------------------------------------------------


def test_a_submission_takes_identity_from_the_key_and_creates_only_the_request_records(seeded):
    world = seeded
    request_id = uuid.uuid4()
    body = payload(user_id="evil", owner_user_id="evil", org_id="other", requested_by="evil",
                   status="approved")
    assert submit(world, body, request_id=request_id) == request_id
    row = world.intake(request_id)
    assert (row["source"], row["status"], row["requested_by"], row["owner_user_id"],
            row["org_id"], row["endpoint_key_token"]) == (
        "endpoint", "received", USER, USER, "acme", KEY)
    server = world.server("pyg")
    assert (server["status"], server["identity_kind"], server["exec_contract_sha256"]) == (
        "pending", "stdio", None)
    candidate = fetchone(world.conn, "SELECT * FROM mint.deployment_contracts")
    assert (candidate["transport"], candidate["url"], candidate["status"]) == (
        "stdio", None, "candidate")
    assert candidate["pack_spec"]["name"] == "pyghidra-mcp"
    assert "evil" not in str(candidate["pack_spec"])
    job = world.jobs("intake_run")[0]
    assert job["target_ref"] == f"{request_id}/endpoint"
    assert world.events("intake_received")[0]["payload"]["requested_by"] == USER
    assert rows(world, "approvals") == [] and rows(world, "usage_relations") == []
    quota = rows(world, "endpoint_intake_quota")
    assert [(q["user_id"], q["count"]) for q in quota] == [(USER, 1)]


@pytest.mark.parametrize("change", [
    {"revoked_at": datetime.now(UTC)},
    {"expires_at": datetime.now(UTC) - timedelta(minutes=1)},
])
def test_a_revoked_or_expired_key_cannot_submit(world, change):
    install(world, **change)
    fails(world, "MINT-KEY")
    assert rows(world, "intakes") == [] and rows(world, "servers") == []


def test_an_unknown_key_cannot_submit(seeded):
    fails(seeded, "MINT-KEY", token="nope")


def test_the_same_request_with_the_same_body_returns_the_same_intake_once(seeded):
    world = seeded
    request_id = uuid.uuid4()
    assert submit(world, request_id=request_id) == submit(world, request_id=request_id)
    assert len(rows(world, "intakes")) == 1 and len(world.jobs("intake_run")) == 1
    assert rows(world, "endpoint_intake_quota")[0]["count"] == 1


def test_a_reused_request_identifier_with_another_body_or_user_conflicts(seeded):
    world = seeded
    install(world, token="key-2", user="emp-2", team=None, gateway="gw-2")
    request_id = uuid.uuid4()
    submit(world, request_id=request_id)
    fails(world, "MINT-CONFLICT", payload(purpose="다른 목적"), request_id=request_id)
    fails(world, "MINT-CONFLICT", token="key-2", request_id=request_id)
    assert len(rows(world, "intakes")) == 1


def test_a_server_in_progress_or_already_registered_is_refused(seeded):
    world = seeded
    submit(world)
    fails(world, "MINT-CONFLICT: server request in progress")
    world.conn.execute("UPDATE mint.servers SET status = 'validating'")
    world.conn.execute("UPDATE mint.servers SET status = 'awaiting_approval'")
    fails(world, "MINT-CONFLICT: server request in progress")
    world.conn.execute(  # 같은 이름의 원격 서버
        "INSERT INTO mint.servers (id, instance_id, server_id, status, url_sha256, transport,"
        " auth_type, registered_by) VALUES (gen_random_uuid(), %s, 'srv-a', 'pending', %s,"
        " 'http', 'none', 'root')", (INSTANCE, HEX))
    fails(world, "MINT-CONFLICT: server already registered", payload(server_id="srv-a"))


def test_the_daily_user_and_organization_limits_and_three_at_a_time(seeded):
    world = seeded
    for n in range(3):
        submit(world, payload(server_id=f"s{n}"))
    fails(world, "MINT-QUOTA", payload(server_id="s3"))  # 동시 진행 3건
    world.conn.execute("UPDATE mint.intakes SET status = 'checking'")
    fails(world, "MINT-QUOTA", payload(server_id="s3"))  # 검사 중도 진행 중이다
    world.conn.execute("DELETE FROM mint.endpoint_intake_quota")
    world.conn.execute(
        "UPDATE mint.intakes SET status = 'failed'")  # 진행 중이 아니면 다시 받는다
    world.conn.execute(
        "INSERT INTO mint.endpoint_intake_quota (instance_id, org_id, user_id, day, count)"
        " VALUES (%s, 'acme', %s, (now() AT TIME ZONE 'UTC')::date, 20)", (INSTANCE, USER))
    fails(world, "MINT-QUOTA", payload(server_id="s9"))  # 사용자 하루 20건
    world.conn.execute("DELETE FROM mint.endpoint_intake_quota")
    world.conn.execute(
        "INSERT INTO mint.endpoint_intake_quota (instance_id, org_id, user_id, day, count)"
        " VALUES (%s, 'acme', 'someone-else', (now() AT TIME ZONE 'UTC')::date, 100)", (INSTANCE,))
    fails(world, "MINT-QUOTA", payload(server_id="s9"))  # 조직 하루 100건
    assert len(rows(world, "intakes")) == 3  # 거절된 시도는 아무것도 남기지 않는다


@pytest.mark.parametrize("change", [
    {"server_id": "bad id"}, {"purpose": ""}, {"data_grade": "secret"},
    {"network": "any"}, {"network": "hosts"}, {"network": "none", "allowed_hosts": ["a.b"]},
    {"file_access": [{"path": "", "mode": "ro"}]}, {"env_names": ["1BAD"]},
    {"observed_tools": [{}] * 201}, {"resources": "x"},
])
def test_malformed_input_is_refused_before_any_write(seeded, change):
    fails(seeded, "MINT-INVALID", payload(**change))
    spec = payload()["spec"]
    for bad in ({**spec, "index": "npm"}, {**spec, "version": ""}, {**spec, "name": "a b"},
                {**spec, "argv": "x"}):
        fails(seeded, "MINT-INVALID", payload(spec=bad))
    assert rows(seeded, "intakes") == []


# --- 키별 범위 ------------------------------------------------------------------------------


def pass_the_checks(world, request_id, pack=True, final="passed", **extra):
    """검사 파이프라인이 끝낸 상태를 만든다(묶음 열 채움, 서버·신청 전이)."""
    if pack:
        contract = ExecContract(
            schema_version=2, executable="/usr/bin/python3", argv=("--stdio",),
            pack={"sha256": HEX, "runtime": "python3", "python": "3.12",
                  "entry": "pyghidra_mcp.server:main"}, **extra)
        world.conn.execute(
            "UPDATE mint.deployment_contracts SET pack_sha256 = %s, pack_manifest = %s,"
            " exec_contract = %s WHERE id = %s",
            (HEX, Jsonb({"schema": 1}), Jsonb(contract.document()), request_id))
    world.conn.execute("UPDATE mint.intakes SET status = 'checking' WHERE id = %s", (request_id,))
    world.conn.execute("UPDATE mint.servers SET status = 'validating'")
    world.conn.execute("UPDATE mint.servers SET status = 'awaiting_approval'")
    world.conn.execute("UPDATE mint.intakes SET status = %s WHERE id = %s", (final, request_id))


def approved_local(world, **scope):
    request_id = submit(world)
    pass_the_checks(world, request_id)
    result = world.decide(str(request_id), "approve", **scope)
    return request_id, result


def scope(world, key=KEY):
    with as_login(world.url, "mint_plugin") as conn:
        return conn.execute(
            "SELECT * FROM mint.endpoint_scope(%s, %s)", (INSTANCE, key)).fetchall()


def test_a_local_approval_runs_registration_server_scope_and_sync_in_one_step(seeded):
    world = seeded
    request_id, result = approved_local(world)
    assert world.intake(request_id)["decision"] == "approved"
    server = world.server("pyg")
    contract = fetchone(world.conn, "SELECT * FROM mint.deployment_contracts")
    assert server["status"] == "approved" and server["exec_contract_version"] == 2
    assert server["exec_contract_sha256"] == contract["exec_contract_sha256"]
    assert contract["status"] == "approved" and contract["pack_sha256"] == HEX
    approval = fetchone(world.conn, "SELECT * FROM mint.approvals")
    assert (approval["status"], approval["scope_type"], approval["scope_id"]) == (
        "active", "user", USER)  # 기본 범위는 신청자 본인
    assert approval["tools"] == ["decompile", "list_functions"]  # 후보가 없어 보고 이름이 상한
    assert str(approval["id"]) == result["approval_id"]
    assert [j["status"] for j in world.jobs("kit_key_sync")] == ["pending"]
    assert world.jobs("sync_server") == []  # LiteLLM에 서버가 없다
    assert len(world.events("server_registered")) == 1 and len(world.events("server_approved")) == 1
    (row,) = scope(world)
    assert (row[0], row[1]) == ("pyg", HEX) and row[3]["pack"]["sha256"] == HEX


def test_a_local_approval_needs_a_ready_pack_and_known_tools(seeded):
    world = seeded
    request_id = submit(world, payload(observed_tools=[]))
    pass_the_checks(world, request_id, pack=False)
    held = world.decide(str(request_id), "approve")  # 묶음이 없어도 승인은 받는다
    assert held["approval_pending"] and world.intake(request_id)["decision"] is None
    assert world.call(lambda ctx: svc.apply_deferred_approval(ctx, str(request_id))) is None
    pass_the_checks_pack_only(world, request_id)
    assert world.call(
        lambda ctx: svc.apply_deferred_approval(ctx, str(request_id))) == "applied"
    assert world.intake(request_id)["approve_when_ready"] is None
    assert world.server("pyg")["status"] == "approved"
    assert rows(world, "approvals")[0]["tools"] == ["*"]


def pass_the_checks_pack_only(world, request_id):
    contract = ExecContract(
        schema_version=2, executable="/usr/bin/python3",
        pack={"sha256": HEX, "runtime": "python3", "python": "3.12", "entry": "a.b:c"})
    world.conn.execute(
        "UPDATE mint.deployment_contracts SET pack_sha256 = %s, exec_contract = %s WHERE id = %s",
        (HEX, Jsonb(contract.document()), request_id))


def test_an_indeterminate_local_request_uses_the_exception_approval_with_a_second_approver(
    seeded, strict
):
    world = seeded
    request_id = submit(world)
    pass_the_checks(world, request_id, final="indeterminate")
    second = Operator("boss2", "approver", "boss-2")
    with pytest.raises(Exception, match="두 번째"):
        world.call(lambda ctx: svc.decide(ctx, str(request_id), "except", reason="예외"),
                   name="boss", user="boss-1", role="approver")
    world.call(lambda ctx: svc.decide(ctx, str(request_id), "except", reason="예외",
                                      second=second), name="boss", user="boss-1", role="approver")
    approval = fetchone(world.conn, "SELECT * FROM mint.approvals")
    assert approval["class"] == "exception" and approval["status"] == "active"
    assert world.server("pyg")["status"] == "approved"


def test_a_remote_request_is_unchanged_by_local_approval(world):
    intake_id = base.passed(world)
    world.decide(intake_id, "approve", valid_until=base.FUTURE)
    assert world.server()["status"] == "awaiting_approval"
    assert fetchone(world.conn, "SELECT status FROM mint.approvals")["status"] == "pending"


@pytest.mark.parametrize("scope_type,scope_id", [
    ("user", USER), ("team", TEAM), ("key", KEY), ("key", GATEWAY)])
def test_scope_reaches_the_key_through_user_team_and_key(seeded, scope_type, scope_id):
    approved_local(seeded, scope_type=scope_type, scope_id=scope_id)
    assert [r[0] for r in scope(seeded)] == ["pyg"]


def test_scope_by_organization_and_not_for_other_users_or_teams(seeded):
    world = seeded
    approved_local(world, scope_type="user", scope_id="someone-else")
    assert scope(world) == []
    approved_local_org(world)
    assert [r[0] for r in scope(world)] == ["pyg"]
    install(world, token="key-2", user="emp-2", team=None, gateway="gw-2")
    assert [r[0] for r in scope(world, "key-2")] == ["pyg"]  # 같은 조직


def approved_local_org(world):
    world.conn.execute(
        "UPDATE mint.approvals SET status = 'revoked', revoked_at = now(), revoke_reason = 'x'"
        " WHERE status = 'active'")
    relation = fetchone(world.conn, "SELECT * FROM mint.usage_relations")
    world.conn.execute(
        "INSERT INTO mint.approvals (id, instance_id, org_id, relation_id, class, server_id,"
        " tools, scope_type, scope_id, valid_from, valid_until, basis, granted_by, requested_by,"
        " status) VALUES (gen_random_uuid(), %s, 'acme', %s, 'standard', 'pyg', ARRAY['decompile'],"
        " 'org', 'acme', now(), now() + interval '30 days', '{}', 'root', 'x', 'active')",
        (INSTANCE, relation["id"]))


@pytest.mark.parametrize("how", ["revoked", "expired", "suspended", "denied", "key_revoked",
                                 "relation_closed", "recert_held"])
def test_scope_drops_the_server_when_the_approval_lapses(seeded, how):
    world = seeded
    approved_local(world)
    assert len(scope(world)) == 1
    sql = {
        "revoked": "UPDATE mint.approvals SET status = 'revoked', revoked_at = now(),"
                   " revoke_reason = 'x'",
        "expired": "UPDATE mint.approvals SET status = 'expired'",
        "suspended": "UPDATE mint.servers SET status = 'suspended'",
        "denied": "INSERT INTO mint.denials (id, instance_id, org_id, scope_type, scope_id,"
                  " server_id, reason, created_by) VALUES (gen_random_uuid(), '" + INSTANCE
                  + "', 'acme', 'server', 'pyg', 'pyg', 'x', 'root')",
        "key_revoked": "UPDATE mint.endpoint_installs SET revoked_at = now()",
        "relation_closed": "UPDATE mint.usage_relations SET status = 'terminating'",
        "recert_held": "UPDATE mint.approvals SET recert_held_at = now()",
    }[how]
    world.conn.execute(sql)
    assert scope(world) == []


def test_a_tool_scoped_denial_keeps_the_server_and_an_unknown_key_sees_nothing(seeded):
    world = seeded
    approved_local(world)
    world.conn.execute(
        "INSERT INTO mint.denials (id, instance_id, org_id, scope_type, scope_id, server_id,"
        " tools, reason, created_by) VALUES (gen_random_uuid(), %s, 'acme', 'user', %s, 'pyg',"
        " ARRAY['decompile'], 'x', 'root')", (INSTANCE, USER))
    assert len(scope(world)) == 1 and scope(world, "nope") == []


def test_the_permit_ends_with_the_approval_or_after_the_configured_hours(seeded):
    world = seeded
    approved_local(world, valid_until=datetime.now(UTC) + timedelta(hours=2))
    until = scope(world)[0][4]
    assert abs((until - (datetime.now(UTC) + timedelta(hours=2))).total_seconds()) < 60
    approved_local_org(world)
    until = scope(world)[0][4]
    assert abs((until - (datetime.now(UTC) + timedelta(hours=24))).total_seconds()) < 60


def test_a_first_version_local_server_is_scoped_with_its_registered_contract(seeded):
    world = seeded
    contract = ExecContract(executable="/usr/bin/node", argv=("/opt/srv/index.js",),
                            executable_sha256=HEX)
    world.call(lambda ctx: __import__("mint_litellm.control.servers", fromlist=["x"])
               .register_local(ctx, "old-local", contract))
    world.conn.execute("UPDATE mint.servers SET status = 'approved' WHERE server_id = 'old-local'")
    world.conn.execute(
        "INSERT INTO mint.usage_relations (id, instance_id, org_id, purpose, server_id)"
        " VALUES (gen_random_uuid(), %s, 'acme', 'p', 'old-local')", (INSTANCE,))
    relation = fetchone(world.conn, "SELECT id FROM mint.usage_relations")
    world.conn.execute(
        "INSERT INTO mint.approvals (id, instance_id, org_id, relation_id, class, server_id,"
        " tools, scope_type, scope_id, valid_from, valid_until, basis, granted_by, requested_by,"
        " status) VALUES (gen_random_uuid(), %s, 'acme', %s, 'standard', 'old-local',"
        " ARRAY['t'], 'user', %s, now(), now() + interval '5 days', '{}', 'root', 'x', 'active')",
        (INSTANCE, relation["id"], USER))
    (row,) = scope(world)
    assert row[0] == "old-local" and row[1] is None and row[2] is None
    assert row[3]["executable_sha256"] == HEX


# --- 읽기와 철회 ----------------------------------------------------------------------------


def test_my_intakes_lists_only_the_key_owners_staff_and_endpoint_requests(seeded):
    world = seeded
    install(world, token="key-2", user="emp-2", team=None, gateway="gw-2")
    mine = submit(world)
    submit(world, payload(server_id="theirs"), token="key-2")
    with as_login(world.url, "mint_plugin") as conn:
        got = conn.execute("SELECT * FROM mint.endpoint_my_intakes(%s, %s)",
                           (INSTANCE, KEY)).fetchall()
        assert [(r[0], r[1], r[2]) for r in got] == [(mine, "pyg", "received")]
        world.conn.execute("UPDATE mint.endpoint_installs SET revoked_at = now()"
                           " WHERE key_token = %s", (KEY,))
    with pytest.raises(Exception, match="MINT-KEY"), as_login(world.url, "mint_plugin") as conn:
        conn.execute("SELECT * FROM mint.endpoint_my_intakes(%s, %s)", (INSTANCE, KEY))


def test_my_intakes_names_the_blocking_check_and_whether_the_pack_exists(seeded):
    world = seeded
    mine = submit(world)
    world.conn.execute(
        "INSERT INTO mint.intake_checks (id, instance_id, intake_id, \"check\", attempt, result,"
        " reason_code, method) VALUES (gen_random_uuid(), %s, %s, 'pack_build', 1,"
        " 'indeterminate', 'PACK_SDIST_ONLY', 'm')", (INSTANCE, mine))
    with as_login(world.url, "mint_plugin") as conn:
        row = conn.execute("SELECT check_name, reason_code, pack_ready"
                           " FROM mint.endpoint_my_intakes(%s, %s)", (INSTANCE, KEY)).fetchone()
    assert row == ("pack_build", "PACK_SDIST_ONLY", False)


def test_the_employee_pages_and_withdrawal_cover_endpoint_requests(seeded):
    world = seeded
    request_id = submit(world)
    with as_login(world.url, "mint_staff") as sc, as_login(world.url, "mint_control") as control:
        sctx = staff.StaffContext(sc, control, INSTANCE, USER)
        assert [str(r["id"]) for r in staff_intakes.listing(sctx)] == [str(request_id)]
        assert staff_intakes.detail(sctx, str(request_id))["server_id"] == "pyg"
        other = staff.StaffContext(sc, control, INSTANCE, "emp-2")
        assert staff_intakes.listing(other) == []
        version = world.intake(request_id)["state_version"]
        result = control.execute(
            "SELECT mint.withdraw_intake_row(%s, %s, %s, %s, '취소', %s)",
            (INSTANCE, request_id, USER, version, USER)).fetchone()[0]
        control.commit()
    assert result["changed"] is True
    assert world.intake(request_id)["decision"] == "withdrawn"
    assert fetchone(world.conn, "SELECT status FROM mint.deployment_contracts")["status"] == (
        "superseded")
    assert submit(world) is not None  # 철회한 서버는 다시 신청할 수 있다


def test_the_approver_can_only_narrow_the_declared_permissions(seeded):
    world = seeded
    request_id = submit(world, payload(file_access=[{"path": "/data", "mode": "ro"},
                                                    {"path": "/logs", "mode": "rw"}],
                                       network="hosts", allowed_hosts=["api.example.com"]))
    pass_the_checks(world, request_id, file_access=[{"path": "/data", "mode": "ro"},
                                                    {"path": "/logs", "mode": "rw"}],
                    network="hosts", allowed_hosts=["api.example.com"])
    before = fetchone(world.conn, "SELECT exec_contract FROM mint.deployment_contracts")
    for bad in ({"narrow_network": "any"}, {"narrow_file_access": ["/etc"]}):
        with pytest.raises(ControlError):
            world.decide(str(request_id), "approve", **bad)
    assert world.server("pyg")["status"] == "awaiting_approval"
    world.decide(str(request_id), "approve", narrow_network="none", narrow_file_access=["/data"])
    deployment = fetchone(world.conn, "SELECT * FROM mint.deployment_contracts")
    doc = deployment["exec_contract"]
    assert doc["network"] == "none" and "allowed_hosts" not in doc
    assert [f["path"] for f in doc["file_access"]] == ["/data"]
    assert before["exec_contract"] != doc
    stored = ExecContract.model_validate({k: v for k, v in doc.items() if k != "identity_kind"})
    assert world.server("pyg")["exec_contract_sha256"] == stored.sha256()
    assert deployment["exec_contract_sha256"] == stored.sha256()


# --- 원격 주소 신청(키로 올리는 직원 원격 신청) ------------------------------------------------


def remote_payload(**changes):
    from mint_litellm.endpoint.decide import RemoteIntakeBody

    body = RemoteIntakeBody(request_id=uuid.uuid4(), server_id="docs",
                            url="https://mcp.example.com/mcp", purpose="문서 조회")
    return {**body.payload(), **changes}


def submit_remote(world, body=None, token=KEY, request_id=None):
    request_id = request_id or uuid.uuid4()
    with as_login(world.url, "mint_plugin") as conn:
        row = conn.execute("SELECT mint.endpoint_submit_remote_intake(%s, %s, %s)",
                           (token, request_id, Jsonb(body or remote_payload()))).fetchone()
    return row[0]


def test_a_remote_request_from_a_key_is_the_same_request_a_staff_member_would_make(seeded):
    world = seeded
    request_id = uuid.uuid4()
    assert submit_remote(world, request_id=request_id) == request_id
    row = world.intake(request_id)
    assert (row["source"], row["status"], row["requested_by"], row["org_id"],
            row["staff_registry_required"], row["endpoint_key_token"]) == (
        "staff", "received", USER, "acme", True, None)
    server = world.server("docs")
    assert (server["status"], server["identity_kind"], server["transport"]) == (
        "pending", "remote", "http")
    contract = fetchone(world.conn, "SELECT url, transport FROM mint.deployment_contracts"
                        " WHERE id = %s", (request_id,))
    assert contract == {"url": "https://mcp.example.com/mcp", "transport": "http"}
    assert submit_remote(world, request_id=request_id) == request_id  # 재전송은 같은 번호


def test_a_second_request_for_the_same_address_joins_the_one_in_progress(seeded):
    world = seeded
    first = submit_remote(world)
    assert submit_remote(world) == first
    assert len(rows(world, "intakes")) == 1


def test_a_remote_request_refuses_a_bad_key_a_bad_address_and_another_users_server(seeded):
    world = seeded
    with pytest.raises(Exception, match="MINT-KEY"):
        submit_remote(world, token="nope")
    with pytest.raises(Exception, match="MINT-INVALID"):
        submit_remote(world, remote_payload(url="ftp://x.example.com/", contract="{}"))
    with pytest.raises(Exception, match="MINT-INVALID"):
        submit_remote(world, remote_payload(contract='{"url":"https://other.example.com/"}'))
    first = submit_remote(world)
    assert first
    install(world, token="key-2", user="emp-2", gateway="gw-2")
    with pytest.raises(Exception, match="MINT-CONFLICT"):
        submit_remote(world, token="key-2")


def test_official_package_hosts_are_seeded_once_and_a_lift_is_respected(seeded):
    from mint_litellm.control import allowlists

    world = seeded
    world.call(allowlists.ensure_defaults)
    world.call(allowlists.ensure_defaults)
    hosts = sorted(r["value"] for r in rows(world, "allowlists")
                   if r["status"] == "active" and r["created_by"] == "mint-default")
    assert {"files.pythonhosted.org", "pypi.org", "registry.npmjs.org"} <= set(hosts)
    world.conn.execute("ALTER TABLE mint.allowlists DISABLE TRIGGER allowlists_1_status")
    world.conn.execute("UPDATE mint.allowlists SET status = 'lifted' WHERE value = 'pypi.org'")
    world.conn.execute("ALTER TABLE mint.allowlists ENABLE TRIGGER allowlists_1_status")
    world.call(allowlists.ensure_defaults)
    assert "pypi.org" not in [r["value"] for r in rows(world, "allowlists")
                              if r["status"] == "active"]


def test_two_repository_folders_retry_after_lookup_failure_and_keep_their_approval(
    seeded, monkeypatch
):
    import json
    from types import SimpleNamespace

    from mint_litellm.control import intake_jobs as jobs
    from mint_litellm.control.services import local_intakes

    pages = {}
    monkeypatch.setattr(local_intakes, "_fetch", pages.get)
    monkeypatch.setattr(jobs.source_scan, "request_scan", lambda *a, **kw: {"status": "ok"})
    monkeypatch.setattr(jobs.inspection, "inspect_pack", lambda *a: {"status": "error"})
    built = set()

    def build(spec, *args, **kwargs):
        built.add(spec["subdirectory"])
        return HEX, {"platform": {"python": "3.12"}, "entry": "example:main"}

    monkeypatch.setattr(jobs.packs, "build_pack", build)
    run = SimpleNamespace(conn=seeded.conn, instance_id=INSTANCE, checkpoint=lambda: None,
                          policy_data=None, settings=None, litellm=None)
    ids = {}
    for folder in ("a", "b"):
        url = f"https://github.com/o/r/tree/dev/packages/{folder}"
        request = local_intakes.build_payload({"url": url, "purpose": "작업"})
        identifier = submit(seeded, request)
        ids[folder] = identifier
        run.job = seeded.jobs("intake_run")[-1]
        jobs.intake_run(run)
        assert seeded.intake(identifier)["status"] == "indeterminate"
        assert any(x["reason_code"] == "REPOSITORY_PENDING" for x in seeded.checks(identifier))
        assert seeded.decide(str(identifier), "approve")["approval_pending"]
    assert not built and not scope(seeded)
    sha = "f" * 40
    pages["https://api.github.com/repos/o/r/commits/dev"] = json.dumps({"sha": sha}).encode()
    for folder, identifier in ids.items():
        pages[f"https://raw.githubusercontent.com/o/r/{sha}/packages/{folder}/pyproject.toml"] = (
            b'[project.scripts]\nexample = "example:main"'
        )
        run.job = next(j for j in seeded.jobs("intake_run")
                       if j["target_ref"] == f"{identifier}/endpoint"
                       and j["idempotency_key"].endswith(":2"))
        jobs.intake_run(run)
        assert seeded.intake(identifier)["decision"] == "approved"
    assert built == {"packages/a", "packages/b"}
    assert len({r[0] for r in scope(seeded)}) == 2


def test_the_pack_retry_picks_up_a_pending_request_whose_pack_could_not_be_built(seeded):
    from types import SimpleNamespace

    from mint_litellm.control import intake_checks as checks
    from mint_litellm.control import intake_jobs
    from mint_litellm.control.context import Context

    world = seeded
    request_id = submit(world)
    pass_the_checks(world, request_id, pack=False, final="indeterminate")
    row = world.intake(request_id)
    ctx = Context(world.conn, INSTANCE, Operator(svc.SYSTEM_ACTOR, "admin", None))
    svc.record_check(ctx, row, 1, "pack_build", checks.pack_build_failed("PACK_RESOLVE_FAILED"))
    job = SimpleNamespace(conn=world.conn, instance_id=INSTANCE, checkpoint=lambda: None)
    before = len(world.jobs("intake_run"))
    _past_retry_interval(world)
    intake_jobs.local_pack_retry(job)
    assert len(world.jobs("intake_run")) == before + 1  # 승인 보류가 없어도 다시 검사한다


def test_the_pack_retry_also_picks_up_a_request_whose_server_failed_during_inspection(seeded):
    from types import SimpleNamespace

    from mint_litellm.control import intake_checks as checks
    from mint_litellm.control import intake_jobs
    from mint_litellm.control.context import Context

    world = seeded
    request_id = submit(world)
    pass_the_checks(world, request_id, final="indeterminate")  # 묶음은 있다
    row = world.intake(request_id)
    ctx = Context(world.conn, INSTANCE, Operator(svc.SYSTEM_ACTOR, "admin", None))
    svc.record_check(ctx, row, 1, "inspection",
                     checks.Outcome("indeterminate", "INSPECTION_FAILED", "inspector:tools_list"))
    job = SimpleNamespace(conn=world.conn, instance_id=INSTANCE, checkpoint=lambda: None)
    before = len(world.jobs("intake_run"))
    _past_retry_interval(world)
    intake_jobs.local_pack_retry(job)
    assert len(world.jobs("intake_run")) == before + 1


def _past_retry_interval(world):
    """마지막 검사가 재시도 간격(5분)보다 오래전에 끝난 것으로 만든다."""
    world.conn.execute("ALTER TABLE mint.intake_checks DISABLE TRIGGER intake_checks_1_append_only")
    world.conn.execute("UPDATE mint.intake_checks SET ran_at = ran_at - %s",
                       (svc.RETRY_EVERY + timedelta(minutes=1),))
    world.conn.execute("ALTER TABLE mint.intake_checks ENABLE TRIGGER intake_checks_1_append_only")


def test_the_pack_retry_waits_the_interval_after_the_last_check(seeded):
    # 오래 걸린 검사가 끝나자마자 주기 작업이 돌아도 바로 다시 검사하지 않는다(관리자가 결정할 틈)
    from types import SimpleNamespace

    from mint_litellm.control import intake_checks as checks
    from mint_litellm.control import intake_jobs
    from mint_litellm.control.context import Context

    world = seeded
    request_id = submit(world)
    pass_the_checks(world, request_id, final="indeterminate")
    ctx = Context(world.conn, INSTANCE, Operator(svc.SYSTEM_ACTOR, "admin", None))
    svc.record_check(ctx, world.intake(request_id), 1, "inspection",
                     checks.Outcome("indeterminate", "SERVER_START_FAILED", "inspector:tools_list"))
    job = SimpleNamespace(conn=world.conn, instance_id=INSTANCE, checkpoint=lambda: None)
    before = len(world.jobs("intake_run"))
    intake_jobs.local_pack_retry(job)
    assert len(world.jobs("intake_run")) == before
    _past_retry_interval(world)
    intake_jobs.local_pack_retry(job)
    assert len(world.jobs("intake_run")) == before + 1


def _start_failed_after_approval(world):
    from mint_litellm.control import intake_checks as checks
    from mint_litellm.control.context import Context

    request_id, _ = approved_local(world)
    row = world.intake(request_id)
    ctx = Context(world.conn, INSTANCE, Operator(svc.SYSTEM_ACTOR, "admin", None))
    svc.record_check(ctx, row, 1, "inspection",
                     checks.Outcome("indeterminate", "SERVER_DEPS_MISMATCH",
                                    "inspector:tools_list"))
    return request_id, row, ctx


def test_an_approved_server_that_already_ran_on_a_pc_is_not_repacked(seeded):
    # 검사기에서만 못 뜨는 서버(PC 설치물이 필요한 Ghidra 등)는 PC가 도구를 받으면 재시도하지 않는다
    from types import SimpleNamespace

    from mint_litellm.control import intake_jobs

    world = seeded
    request_id, row, _ = _start_failed_after_approval(world)
    world.conn.execute(
        "INSERT INTO mint.delivery_receipts (instance_id, intake_id, decision_version, stage)"
        " VALUES (%s, %s, 1, 'first_response')", (INSTANCE, request_id))
    assert svc.retry_state(world.conn, INSTANCE, world.intake(request_id)) is None
    job = SimpleNamespace(conn=world.conn, instance_id=INSTANCE, checkpoint=lambda: None)
    _past_retry_interval(world)
    intake_jobs.local_pack_retry(job)
    assert f"{request_id}/repack" not in [j["target_ref"] for j in world.jobs("intake_run")]


def test_an_old_start_failure_record_is_retried_and_shows_the_retry_line(seeded):
    from types import SimpleNamespace

    from mint_litellm.control import intake_checks as checks
    from mint_litellm.control import intake_jobs
    from mint_litellm.control.context import Context

    world = seeded
    request_id, _ = approved_local(world)
    row = world.intake(request_id)
    ctx = Context(world.conn, INSTANCE, Operator(svc.SYSTEM_ACTOR, "admin", None))
    old = {"detail": {"stage": "start", "exit_code": 1, "stderr_tail": ""}}
    svc.record_check(ctx, row, 1, "inspection", checks.Outcome(
        "indeterminate", "INSPECTION_FAILED", "inspector:tools_list", old))
    assert svc.retry_state(world.conn, INSTANCE, world.intake(request_id))["n"] == 1
    job = SimpleNamespace(conn=world.conn, instance_id=INSTANCE, checkpoint=lambda: None)
    _past_retry_interval(world)
    intake_jobs.local_pack_retry(job)
    assert f"{request_id}/repack" in [j["target_ref"] for j in world.jobs("intake_run")]


def test_an_old_failure_outside_the_start_stage_is_not_retried(seeded):
    from mint_litellm.control import intake_checks as checks
    from mint_litellm.control.context import Context

    world = seeded
    request_id, _ = approved_local(world)
    row = world.intake(request_id)
    ctx = Context(world.conn, INSTANCE, Operator(svc.SYSTEM_ACTOR, "admin", None))
    svc.record_check(ctx, row, 1, "inspection", checks.Outcome(
        "indeterminate", "INSPECTION_FAILED", "inspector:tools_list",
        {"detail": {"stage": "tools_list", "exit_code": 1}}))
    assert svc.retry_state(world.conn, INSTANCE, world.intake(request_id)) is None


def test_an_old_network_none_is_not_a_choice_unless_the_approver_narrowed_it():
    from mint_litellm.control import intake_checks as checks

    spec = {"index": "pypi", "name": "x", "version": "1", "command": "x", "network": "none"}
    manifest = {"platform": {"python": "3.12"}, "entry": "x:main"}
    kept = checks.local_exec_contract(spec, "a" * 64, manifest, "/usr/bin/python3")
    opened = checks.local_exec_contract(spec, "a" * 64, manifest, "/usr/bin/python3", True)
    assert kept["network"] == "none" and "network" not in opened


def test_the_pack_retry_rebuilds_the_pack_of_an_approved_request_whose_server_cannot_start(seeded):
    from types import SimpleNamespace

    from mint_litellm.control import intake_jobs

    world = seeded
    request_id, row, _ = _start_failed_after_approval(world)
    state = svc.retry_state(world.conn, INSTANCE, world.intake(request_id))
    assert (state["n"], state["limit"]) == (1, 12) and state["next"] > state["last"]
    job = SimpleNamespace(conn=world.conn, instance_id=INSTANCE, checkpoint=lambda: None)
    before = len(world.jobs("intake_run"))
    _past_retry_interval(world)
    intake_jobs.local_pack_retry(job)
    queued = world.jobs("intake_run")
    assert len(queued) == before + 2  # 다시 만들기 + 이전 승인에 Windows 묶음 더하기
    assert sorted(j["target_ref"] for j in queued[before:]) == sorted(
        [f"{request_id}/repack", f"{request_id}/winpack"])


def test_a_repack_swaps_the_approved_contract_for_one_with_the_new_pack(seeded):
    from types import SimpleNamespace

    from mint_litellm.control import intake_jobs

    world = seeded
    request_id, row, ctx = _start_failed_after_approval(world)
    approved = fetchone(world.conn, "SELECT * FROM mint.deployment_contracts"
                        " WHERE status = 'approved'")
    new = "b" * 64
    job = SimpleNamespace(conn=world.conn, instance_id=INSTANCE)
    manifest = {"platform": {"python": "3.12"}, "entry": "pyghidra_mcp.server:main"}
    intake_jobs._swap_pack(job, ctx, approved, new, manifest)
    now = fetchone(world.conn, "SELECT * FROM mint.deployment_contracts WHERE status = 'approved'")
    assert now["id"] != approved["id"] and now["pack_sha256"] == new
    assert now["exec_contract"]["pack"]["sha256"] == new
    assert world.server("pyg")["exec_contract_sha256"] == now["exec_contract_sha256"]
    assert world.intake(request_id)["decision"] == "approved"


def test_an_approved_server_gets_its_windows_pack_without_changing_the_linux_pack(
        seeded, monkeypatch):
    from types import SimpleNamespace

    from mint_litellm.control import intake_jobs, packs

    world = seeded
    request_id, row, ctx = _start_failed_after_approval(world)
    approved = fetchone(world.conn, "SELECT * FROM mint.deployment_contracts"
                        " WHERE status = 'approved'")
    assert "windows" not in approved["exec_contract"]["pack"]  # 이전에 승인된 계약
    monkeypatch.setattr(intake_jobs, "_allowlists", lambda *a: [])
    job = SimpleNamespace(conn=world.conn, instance_id=INSTANCE)
    win = "c" * 64
    monkeypatch.setattr(packs, "build_pack", lambda *a, **k: (win, {}))
    assert intake_jobs._winpack_run(job, ctx, row) is True
    now = fetchone(world.conn, "SELECT * FROM mint.deployment_contracts WHERE status = 'approved'")
    assert now["id"] != approved["id"] and now["pack_sha256"] == approved["pack_sha256"]
    assert now["exec_contract"]["pack"]["windows"] == {"sha256": win}
    assert now["exec_contract"]["pack"]["sha256"] == approved["pack_sha256"]
    assert world.server("pyg")["exec_contract_sha256"] == now["exec_contract_sha256"]
    assert world.intake(request_id)["decision"] == "approved"
    assert intake_jobs._winpack_run(job, ctx, row) is False  # 이미 있으면 다시 만들지 않는다


def test_a_missing_windows_build_is_recorded_and_a_recheck_can_fill_it_in_later(
        seeded, monkeypatch):
    from types import SimpleNamespace

    from mint_litellm.control import intake_jobs, packs

    world = seeded
    request_id, row, ctx = _start_failed_after_approval(world)
    monkeypatch.setattr(intake_jobs, "_allowlists", lambda *a: [])
    job = SimpleNamespace(conn=world.conn, instance_id=INSTANCE)

    def none(*args, **kwargs):
        raise packs.PackError("PACK_RESOLVE_FAILED")

    monkeypatch.setattr(packs, "build_pack", none)
    assert intake_jobs._winpack_run(job, ctx, row) is True
    now = fetchone(world.conn, "SELECT * FROM mint.deployment_contracts WHERE status = 'approved'")
    assert now["exec_contract"]["pack"]["windows"] == {"unavailable": True}
    assert intake_jobs._winpack_run(job, ctx, row) is False  # 같은 결과면 계약을 바꾸지 않는다
    monkeypatch.setattr(packs, "build_pack", lambda *a, **k: ("d" * 64, {}))
    assert intake_jobs._winpack_run(job, ctx, row) is True  # 재검사가 다시 만들어 채운다
    now = fetchone(world.conn, "SELECT * FROM mint.deployment_contracts WHERE status = 'approved'")
    assert now["exec_contract"]["pack"]["windows"] == {"sha256": "d" * 64}


def test_a_windows_pack_built_before_the_closure_is_rebuilt_and_a_current_one_is_left_alone(
        seeded, monkeypatch):
    from types import SimpleNamespace

    from mint_litellm.control import intake_jobs, packs

    world = seeded
    request_id, row, ctx = _start_failed_after_approval(world)
    monkeypatch.setattr(intake_jobs, "_allowlists", lambda *a: [])
    job = SimpleNamespace(conn=world.conn, instance_id=INSTANCE, checkpoint=lambda: None)
    monkeypatch.setattr(packs, "build_pack", lambda *a, **k: ("c" * 64, {}))
    assert intake_jobs._winpack_run(job, ctx, row) is True
    approved = fetchone(world.conn, "SELECT * FROM mint.deployment_contracts"
                        " WHERE status = 'approved'")

    def winpack_jobs():
        return [j for j in world.jobs("intake_run") if j["target_ref"].endswith("/winpack")]

    monkeypatch.setattr(packs, "windows_current", lambda digest: True)
    before = len(winpack_jobs())
    intake_jobs.local_pack_retry(job)
    assert len(winpack_jobs()) == before  # 현재 판본이면 건드리지 않는다
    assert intake_jobs._winpack_run(job, ctx, row) is False

    monkeypatch.setattr(packs, "windows_current", lambda digest: False)
    intake_jobs.local_pack_retry(job)
    assert len(winpack_jobs()) == before + 1  # 옛 판본이면 다시 만들기를 등록한다
    monkeypatch.setattr(packs, "build_pack", lambda *a, **k: ("e" * 64, {}))
    assert intake_jobs._winpack_run(job, ctx, row) is True
    now = fetchone(world.conn, "SELECT * FROM mint.deployment_contracts WHERE status = 'approved'")
    assert now["exec_contract"]["pack"]["windows"] == {"sha256": "e" * 64}
    assert now["pack_sha256"] == approved["pack_sha256"]  # Linux 묶음은 그대로
    assert world.intake(request_id)["decision"] == "approved"


# --- 저장소 주소로 화면에서 만드는 로컬 신청 -------------------------------------------------

SHA = "d" * 40
LOCAL_FORM = {
    "url": "https://github.com/o/ghidra-mcp", "purpose": "분석 보조", "commit": SHA,
    "command": f"uvx --from git+https://github.com/o/ghidra-mcp@{SHA} ghidra-mcp",
}


def staff_local(world, form=None, user=USER, request_id=None):
    from mint_litellm.control.services import local_intakes

    with as_login(world.url, "mint_staff") as sc, as_login(world.url, "mint_control") as control:
        sctx = staff.StaffContext(sc, control, INSTANCE, user)
        session = uuid.uuid4().hex * 2
        now = datetime.now(UTC)
        staff.start_session(sctx, session, "ab" * 32,
                            now + timedelta(minutes=30), now + timedelta(hours=1))
        return local_intakes.submit_staff(
            sctx, session, str(request_id or uuid.uuid4()), {**LOCAL_FORM, **(form or {})})


def test_a_staff_repository_request_is_a_local_request_without_a_key(world):
    request_id = uuid.uuid4()
    assert staff_local(world, request_id=request_id) == str(request_id)
    assert staff_local(world, request_id=request_id) == str(request_id)  # 재전송은 같은 신청
    row = world.intake(request_id)
    assert (row["source"], row["requested_by"], row["server_id"], row["endpoint_key_token"],
            row["provider"]) == ("endpoint", USER, "ghidra_mcp", None, "git")
    server = world.server("ghidra_mcp")
    assert (server["identity_kind"], server["status"]) == ("stdio", "pending")
    spec = fetchone(world.conn, "SELECT * FROM mint.deployment_contracts")["pack_spec"]
    assert (spec["index"], spec["version"], spec["command"]) == ("git", SHA, "ghidra-mcp")
    assert world.jobs("intake_run")[0]["target_ref"] == f"{request_id}/endpoint"
    assert world.events("intake_received")[0]["payload"]["source"] == "endpoint"


def test_a_staff_repository_request_is_guarded_like_an_endpoint_request(world):
    first = staff_local(world)
    with pytest.raises(ControlError, match="이미 진행 중"):
        staff_local(world)  # 같은 서버가 검사 중
    with pytest.raises(ControlError):
        staff_local(world, {"purpose": "다른 목적"}, request_id=first)  # 같은 식별자, 다른 본문
    for n in ("a", "b"):
        staff_local(world, {"url": f"https://github.com/o/{n}", "command": (
            f"uvx --from git+https://github.com/o/{n}@{SHA} {n}")})
    with pytest.raises(ControlError, match="3건"):
        staff_local(world, {"url": "https://github.com/o/c", "command": (
            f"uvx --from git+https://github.com/o/c@{SHA} c")})


def test_a_staff_repository_request_follows_the_normal_approval_and_withdrawal(world):
    request_id = uuid.uuid4()
    staff_local(world, request_id=request_id)
    pass_the_checks(world, request_id)
    assert world.decide(str(request_id), "approve")["decision"] == "approved"
    assert world.server("ghidra_mcp")["status"] == "approved"
    other = uuid.uuid4()
    staff_local(world, {"url": "https://github.com/o/two", "command": (
        f"uvx --from git+https://github.com/o/two@{SHA} two")}, request_id=other)
    with as_login(world.url, "mint_staff") as sc, as_login(world.url, "mint_control") as control:
        sctx = staff.StaffContext(sc, control, INSTANCE, USER)
        assert {str(r["id"]) for r in staff_intakes.listing(sctx)} == {str(request_id), str(other)}


def test_an_operator_repository_request_creates_the_same_records(world):
    from mint_litellm.control.services import local_intakes

    got = world.call(lambda ctx: local_intakes.submit_operator(ctx, "admin-1", LOCAL_FORM))
    assert got[1] is False
    row = world.intake(got[0])
    assert (row["source"], row["requested_by"], row["endpoint_key_token"]) == (
        "endpoint", "admin-1", None)
    assert fetchone(world.conn, "SELECT * FROM mint.deployment_contracts")[
        "pack_spec"]["version"] == SHA
    assert world.jobs("intake_run")[0]["target_ref"] == f"{got[0]}/endpoint"
    again = world.call(lambda ctx: local_intakes.submit_operator(ctx, "admin-1", LOCAL_FORM))
    assert again == (got[0], True)  # 진행 중인 같은 서버는 그 신청으로 안내


def test_a_new_version_replaces_my_failed_request_but_not_an_open_one(world):
    from mint_litellm.control.services import local_intakes

    def form(sha):
        return {**LOCAL_FORM, "commit": sha, "command": LOCAL_FORM["command"].replace(SHA, sha)}

    first, _ = world.call(lambda ctx: local_intakes.submit_operator(ctx, "root-user", LOCAL_FORM))
    for status in ("checking", "failed"):
        world.conn.execute("UPDATE mint.intakes SET status = %s WHERE id = %s", (status, first))
    second, existing = world.call(
        lambda ctx: local_intakes.submit_operator(ctx, "root-user", form("e" * 40)))
    assert not existing and second != first
    assert world.intake(first)["decision"] == "withdrawn"
    assert world.intake(second)["status"] == "received"
    # 실패가 아니면 대체하지 않는다
    with pytest.raises(Exception, match="다른 판본 신청이 진행 중"):
        world.call(lambda ctx: local_intakes.submit_operator(ctx, "root-user", form("f" * 40)))
    assert world.call(
        lambda ctx: local_intakes.submit_operator(ctx, "root-user", form("e" * 40))
    ) == (second, True)


# --- npm 출처: 이름@판본 + 무결성 해시 ------------------------------------------------------

INTEGRITY = "sha512-" + "A" * 86 + "=="
NPM = {"index": "npm", "name": "@o/srv", "version": "1.2.3", "integrity": INTEGRITY,
       "extras": [], "command": "srv", "argv": ["/data"]}


def test_an_npm_request_needs_an_exact_version_and_a_registry_integrity_hash(seeded):
    request_id = submit(seeded, payload(spec=NPM))
    assert str(request_id) and len(rows(seeded, "intakes")) == 1
    git = {"git": "https://github.com/o/srv", "commit": "c" * 40}
    submit(seeded, payload(server_id="srv2", spec={**NPM, **git}))  # 저장소·커밋은 선택
    bad_specs = (
        {**NPM, "integrity": None}, {**NPM, "integrity": "sha256-" + "A" * 43 + "="},
        {**NPM, "version": "^1.2.3"}, {**NPM, "version": "latest"}, {**NPM, "name": "@O/srv"},
        {**NPM, "name": "@o/a b"}, {**NPM, "commit": "main"},
        {**NPM, "git": "https://example.com/o/srv"},
        {**payload()["spec"], "integrity": INTEGRITY},  # PyPI 출처에는 쓸 수 없다
        {**payload()["spec"], "name": "@o/srv"},
    )
    for bad in bad_specs:
        fails(seeded, "MINT-INVALID", payload(server_id="srv3", spec=bad))
    assert len(rows(seeded, "intakes")) == 2


def test_an_npm_request_is_approved_without_a_pack_and_reaches_the_key_by_its_contract(seeded):
    world = seeded
    request_id = submit(world, payload(spec=NPM))
    contract = ExecContract(
        schema_version=3, executable="npx", argv=("-y", "@o/srv@1.2.3", "/data"),
        npm={"name": "@o/srv", "version": "1.2.3", "integrity": INTEGRITY, "bin": "srv"})
    world.conn.execute("UPDATE mint.deployment_contracts SET exec_contract = %s WHERE id = %s",
                       (Jsonb(contract.document()), request_id))
    pass_the_checks(world, request_id, pack=False)
    result = world.decide(str(request_id), "approve")
    assert not result.get("approval_pending") and world.server("pyg")["status"] == "approved"
    assert world.server("pyg")["exec_contract_version"] == 3
    (row,) = scope(world)
    assert row[0] == "pyg" and row[1] is None
    assert row[3]["npm"]["integrity"] == INTEGRITY and row[3]["executable"] == "npx"


def test_the_retry_job_restarts_a_request_left_checking_by_a_failed_run(seeded):
    # 검사 작업이 재시도 한도를 넘겨 실패하면 신청은 「검사 중」에 남는다(재검사도 받지 않는다).
    # 5분 재시도 작업이 다음 시도 번호로 작업을 새로 등록해, 원인이 풀리면 이어서 끝나게 한다.
    from types import SimpleNamespace

    from mint_litellm.control import intake_jobs
    from mint_litellm.control.context import Context

    world = seeded
    request_id = submit(world)
    ctx = Context(world.conn, INSTANCE, Operator(svc.SYSTEM_ACTOR, "admin", None))
    svc.begin_checking(ctx, str(request_id))
    (first,) = world.jobs("intake_run")
    world.conn.execute("UPDATE mint.jobs SET status = 'running', lease_owner = 't',"
                       " lease_until = now() + interval '1 minute' WHERE id = %s", (first["id"],))
    world.conn.execute("UPDATE mint.jobs SET status = 'failed', lease_owner = NULL,"
                       " lease_until = NULL, attempts = max_attempts WHERE id = %s", (first["id"],))
    job = SimpleNamespace(conn=world.conn, instance_id=INSTANCE, checkpoint=lambda: None)
    intake_jobs.local_pack_retry(job)
    intake_jobs.local_pack_retry(job)  # 대기 작업이 있으면 더 만들지 않는다
    runs = world.jobs("intake_run")
    assert [r["status"] for r in runs] == ["failed", "pending"]
    assert runs[1]["target_ref"] == first["target_ref"]
    assert runs[1]["idempotency_key"] == f"intake_run:{request_id}:2"


def test_deferred_block_can_be_retargeted_only_to_a_reported_tool(seeded):
    world = seeded
    intake_id = str(submit(world, payload(observed_tools=[])))
    pass_the_checks(world, intake_id, pack=False)
    result = world.decide(intake_id, "approve", blocked_tools=["static_name"])
    assert result["approval_pending"] and not rows(world, "denials")
    pass_the_checks_pack_only(world, intake_id)
    assert world.call(lambda ctx: svc.apply_deferred_approval(ctx, intake_id)) == "applied"
    approval = rows(world, "approvals")[0]
    assert approval["granted_by"] == "boss" and approval["status"] == "active"
    world.conn.execute(
        "INSERT INTO mint.endpoint_tool_lists (instance_id, server_id, key_token, tools,"
        " tools_sha256) VALUES (%s, 'pyg', %s, %s, %s)",
        (INSTANCE, KEY, Jsonb([{"name": "actual"}]), HEX))
    [item] = world.call(lambda ctx: svc.denials.mismatches(ctx, intake_id, "pyg"))
    assert item["name"] == "static_name" and item["choices"] == ["actual"]
    with pytest.raises(ControlError):
        world.call(lambda ctx: svc.denials.retarget(ctx, intake_id, "pyg", str(item["id"]), "bad"))
    world.call(lambda ctx: svc.denials.retarget(ctx, intake_id, "pyg", str(item["id"]), "actual"))
    assert not world.call(lambda ctx: svc.denials.mismatches(ctx, intake_id, "pyg"))
    assert rows(world, "approvals") == [approval]
    assert [d["tools"] for d in rows(world, "denials") if not d["lifted_at"]] == [["actual"]]


def test_local_org_movement_and_suspension_revoke_scope_without_reissuing_key(seeded):
    from mint_litellm.control.services import denials, orgs
    from mint_litellm.types.identity import SubjectType

    world = seeded
    approved_local(world, scope_type="org", scope_id="acme")
    world.call(lambda ctx: orgs.add(ctx, "beta", "다른 조직"))
    world.call(lambda ctx: orgs.bind(ctx, "acme", SubjectType.TEAM, TEAM))
    world.call(lambda ctx: orgs.bind(ctx, "acme", SubjectType.USER, USER))
    assert [r[0] for r in scope(world)] == ["pyg"]
    from mint_litellm.control.approvals import call_request

    def pending(ctx):
        return call_request(
            ctx, org_id="acme", principal_type="user", principal_id=USER, server_id="pyg",
            tool="decompile", args_fp="a" * 64, fp_key_version=1, policy_version_id=None,
            expires_in_minutes=10, requested_by=USER,
        )

    call_id = world.call(pending)
    binding = world.conn.execute(
        "SELECT id FROM mint.org_bindings WHERE subject_id=%s", (USER,)
    ).fetchone()[0]
    world.call(lambda ctx: orgs.move(ctx, "beta", SubjectType.USER, USER, str(binding)))
    assert world.conn.execute(
        "SELECT status FROM mint.call_approvals WHERE id=%s", (call_id,),
    ).fetchone() == ("cancelled",)
    assert scope(world) == []
    pause = world.call(lambda ctx: denials.deny(
        ctx, scope_type="org", scope_id="acme", server_id="pyg", tools=None,
        reason="임시 중지", org_id=None,
    ))
    world.call(lambda ctx: orgs.unbind(ctx, SubjectType.USER, USER))
    assert scope(world) == []
    world.call(lambda ctx: denials.lift(ctx, pause))
    assert [r[0] for r in scope(world)] == ["pyg"]

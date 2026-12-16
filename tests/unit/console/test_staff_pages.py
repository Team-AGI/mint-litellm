"""직원 화면: 로그인(운영자 행 없이)·세션·소속 팀·화면 11~13·거부 경우.

직원 연결은 실제 ``mint_staff_app`` 로그인으로 접속하므로 표를 직접 읽거나 쓰지 못한다.
"""

import uuid
from datetime import UTC, datetime, timedelta

import psycopg
import pytest
from console_fixtures import CONTROL_KEY, key_info, token_of
from ctl_fixtures import INSTANCE, as_login

from mint_litellm.console.core import COOKIE, STAFF_COOKIE
from mint_litellm.control import jobs, session_verify
from mint_litellm.control.litellm_admin import LiteLLMAdmin

HEX = "ab" * 32
STAFFER = "human-4"
OTHER = "human-5"
HARNESS = "sk-staff-harness"
CONSOLE = "sk-staff-console"
OTHER_KEY = "sk-other-staff"


@pytest.fixture
def sworld(world):
    """운영자가 아닌 직원 두 명(같은 조직)과 본인 확인에 필요한 정책 판본이 있는 배치."""
    for key, user in ((HARNESS, STAFFER), (CONSOLE, STAFFER), (OTHER_KEY, OTHER)):
        world.stub.own(key, user)
        world.stub.control(key, user)
    with psycopg.connect(world.admin_url) as admin:
        for user in (STAFFER, OTHER):
            admin.execute(
                "INSERT INTO mint.org_bindings (id, instance_id, org_id, subject_type,"
                " subject_id, created_by) VALUES (gen_random_uuid(), %s, 'acme', 'user', %s,"
                " 'root')",
                (INSTANCE, user),
            )
        admin.execute(
            "INSERT INTO mint.policy_versions (instance_id, id, catalog_sha256, bundle_sha256)"
            " VALUES (%s, 'v1', %s, %s)",
            (INSTANCE, HEX, HEX),
        )
    return world


def staff_login(world, key: str):
    client = world.client.__class__(
        world.app, base_url="https://testserver", follow_redirects=False
    )
    response = client.post("/staff/login", data={"key": key})
    return client, response


def logged_in(world, key: str = CONSOLE):
    client, response = staff_login(world, key)
    assert response.status_code == 303, response.text
    return client


def csrf(client) -> str:
    from mint_litellm.control.services.console_sessions import csrf_token

    return csrf_token(client.cookies[STAFF_COOKIE])


def add_confirmation(world, user=STAFFER, *, requested_key=HARNESS, tool="send_mail",
                     display=None, minutes=10, org="acme"):
    cid = uuid.uuid4()
    with psycopg.connect(world.admin_url) as admin:
        admin.execute(
            "INSERT INTO mint.self_confirmations (id, instance_id, org_id, principal_id,"
            " server_id, tool, args_fp, fp_key_version, policy_version_id, purpose,"
            " requested_by_key_token, expires_at, display)"
            " VALUES (%s, %s, %s, %s, 'srv-ok', %s, %s, 1, 'v1', '결제',"
            " %s, %s, %s::jsonb)",
            (cid, INSTANCE, org, user, tool, HEX, token_of(requested_key),
             datetime.now(UTC) + timedelta(minutes=minutes), display),
        )
    return str(cid)


def decide(client, cid: str, decision: str):
    return client.post(f"/staff/confirmations/{cid}/{decision}", data={"csrf": csrf(client)})


def status_of(world, cid: str) -> str:
    return world.query("SELECT status FROM mint.self_confirmations WHERE id = %s", cid)[0][0]


# --- 로그인·세션 ------------------------------------------------------------------------------


def test_a_human_who_is_not_an_operator_logs_in_to_the_staff_screens(sworld):
    client, response = staff_login(sworld, CONSOLE)
    assert response.status_code == 303 and response.headers["location"] == "/staff"
    cookie = response.headers["set-cookie"].lower()
    assert cookie.startswith("__host-mint_staff=")
    assert "httponly" in cookie and "secure" in cookie and "samesite=strict" in cookie
    rows = sworld.query("SELECT subject, user_id, role, operator_name, key_token"
                        " FROM mint.console_sessions")
    assert rows == [("staff", STAFFER, "staff", None, token_of(CONSOLE))]
    assert client.get("/staff").status_code == 200


def test_the_same_key_cannot_open_the_admin_console_without_an_operator_row(sworld):
    response = sworld.client.post("/login", data={"key": CONSOLE})
    assert response.status_code == 403


@pytest.mark.parametrize("key, text", [
    ("sk-unknown", "키를 확인할 수 없습니다"),
    ("", "아이디와 비밀번호를 입력하십시오"),
])
def test_staff_login_refuses_unknown_and_empty_keys(sworld, key, text):
    client, response = staff_login(sworld, key)
    assert response.status_code == 401 and text in response.text
    assert STAFF_COOKIE not in response.cookies


def test_a_service_account_key_without_a_user_cannot_log_in(sworld):
    sworld.stub.own("sk-service", None)
    _, response = staff_login(sworld, "sk-service")
    assert response.status_code == 401


def test_staff_login_writes_a_session_event_and_stores_no_plain_key(sworld):
    logged_in(sworld)
    kinds = sworld.query("SELECT kind, actor, payload->>'subject' FROM mint.events"
                         " WHERE kind LIKE 'console_session_%'")
    assert kinds == [("console_session_started", STAFFER, "staff")]
    stored = sworld.query(
        "SELECT (SELECT string_agg(t::text, ' ') FROM mint.console_sessions t) || ' ' ||"
        " (SELECT string_agg(e::text, ' ') FROM mint.events e)")[0][0]
    assert CONSOLE not in stored and token_of(CONSOLE) in stored


def test_the_staff_cookie_does_not_open_admin_pages_or_the_api(sworld):
    client = logged_in(sworld)
    session_id = client.cookies[STAFF_COOKIE]
    for path in ("/", "/servers", "/approvals", "/ledger", "/admin"):
        response = client.get(path)
        assert response.status_code == 303 and response.headers["location"] == "/login"
    assert client.get("/api/v1/servers").status_code == 401
    forged = client.__class__(sworld.app, base_url="https://testserver", follow_redirects=False)
    forged.cookies.set(COOKIE, session_id)
    assert forged.get("/").status_code == 303
    assert forged.get("/api/v1/servers").status_code == 401


def test_the_admin_cookie_does_not_open_staff_screens(sworld):
    admin = sworld.session_client("admin")
    session_id = admin.cookies[COOKIE]
    assert admin.get("/staff").status_code == 303
    admin.cookies.set(STAFF_COOKIE, session_id)
    response = admin.get("/staff")
    assert response.status_code == 303 and response.headers["location"] == "/login"


def test_logout_revokes_the_staff_session_and_records_it(sworld):
    client = logged_in(sworld)
    response = client.post("/staff/logout", data={"csrf": csrf(client)})
    assert response.status_code == 303 and response.headers["location"] == "/login"
    assert client.get("/staff").status_code == 303
    ended = sworld.query("SELECT actor FROM mint.events WHERE kind = 'console_session_ended'")
    assert ended == [(STAFFER,)]


def test_a_staff_request_without_a_csrf_token_is_refused(sworld):
    client = logged_in(sworld)
    cid = add_confirmation(sworld, requested_key=HARNESS)
    assert client.post(f"/staff/confirmations/{cid}/reject").status_code == 403
    assert status_of(sworld, cid) == "pending"


# --- 소속 팀 ----------------------------------------------------------------------------------


def test_teams_come_from_the_key_info_only_never_from_the_user_info_or_the_request(sworld):
    sworld.stub.own("sk-team", STAFFER, team_id="team-key")
    sworld.stub.routes[("/user/info", "sk-team", None)] = (
        200, {"user_id": STAFFER, "keys": [], "user_info": {
            "user_id": STAFFER, "user_role": "internal_user", "teams": ["team-user", 7]}})
    logged_in(sworld, "sk-team")
    teams = sworld.query("SELECT team_ids FROM mint.console_sessions")[0][0]
    assert teams == ["team-key"]


def test_a_key_without_a_team_has_an_empty_team_list(sworld):
    logged_in(sworld)
    assert sworld.query("SELECT team_ids FROM mint.console_sessions") == [([],)]


def test_session_verification_refreshes_the_teams_of_a_staff_session(sworld):
    logged_in(sworld)
    sworld.stub.control(CONSOLE, STAFFER, team_id="team-new")
    run_verify(sworld)
    assert sworld.query("SELECT team_ids FROM mint.console_sessions") == [(["team-new"],)]


def test_every_verification_replaces_the_team_list_including_removal_and_a_new_owner_ends_it(
    sworld
):
    client = logged_in(sworld)
    for team, expected in (("team-a", ["team-a"]), ("team-b", ["team-b"]), (None, [])):
        sworld.stub.control(CONSOLE, STAFFER, **({"team_id": team} if team else {}))
        run_verify(sworld)
        assert sworld.query("SELECT team_ids FROM mint.console_sessions") == [(expected,)]
    body = key_info("someone-else")
    body["key"] = token_of(CONSOLE)
    sworld.stub.routes[("/key/info", CONTROL_KEY, token_of(CONSOLE))] = (200, body)
    run_verify(sworld)  # 키 소유자가 바뀌면 세션을 폐기한다
    assert sworld.query("SELECT revoked_at IS NOT NULL FROM mint.console_sessions") == [(True,)]
    assert client.get("/staff").status_code == 303


def test_session_verification_revokes_a_staff_session_of_a_blocked_key(sworld):
    client = logged_in(sworld)
    sworld.stub.control(CONSOLE, STAFFER, blocked=True)
    run_verify(sworld)
    assert sworld.query("SELECT revoked_at IS NOT NULL FROM mint.console_sessions") == [(True,)]
    assert client.get("/staff").status_code == 303


def run_verify(world):
    conn = as_login(world.admin_url, "mint_worker")
    conn.autocommit = True
    try:
        litellm = LiteLLMAdmin(world.stub.url, CONTROL_KEY)
        session_verify.run(jobs.JobContext(conn, INSTANCE, {}, None, litellm))
    finally:
        conn.close()



# --- 11 사용 가능한 서버·도구 -------------------------------------------------------------------


def add_approval(world, scope_type, scope_id, tools=("echo", "ping"), server_id="srv-ok",
                 org_id="acme", consent=False):
    """``consent``: 승인 조건에 동의 요구를 건다(기본 서버는 동의 없이 쓴다)."""
    relation = world.query(
        "SELECT id FROM mint.usage_relations WHERE server_id = %s AND org_id = %s",
        server_id, org_id)[0][0]
    world.query(
        "INSERT INTO mint.approvals (id, instance_id, org_id, relation_id, class, server_id,"
        " tools, scope_type, scope_id, valid_from, valid_until, basis, granted_by, requested_by,"
        " status) VALUES (gen_random_uuid(), %s, %s, %s, 'standard', %s, %s, %s, %s, now(),"
        " now() + interval '30 days', '{}', 'admin', 'x', 'active')"
        if not consent else
        "INSERT INTO mint.approvals (id, instance_id, org_id, relation_id, class, server_id,"
        " tools, scope_type, scope_id, valid_from, valid_until, basis, granted_by, requested_by,"
        " status, conditions) VALUES (gen_random_uuid(), %s, %s, %s, 'standard', %s, %s, %s, %s,"
        " now(), now() + interval '30 days', '{}', 'admin', 'x', 'active',"
        " '{\"require_consent\": true}')",
        INSTANCE, org_id, relation, server_id, list(tools), scope_type, scope_id)


TEAM_USER = "human-6"
TEAM_KEY = "sk-team-user"


def team_world(world):
    """팀에만 묶인 직원(조직 beta): 사용자 바인딩이 없고 키 정보에 팀이 있다."""
    world.stub.own(TEAM_KEY, TEAM_USER, team_id="team-x")
    world.stub.control(TEAM_KEY, TEAM_USER, team_id="team-x")
    world.stub.own("sk-teamless", TEAM_USER)
    world.stub.control("sk-teamless", TEAM_USER)
    with psycopg.connect(world.admin_url) as admin:
        admin.execute("INSERT INTO mint.orgs (instance_id, org_id, name) VALUES (%s, 'beta',"
                      " 'beta사')", (INSTANCE,))
        admin.execute(
            "INSERT INTO mint.org_bindings (id, instance_id, org_id, subject_type, subject_id,"
            " created_by) VALUES (gen_random_uuid(), %s, 'beta', 'team', 'team-x', 'root')",
            (INSTANCE,))
        admin.execute(
            "INSERT INTO mint.usage_relations (id, instance_id, org_id, purpose, server_id)"
            " VALUES (gen_random_uuid(), %s, 'beta', '업무', 'srv-ok')", (INSTANCE,))


def test_the_server_screen_lists_servers_with_the_tools_approved_for_this_user(sworld):
    add_approval(sworld, "user", STAFFER, tools=("echo",))
    add_approval(sworld, "user", OTHER, tools=("secret_tool",))
    add_approval(sworld, "org", "acme", tools=("ping",))
    page = logged_in(sworld).get("/staff")
    assert page.status_code == 200
    assert "내 MCP 서버" in page.text and "srv-ok" in page.text
    assert "echo, ping" in page.text and "secret_tool" not in page.text
    assert "srv-wait" not in page.text
    assert 'class="catalog-card"' in page.text and "서버 보기" in page.text


def test_a_staff_member_without_an_organization_sees_an_empty_screen(sworld):
    sworld.stub.own("sk-loner", "human-7")
    sworld.stub.control("sk-loner", "human-7")
    page = logged_in(sworld, "sk-loner").get("/staff")
    assert page.status_code == 200 and "쓸 수 있는 MCP 서버가 없습니다" in page.text
    assert "srv-ok" not in page.text


def test_a_team_bound_staff_member_sees_the_servers_of_the_team_organization(sworld):
    team_world(sworld)
    add_approval(sworld, "team", "team-x", tools=("deploy",), org_id="beta")
    add_approval(sworld, "team", "team-y", tools=("other_team_tool",), org_id="beta")
    page = logged_in(sworld, TEAM_KEY).get("/staff")
    assert "beta사" in page.text and "deploy" in page.text and "other_team_tool" not in page.text
    assert "A사" not in page.text


def test_a_key_scoped_approval_is_shown_only_to_that_key(sworld):
    add_approval(sworld, "key", token_of(CONSOLE), tools=("key_only",))
    assert "key_only" in logged_in(sworld, CONSOLE).get("/staff").text
    assert "key_only" not in logged_in(sworld, HARNESS).get("/staff").text


# --- 12 본인 확인 요청 ------------------------------------------------------------------------


def test_the_confirmation_screen_lists_only_own_pending_requests_in_korean(sworld):
    mine = add_confirmation(sworld, display='{"받는 사람": "a@example.com"}')
    theirs = add_confirmation(sworld, OTHER, requested_key=OTHER_KEY, tool="their_tool")
    page = logged_in(sworld).get("/staff/confirmations")
    assert page.status_code == 200
    assert mine in page.text and theirs not in page.text and "their_tool" not in page.text
    assert "확인 대기" in page.text and "결제" in page.text
    assert "받는 사람" in page.text and "a@example.com" in page.text
    for english in ("pending", "confirmed", "rejected"):
        assert english not in page.text.replace("tab=pending", "")


def test_a_different_key_confirms_the_request(sworld):
    cid = add_confirmation(sworld, display='{"받는 사람": "a@example.com"}')
    client = logged_in(sworld, CONSOLE)
    response = decide(client, cid, "confirm")
    assert response.status_code == 303 and "ok=staff_confirmed" in response.headers["location"]
    assert response.headers["location"].count("?") == 1  # 물음표를 두 번 쓰지 않는다
    assert status_of(sworld, cid) == "confirmed"
    row = sworld.query("SELECT confirmed_by_user_id, confirmed_by_key_token"
                       " FROM mint.self_confirmations WHERE id = %s", cid)[0]
    assert row == (STAFFER, token_of(CONSOLE))
    events = sworld.query("SELECT kind, actor, payload->>'kind' FROM mint.events"
                          " WHERE kind = 'call_approval_approved'")
    assert events == [("call_approval_approved", STAFFER, "confirmation")]
    after = client.get("/staff/confirmations")
    assert "확인됨" in after.text and "a@example.com" in after.text


def test_the_same_key_as_the_call_cannot_confirm_but_can_reject(sworld):
    cid = add_confirmation(sworld, requested_key=CONSOLE)
    client = logged_in(sworld, CONSOLE)
    page = client.get("/staff/confirmations")
    assert "다른 키로 로그인해야 합니다" in page.text and "disabled" in page.text
    refused = decide(client, cid, "confirm")
    assert refused.status_code == 403 and "다른 키로 로그인하십시오" in refused.text
    assert status_of(sworld, cid) == "pending"
    assert decide(client, cid, "reject").status_code == 303
    assert status_of(sworld, cid) == "rejected"


def test_reject_and_cancel_clear_the_display_and_leave_no_value_in_events(sworld):
    first = add_confirmation(sworld, display='{"비밀 값": "SECRET-ONE"}')
    second = add_confirmation(sworld, tool="other_tool", display='{"비밀 값": "SECRET-TWO"}')
    client = logged_in(sworld, CONSOLE)
    assert decide(client, first, "reject").status_code == 303
    assert decide(client, second, "confirm").status_code == 303
    assert decide(client, second, "cancel").status_code == 303
    assert sworld.query("SELECT display FROM mint.self_confirmations"
                        " WHERE id IN (%s, %s)", first, second) == [(None,), (None,)]
    page = client.get("/staff/confirmations")
    assert "SECRET" not in page.text and "취소됨" in page.text and "거절됨" in page.text
    everything = sworld.query("SELECT string_agg(e::text, ' ') FROM mint.events e")[0][0]
    assert "SECRET" not in everything


def test_a_decided_confirmation_cannot_be_decided_again(sworld):
    cid = add_confirmation(sworld)
    client = logged_in(sworld, CONSOLE)
    assert decide(client, cid, "reject").status_code == 303
    again = decide(client, cid, "confirm")
    assert again.status_code == 409 and status_of(sworld, cid) == "rejected"


def test_an_expired_confirmation_shows_as_expired_and_cannot_be_confirmed(sworld):
    cid = add_confirmation(sworld, minutes=-1)
    client = logged_in(sworld, CONSOLE)
    page = client.get("/staff/confirmations")
    assert "만료" in page.text and "확인할 요청이 없습니다" in page.text
    response = decide(client, cid, "confirm")
    assert response.status_code == 409 and status_of(sworld, cid) == "pending"


def test_another_users_confirmation_cannot_be_decided(sworld):
    theirs = add_confirmation(sworld, OTHER, requested_key=OTHER_KEY)
    client = logged_in(sworld, CONSOLE)
    for decision in ("confirm", "reject", "cancel"):
        assert decide(client, theirs, decision).status_code == 404
    assert status_of(sworld, theirs) == "pending"
    assert decide(client, str(uuid.uuid4()), "confirm").status_code == 404
    assert decide(client, "not-a-uuid", "confirm").status_code == 400
    assert decide(client, theirs, "explode").status_code == 404


def test_a_team_bound_staff_member_confirms_and_a_teamless_login_is_refused(sworld):
    team_world(sworld)
    cid = add_confirmation(sworld, TEAM_USER, requested_key=HARNESS, org="beta")
    teamless = logged_in(sworld, "sk-teamless")
    assert decide(teamless, cid, "confirm").status_code == 403
    assert status_of(sworld, cid) == "pending"
    member = logged_in(sworld, TEAM_KEY)
    assert decide(member, cid, "confirm").status_code == 303
    assert status_of(sworld, cid) == "confirmed"
    assert decide(member, cid, "cancel").status_code == 303
    assert status_of(sworld, cid) == "cancelled"


def test_a_revoked_session_cannot_decide(sworld):
    cid = add_confirmation(sworld)
    client = logged_in(sworld, CONSOLE)
    sworld.query("UPDATE mint.console_sessions SET revoked_at = now()")
    assert decide(client, cid, "confirm").status_code == 303
    assert status_of(sworld, cid) == "pending"


def test_a_long_display_value_is_clipped_to_256_characters_on_screen(sworld):
    add_confirmation(sworld, display='{"본문": "' + "x" * 300 + '"}')
    page = logged_in(sworld).get("/staff/confirmations")
    assert "x" * 256 + "…" in page.text and "x" * 257 not in page.text


def test_display_values_are_escaped(sworld):
    add_confirmation(sworld, display='{"<b>키</b>": "<script>alert(1)</script>"}')
    page = logged_in(sworld).get("/staff/confirmations")
    assert "<script>alert" not in page.text and "&lt;script&gt;" in page.text


# --- 13 동의 관리와 내 기록 -------------------------------------------------------------------


def grant(client, **overrides):
    data = {"csrf": csrf(client), "target": "acme|srv-ok", "purpose": "고객 응대",
            "data_scope": "이메일 주소", "text_version": "v1", "valid_days": "30"}
    data.update(overrides)
    return client.post("/staff/consents", data=data)


def consents_of(world, user=STAFFER):
    return world.query("SELECT id, source, purpose, data_scope, text_version, revoked_at,"
                       " registered_by FROM mint.consents WHERE human_user_id = %s", user)


def test_a_staff_member_grants_a_purpose_consent_for_themselves(sworld):
    client = logged_in(sworld)
    response = grant(client)
    assert response.status_code == 303 and "ok=consent_given" in response.headers["location"]
    (row,) = consents_of(sworld)
    assert row[1:5] == ("self_service", "고객 응대", "이메일 주소", "v1")
    assert row[5] is None and row[6] == STAFFER
    kinds = sworld.query("SELECT kind, actor FROM mint.events WHERE kind = 'consent_granted'")
    assert kinds == [("consent_granted", STAFFER)]
    page = client.get("/staff")
    assert "동의함" in page.text
    drawer = client.get("/staff?open=acme%7Csrv-ok")
    assert "고객 응대" in drawer.text and "이메일 주소" in drawer.text and "유효" in drawer.text
    assert "동의 부여" in client.get("/staff?tab=records").text


def test_the_consent_screen_shows_the_consent_text_and_the_maximum_period(sworld):
    add_approval(sworld, "user", STAFFER, tools=("echo",), consent=True)
    page = logged_in(sworld).get("/staff?open=acme%7Csrv-ok")
    assert "철회할 수 있습니다" in page.text
    assert 'max="90"' in page.text and 'name="text_version" value="v1"' in page.text


@pytest.mark.parametrize("override, text", [
    ({"valid_days": "91"}, "1일에서 90일"),
    ({"valid_days": "0"}, "1일에서 90일"),
    ({"text_version": "v0"}, "동의 문구"),
    ({"target": "beta|srv-ok"}, "활성 상태의 조직"),
    ({"target": "acme|srv-wait"}, "승인된 서버가 아니어서"),
    ({"target": "acme|nothing"}, "이용 관계"),
])
def test_consent_requests_outside_the_limits_are_refused(sworld, override, text):
    client = logged_in(sworld)
    response = grant(client, **override)
    assert response.status_code in (400, 403), response.text
    assert text in response.text
    assert consents_of(sworld) == []


def test_an_empty_purpose_is_refused(sworld):
    response = grant(logged_in(sworld), purpose="")
    assert response.status_code == 400 and consents_of(sworld) == []


def test_the_consent_limit_comes_from_the_settings_not_the_request(sworld):
    client = sworld.client_with(staff_consent_max_days=7)
    client.post("/staff/login", data={"key": CONSOLE})
    assert grant(client, valid_days="8").status_code == 400
    assert grant(client, valid_days="7").status_code == 303


def test_consent_can_be_withdrawn_and_cannot_be_withdrawn_twice(sworld):
    client = logged_in(sworld)
    grant(client)
    cid = str(consents_of(sworld)[0][0])
    response = client.post(f"/staff/consents/{cid}/revoke", data={"csrf": csrf(client)})
    assert response.status_code == 303 and "ok=consent_withdrawn" in response.headers["location"]
    assert consents_of(sworld)[0][5] is not None
    assert "철회됨" in client.get("/staff?open=acme%7Csrv-ok").text
    assert "동의 철회" in client.get("/staff?tab=records").text
    again = client.post(f"/staff/consents/{cid}/revoke", data={"csrf": csrf(client)})
    assert again.status_code == 403


def test_another_users_consent_is_not_listed_or_withdrawable(sworld):
    other = logged_in(sworld, OTHER_KEY)
    grant(other, purpose="타인 동의")
    cid = str(consents_of(sworld, OTHER)[0][0])
    mine = logged_in(sworld, CONSOLE)
    assert "타인 동의" not in mine.get("/staff?open=acme%7Csrv-ok").text
    response = mine.post(f"/staff/consents/{cid}/revoke", data={"csrf": csrf(mine)})
    assert response.status_code == 403
    assert consents_of(sworld, OTHER)[0][5] is None


def test_a_team_bound_staff_member_grants_consent_only_in_the_team_organization(sworld):
    team_world(sworld)
    member = logged_in(sworld, TEAM_KEY)
    assert grant(member, target="beta|srv-ok").status_code == 303
    assert grant(member, target="acme|srv-ok").status_code == 403
    teamless = logged_in(sworld, "sk-teamless")
    assert grant(teamless, target="beta|srv-ok").status_code == 403
    assert [r[2] for r in consents_of(sworld, TEAM_USER)] == ["고객 응대"]


def test_the_record_section_lists_only_own_events_with_korean_names(sworld):
    cid = add_confirmation(sworld)
    other = add_confirmation(sworld, OTHER, requested_key=OTHER_KEY)
    mine = logged_in(sworld, CONSOLE)
    decide(mine, cid, "confirm")
    grant(mine)
    other_client = logged_in(sworld, OTHER_KEY)
    decide(other_client, other, "reject")
    grant(other_client, purpose="타인 동의")
    page = mine.get("/staff?tab=records")
    assert "본인 확인 확정" in page.text and "동의 부여" in page.text
    assert "직원 화면 로그인" in page.text
    assert "본인 확인 거절" not in page.text
    for english in ("consent_granted", "call_approval", "console_session"):
        assert english not in page.text


def test_signing_in_works_while_an_expired_staff_cookie_is_still_in_the_browser(sworld):
    client = logged_in(sworld)
    sworld.query("UPDATE mint.console_sessions SET revoked_at = now()")
    assert client.get("/staff").status_code == 303
    response = client.post("/staff/login", data={"key": CONSOLE})
    assert response.status_code == 303 and response.headers["location"] == "/staff"
    assert client.get("/staff").status_code == 200


def test_a_denied_tool_or_server_is_not_listed_as_usable(sworld):
    add_approval(sworld, "user", STAFFER, tools=("echo", "ping"))
    deny = ("INSERT INTO mint.denials (id, instance_id, org_id, scope_type, scope_id, server_id,"
            " tools, reason, created_by) VALUES (gen_random_uuid(), %s, NULL, 'user', %s,"
            " 'srv-ok', %s, '시험', 'admin')")
    sworld.query(deny, INSTANCE, STAFFER, ["ping"])
    page = logged_in(sworld).get("/staff")
    assert "echo" in page.text and "ping" not in page.text
    sworld.query("UPDATE mint.denials SET lifted_at = now(), lifted_by = 'admin'")
    assert "echo, ping" in logged_in(sworld).get("/staff").text
    sworld.query("INSERT INTO mint.denials (id, instance_id, scope_type, scope_id, server_id,"
                 " reason, created_by) VALUES (gen_random_uuid(), %s, 'server', 'srv-ok',"
                 " 'srv-ok', '시험', 'admin')",
                 INSTANCE)
    page = logged_in(sworld).get("/staff")
    assert "쓸 수 있는 MCP 서버가 없습니다" in page.text


def test_a_server_without_any_approval_for_the_user_is_not_listed_as_usable(sworld):
    page = logged_in(sworld).get("/staff")
    assert "쓸 수 있는 MCP 서버가 없습니다" in page.text
    # 쓸 수 있는 서버 카드는 없고, 조직에서 쓰는 서버로만 이름과 「사용 요청」이 보인다.
    assert "MCP 서버 보기" not in page.text and "동의 확인" not in page.text
    assert "조직에서 쓰는 서버" in page.text and "사용 요청" in page.text


def test_revoking_a_users_operator_sessions_leaves_their_staff_session_alone(sworld):
    from mint_litellm.control.services import console_sessions

    sworld.stub.own("sk-both", "human-1")
    sworld.stub.control("sk-both", "human-1")
    staff_client_ = logged_in(sworld, "sk-both")
    admin = sworld.session_client("admin")
    with psycopg.connect(sworld.admin_url) as conn:
        count = console_sessions.revoke_user_sessions(
            conn, INSTANCE, "human-1", actor="root", reason="operator_changed")
    assert count == 1
    assert admin.get("/").status_code == 303
    assert staff_client_.get("/staff").status_code == 200
    ended = sworld.query("SELECT payload->>'subject' FROM mint.events"
                         " WHERE kind = 'console_session_ended'")
    assert ended == [("admin",)]


def test_a_staff_session_starts_with_its_team_list_in_one_statement(sworld):
    sworld.stub.own("sk-team2", STAFFER, team_id="team-z")
    logged_in(sworld, "sk-team2")
    assert sworld.query("SELECT team_ids FROM mint.console_sessions") == [(["team-z"],)]


def test_staff_pages_are_not_kept_in_the_browser_history_cache(sworld):
    add_confirmation(sworld, display='{"받는 사람": "a@example.com"}')
    client = logged_in(sworld)
    for path in ("/staff", "/staff/confirmations", "/staff?tab=records"):
        response = client.get(path)
        assert 'hx-history="false"' in response.text, path
        assert response.headers["cache-control"] == "no-store", path


def test_the_record_section_never_shows_operator_actions_with_the_same_name(sworld):
    def event(kind, source_key, payload="{}", actor=STAFFER):
        sworld.query(
            "INSERT INTO mint.events (event_id, instance_id, kind, source_key, actor, payload)"
            " VALUES (gen_random_uuid(), %s, %s, %s, %s, %s::jsonb)",
            INSTANCE, kind, source_key, actor, payload)

    event("approval_granted", f"approval:{uuid.uuid4()}:1:approval_granted")
    event("server_suspended", f"server:{uuid.uuid4()}:2:server_suspended")
    event("call_approval_approved", f"call_approval:{uuid.uuid4()}:2:call_approval_approved")
    event("consent_granted", f"consent:{uuid.uuid4()}:1:consent_granted")
    event("console_session_started", f"console_session:{'44' * 32}:1:console_session_started",
          '{"subject": "admin"}')
    records = logged_in(sworld).get("/staff?tab=records").text.split('aria-label="탭"', 1)[1]
    for label in ("승인", "서버 중지", "동의 부여", "콘솔 로그인"):
        assert label not in records, label
    assert "직원 화면 로그인" in records


# --- 14 단말 설치 -----------------------------------------------------------------------------


class KitIssuer:
    """키 발급 클라이언트 대역."""

    def __init__(self):
        self.made, self.deleted = [], []

    def generate_kit_key(self, *, user_id, team_id, alias, permission=None):
        self.made.append((user_id, team_id, alias))
        return f"sk-kit-{alias}"

    def delete_kit_keys(self, aliases):
        self.deleted.append(list(aliases))


@pytest.fixture
def kits(sworld):
    """승인된 로컬 서버 하나가 있고 키 발급이 설정된 배치."""
    import dataclasses

    from ctl_fixtures import make_ctx

    from mint_litellm.control import relations, servers
    from mint_litellm.types.exec_contract import ExecContract

    contract = ExecContract(
        executable="/usr/bin/node", argv=["/opt/srv/index.js"], executable_sha256="ab" * 32
    )
    with psycopg.connect(sworld.admin_url) as admin:
        servers.register_local(make_ctx(admin), "local-1", contract)
        admin.execute("UPDATE mint.servers SET status = 'approved' WHERE server_id = 'local-1'")
        relations.add(make_ctx(admin), "acme", "local-1", "ops", None)
    add_approval(sworld, "user", STAFFER, tools=("read_file",), server_id="local-1")
    issuer = KitIssuer()
    sworld.stub.own(CONSOLE, STAFFER, team_id="team-a")  # 세션의 첫 팀이 키에 걸린다.
    sworld.app.state.config = dataclasses.replace(
        sworld.config, kit_issuer=issuer, endpoint_url="https://mint.test",
        endpoint_routes=True,
    )
    sworld.issuer = issuer
    return sworld


def download(client):
    return client.post("/staff/endpoint/kit", data={"csrf": csrf(client)})


def unpack(response):
    import io
    import json
    import tarfile

    with tarfile.open(fileobj=io.BytesIO(response.content), mode="r:gz") as bundle:
        return json.loads(bundle.extractfile("mint-kit/kit.json").read())


def test_the_download_hands_out_a_kit_with_the_users_own_key_and_the_approved_servers(kits):
    client = logged_in(kits)
    response = download(client)
    assert response.status_code == 200
    assert response.headers["content-type"] == "application/gzip"
    assert "mint-kit.tar.gz" in response.headers["content-disposition"]
    config = unpack(response)
    (user, team, alias), (mcp_user, mcp_team, mcp_alias) = kits.issuer.made
    assert (user, team) == (STAFFER, "team-a") and config["key"] == f"sk-kit-{alias}"
    # 게이트웨이 MCP 전용 키는 같은 사용자·팀에 결속되고 설치 키로만 복원된다.
    assert (mcp_user, mcp_team) == (STAFFER, "team-a") and mcp_alias.startswith("mint-kit-mcp-")
    assert "gateway_key" not in config and config["gateway_relay"]
    from mint_litellm.endpoint import relay

    ((sealed, token),) = kits.query(
        "SELECT mcp_key_sealed, mcp_key_token FROM mint.endpoint_installs"
    )
    assert token == token_of(f"sk-kit-{mcp_alias}")
    assert relay.recover(kits.config.instance_id, config["key"], sealed, token) == (
        f"sk-kit-{mcp_alias}"
    )
    assert config["gateway"] == {"name": "litellm_gateway", "url": "https://mint.test/mcp"}
    assert kits.query("SELECT mcp_key_alias FROM mint.endpoint_installs") == [(mcp_alias,)]
    assert config["decide_url"] == "https://mint.test" and list(config["servers"]) == ["local-1"]
    ((stored_token, owner, stored_alias),) = kits.query(
        "SELECT key_token, user_id, key_alias FROM mint.endpoint_installs")
    assert (stored_token, owner, stored_alias) == (token_of(config["key"]), STAFFER, alias)


def test_a_kit_carries_only_the_local_servers_approved_for_that_staff_member(kits):
    assert list(unpack(download(logged_in(kits)))["servers"]) == ["local-1"]
    assert list(unpack(download(logged_in(kits, OTHER_KEY)))["servers"]) == []


def test_a_second_download_is_another_pc_and_the_first_stays_connected(kits):
    first = download(logged_in(kits))
    other = download(logged_in(kits, OTHER_KEY))
    second = download(logged_in(kits))
    assert first.status_code == other.status_code == second.status_code == 200
    assert kits.issuer.deleted == []  # 같은 PC 재설치는 설치 묶음이 옛 키로 제거를 알린다
    rows = kits.query(
        "SELECT user_id, revoked_at IS NOT NULL FROM mint.endpoint_installs ORDER BY issued_at")
    assert rows == [(STAFFER, False), (OTHER, False), (STAFFER, False)]


def test_a_one_line_command_is_redeemed_once_and_swaps_the_key(kits):
    import base64
    import io
    import json
    import tarfile

    client = logged_in(kits)
    page = client.post("/staff/endpoint/code", data={"csrf": csrf(client)}).text
    assert "curl -fsSL" in page and "irm " in page and "kit-confirm" not in page
    url = page.split("curl -fsSL ")[1].split(" | sh")[0]
    path = url.replace("https://testserver", "")
    anonymous = kits.client.__class__(kits.app, base_url="https://testserver")
    script = anonymous.get(path)
    assert script.status_code == 200 and "MINT_KIT" in script.text
    payload = script.text.split("<<'MINT_KIT'")[1].split("\n",1)[1].rsplit("\nMINT_KIT",1)[0]
    with tarfile.open(fileobj=io.BytesIO(base64.b64decode(payload)), mode="r:gz") as bundle:
        config = json.loads(bundle.extractfile("mint-kit/kit.json").read())
    assert config["key"].startswith("sk-kit-") and config["harnesses"] == [
        "claude", "codex", "cursor", "grok"]
    # 한 번만 쓴다. 스크립트 요청의 실패는 curl이 숨기지 않게 읽을 수 있는 한 줄로 돌려준다.
    again = anonymous.get(path)
    assert again.status_code == 200 and again.text.startswith("echo ")
    assert "설치 코드가 없거나" in anonymous.get("/kit/nope/install.sh").text
    assert anonymous.get("/kit/nope/kit.tar.gz").status_code == 404
    kits.query("UPDATE mint.kit_codes SET used_at = NULL, expires_at = now() - interval '1s'")
    assert "설치 코드가 없거나" in anonymous.get(path).text  # 만료


def test_the_staff_header_shows_the_email_not_the_user_id(kits):
    client = logged_in(kits)
    kits.query("UPDATE mint.directory_users SET email = 'staff@acme.test'")
    page = client.get("/staff/endpoint").text
    assert 'class="who">staff@acme.test<' in page and f'class="who">{STAFFER}<' not in page


def test_the_page_shows_the_managed_and_the_unmanaged_state_in_korean(kits):
    client = logged_in(kits)
    download(client)
    page = client.get("/staff/endpoint").text
    assert "보고 전" in page
    assert "team-a" in client.get("/staff/endpoint").text
    kits.query("UPDATE mint.endpoint_installs SET install_mode = 'user', kit_version = 'k',"
               " claude_version = '2.1.0', mcp_servers = '[\"local-1\"]', reported_at = now()")
    page = client.get("/staff/endpoint").text
    assert "관리되지 않음" in page and "2.1.0" in page and "local-1" in page
    assert "게이트웨이, local-1" in page  # 게이트웨이 키도 서버 열에
    for enum in ("managed", "pending", "removed", "revoked"):
        assert enum not in page
    admin = kits.session_client("admin")
    table = admin.get("/endpoints").text
    assert "관리되지 않음" in table and STAFFER in table and "team-a" in table
    api = admin.get("/api/v1/endpoint/installs").json()["items"]
    assert [(r["user_id"], r["state"]) for r in api] == [(STAFFER, "user")]


def test_only_the_owner_sees_the_rows_and_revoking_disconnects_the_devices(kits):
    client = logged_in(kits)
    download(client)
    assert "보고 전" not in logged_in(kits, OTHER_KEY).get("/staff/endpoint").text
    response = client.post("/staff/endpoint/revoke", data={"csrf": csrf(client)})
    assert response.status_code == 303 and response.headers["location"].endswith("ok=kit_revoked")
    assert kits.issuer.deleted == [[kits.issuer.made[0][2], kits.issuer.made[1][2]]]
    assert "연결 해제" in client.get("/staff/endpoint").text
    again = client.post("/staff/endpoint/revoke", data={"csrf": csrf(client)})
    assert again.status_code == 400 and "해제할 단말 연결이 없습니다" in again.text


def test_without_key_issuance_or_approved_servers_there_is_no_kit(sworld):
    client = logged_in(sworld)
    refused = download(client)
    assert refused.status_code == 503 and "관리자가 준비 중입니다" in refused.text
    assert "MINT_" not in refused.text  # 직원에게 설정 이름을 보이지 않는다
    assert sworld.query("SELECT count(*) FROM mint.endpoint_installs") == [(0,)]
    import dataclasses

    sworld.app.state.config = dataclasses.replace(
        sworld.config, kit_issuer=KitIssuer(), endpoint_routes=True
    )
    unreachable = download(client)  # 단말이 부를 주소가 없으면 묶음을 내주지 않는다
    assert unreachable.status_code == 503 and "관리자가 준비 중입니다" in unreachable.text
    sworld.app.state.config = dataclasses.replace(
        sworld.app.state.config, endpoint_url="https://mint.test"
    )
    empty = download(client)  # 승인된 로컬 서버가 없어도 게이트웨이 항목·키만으로 묶음을 받는다.
    assert empty.status_code == 200 and empty.headers["content-type"] == "application/gzip"


def test_a_kit_is_refused_politely_while_the_endpoint_routes_are_off(kits):
    import dataclasses

    kits.app.state.config = dataclasses.replace(kits.app.state.config, endpoint_routes=False)
    refused = download(logged_in(kits))
    assert refused.status_code == 503 and "관리자가 준비 중입니다" in refused.text
    assert kits.issuer.made == []


def test_the_download_needs_a_staff_session_and_a_csrf_token(kits):
    client = logged_in(kits)
    assert client.post("/staff/endpoint/kit").status_code == 403
    anonymous = kits.client.__class__(
        kits.app, base_url="https://testserver", follow_redirects=False
    )
    assert anonymous.post("/staff/endpoint/kit").status_code in (303, 403)
    assert kits.issuer.made == []


def test_the_download_follows_the_chosen_system_and_tool(kits):
    import io
    import json
    import zipfile

    client = logged_in(kits)
    response = client.post(
        "/staff/endpoint/kit", data={"csrf": csrf(client), "platform": "windows", "harness": "all"}
    )
    assert response.status_code == 200 and response.headers["content-type"] == "application/zip"
    assert "mint-kit.zip" in response.headers["content-disposition"]
    with zipfile.ZipFile(io.BytesIO(response.content)) as bundle:
        config = json.loads(bundle.read("mint-kit/kit.json"))
        assert "mint-kit/install.ps1" in bundle.namelist()
    assert config["harnesses"] == ["claude", "codex", "cursor", "grok"]
    assert list(config["servers"]) == ["local-1"]
    for bad in ({"platform": "macos"}, {"harness": "vim"}):
        refused = client.post("/staff/endpoint/kit", data={"csrf": csrf(client), **bad})
        assert refused.status_code == 400
    # 잘못된 요청은 키를 발급하지 않는다(설치 키와 게이트웨이 키 한 쌍뿐).
    assert len(kits.issuer.made) == 2


# --- 내 승인 요청 ------------------------------------------------------------------------------


def add_call_approval(world, user, tool, status="pending", approved_by=None, window=None,
                      reason=None, display='{"받는 사람": "a@example.com"}'):
    cid = str(uuid.uuid4())
    world.query(
        "INSERT INTO mint.call_approvals (id, instance_id, org_id, principal_type, principal_id,"
        " server_id, tool, args_fp, fp_key_version, policy_version_id, status, requested_by,"
        " expires_at, display) VALUES (%s, %s, 'acme', 'user', %s, 'srv-ok', %s, %s, 1, 'v1',"
        " 'pending', 'mint-auto', now() + interval '1 hour', %s::jsonb)",
        cid, INSTANCE, user, tool, HEX, display)
    if status == "approved":
        world.query(
            "UPDATE mint.call_approvals SET status = 'approved', approved_by = %s,"
            " window_minutes = %s, valid_until = CASE WHEN %s::int IS NULL THEN NULL"
            " ELSE now() + interval '20 minutes' END, decided_at = now() WHERE id = %s",
            approved_by, window, window, cid)
    elif status == "rejected":
        world.query(
            "UPDATE mint.call_approvals SET status = 'rejected', approved_by = %s,"
            " decision_reason = %s, decided_at = now() WHERE id = %s", approved_by, reason, cid)
    return cid


def test_the_my_requests_screen_shows_only_own_requests_in_korean_with_the_outcome(sworld):
    waiting = add_call_approval(sworld, STAFFER, "waiting_tool")
    sworld.query("UPDATE mint.call_approvals SET hold_timed_out_at = now() WHERE id = %s", waiting)
    add_call_approval(sworld, STAFFER, "window_tool", "approved", "kim", window=30)
    auto = add_call_approval(sworld, STAFFER, "auto_tool", "approved", f"rule:{uuid.uuid4()}",
                             window=10)
    denied = add_call_approval(sworld, STAFFER, "denied_tool", "rejected", "kim", reason="범위 밖")
    add_call_approval(sworld, OTHER, "their_tool")
    client = logged_in(sworld)
    page = client.get("/staff/confirmations?tab=mine")
    assert page.status_code == 200
    assert "their_tool" not in page.text
    for text in ("waiting_tool", "대기", "승인", "남은", "50회 남음", "거부", "승인 후 다시 요청"):
        assert text in page.text
    assert "범위 밖" not in page.text  # 처리자·사유는 행을 열었을 때만
    timed_out = client.get(f"/staff/confirmations?tab=mine&open={waiting}").text
    assert "같은 작업을 다시 요청하세요" in timed_out
    assert "자동 규칙" in client.get(f"/staff/confirmations?tab=mine&open={auto}").text
    drawer = client.get(f"/staff/confirmations?tab=mine&open={denied}").text
    for text in ("거부 사유", "범위 밖", "kim", "a@example.com"):
        assert text in drawer
    for html in (page.text, drawer):
        for english in ("pending", "approved", "rejected", "rule:"):
            assert english not in html.replace("tab=pending", "")


def test_the_my_requests_api_is_scoped_to_the_signed_in_user(sworld):
    add_call_approval(sworld, STAFFER, "mine")
    add_call_approval(sworld, OTHER, "theirs")
    client = logged_in(sworld)
    items = client.get("/api/v1/me/call-approvals").json()["items"]
    assert [i["tool"] for i in items] == ["mine"] and items[0]["view"] == "pending"
    assert "args_fp" not in items[0] and "principal_id" not in items[0]
    other = logged_in(sworld, OTHER_KEY).get("/api/v1/me/call-approvals").json()["items"]
    assert [i["tool"] for i in other] == ["theirs"]
    anonymous = sworld.client.__class__(sworld.app, base_url="https://testserver")
    assert anonymous.get("/api/v1/me/call-approvals").status_code == 401


def test_a_pending_self_confirmation_can_be_confirmed_from_the_my_requests_screen(sworld):
    cid = add_confirmation(sworld, display='{"받는 사람": "a@example.com"}')
    page = logged_in(sworld, CONSOLE).get("/staff/confirmations")
    assert f"/staff/confirmations/{cid}/confirm" in page.text


# --- 합쳐진 화면과 옛 경로 ----------------------------------------------------------------------


def test_the_old_staff_paths_redirect_to_the_merged_screens(sworld):
    client = logged_in(sworld)
    moved = client.get("/staff/requests")
    assert moved.status_code == 303 and moved.headers["location"] == "/staff/confirmations?tab=mine"
    moved = client.get("/staff/consents")
    assert moved.status_code == 303 and moved.headers["location"] == "/staff"


def test_the_menu_has_three_staff_screens_and_a_badge_for_requests_to_confirm(sworld):
    add_confirmation(sworld)
    page = logged_in(sworld).get("/staff/confirmations").text
    assert page.count('class="active"') >= 1 and 'href="/staff/confirmations"' in page
    assert "내 MCP 서버" in page and "내 PC" in page and "내 요청" in page
    assert '내 요청</span> <span class="badge error">1</span>' in page
    assert 'aria-current="page"' in page and "본인 확인 대기" in page and "내 승인 요청" in page


def test_a_server_without_a_consent_requirement_is_not_shown_as_needing_consent(sworld):
    add_approval(sworld, "user", STAFFER, tools=("t1",))
    page = logged_in(sworld).get("/staff").text
    assert "동의 불필요" in page and "동의가 필요한 서버가" not in page


def test_the_my_servers_screen_shows_consent_state_and_opens_the_consent_form(sworld):
    add_approval(sworld, "user", STAFFER, tools=("t1",))
    sworld.query("UPDATE mint.servers SET data_grade = 'confidential' WHERE server_id = 'srv-ok'")
    client = logged_in(sworld)
    page = client.get("/staff").text
    assert "동의 필요" in page and "내 기록" in page and "/staff/consents" not in page
    drawer = client.get("/staff?open=acme%7Csrv-ok").text
    assert 'action="/staff/consents"' in drawer and 'name="target" value="acme|srv-ok"' in drawer
    assert grant(client).status_code == 303
    assert "동의함" in client.get("/staff").text


def test_staff_empty_state_suggests_contact_and_request_history(sworld):
    html = logged_in(sworld).get("/staff").text
    assert 'href="/staff/intakes/new"' in html and "쓸 수 있는 MCP 서버가 없습니다" in html
    assert 'id="sidebar" class="sidebar"' in html and 'data-sidebar-toggle' in html
    assert 'href="/staff/confirmations"' in html


def test_empty_staff_page_shows_pending_call_requests(sworld, monkeypatch):
    monkeypatch.setattr(
        "mint_litellm.console.staff_pages.my_approvals", lambda actor: [{"view": "pending"}]
    )
    html = logged_in(sworld).get("/staff").text
    assert "처리 대기 중인 호출 요청이 1건" in html
    assert "/staff/confirmations?tab=mine" in html


def test_parallel_requests_of_one_staff_session_do_not_deadlock(sworld):
    import concurrent.futures

    client = logged_in(sworld)
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        codes = list(pool.map(lambda _: client.get("/staff").status_code, range(16)))
    assert codes == [200] * 16


def test_my_usage_page_shows_only_my_own_calls(sworld):
    sworld.query(
        "INSERT INTO mint.events (event_id, instance_id, kind, source_key, invocation_id,"
        " attempt_id, payload) VALUES (gen_random_uuid(), %s, 'decision_evaluated', 'u:1',"
        " gen_random_uuid(), 1, %s)",
        INSTANCE, '{"user_id": "someone-else", "resolved_server_id": "hidden-server"}',
    )
    page = logged_in(sworld).get("/staff/usage").text
    assert "내 사용량" in page and "hidden-server" not in page and "someone-else" not in page


# --- 사용 그만두기 · 준비 중 ----------------------------------------------------------------


def post_to(client, action, target):
    return client.post(f"/staff/servers/{action}", data={"csrf": csrf(client), "target": target})


def denials_of(world, user=STAFFER):
    return world.query("SELECT server_id, created_by, lifted_at, tools FROM mint.denials"
                       " WHERE scope_type = 'user' AND scope_id = %s", user)


def test_a_staff_member_stops_using_a_server_and_takes_it_back(sworld):
    add_approval(sworld, "user", STAFFER, tools=("echo",))
    client = logged_in(sworld)
    page = client.get("/staff").text
    assert "사용 그만두기" in page and "/staff/servers/resume" not in page
    response = post_to(client, "stop", "acme|srv-ok")
    assert response.status_code == 303 and "ok=server_stopped" in response.headers["location"]
    ((server, by, lifted, tools),) = denials_of(sworld)
    assert (server, by, lifted, tools) == ("srv-ok", STAFFER, None, None)
    assert sworld.query("SELECT count(*) FROM mint.approvals WHERE status = 'active'")[0][0] == 1
    assert sworld.query("SELECT kind, actor FROM mint.events WHERE kind = 'denial_created'") == [
        ("denial_created", STAFFER)]
    stopped = client.get("/staff").text
    assert "사용 그만둠" in stopped and "/staff/servers/resume" in stopped
    # 두 번 눌러도 거부는 하나뿐이다.
    post_to(client, "stop", "acme|srv-ok")
    assert len(denials_of(sworld)) == 1
    back = post_to(client, "resume", "acme|srv-ok")
    assert "ok=server_resumed" in back.headers["location"]
    assert denials_of(sworld)[0][2] is not None
    assert "사용 그만둠" not in client.get("/staff").text


def test_stopping_use_does_not_touch_other_people_or_admin_denials(sworld):
    add_approval(sworld, "org", "acme", tools=("echo",))
    sworld.query(
        "INSERT INTO mint.denials (id, instance_id, org_id, scope_type, scope_id, server_id,"
        " reason, created_by) VALUES (gen_random_uuid(), %s, 'acme', 'user', %s, 'srv-ok',"
        " '관리자 차단', 'root')", INSTANCE, OTHER)
    mine = logged_in(sworld)
    post_to(mine, "stop", "acme|srv-ok")
    assert len(denials_of(sworld)) == 1 and len(denials_of(sworld, OTHER)) == 1
    other = logged_in(sworld, OTHER_KEY)
    assert "echo" not in other.get("/staff").text  # 다른 사람의 관리자 차단은 그대로
    post_to(other, "resume", "acme|srv-ok")
    assert denials_of(sworld, OTHER)[0][2] is None  # 관리자가 건 거부는 본인이 풀 수 없다


def test_stopping_use_is_refused_for_a_server_outside_the_organization(sworld):
    client = logged_in(sworld)
    response = post_to(client, "stop", "acme|nothing")
    assert response.status_code == 403 and denials_of(sworld) == []


def test_an_approved_server_without_tools_is_preparing_only_for_its_requester(sworld):
    import json

    readiness = json.dumps({"credential_notice": True, "revocation_record": True,
                            "audit_access_days": 30})
    sworld.query(
        "INSERT INTO mint.intakes (id, instance_id, org_id, server_id, source, purpose,"
        " data_grade, allowed_resources, provider, owner_user_id, readiness, data_return_terms,"
        " requested_by) VALUES (gen_random_uuid(), %s, 'acme', 'srv-ok', 'staff', '시험',"
        " 'internal', %s, 'p', %s, %s, '반환', %s)",
        INSTANCE, json.dumps(["docs"]), STAFFER, readiness, STAFFER)
    page = logged_in(sworld).get("/staff")
    assert "준비 중" in page.text and "진행 상황 보기" in page.text
    assert "준비 중" not in logged_in(sworld, OTHER_KEY).get("/staff").text
    # 승인이 있었다가 철회되면 준비 중 카드는 남지 않는다.
    add_approval(sworld, "user", STAFFER)
    sworld.query("UPDATE mint.approvals SET status = 'revoked', revoked_at = now()")
    assert "준비 중" not in logged_in(sworld).get("/staff").text


def test_a_missing_kit_setting_makes_no_code_and_tells_staff_and_admin_apart(kits):
    import dataclasses

    client = logged_in(kits)
    kits.app.state.config = dataclasses.replace(kits.app.state.config, endpoint_url=None)
    page = client.post("/staff/endpoint/code", data={"csrf": csrf(client)})
    assert page.status_code == 503 and "관리자가 준비 중입니다" in page.text
    assert "MINT_" not in page.text and "curl -fsSL" not in page.text
    assert kits.query("SELECT count(*) FROM mint.kit_codes")[0][0] == 0
    ((kind, subject),) = kits.query(
        "SELECT kind, subject FROM mint.alerts WHERE status <> 'resolved'")
    assert kind == "endpoint_kit_not_ready" and "MINT_ENDPOINT_PUBLIC_URL" in subject["missing"]
    # 코드가 이미 있어도 설정이 빠졌으면 코드를 쓰지 않고 읽을 수 있는 한 줄을 돌려준다.
    from mint_litellm.control import kit_codes

    with psycopg.connect(kits.admin_url, autocommit=True) as admin:
        code = kit_codes.create(admin, INSTANCE, STAFFER, None)
    anonymous = kits.client.__class__(kits.app, base_url="https://testserver")
    got = anonymous.get(f"/kit/{code}/install.sh")
    assert got.status_code == 200 and got.text.startswith("echo ") and "exit 1" in got.text
    assert "관리자가 준비 중입니다" in got.text and "MINT_" not in got.text
    assert "Write-Host" in anonymous.get(f"/kit/{code}/install.ps1").text
    assert kits.query("SELECT used_at IS NULL FROM mint.kit_codes") == [(True,)]
    kits.app.state.config = dataclasses.replace(
        kits.app.state.config, endpoint_url="https://mint.test")
    assert anonymous.get(f"/kit/{code}/install.sh").status_code == 200
    assert kits.query("SELECT used_at IS NOT NULL FROM mint.kit_codes") == [(True,)]


def test_searching_an_exact_server_id_finds_it_in_every_section(sworld):
    add_approval(sworld, "user", STAFFER, tools=("echo",))
    mine = logged_in(sworld).get("/staff?q=SRV-OK")
    assert "MCP 서버 보기" in mine.text or "동의 확인" in mine.text
    assert "조건에 맞는 MCP 서버가 없습니다" not in mine.text
    sworld.query("DELETE FROM mint.approvals")
    org = logged_in(sworld).get("/staff?q=srv-ok")
    assert "조직에서 쓰는 서버" in org.text and "사용 요청" in org.text
    none = logged_in(sworld).get("/staff?q=nothing-like-this")
    assert "조건에 맞는 MCP 서버가 없습니다" in none.text

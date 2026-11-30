"""콘솔 점검(신청 → 승인 → 사용 → 폐기)에서 나온 화면 결함 4건."""

import uuid

from console_pages_support import INSTANCE, add_approval, form_post

from mint_litellm.control.services import reads

from .test_endpoint_intake_screens import make_local

JS = "src/mint_litellm/console/static/console.js"


def version_of(world, server):
    return world.query("SELECT state_version FROM mint.servers WHERE server_id = %s", server)[0][0]


# QA-MAIN-001: 확인 입력은 문서에서 위임하고, 기록·bfcache 복원 뒤 현재 입력으로 단추를 다시 맞춘다
def test_confirm_inputs_are_delegated_and_resynced_after_history_restore():
    js = open(JS, encoding="utf-8").read()
    assert 'document.addEventListener("input"' in js
    assert 'document.addEventListener("htmx:historyRestore"' in js
    assert 'window.addEventListener("pageshow"' in js and "syncGuards(document)" in js
    init = js[js.index("function initConsole"):js.index("// 시간 범위 칩")]
    assert 'addEventListener("input"' not in init  # 요소마다 붙인 수신기는 복원 때 사라진다


# QA-MAIN-005: PC가 도구를 확인한 뒤 검사 표·서버 목록·마지막 관측이 그 값을 따른다
def first_run(world, intake):
    world.query(
        "INSERT INTO mint.intake_checks (id, instance_id, intake_id, \"check\", attempt, result,"
        " reason_code, method, evidence_sha256, evidence_valid_until, ran_at)"
        " VALUES (gen_random_uuid(), %s, %s, 'inspection', 1, 'indeterminate',"
        " 'INSPECT_ON_FIRST_RUN', 'm', %s, now() + interval '5 days', now())",
        INSTANCE, intake, "ab" * 32)


def device_reported(world, intake):
    """실제 로컬 서버 흐름: PC가 띄우고(started) 첫 응답을 보고하고, 호출 판정 사건이 남는다.
    로컬 서버는 도구 목록을 보고하지 않아 임시 계약이 생기지 않는다."""
    world.query("UPDATE mint.intakes SET status = 'decided', decision = 'approved',"
                " decided_by = 'admin', decided_at = now() WHERE id = %s", intake)
    for stage in ("started", "first_response"):
        world.query("INSERT INTO mint.delivery_receipts (instance_id, intake_id, decision_version,"
                    " stage) VALUES (%s, %s, 1, %s)", INSTANCE, intake, stage)
    world.query(
        "INSERT INTO mint.events (event_id, instance_id, kind, source_key, payload)"
        " VALUES (%s, %s, 'decision_evaluated', %s, %s::jsonb)", uuid.uuid4(), INSTANCE,
        "decision:srv-wait:1", '{"server_id": "srv-wait", "tool": "echo"}')


def test_the_check_table_states_what_the_pc_found_once_it_reported(world):
    intake = make_local(world)
    first_run(world, intake)
    client = world.session_client("admin")
    assert "PC에서 처음 띄울 때 도구를 확인합니다" in client.get(f"/intakes/{intake}").text
    device_reported(world, intake)
    html = client.get(f"/intakes/{intake}").text
    assert "PC에서 실행됐고 호출된 도구 1개를 확인했습니다" in html
    assert "PC에서 처음 띄울 때 도구를 확인합니다" not in html


def test_the_server_list_and_last_observation_follow_the_pc_report(world):
    intake = make_local(world)
    client = world.session_client("admin")
    detail = "/servers/srv-wait"
    assert "<dt>마지막 관측</dt><dd>—</dd>" in client.get(detail).text
    device_reported(world, intake)
    assert "<dt>마지막 관측</dt><dd>—</dd>" not in client.get(detail).text
    # 승인된 도구 계약이 없으면 0이 아니라 「—」(도구를 아직 모른다)
    count = world.query("SELECT " + reads.APPROVED_TOOLS_SQL + " FROM mint.servers s"
                        " WHERE s.server_id = 'srv-wait'")
    assert count == [(None,)]


# QA-MAIN-006: 일반 폐기도 사유(선택)를 받아 폐기 사건에 남긴다
def test_a_plain_terminate_takes_an_optional_reason_into_the_event(world, admin):
    html = admin.get("/servers/srv-ok").text
    assert "사유(선택)" in html.split('id="terminate-server"')[1].split("</dialog>")[0]
    ok = form_post(world, admin, "/servers/srv-ok/terminate", state_version=version_of(
        world, "srv-ok"), confirm_name="srv-ok", reason="사용 종료")
    assert ok.status_code == 303
    rows = world.query("SELECT payload ->> 'reason' FROM mint.events"
                       " WHERE kind = 'server_terminating'")
    assert ("사용 종료",) in rows


def test_a_plain_terminate_without_a_reason_still_works(world, admin):
    ok = form_post(world, admin, "/servers/srv-ok/terminate", state_version=version_of(
        world, "srv-ok"), confirm_name="srv-ok")
    assert ok.status_code == 303


# QA-MAIN-007: 직원 식별자 대신 사람 이름(명부에 없으면 「알 수 없는 사용자」)
def test_people_are_named_in_the_approval_center_and_the_usage_tab(world, admin):
    known, unknown = "human-5", str(uuid.uuid4())
    world.query(
        "INSERT INTO mint.directory_users (instance_id, user_id, email, litellm_role, team_ids)"
        " VALUES (%s, %s, 'pj1@acme.test', 'internal_user', '[]'::jsonb)", INSTANCE, known)
    world.query("UPDATE mint.intakes SET requested_by = %s", known)
    add_approval(world)
    other = add_approval(world)
    world.query("ALTER TABLE mint.approvals DISABLE TRIGGER USER")
    world.query("UPDATE mint.approvals SET scope_id = %s WHERE id = %s", unknown, other)
    world.query("ALTER TABLE mint.approvals ENABLE TRIGGER USER")
    usage = admin.get("/servers/srv-ok?tab=usage").text
    assert "pj1@acme.test" in usage
    assert "알 수 없는 사용자" in usage and unknown not in usage
    world.query("UPDATE mint.servers SET registered_by = %s WHERE server_id = 'srv-wait'", known)
    center = admin.get("/approvals?tab=servers").text
    assert "pj1@acme.test" in center and known not in center

"""화면 시험: 운영자·조직과 조직 제안."""

import re
import uuid

import pytest
from console_pages_support import (
    INSTANCE,
    form_post,
)


def test_closing_an_org_needs_its_identifier_typed(world, admin):
    version = world.query("SELECT state_version FROM mint.orgs WHERE org_id = 'acme'")[0][0]
    # 이용 관계가 열려 있어도 닫기 자체는 서비스 규칙을 따른다. 이름 확인이 먼저다.
    wrong = form_post(world, admin, "/orgs/acme/close", state_version=version, confirm_name="x")
    assert wrong.status_code == 400 and "이름을 정확히 입력" in wrong.text
    assert world.query("SELECT status FROM mint.orgs WHERE org_id = 'acme'")[0][0] == "active"


def add_suggestion(world, subject_id, rule="email_domain", subject_type="user"):
    world.query(
        "INSERT INTO mint.org_suggestions (id, instance_id, subject_type, subject_id, org_id,"
        " rule, matched, calls) VALUES (%s, %s, %s, %s, 'acme', %s, 'acme.example', 3)",
        str(uuid.uuid4()), INSTANCE, subject_type, subject_id, rule)
    sql = "SELECT id FROM mint.org_suggestions WHERE subject_id = %s"
    return world.query(sql, subject_id)[0][0]


def test_org_suggestions_are_listed_and_applied_or_ignored_by_an_admin(world, admin):
    first, second, third = (add_suggestion(world, f"sug-{i}") for i in range(3))
    html = admin.get("/admin?tab=suggestions").text
    assert "이메일 도메인 (3건)" in html and "sug-0" in html
    viewer = world.session_client("viewer")
    assert "/apply" not in viewer.get("/admin?tab=suggestions").text
    assert form_post(world, viewer, f"/org-suggestions/{first}/apply").status_code == 403
    assert admin.post(f"/org-suggestions/{first}/apply", data={}).status_code == 403  # CSRF
    assert form_post(world, admin, f"/org-suggestions/{first}/apply").status_code == 303
    bound = world.query("SELECT org_id FROM mint.org_bindings WHERE subject_id = 'sug-0'")
    assert bound[0][0] == "acme"
    assert form_post(world, admin, f"/org-suggestions/{second}/ignore").status_code == 303
    assert form_post(world, admin, "/org-suggestions/rule", rule="email_domain").status_code == 303
    status = "SELECT status FROM mint.org_suggestions WHERE id = %s"
    assert world.query(status, third)[0][0] == "applied"
    assert world.query(status, second)[0][0] == "ignored"
    assert "조직 연결 제안이 없습니다" in admin.get("/admin?tab=suggestions").text


def test_the_screen_has_three_tabs_and_no_allowlist_section(world, admin):
    html = admin.get("/admin").text
    for tab in ("operators", "orgs", "suggestions"):
        assert f"/admin?tab={tab}" in html
    assert "허용 목록" not in html and "/allowlists" not in html
    assert "역할 변경" in html and "조직 생성" not in html
    assert "조직 생성" in admin.get("/admin?tab=orgs").text


def test_a_failed_org_action_stays_on_its_tab(world, admin):
    wrong = form_post(world, admin, "/orgs/acme/close", state_version=1, confirm_name="x")
    assert wrong.status_code == 400 and 'aria-current="page"' in wrong.text
    assert "조직 닫기" in wrong.text and "역할 변경" not in wrong.text


def add_install(world, user, mode, *, ago="0 minutes", processes="[]", outside="[]",
                revoked=False):
    alias = f"kit-{user}"
    world.query(
        "INSERT INTO mint.endpoint_installs (instance_id, key_token, user_id, key_alias,"
        " issued_by, install_mode, reported_at, processes, outside_processes, revoked_at)"
        " VALUES (%s, %s, %s, %s, 'admin', %s::text,"
        " CASE WHEN %s::text IS NULL THEN NULL ELSE now() - %s::interval END,"
        " %s::jsonb, %s::jsonb, CASE WHEN %s THEN now() END)",
        INSTANCE, alias, user, alias, mode, mode, ago, processes, outside, revoked)


@pytest.fixture
def fleet(world):
    add_install(world, "ok-1", "managed")
    add_install(world, "ok-2", "managed", processes='[{"server": "s", "sandbox": "bwrap"}]')
    add_install(world, "bad-1", "managed",
                processes='[{"server": "s", "sandbox": "none", "egress_unfiltered": true}]',
                outside='[{"package": "left-pad", "ecosystem": "npm", "count": 2}]')
    add_install(world, "lost-1", "managed", ago="3 days")
    add_install(world, "free-1", "user")
    add_install(world, "gone-1", "managed", revoked=True)
    world.query(
        "UPDATE mint.endpoint_installs SET verified_at = reported_at, policy_match = true"
        " WHERE install_mode = 'managed'"
    )
    return world.session_client("admin")


def test_the_endpoint_screen_counts_the_fleet_and_links_each_slice(fleet):
    html = fleet.get("/endpoints").text
    for label in ("적용률", "격리 위반", "보고 끊김", "관리 밖 MCP"):
        assert label in html
    assert 'data-chart="' in html and "state=stale" in html and "state=violation" in html
    assert "단말 목록" in html and "tab=local-mcp" in html
    assert "ok-1" in html and "gone-1" in html  # 해제된 단말도 목록에는 남는다


@pytest.mark.parametrize("state, shown, hidden", [
    ("applied", "ok-1", "lost-1"), ("unapplied", "free-1", "ok-1"),
    ("stale", "lost-1", "ok-1"), ("violation", "bad-1", "ok-2"),
])
def test_the_state_filter_keeps_only_the_matching_endpoints(fleet, state, shown, hidden):
    html = fleet.get(f"/endpoints?tab=installs&state={state}").text
    assert shown in html and f">{hidden}<" not in html


def test_a_row_opens_a_drawer_with_isolation_and_outside_packages(fleet):
    html = fleet.get("/endpoints?tab=installs").text
    link = re.search(r'href="(/endpoints\?tab=installs&open=[^"]*bad-1[^"]*)"', html)
    assert link
    drawer = fleet.get(link[1]).text
    assert 'role="dialog"' in drawer and "호스트 제한 미집행" in drawer
    assert "left-pad (npm) 2개" in drawer


def test_the_endpoint_screen_has_no_explanatory_text_or_raw_enums(fleet):
    html = fleet.get("/endpoints").text
    assert "<p>" not in html
    for enum in ("managed", "pending", "removed", "revoked"):
        assert enum not in html


def test_transfer_tab_lists_commands_and_recent_backups_for_admins_only(world, admin):
    world.query(
        "INSERT INTO mint.events (event_id, instance_id, kind, source_key, actor, payload)"
        " VALUES (gen_random_uuid(), %s, 'backup_created', 'backup:t1:1:backup_created',"
        " 'admin', '{\"file\": \"b1.mbk\", \"mode\": \"json\", \"encrypted\": false}')", INSTANCE)
    html = admin.get("/admin?tab=transfer").text
    assert "지금 백업" in html and "b1.mbk" in html and "백업 생성" in html
    assert "mint-litellm backup" not in html
    viewer = world.session_client("viewer")
    assert "지금 백업" not in viewer.get("/admin?tab=transfer").text


def test_backups_are_listed_downloaded_and_requested_from_the_screen(
    world, admin, tmp_path, monkeypatch
):
    monkeypatch.setenv("MINT_BACKUP_DIR", str(tmp_path))
    folder = tmp_path / "20261124T010203Z"
    folder.mkdir()
    (folder / "mint.sql").write_text("-- dump", encoding="utf-8")
    (tmp_path / "not-a-backup").mkdir()
    html = admin.get("/admin?tab=transfer").text
    assert "/admin/backups/20261124T010203Z/mint.sql" in html and "not-a-backup" not in html
    assert "./mint.sh restore backups/20261124T010203Z" in html
    got = admin.get("/admin/backups/20261124T010203Z/mint.sql")
    assert got.status_code == 200 and got.text == "-- dump"
    assert admin.get("/admin/backups/20261124T010203Z/litellm.sql").status_code == 404
    assert admin.get("/admin/backups/..%2F..%2Fetc/mint.sql").status_code == 404
    viewer = world.session_client("viewer")
    assert viewer.get("/admin/backups/20261124T010203Z/mint.sql").status_code == 403
    assert form_post(world, viewer, "/admin/backups").status_code == 403
    assert form_post(world, admin, "/admin/backups").status_code == 303
    sql = "SELECT count(*) FROM mint.setup_marks WHERE mark = 'backup_requested'"
    assert world.query(sql)[0][0] == 1
    assert "요청한 백업 준비 중" in admin.get("/admin?tab=transfer").text


def test_the_config_is_exported_as_a_download(world, admin):
    got = admin.get("/admin/config/export")
    assert got.status_code == 200 and "attachment" in got.headers["content-disposition"]
    assert "refill" in got.json()
    assert world.query("SELECT count(*) FROM mint.events WHERE kind = 'config_exported'")[0][0] == 1
    assert world.session_client("viewer").get("/admin/config/export").status_code == 403


def test_siem_targets_are_added_and_removed_from_the_screen(world, admin):
    ok = form_post(world, admin, "/admin/siem", name="soc", kind="elastic",
                   endpoint="https://siem.test:9200", index="mint", token="MINT_SIEM_ES")
    assert ok.status_code == 303
    row = world.query("SELECT kind, secret_ref, options->>'index' FROM mint.siem_targets"
                      " WHERE name = 'soc'")
    assert row == [("elastic", "env:MINT_SIEM_ES", "mint")]
    bad = form_post(world, admin, "/admin/siem", name="s2", kind="hec",
                    endpoint="https://siem.test:8088", token="HOME")
    assert bad.status_code == 400 and "MINT_SIEM_" in bad.text
    assert form_post(world, admin, "/admin/siem/soc/remove", confirm_name="x").status_code == 400
    assert form_post(world, admin, "/admin/siem/soc/remove", confirm_name="soc").status_code == 303
    assert world.query("SELECT count(*) FROM mint.siem_targets WHERE name = 'soc'")[0][0] == 0
    kinds = world.query(
        "SELECT kind FROM mint.events WHERE kind LIKE 'siem_target%' ORDER BY inserted_at"
    )
    assert kinds == [("siem_target_added",), ("siem_target_removed",)]
    viewer = world.session_client("viewer")
    assert form_post(world, viewer, "/admin/siem", name="v", kind="syslog",
                     endpoint="tls://s.test:6514").status_code == 403


def test_an_admin_names_a_signed_in_person_as_an_approver(world, admin):
    from types import SimpleNamespace

    users = {"u-appr": {"user_role": "internal_user"}}
    object.__setattr__(world.config, "litellm_admin", SimpleNamespace(get_user=users.get))
    world.query("INSERT INTO mint.directory_users (instance_id, user_id, email, litellm_role)"
                " VALUES (%s, 'u-appr', 'appr@acme.test', 'internal_user')", INSTANCE)
    html = admin.get("/admin?tab=operators").text
    assert "MINT 권한 주기" in html and "appr@acme.test" in html
    got = form_post(world, admin, "/admin/operators", user_id="u-appr", role="approver")
    assert got.status_code == 303, got.text
    row = world.query("SELECT role FROM mint.operators WHERE user_id = 'u-appr'")
    assert row == [("approver",)]
    assert "appr@acme.test</option>" not in admin.get("/admin?tab=operators").text
    assert form_post(world, admin, "/admin/operators", user_id="nobody",
                     role="approver").status_code == 404
    viewer = world.session_client("viewer")
    assert form_post(world, viewer, "/admin/operators", user_id="u-appr",
                     role="admin").status_code == 403


def test_siem_tab_shows_status_and_requests_a_test_for_admins_only(world, admin):
    world.query(
        "INSERT INTO mint.siem_targets (instance_id, name, kind, endpoint, secret_ref, created_by,"
        " failing_since, last_error, consecutive_failures, cursor_seq)"
        " VALUES (%s, 'main', 'hec', 'https://s.test:8088/services/collector/event?k=secret',"
        " 'env:T_TOKEN', 'admin', now(), 'http_503', 3, 0)", INSTANCE)
    html = admin.get("/admin?tab=siem").text
    assert "SIEM 전달" in html and "Splunk HEC" in html and "https://s.test:8088" in html
    assert "HTTP 503 응답" in html and "3회 연속" in html and "시험 전송" in html
    assert "T_TOKEN" not in html and "k=secret" not in html
    viewer = world.session_client("viewer")
    assert "SIEM 전달" not in viewer.get("/admin?tab=siem").text
    assert form_post(world, viewer, "/admin/siem/main/test").status_code == 403
    assert form_post(world, admin, "/admin/siem/none/test").status_code == 404
    assert form_post(world, admin, "/admin/siem/main/test").status_code == 303
    sql = "SELECT test_requested_at IS NOT NULL FROM mint.siem_targets WHERE name = 'main'"
    assert world.query(sql)[0][0] is True


class Issuer:
    def __init__(self):
        self.deleted = []

    def delete_kit_keys(self, aliases):
        self.deleted.append(list(aliases))


def test_an_admin_disconnects_an_endpoint_and_the_event_is_recorded(world, fleet):
    import dataclasses

    issuer = Issuer()
    world.app.state.config = dataclasses.replace(world.config, kit_issuer=issuer)
    html = fleet.get("/endpoints?tab=installs").text
    link = re.search(r'href="(/endpoints\?tab=installs&open=[^"]*ok-1[^"]*)"', html)
    drawer = fleet.get(link[1]).text
    assert "모두 해제" in drawer and 'name="user_id" value="ok-1"' in drawer
    assert "해제 사유(선택)" in drawer
    response = form_post(world, fleet, "/endpoints/revoke", user_id="ok-1", reason="분실")
    assert response.status_code == 303 and "ok=endpoint_revoked" in response.headers["location"]
    assert issuer.deleted == [["kit-ok-1"]]
    assert world.query("SELECT revoked_at IS NOT NULL FROM mint.endpoint_installs"
                       " WHERE user_id = 'ok-1'") == [(True,)]
    ((actor, payload),) = world.query(
        "SELECT actor, payload FROM mint.events WHERE kind = 'endpoint_revoked'")
    assert actor == "admin" and payload["user_id"] == "ok-1" and payload["reason"] == "분실"
    # 이미 해제된 사용자는 같은 화면에 오류를 보인다.
    again = form_post(world, fleet, "/endpoints/revoke", user_id="ok-1")
    assert again.status_code == 400 and "해제할 단말 연결이 없습니다" in again.text


def test_an_admin_disconnects_one_pc_only(world, fleet):
    import dataclasses

    issuer = Issuer()
    world.app.state.config = dataclasses.replace(world.config, kit_issuer=issuer)
    for name, token in (("on-two", "kit-ok-2"), ("on-one", "kit-ok-1")):
        world.query(
            "INSERT INTO mint.endpoint_apps (instance_id, user_id, install_key_token, name,"
            " key_alias, key_token, expires_at) VALUES (%s, 'ok-2', %s, %s, %s, 'h',"
            " now() + interval '1 day')", INSTANCE, token, name, f"mint-kit-app-{name}-aa11bb")
    html = fleet.get("/endpoints?tab=installs").text
    link = re.search(r'href="(/endpoints\?tab=installs&open=[^"]*ok-2[^"]*)"', html)
    drawer = fleet.get(link[1]).text
    assert "이 PC의 연결을 해제합니다" in drawer and "/endpoints/kit-ok-2/revoke" in drawer
    assert "이 사람의 PC를 모두 해제합니다" in drawer
    response = form_post(world, fleet, "/endpoints/kit-ok-2/revoke", reason="분실")
    assert response.status_code == 303 and "ok=endpoint_revoked" in response.headers["location"]
    assert issuer.deleted == [["kit-ok-2"], ["mint-kit-app-on-two-aa11bb"]]
    assert world.query("SELECT name FROM mint.endpoint_apps WHERE revoked_at IS NULL") == [
        ("on-one",)]
    assert world.query("SELECT user_id FROM mint.endpoint_installs WHERE revoked_at IS NULL"
                       " AND user_id IN ('ok-1', 'ok-2')") == [("ok-1",)]


def test_only_an_admin_disconnects_an_endpoint(world, fleet):
    import dataclasses

    issuer = Issuer()
    world.app.state.config = dataclasses.replace(world.config, kit_issuer=issuer)
    viewer = world.session_client("viewer")
    assert form_post(world, viewer, "/endpoints/revoke", user_id="ok-1").status_code == 403
    assert issuer.deleted == []
    assert "/endpoints/revoke" not in viewer.get("/endpoints?tab=installs&open=x").text


def test_a_siem_token_can_be_typed_on_the_screen_and_is_never_shown_again(
    world, admin, monkeypatch
):
    monkeypatch.setenv("MINT_EXPORT_HMAC_KEY", "k" * 43)
    html = admin.get("/admin?tab=siem").text
    assert 'name="secret"' in html and 'type="password"' in html and "암호화해 저장" in html
    got = form_post(world, admin, "/admin/siem", name="main", kind="hec",
                    endpoint="https://s.test:8088", secret="tok-xyz")
    assert got.status_code == 303, got.text
    assert world.query("SELECT secret_ref, sealed_secret IS NOT NULL FROM mint.siem_targets"
                       ) == [("sealed:", True)]
    assert "tok-xyz" not in admin.get("/admin?tab=siem").text
    both = form_post(world, admin, "/admin/siem", name="b", kind="hec",
                     endpoint="https://s.test:8088", secret="x", token="MINT_SIEM_A")
    assert both.status_code == 400


def test_ocsf_admin_registers_https_and_requests_a_test(world, admin):
    html = admin.get("/admin?tab=transfer").text
    assert '<option value="ocsf">OCSF 1.4 (HTTPS)</option>' in html
    bad = form_post(
        world, admin, "/admin/siem", name="soc", kind="ocsf", endpoint="http://siem.test/events"
    )
    assert bad.status_code == 400 and "HTTPS" in bad.text
    ok = form_post(
        world,
        admin,
        "/admin/siem",
        name="soc",
        kind="ocsf",
        endpoint="https://siem.test/events",
        index="unused",
    )
    assert ok.status_code == 303
    viewer = world.session_client("viewer")
    path = "/admin/siem/soc/test"
    assert form_post(world, viewer, path).status_code == 403
    assert form_post(world, admin, path).status_code == 303
    assert world.query(
        "SELECT kind, endpoint, options, test_requested_at IS NOT NULL "
        "FROM mint.siem_targets WHERE name = 'soc'"
    ) == [("ocsf", "https://siem.test/events", {}, True)]


def test_organization_menu_rename_and_membership_controls(world, admin):
    assert world.session_client("approver").get("/orgs").status_code == 403
    html = admin.get("/orgs").text
    assert 'href="/orgs"' in html and "조직 생성" in html
    assert form_post(world, admin, "/orgs/rename", org_id="acme", state_version=1,
                     name="영업부").status_code == 303
    data = {"subject_type": "user", "subject_id": "worker"}
    assert form_post(world, admin, "/orgs/bind", org_id="acme", **data).status_code == 303
    html = admin.get("/orgs").text
    assert "영업부" in html and "worker" in html
    assert form_post(world, admin, "/orgs/unbind", **data).status_code == 303
    assert not world.query("SELECT id FROM mint.org_bindings")


def test_a_self_report_alone_is_not_counted_as_applied_and_the_reason_is_localized(world):
    add_install(world, "only-report", "managed")
    world.query(
        "UPDATE mint.endpoint_installs SET install_failure = 'certificate', policy_match = false"
        " WHERE user_id = 'only-report'"
    )
    admin = world.session_client("admin")
    page = admin.get("/endpoints?tab=installs&state=unapplied").text
    assert "only-report" in page and "관리형 보고" in page
    assert "정책 불일치" in page and "인증서 확인 실패" in page
    assert "only-report" not in admin.get("/endpoints?tab=installs&state=applied").text


def test_an_expired_device_proof_is_not_renewed_by_a_recent_report(fleet, world):
    world.query(
        "UPDATE mint.endpoint_installs SET verified_at = now() - interval '2 days'"
        " WHERE user_id = 'ok-1'"
    )
    page = fleet.get("/endpoints?tab=installs&state=unapplied").text
    assert "ok-1" in page and "관리형 보고" in page

"""조직 사용 범위 표는 바뀐 칸만 저장하며 한 칸이 충돌해도 전체를 되돌린다."""

import json

import pytest
from console_pages_support import INSTANCE, add_approval, form_post

from mint_litellm.control.services.org_matrix import Change


def test_cell_cannot_supply_other_authority_or_skip_the_version():
    fields = dict(org_id="acme", server_id="srv-ok", action="allow")
    with pytest.raises(ValueError):
        Change(**fields)
    with pytest.raises(ValueError):
        Change(**fields, version="version", role="admin")


def cells(admin):
    response = admin.get("/api/v1/orgs/matrix")
    assert response.status_code == 200, response.text
    return {item["org_id"]: item for item in response.json()["items"]}


def update(cell, action):
    return json.dumps(
        {
            "org_id": cell["org_id"],
            "server_id": cell["server_id"],
            "version": cell["version"],
            "action": action,
        }
    )


def test_personal_approval_survives_org_allow_pause_resume_and_revoke(world, admin):
    personal = add_approval(world)
    assert world.session_client("approver").get("/api/v1/orgs/matrix").status_code == 403
    assert "개인 1명" in admin.get("/orgs").text
    for action in ("allow", "suspend", "resume", "revoke"):
        cell = cells(admin)["acme"]
        assert action in cell["actions"]
        result = form_post(world, admin, "/orgs/matrix", changes=[update(cell, action)])
        assert result.status_code == 303, result.text
        fresh = cells(admin)["acme"]
        assert fresh["personal"] == 1
        assert bool(fresh["grants"]) == (action != "revoke")
        assert bool(fresh["suspensions"]) == (action == "suspend")
    assert world.query("SELECT status FROM mint.approvals WHERE id = %s", personal) == [("active",)]


def test_batch_is_atomic_and_a_stale_or_duplicate_cell_does_not_change_another(world, admin):
    world.query(
        "INSERT INTO mint.orgs(instance_id,org_id,name) VALUES(%s,'beta','다른 조직')", INSTANCE
    )
    first = cells(admin)
    left, right = (update(first[name], "allow") for name in ("acme", "beta"))
    assert form_post(world, admin, "/orgs/matrix", changes=[left, left]).status_code == 400
    assert form_post(world, admin, "/orgs/matrix", changes=[right]).status_code == 303
    assert form_post(world, admin, "/orgs/matrix", changes=[left, right]).status_code == 409
    current = cells(admin)
    assert current["beta"]["grants"] and not current["acme"]["grants"]
    assert (
        form_post(
            world, admin, "/orgs/matrix", changes=[left, update(current["beta"], "suspend")]
        ).status_code
        == 303
    )
    current = cells(admin)
    assert current["beta"]["suspensions"] and current["acme"]["grants"]
    world.query(
        "INSERT INTO mint.denials(id,instance_id,org_id,scope_type,scope_id,server_id,"
        " reason,created_by)"
        " VALUES(gen_random_uuid(),%s,'beta','org','beta','srv-ok','별도 차단','admin')",
        INSTANCE,
    )
    cell = cells(admin)["beta"]
    assert (
        form_post(world, admin, "/orgs/matrix", changes=[update(cell, "resume")]).status_code == 303
    )
    assert cells(admin)["beta"]["blocks"] == 1


def test_stale_organization_form_cannot_undo_a_move(world, admin):
    world.query(
        "INSERT INTO mint.orgs(instance_id,org_id,name) VALUES(%s,'beta','새 조직')", INSTANCE
    )
    data = dict(subject_id="worker", subject_type="user")
    assert form_post(world, admin, "/orgs/bind", org_id="acme", **data).status_code == 303
    data["binding_id"] = str(world.query("SELECT id FROM mint.org_bindings")[0][0])
    assert form_post(world, admin, "/orgs/move", org_id="beta", **data).status_code == 303
    assert form_post(world, admin, "/orgs/move", org_id="acme", **data).status_code == 409
    assert form_post(world, admin, "/orgs/unbind", **data).status_code == 404
    assert world.query("SELECT org_id FROM mint.org_bindings") == [("beta",)]


def test_matrix_html_preserves_the_server_and_group_in_each_selected_value():
    import html
    import re
    from types import SimpleNamespace

    from mint_litellm.console.templating import templates

    actor = SimpleNamespace(
        role="admin", csrf="valid", session=SimpleNamespace(operator_name="root", key_token=None)
    )
    group = {
        "name": "새 조직",
        "org_id": "acme",
        "status": "active",
        "state_version": 1,
        "bindings": 0,
    }
    cell = {
        "org_id": "acme",
        "server_id": "mail-server",
        "actions": ["suspend", "allow"],
        "version": "v",
        "status": "approved",
        "grants": [],
        "blocks": 0,
        "suspensions": [],
        "personal": 1,
        "other_grants": 0,
    }
    request = SimpleNamespace(
        app=SimpleNamespace(routes=[]), url=SimpleNamespace(path="/orgs"), query_params={}
    )
    page = templates.get_template("orgs.html").render(
        path="/orgs",
        actor=actor,
        matrix=[cell],
        orgs=[group],
        active=[group],
        names={"acme": "새 조직"},
        request=request,
    )
    assert "개인 1명" in page and "변경한 항목 저장" in page
    options = re.findall(r'<option value="([^"]+)">조직 허용</option>', page)
    assert len(options) == 1
    assert Change.model_validate_json(html.unescape(options[0])) == Change(
        org_id="acme", server_id="mail-server", action="allow", version="v"
    )

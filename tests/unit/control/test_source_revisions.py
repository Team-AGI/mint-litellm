"""로컬 서버의 판 갱신: 같은 출처의 새 판본 신청, 채택(승인 유지), 되돌리기, 상류 감시.

실 Postgres와 단말 신청 함수로 확인한다(DB 주소가 없으면 건너뜀). 상류 판정은 DB 없이 본다.
"""

import json

import pytest
from psycopg.types.json import Jsonb

from mint_litellm.control.db.connection import fetchall, fetchone
from mint_litellm.control.errors import ControlError
from mint_litellm.control.services import intakes, revisions
from mint_litellm.types.exec_contract import ExecContract

from . import test_endpoint_intake as ep

world = ep.world
seeded = ep.seeded
NEW = "cd" * 32


def newer(version="0.4.0", **changes):
    body = ep.payload(**changes)
    body["spec"] = {**body["spec"], "version": version}
    return body


def checked(world, request_id, pack=NEW):
    """검사가 끝난 판 갱신 신청(새 묶음). 운영 중인 서버의 상태는 건드리지 않는다."""
    contract = ExecContract(
        schema_version=2, executable="/usr/bin/python3", argv=("--stdio",),
        pack={"sha256": pack, "runtime": "python3", "python": "3.12",
              "entry": "pyghidra_mcp.server:main"})
    world.conn.execute(
        "UPDATE mint.deployment_contracts SET pack_sha256 = %s, pack_manifest = %s,"
        " exec_contract = %s WHERE id = %s",
        (pack, Jsonb({"schema": 1}), Jsonb(contract.document()), request_id))
    world.conn.execute("UPDATE mint.intakes SET status = 'checking' WHERE id = %s", (request_id,))
    world.conn.execute("UPDATE mint.intakes SET status = 'passed' WHERE id = %s", (request_id,))


def contract_status(world):
    return {r["id"]: r["status"] for r in fetchall(
        world.conn, "SELECT id, status FROM mint.deployment_contracts")}


def test_a_new_version_of_an_approved_server_becomes_its_revision_request(seeded):
    world = seeded
    first, _ = ep.approved_local(world)
    ep.fails(world, "server already registered", ep.payload())  # 같은 판본은 그대로 거절
    second = ep.submit(world, newer())
    row = world.intake(second)
    assert (row["revision_of"], row["status"], row["source"]) == (first, "received", "endpoint")
    assert world.server("pyg")["status"] == "approved"  # 검사 동안 운영 판이 그대로 돈다
    assert world.events("intake_received")[-1]["payload"]["revision_of"] == str(first)
    ep.fails(world, "server request in progress", newer("0.5.0"))  # 열린 판 갱신은 하나
    other = ep.payload(spec={**ep.payload()["spec"], "name": "other-mcp", "version": "1.0.0"})
    ep.fails(world, "server already registered", other)  # 다른 출처는 판 갱신이 아니다
    listed = {r["id"]: r for r in world.call(intakes.list_intakes)}
    assert listed[second]["revision_of"] == first  # 신청 목록의 「판 갱신」 탭이 쓴다
    info = revisions.describe(world.conn, ep.INSTANCE, row)
    assert (info["from"], info["to"], info["origin"]) == ("0.3.1", "0.4.0", "request")
    assert info["compare_url"] == "https://pypi.org/project/pyghidra-mcp/#history"


def test_adopting_a_revision_swaps_the_contracts_and_keeps_the_approval(seeded):
    world = seeded
    first, result = ep.approved_local(world)
    second = ep.submit(world, newer())
    checked(world, second)
    assert [r["id"] for r in revisions.pending(world.conn, ep.INSTANCE)] == [second]
    world.decide(str(second), "approve")
    assert world.intake(second)["decision"] == "approved"
    assert contract_status(world) == {first: "superseded", second: "approved"}
    server = world.server("pyg")
    adopted = fetchone(world.conn, "SELECT * FROM mint.deployment_contracts WHERE id = %s",
                       (second,))
    assert server["status"] == "approved"
    assert server["exec_contract_sha256"] == adopted["exec_contract_sha256"]
    running = fetchone(world.conn, "SELECT exec_contract_sha256 FROM mint.deployment_contracts"
                       " WHERE id = %s", (first,))["exec_contract_sha256"]
    # PC가 새 계약을 받을 때까지 직전 계약도 받는다
    assert server["exec_previous_sha256"] == running
    assert server["exec_previous_until"] is not None
    approvals = fetchall(world.conn, "SELECT id, status FROM mint.approvals")
    assert [(str(a["id"]), a["status"]) for a in approvals] == [(result["approval_id"], "active")]
    assert len(fetchall(world.conn, "SELECT id FROM mint.usage_relations")) == 1
    (row,) = ep.scope(world)
    assert row[3]["pack"]["sha256"] == NEW  # PC는 다음 보고에서 새 판을 받는다
    assert fetchall(world.conn, "SELECT id FROM mint.alerts WHERE kind = 'contract_drift'") == []
    event = [e for e in world.events("deployment_contract_approved")
             if e["payload"].get("revision")][-1]
    assert event["payload"]["revision"]["action"] == "adopt"
    assert (event["payload"]["revision"]["from"], event["payload"]["revision"]["to"]) == (
        "0.3.1", "0.4.0")


def test_a_revision_can_be_rolled_back_once_within_the_keep_window(seeded):
    world = seeded
    first, _ = ep.approved_local(world)
    second = ep.submit(world, newer())
    checked(world, second)
    world.decide(str(second), "approve")
    view = revisions.history(world.conn, ep.INSTANCE, "pyg")
    assert view["current"]["version"] == "0.4.0" and view["rollback"]["version"] == "0.3.1"
    done = world.call(revisions.rollback, server_id="pyg", reason="응답 형식 회귀")
    assert (done["from"], done["to"]) == ("0.4.0", "0.3.1")
    states = contract_status(world)
    assert (states.pop(first), states.pop(second)) == ("superseded", "superseded")
    assert list(states.values()) == ["approved"]  # 앞 판 계약을 새 행으로 다시 승인했다
    original = fetchone(world.conn, "SELECT * FROM mint.deployment_contracts WHERE id = %s",
                        (first,))
    assert world.server("pyg")["exec_contract_sha256"] == original["exec_contract_sha256"]
    assert revisions.current(world.conn, ep.INSTANCE, "pyg")["pack_spec"]["version"] == "0.3.1"
    again = world.call(revisions.create, server_id="pyg", version="0.4.0",
                       requested_by=revisions.WATCH_ACTOR, skip_rejected=True)
    assert again is None  # 되돌린 판본은 감시가 다시 올리지 않는다
    third = ep.submit(world, newer("0.4.1"))  # 되돌린 뒤에도 같은 서버의 판 갱신을 받는다
    assert world.intake(third)["revision_of"] == second
    (row,) = ep.scope(world)
    assert row[3]["pack"]["sha256"] == ep.HEX
    assert revisions.history(world.conn, ep.INSTANCE, "pyg")["rollback"] is None
    with pytest.raises(ControlError, match="되돌릴 수 있는 앞 판이 없습니다"):
        world.call(revisions.rollback, server_id="pyg", reason="다시")


def test_rejecting_a_revision_leaves_the_running_version_alone(seeded):
    world = seeded
    first, _ = ep.approved_local(world)
    second = ep.submit(world, newer())
    checked(world, second)
    world.decide(str(second), "reject", reason="필요 없음")
    assert world.server("pyg")["status"] == "approved"
    assert contract_status(world) == {first: "approved", second: "superseded"}
    # 상류 감시는 한 번 거부한 판본을 다시 올리지 않는다(사람이 신청하면 다시 받는다)
    again = world.call(revisions.create, server_id="pyg", version="0.4.0",
                       requested_by=revisions.WATCH_ACTOR, skip_rejected=True)
    assert again is None
    made = world.call(revisions.create, server_id="pyg", version="0.4.0", requested_by="boss-1")
    assert world.intake(made)["revision_of"] == first


def test_a_revision_older_than_the_keep_window_cannot_be_rolled_back(seeded, monkeypatch):
    world = seeded
    ep.approved_local(world)
    second = ep.submit(world, newer())
    checked(world, second)
    world.decide(str(second), "approve")
    monkeypatch.setattr(revisions, "KEEP_DAYS", 0)  # 채택 시각에서 보존 기간이 지났다
    assert revisions.history(world.conn, ep.INSTANCE, "pyg")["rollback"] is None
    with pytest.raises(ControlError, match="되돌릴 수 있는 앞 판이 없습니다"):
        world.call(revisions.rollback, server_id="pyg", reason="늦은 되돌림")


def staff(world, user=ep.USER):
    world.conn.execute(
        "INSERT INTO mint.directory_users (instance_id, user_id, email, litellm_role, team_ids)"
        " VALUES (%s, %s, %s, 'internal_user', '[]') ON CONFLICT DO NOTHING",
        (ep.INSTANCE, user, f"{user}@example.test"))


def test_a_pilot_gives_the_candidate_only_to_its_users_and_ends_when_adopted(seeded):
    world = seeded
    ep.approved_local(world)
    second = ep.submit(world, newer())
    checked(world, second)
    staff(world)
    with pytest.raises(ControlError, match="1~14일"):
        world.call(revisions.pilot, intake_id=str(second), users=[], days=30)
    with pytest.raises(ControlError, match="명부에 없는"):
        world.call(revisions.pilot, intake_id=str(second), users=["nobody"])
    started = world.call(revisions.pilot, intake_id=str(second), users=[])  # 기본은 신청자
    assert started["users"] == [ep.USER]
    server = world.server("pyg")
    assert server["exec_pilot_users"] == [ep.USER]
    assert str(server["exec_pilot_intake"]) == str(second)
    (row,) = ep.scope(world)
    assert row[1] == NEW  # 대상 사용자의 PC는 후보 판을 받는다
    status = revisions.pilot_status(world.conn, ep.INSTANCE, world.intake(second))
    assert status["active"] and status["users"] == [ep.USER] and status["calls"] == 0
    assert world.events("revision_pilot")[-1]["payload"]["action"] == "start"
    world.decide(str(second), "approve")  # 채택하면 선적용은 끝나고 모두 새 운영 판을 받는다
    server = world.server("pyg")
    assert server["exec_pilot_intake"] is None and server["exec_pilot_users"] == []
    assert world.events("revision_pilot")[-1]["payload"]["action"] == "end"
    (row,) = ep.scope(world)
    assert row[1] == NEW


def test_ending_or_rejecting_a_pilot_returns_its_users_to_the_running_version(seeded):
    world = seeded
    ep.approved_local(world)
    second = ep.submit(world, newer())
    checked(world, second)
    staff(world)
    world.call(revisions.pilot, intake_id=str(second), users=[ep.USER], days=2)
    world.call(revisions.stop_pilot, intake_id=str(second))
    (row,) = ep.scope(world)
    assert row[1] == ep.HEX
    assert world.server("pyg")["local_tools_since"] is not None  # 후보 판 목록은 비교하지 않는다
    with pytest.raises(ControlError, match="선적용 중이 아닙니다"):
        world.call(revisions.stop_pilot, intake_id=str(second))
    world.call(revisions.pilot, intake_id=str(second), users=[ep.USER])
    world.decide(str(second), "reject", reason="필요 없음")
    assert world.server("pyg")["exec_pilot_intake"] is None
    (row,) = ep.scope(world)
    assert row[1] == ep.HEX


# --- 상류 판정(DB 없음) ------------------------------------------------------------------


def fake(pages):
    def fetch(url):
        for key, value in pages.items():
            if url.startswith(key):
                return json.dumps(value).encode()
        return None
    return fetch


def test_registry_versions_are_proposed_only_when_newer_and_stable():
    npm = {"index": "npm", "name": "@scope/srv", "version": "1.2.0"}
    assert revisions.latest(npm, "tags", fake({
        "https://registry.npmjs.org/@scope/srv": {"dist-tags": {"latest": "1.3.0"}}})) == "1.3.0"
    assert revisions.latest(npm, "tags", fake({
        "https://registry.npmjs.org/@scope/srv": {"dist-tags": {"latest": "1.1.9"}}})) is None
    pypi = {"index": "pypi", "name": "pkg", "version": "0.3.1"}
    assert revisions.latest(pypi, "tags", fake({
        "https://pypi.org/pypi/pkg/json": {"info": {"version": "0.4.0rc1"}}})) is None
    # 판본 체계가 바뀌어도(달력 → 의미 판본) 게시 시각이 늦으면 앞선 판이다
    calendar = {"index": "npm", "name": "fs", "version": "2026.1.14"}
    times = {"2026.1.14": "2026-01-14T16:03:10Z", "2.4.2": "2026-12-05T09:12:24Z"}
    assert revisions.latest(calendar, "tags", fake({"https://registry.npmjs.org/fs": {
        "dist-tags": {"latest": "2.4.2"}, "time": times}})) == "2.4.2"
    times["2.4.2"] = "2025-12-05T09:12:24Z"
    assert revisions.latest(calendar, "tags", fake({"https://registry.npmjs.org/fs": {
        "dist-tags": {"latest": "2.4.2"}, "time": times}})) is None


def test_a_repository_tag_is_proposed_only_when_it_is_ahead_of_the_running_commit():
    now, old, new = "1" * 40, "2" * 40, "3" * 40
    spec = {"index": "git", "git": "https://github.com/o/r", "name": "r", "version": now}
    tags = [{"name": "v1.0.0", "commit": {"sha": old}}, {"name": "v1.2.0", "commit": {"sha": new}},
            {"name": "nightly", "commit": {"sha": "4" * 40}}]
    api = "https://api.github.com/repos/o/r"
    ahead = fake({f"{api}/tags": tags, f"{api}/compare/{now}...{new}": {"status": "ahead"}})
    assert revisions.latest(spec, "tags", ahead) == new
    behind = fake({f"{api}/tags": tags, f"{api}/compare/{now}...{new}": {"status": "behind"}})
    assert revisions.latest(spec, "tags", behind) is None  # 오래된 태그로 되돌리지 않는다
    # 달력 판본 태그가 번호는 크지만 오래됐으면(뒤처짐) 의미 판본 태그를 고른다
    mixed = tags + [{"name": "2024.1.1", "commit": {"sha": old}}]
    both = fake({f"{api}/tags": mixed, f"{api}/compare/{now}...{old}": {"status": "behind"},
                 f"{api}/compare/{now}...{new}": {"status": "ahead", "ahead_by": 3}})
    assert revisions.latest(spec, "tags", both) == new
    head = fake({f"{api}/commits/main": {"sha": new}, f"{api}/compare/": {"status": "ahead"},
                 api: {"default_branch": "main"}})
    assert revisions.latest(spec, "head", head) == new
    assert revisions.compare_url(spec, now, new) == f"https://github.com/o/r/compare/{now}...{new}"

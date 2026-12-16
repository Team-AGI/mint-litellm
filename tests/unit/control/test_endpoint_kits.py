"""단말 설치 묶음의 서버 쪽: 승인된 계약 읽기, 사용자별 키 발급·교체·해제, 보고 열의 권한.

MINT_TEST_DATABASE_URL이 없으면 건너뛴다.
"""

import asyncio
import hashlib
import threading
import time

import pytest
from ctl_fixtures import INSTANCE

psycopg = pytest.importorskip("psycopg")
from psycopg import errors  # noqa: E402
from psycopg.conninfo import conninfo_to_dict, make_conninfo  # noqa: E402
from psycopg.types.json import Jsonb  # noqa: E402

from mint_litellm.control import endpoint_kits, servers  # noqa: E402
from mint_litellm.control.errors import ControlError  # noqa: E402
from mint_litellm.plugin.snapshot import PluginDatabase  # noqa: E402
from mint_litellm.types.exec_contract import ExecContract  # noqa: E402

CONTRACT = ExecContract(
    executable="/usr/bin/node", argv=["/opt/srv/index.js"], executable_sha256="ab" * 32
)


class Issuer:
    """키 발급 클라이언트 대역. 만든 별칭과 지운 별칭을 기록한다."""

    def __init__(self):
        self.made, self.deleted = [], []

    def generate_kit_key(self, *, user_id, team_id, alias, permission=None):
        self.made.append((user_id, team_id, alias))
        return f"sk-{alias}"

    def delete_kit_keys(self, aliases):
        self.deleted.append(list(aliases))


def token(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def issue(conn, issuer, user="u1", team="t1"):
    return endpoint_kits.issue_key(
        conn, issuer, INSTANCE, user_id=user, team_id=team, issued_by=user
    )


def approve(conn, server_id):
    conn.execute("UPDATE mint.servers SET status = 'approved' WHERE server_id = %s", (server_id,))


def test_only_approved_local_servers_are_packed_with_their_current_contract(ctx, conn):
    servers.register_local(ctx, "local-1", CONTRACT)
    assert endpoint_kits.approved_contracts(conn, INSTANCE) == {}
    approve(conn, "local-1")
    assert endpoint_kits.approved_contracts(conn, INSTANCE) == {"local-1": CONTRACT.document()}
    newer = CONTRACT.model_copy(update={"argv": ("/opt/srv/v2.js",)})
    servers.register_local(ctx, "local-1", newer)
    assert endpoint_kits.approved_contracts(conn, INSTANCE) == {"local-1": newer.document()}


def test_a_key_is_recorded_by_its_hash_and_another_pc_keeps_its_key(conn):
    issuer = Issuer()
    first = issue(conn, issuer)
    issue(conn, issuer, user="u2")
    ((_, _, first_alias),) = issuer.made[:1]
    assert first == f"sk-{first_alias}" and issuer.deleted == []
    second = issue(conn, issuer)
    assert issuer.deleted == []  # PC마다 키 하나: 같은 사람의 다른 PC 키는 그대로다
    rows = conn.execute(
        "SELECT key_token, revoked_at IS NOT NULL FROM mint.endpoint_installs"
        " WHERE user_id = 'u1' ORDER BY issued_at"
    ).fetchall()
    assert rows == [(token(first), False), (token(second), False)]
    assert [r["state"] for r in endpoint_kits.installs(conn, INSTANCE, "u2")] == ["pending"]


def test_two_downloads_at_once_are_issued_one_after_the_other(fresh_db):
    """첫 연결이 잠금을 쥐고 둘째 연결이 그 잠금을 기다리는 것을 확인한 뒤 진행한다."""
    issuer = Issuer()
    with psycopg.connect(fresh_db) as first, psycopg.connect(fresh_db) as second:
        issue(first, issuer)
        done = threading.Event()

        def later():
            issue(second, issuer)
            second.commit()
            done.set()

        worker = threading.Thread(target=later)
        worker.start()
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            waiting = first.execute(
                "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted"
            ).fetchone()[0]
            if waiting:
                break
            time.sleep(0.05)
        assert waiting == 1 and not done.is_set()
        first.commit()
        worker.join(10)
        assert done.is_set()
        active = first.execute(
            "SELECT count(*) FROM mint.endpoint_installs WHERE revoked_at IS NULL"
        ).fetchone()[0]
        assert active == 2 and issuer.deleted == []  # 두 PC 모두 연결된다


def test_revoking_deletes_the_keys_and_a_second_revoke_has_nothing_to_do(conn):
    issuer = Issuer()
    issue(conn, issuer)
    assert endpoint_kits.revoke_keys(conn, issuer, INSTANCE, "u1") == 1
    assert [r["state"] for r in endpoint_kits.installs(conn, INSTANCE)] == ["revoked"]
    with pytest.raises(ControlError, match="해제할 단말 연결이 없습니다"):
        endpoint_kits.revoke_keys(conn, issuer, INSTANCE, "u1")


def test_only_the_report_columns_can_change_and_a_report_needs_its_time(conn):
    key = issue(conn, Issuer())
    with pytest.raises(errors.CheckViolation), conn.transaction():
        conn.execute("UPDATE mint.endpoint_installs SET user_id = 'u9'")
    with pytest.raises(errors.CheckViolation), conn.transaction():
        conn.execute("UPDATE mint.endpoint_installs SET install_mode = 'managed'")
    with pytest.raises(errors.CheckViolation), conn.transaction():
        conn.execute(
            "UPDATE mint.endpoint_installs SET install_mode = 'root', reported_at = now()"
        )
    conn.execute("SET LOCAL ROLE mint_plugin")
    updated = conn.execute(
        "UPDATE mint.endpoint_installs SET install_mode = 'user', kit_version = 'k',"
        " mcp_servers = '[]'::jsonb, update_error = 'rollback', reported_at = now()"
        " WHERE key_token = %s", (token(key),)
    )
    assert updated.rowcount == 1
    with pytest.raises(errors.InsufficientPrivilege), conn.transaction():
        conn.execute("UPDATE mint.endpoint_installs SET key_alias = 'mint-kit-x'")
    with pytest.raises(errors.InsufficientPrivilege), conn.transaction():
        conn.execute("INSERT INTO mint.endpoint_installs (instance_id, key_token, user_id,"
                     " key_alias, issued_by) VALUES ('inst1', 't', 'u', 'mint-kit-y', 'u')")
    conn.execute("RESET ROLE")
    assert [r["state"] for r in endpoint_kits.installs(conn, INSTANCE)] == ["user"]
    assert endpoint_kits.installs(conn, INSTANCE)[0]["update_error"] == "rollback"


@pytest.fixture
def plugin_dsn(fresh_db, login_roles):
    params = conninfo_to_dict(fresh_db)
    params.update(user="mint_plugin_app", password="pw-plugin")
    return make_conninfo(**params)


def test_the_decision_process_records_a_report_for_an_active_key_only(fresh_db, plugin_dsn):
    pytest.importorskip("psycopg_pool")
    with psycopg.connect(fresh_db) as admin:
        for name in ("tok-live", "tok-gone"):
            admin.execute(
                "INSERT INTO mint.endpoint_installs (instance_id, key_token, user_id, key_alias,"
                " issued_by) VALUES (%s, %s, 'u1', %s, 'u1')",
                (INSTANCE, name, f"mint-kit-{name}"),
            )
        admin.execute(
            "UPDATE mint.endpoint_installs SET revoked_at = now() WHERE key_token = 'tok-gone'"
        )

    async def run():
        database = PluginDatabase(plugin_dsn)
        try:
            fields = {"mode": "managed", "kit_version": "k", "claude_version": None,
                      "mcp_servers": ["srv-1"]}  # fmt: skip
            return [
                await database.report_install(INSTANCE, name, **fields)
                for name in ("tok-live", "tok-gone", "tok-unknown")
            ]
        finally:
            await database.close()

    assert asyncio.run(run()) == ["recorded", "unknown", "unknown"]
    with psycopg.connect(fresh_db) as admin:
        row = admin.execute(
            "SELECT install_mode, mcp_servers FROM mint.endpoint_installs"
            " WHERE key_token = 'tok-live'"
        ).fetchone()
    assert row == ("managed", ["srv-1"])


def test_a_new_key_expires_after_its_lifetime_and_a_report_near_the_end_extends_it(
    fresh_db, plugin_dsn
):
    pytest.importorskip("psycopg_pool")
    with psycopg.connect(fresh_db) as admin:
        for name, left in (("tok-new", "90 days"), ("tok-near", "10 days"), ("tok-old", "-1 day")):
            admin.execute(
                "INSERT INTO mint.endpoint_installs (instance_id, key_token, user_id, key_alias,"
                " issued_by, expires_at, ttl_days) VALUES (%s, %s, 'u1', %s, 'u1',"
                " now() + %s::interval, 90)",
                (INSTANCE, name, f"mint-kit-{name}", left),
            )

    async def run():
        database = PluginDatabase(plugin_dsn)
        try:
            fields = {"mode": "managed", "kit_version": "k", "claude_version": None,
                      "mcp_servers": []}  # fmt: skip
            return [
                await database.report_install(INSTANCE, name, **fields)
                for name in ("tok-new", "tok-near", "tok-old")
            ]
        finally:
            await database.close()

    assert asyncio.run(run()) == ["recorded", "renewed", "expired"]
    with psycopg.connect(fresh_db) as admin:
        days = dict(admin.execute(
            "SELECT key_token, round(extract(epoch FROM expires_at - now()) / 86400)"
            " FROM mint.endpoint_installs"
        ).fetchall())
        reported = dict(admin.execute(
            "SELECT key_token, reported_at IS NOT NULL FROM mint.endpoint_installs"
        ).fetchall())
    assert (days["tok-new"], days["tok-near"], days["tok-old"]) == (90, 90, -1)
    assert reported == {"tok-new": True, "tok-near": True, "tok-old": False}


def test_issuing_a_key_sets_the_expiry_and_the_plugin_role_cannot_change_the_lifetime(conn):
    key = endpoint_kits.issue_key(
        conn, Issuer(), INSTANCE, user_id="u1", team_id=None, issued_by="u1", ttl_days=30
    )
    row = conn.execute(
        "SELECT ttl_days, round(extract(epoch FROM expires_at - now()) / 86400)"
        " FROM mint.endpoint_installs WHERE key_token = %s", (token(key),)
    ).fetchone()
    assert row == (30, 30)
    conn.execute("SET LOCAL ROLE mint_plugin")
    with pytest.raises(errors.InsufficientPrivilege), conn.transaction():
        conn.execute("UPDATE mint.endpoint_installs SET ttl_days = 365")
    with pytest.raises(errors.CheckViolation), conn.transaction():
        conn.execute("UPDATE mint.endpoint_installs SET expires_at = NULL")
    conn.execute("RESET ROLE")


# -- 단말의 관리 대상이 아닌 MCP 항목 ---------------------------------------------------------


def entry(name, target="npx", **extra):
    return {"harness": "claude", "name": name, "kind": "stdio", "target": target,
            "package": None} | extra


def test_the_unmanaged_mcp_list_keeps_first_seen_and_is_replaced_by_the_next_report(
    fresh_db, plugin_dsn
):
    pytest.importorskip("psycopg_pool")
    with psycopg.connect(fresh_db) as admin:
        admin.execute(
            "INSERT INTO mint.endpoint_installs (instance_id, key_token, user_id, key_alias,"
            " issued_by) VALUES (%s, 'tok-a', 'u1', 'mint-kit-a', 'u1')", (INSTANCE,))

    async def report(**extra):
        database = PluginDatabase(plugin_dsn)
        try:
            return await database.report_install(
                INSTANCE, "tok-a", mode="managed", kit_version="k", claude_version=None,
                mcp_servers=[], **extra)
        finally:
            await database.close()

    def stored():
        with psycopg.connect(fresh_db) as admin:
            return admin.execute(
                "SELECT local_mcp FROM mint.endpoint_installs WHERE key_token = 'tok-a'"
            ).fetchone()[0]

    assert asyncio.run(report()) == "recorded" and stored() is None
    asyncio.run(report(local_mcp=[entry("a"), entry("b")]))
    first = {i["name"]: i["first_seen"] for i in stored()}
    assert set(first) == {"a", "b"} and all(first.values())
    asyncio.run(report(local_mcp=[entry("a"), entry("c")]))
    again = {i["name"]: i["first_seen"] for i in stored()}
    assert set(again) == {"a", "c"} and again["a"] == first["a"]  # 지속된 항목은 처음 시각을 유지
    asyncio.run(report())  # 목록이 없는 보고(이전 묶음·SYSTEM)는 앞서 보고한 목록을 둔다.
    assert {i["name"] for i in stored()} == {"a", "c"}
    asyncio.run(report(local_mcp=[]))
    assert stored() == []


def test_a_reported_update_failure_is_stored_and_the_next_clean_report_clears_it(
    fresh_db, plugin_dsn
):
    pytest.importorskip("psycopg_pool")
    with psycopg.connect(fresh_db) as admin:
        admin.execute(
            "INSERT INTO mint.endpoint_installs (instance_id, key_token, user_id, key_alias,"
            " issued_by) VALUES (%s, 'tok-a', 'u1', 'mint-kit-a', 'u1')", (INSTANCE,))

    async def report(**extra):
        database = PluginDatabase(plugin_dsn)
        try:
            return await database.report_install(
                INSTANCE, "tok-a", mode="managed", kit_version="k", claude_version=None,
                mcp_servers=[], **extra)
        finally:
            await database.close()

    def stored():
        with psycopg.connect(fresh_db) as admin:
            return admin.execute(
                "SELECT update_error FROM mint.endpoint_installs WHERE key_token = 'tok-a'"
            ).fetchone()[0]

    asyncio.run(report(update_error="rollback"))
    assert stored() == "rollback"
    asyncio.run(report())
    assert stored() is None


def test_the_inventory_counts_the_endpoints_that_share_an_entry_and_skips_dead_installs(conn):
    issuer = Issuer()
    keys = {user: issue(conn, issuer, user=user) for user in ("u1", "u2", "u3", "u4")}
    modes = {"u1": "managed", "u2": "user", "u3": "managed", "u4": "removed"}
    shared = entry(
        "files", package="@scope/server-files@1.2.0", first_seen="2026-01-02T03:04:05+00:00"
    )
    for user, key in keys.items():
        items = [shared, entry("only-" + user, "node")]
        conn.execute(
            "UPDATE mint.endpoint_installs SET install_mode = %s, reported_at = now(),"
            " local_mcp = %s WHERE key_token = %s",
            (modes[user], Jsonb(items), token(key)),
        )
    endpoint_kits.revoke_keys(conn, issuer, INSTANCE, "u3")
    rows = endpoint_kits.local_mcp_inventory(conn, INSTANCE)
    assert {(r["user_id"], r["name"]) for r in rows} == {
        ("u1", "files"), ("u1", "only-u1"), ("u2", "files"), ("u2", "only-u2")}
    files = [r for r in rows if r["name"] == "files"]
    assert {r["endpoints"] for r in files} == {2}
    assert {r["endpoints"] for r in rows if r["name"] != "files"} == {1}
    assert files[0]["first_seen"].year == 2026 and files[0]["last_seen"] is not None
    assert {r["state"] for r in files} == {"managed", "user"}


def test_the_plugin_role_may_write_the_unmanaged_list_but_nothing_else_of_the_row(conn):
    key = issue(conn, Issuer())
    conn.execute("SET LOCAL ROLE mint_plugin")
    conn.execute("UPDATE mint.endpoint_installs SET local_mcp = '[]'::jsonb WHERE key_token = %s",
                 (token(key),))
    with pytest.raises(errors.CheckViolation), conn.transaction():
        conn.execute("UPDATE mint.endpoint_installs SET local_mcp = '{}'::jsonb")
    conn.execute("RESET ROLE")


def test_a_report_stores_the_tool_list_once_per_server_and_key(fresh_db, plugin_dsn):
    pytest.importorskip("psycopg_pool")
    with psycopg.connect(fresh_db) as admin:
        admin.execute(
            "INSERT INTO mint.endpoint_installs (instance_id, key_token, user_id, key_alias,"
            " issued_by) VALUES (%s, 'tok-t', 'u1', 'mint-kit-t', 'u1')", (INSTANCE,))

    async def run(tools):
        database = PluginDatabase(plugin_dsn)
        try:
            return await database.report_install(
                INSTANCE, "tok-t", mode="managed", kit_version="k", claude_version=None,
                mcp_servers=[], tool_lists=[{"server": "loc", "truncated": False,
                                             "tools": tools}])
        finally:
            await database.close()

    one = [{"name": "a", "description": "", "input_schema": {"type": "object"}}]
    assert asyncio.run(run(one)) == "recorded"
    assert asyncio.run(run(one)) == "recorded"
    asyncio.run(run(one + [{"name": "b", "description": "", "input_schema": {}}]))
    with psycopg.connect(fresh_db) as admin:
        rows = admin.execute("SELECT tools FROM mint.endpoint_tool_lists").fetchall()
    assert len(rows) == 1 and [t["name"] for t in rows[0][0]] == ["a", "b"]


def test_a_report_with_removed_items_is_stored_and_leaves_remediation_events(
    fresh_db, plugin_dsn
):
    pytest.importorskip("psycopg_pool")
    with psycopg.connect(fresh_db) as admin:
        admin.execute(
            "INSERT INTO mint.endpoint_installs (instance_id, key_token, user_id, key_alias,"
            " issued_by) VALUES (%s, 'tok-r', 'u1', 'mint-kit-r', 'u1')", (INSTANCE,))
    removed = [{"kind": "config", "server": "gone-1", "target": "claude"},
               {"kind": "process", "server": "gone-1", "target": None}]

    async def run():
        database = PluginDatabase(plugin_dsn)
        try:
            return await database.report_install(
                INSTANCE, "tok-r", mode="managed", kit_version="k", claude_version=None,
                mcp_servers=[], removed=removed)
        finally:
            await database.close()

    assert asyncio.run(run()) == "recorded"
    with psycopg.connect(fresh_db) as admin:
        kinds = admin.execute(
            "SELECT count(*) FROM mint.events WHERE kind = 'endpoint_remediated'").fetchone()
    assert kinds == (2,)


def test_the_plugin_role_still_cannot_append_other_control_events(fresh_db, plugin_dsn):
    with psycopg.connect(plugin_dsn) as plugin, pytest.raises(errors.InsufficientPrivilege):
        plugin.execute(
            "INSERT INTO mint.events (instance_id, kind, source_key, actor, subject, payload)"
            " VALUES (%s, 'server_registered', 'x', 'a', '{}', '{}')", (INSTANCE,))


def test_registering_an_unpinned_package_works_as_the_control_role(fresh_db, login_roles):
    from ctl_fixtures import as_login, make_ctx

    from mint_litellm.control.settings_store import ensure

    unpinned = ExecContract(
        executable="/usr/bin/npx", argv=["-y", "left-pad"], executable_sha256="cd" * 32)
    with as_login(fresh_db, "mint_control") as control:
        ensure(control, INSTANCE)
        servers.register_local(make_ctx(control), "unpinned-1", unpinned)
        opened = control.execute(
            "SELECT count(*) FROM mint.alerts WHERE kind = 'package_unpinned'").fetchone()
        control.rollback()
    assert opened[0] == 1


def test_the_offline_policy_holds_what_the_decision_path_would_deny_for_that_person(
    fresh_db, plugin_dsn
):
    pytest.importorskip("psycopg_pool")
    with psycopg.connect(fresh_db) as admin:
        for org in ("alpha", "beta"):
            admin.execute(
                "INSERT INTO mint.orgs (instance_id, org_id, name) VALUES (%s, %s, %s)",
                (INSTANCE, org, org))
        admin.execute(
            "INSERT INTO mint.org_bindings (id, instance_id, org_id, subject_type, subject_id,"
            " created_by) VALUES (gen_random_uuid(), %s, 'alpha', 'team', 't1', 'a')", (INSTANCE,))
        for token_, user, team in (("tok-a", "u1", "t1"), ("tok-b", "u2", "t9")):
            admin.execute(
                "INSERT INTO mint.endpoint_installs (instance_id, key_token, user_id, team_id,"
                " key_alias, issued_by) VALUES (%s, %s, %s, %s, %s, 'a')",
                (INSTANCE, token_, user, team, f"mint-kit-{token_}"))
        for org, scope, scope_id, server, tools, lifted in (
            (None, "user", "u1", "builtin:claude", ["Bash"], False),
            (None, "team", "t1", "builtin:claude", ["WebFetch"], False),
            (None, "user", "u2", "builtin:claude", ["Write"], False),
            (None, "user", "u1", "builtin:claude", ["Lifted"], True),
            ("alpha", "org", "alpha", None, ["Danger"], False),
            ("beta", "org", "beta", None, ["Beta"], False),
            (None, "user", "u1", None, None, False),
        ):
            admin.execute(
                "INSERT INTO mint.denials (id, instance_id, org_id, scope_type, scope_id,"
                " server_id, tools, reason, created_by, lifted_at, lifted_by)"
                " VALUES (gen_random_uuid(), %s, %s, %s, %s, %s, %s, 'r', 'a',"
                " CASE WHEN %s THEN now() END, CASE WHEN %s THEN 'a' END)",
                (INSTANCE, org, scope, scope_id, server, tools, lifted, lifted))
        admin.execute(
            "INSERT INTO mint.call_review_tools (instance_id, server_id, tool, created_by)"
            " VALUES (%s, 'builtin:claude', 'Edit', 'a')", (INSTANCE,))

    async def run():
        database = PluginDatabase(plugin_dsn)
        try:
            return [await database.offline_policy(INSTANCE, name, ["Grep"])
                    for name in ("tok-a", "tok-b", "tok-none")]
        finally:
            await database.close()

    mine, other, none = asyncio.run(run())
    assert mine["blocked"] == {"*": ["*", "Danger"], "builtin:claude": ["Bash", "WebFetch"]}
    assert other["blocked"] == {"builtin:claude": ["Write"]}
    assert mine["review"] == other["review"] == {"*": ["Grep"], "builtin:claude": ["Edit"]}
    assert mine["halt"] is None and none is None


def test_the_offline_policy_blocks_a_suspended_server_and_an_ended_relation(fresh_db, plugin_dsn):
    pytest.importorskip("psycopg_pool")
    with psycopg.connect(fresh_db) as admin:
        admin.execute("SET session_replication_role = replica")  # 상태 전이 검사를 건너뛴다
        admin.execute("INSERT INTO mint.orgs (instance_id, org_id, name) VALUES (%s, 'alpha', 'a')",
                      (INSTANCE,))
        admin.execute(
            "INSERT INTO mint.settings (instance_id, default_org_id) VALUES (%s, 'alpha')"
            " ON CONFLICT (instance_id) DO UPDATE SET default_org_id = 'alpha'", (INSTANCE,))
        admin.execute(
            "INSERT INTO mint.endpoint_installs (instance_id, key_token, user_id, team_id,"
            " key_alias, issued_by) VALUES (%s, 'tok-a', 'u1', 't1', 'mint-kit-a', 'a')",
            (INSTANCE,))
        admin.execute(
            "INSERT INTO mint.servers (id, instance_id, server_id, status, url_sha256, transport,"
            " auth_type, registered_by) VALUES (gen_random_uuid(), %s, 'down-srv', 'suspended',"
            " repeat('a', 64), 'http', 'none', 'a')", (INSTANCE,))

    async def run():
        database = PluginDatabase(plugin_dsn)
        try:
            return await database.offline_policy(INSTANCE, "tok-a")
        finally:
            await database.close()

    assert asyncio.run(run())["blocked"] == {"down-srv": ["*"]}



def test_managed_report_needs_independent_proof_and_removal_clears_it(
    fresh_db, plugin_dsn, monkeypatch
):
    import hmac

    from mint_litellm.endpoint.evidence import Receipt

    pytest.importorskip("psycopg_pool")
    key = bytes(range(32))
    monkeypatch.setenv("MINT_ENDPOINT_DEVICE_KEYS", key.hex())
    with psycopg.connect(fresh_db) as admin:
        admin.execute(
            "INSERT INTO mint.endpoint_installs (instance_id, key_token, user_id, key_alias,"
            " issued_by) VALUES (%s, 'kit', 'u1', 'mint-kit-device', 'u1')",
            (INSTANCE,),
        )

    def status():
        with psycopg.connect(fresh_db) as admin:
            return admin.execute(
                "SELECT verified_at IS NOT NULL, policy_match, install_failure"
                " FROM mint.endpoint_installs WHERE key_token = 'kit'"
            ).fetchone()

    async def run():
        database = PluginDatabase(plugin_dsn)
        fields = {"kit_version": "v", "claude_version": None, "mcp_servers": []}
        try:
            assert await database.install_failed(INSTANCE, "kit", "permission")
            assert status() == (False, None, "permission")
            await database.report_install(INSTANCE, "kit", mode="managed", **fields)
            assert status() == (False, None, None)
            challenge = await database.install_receipt(INSTANCE, "kit", "v", None, None)
            policy = "a" * 64
            msg = f"mint-device-v1:{challenge}:kit:v:{policy}".encode()
            receipt = Receipt(
                policy=policy,
                device=hashlib.sha256(key).hexdigest(),
                signature=hmac.digest(key, msg, "sha256").hex(),
            )
            fresh = await database.install_receipt(INSTANCE, "kit", "v", receipt, policy)
            assert fresh != challenge and status() == (True, True, None)
            await database.report_install(INSTANCE, "kit", mode="removed", **fields)
            assert status() == (False, None, None)
            await database.report_install(INSTANCE, "kit", mode="managed", **fields)
            await database.install_receipt(INSTANCE, "kit", "v", receipt, policy)
            assert status()[0] is False
        finally:
            await database.close()

    asyncio.run(run())

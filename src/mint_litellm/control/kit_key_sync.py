"""단말 게이트웨이 MCP 키의 LiteLLM 서버 권한: MINT 승인에서 계산해 키에 쓴다.

게이트웨이 키는 MINT가 만들어 단말에 둔 키라 키의 서버 권한 전부를 MINT가 소유한다. 그 사용자·팀·
키(·조직)에 적용되는 활성 승인(원격 서버, 지금 유효 기간 안, 서버가 활성)의 서버와 도구를 그대로
``object_permission``으로 쓴다. 승인이 없으면 빈 권한이라 LiteLLM이 모든 호출을 막는다.
"""

import psycopg

from mint_litellm.control import alerts
from mint_litellm.control.db.connection import fetchall
from mint_litellm.control.litellm_write import LiteLLMHttpError, LiteLLMSync
from mint_litellm.control.sync_state import (
    permission_of,
    raise_target_missing,
    target_gone,
    target_ref,
)
from mint_litellm.endpoint.routes import KIT_KEY_ROUTES

Permission = tuple[list[str], dict[str, list[str]]]

_APPLICABLE = """
WITH member AS (
    SELECT mint.subject_org(%(iid)s, nullif(%(team)s, ''), %(user)s) AS org_id
)
SELECT a.server_id, a.tools, denied.names AS blocked_tools, a.basis->>'intake_id' AS intake_id,
  (a.basis->>'intake_id' IS NOT NULL OR '*' = ANY (a.tools)) AS open_tools
FROM mint.approvals a
JOIN mint.servers s ON s.instance_id = a.instance_id AND s.server_id = a.server_id
JOIN mint.usage_relations rel ON rel.id = a.relation_id AND rel.status = 'active'
JOIN mint.orgs o ON o.instance_id = a.instance_id AND o.org_id = a.org_id AND o.status = 'active'
CROSS JOIN member m
LEFT JOIN LATERAL (
  SELECT bool_or(d.tools IS NULL) AS whole,
         array_agg(DISTINCT name) FILTER (WHERE name IS NOT NULL) AS names
    FROM mint.denials d LEFT JOIN LATERAL unnest(d.tools) AS item(name) ON true
   WHERE d.instance_id = a.instance_id AND d.lifted_at IS NULL
     AND (d.server_id IS NULL OR d.server_id = a.server_id)
     AND (d.org_id IS NULL OR d.org_id = a.org_id)
     AND ((d.scope_type = 'server' AND d.scope_id = a.server_id)
       OR (d.scope_type = 'org' AND d.scope_id = a.org_id)
       OR (d.scope_type = 'user' AND d.scope_id = %(user)s)
       OR (d.scope_type = 'team' AND d.scope_id = %(team)s)
       OR (d.scope_type = 'key' AND (d.scope_id = %(key)s OR d.scope_id IN (
          SELECT key_token FROM mint.endpoint_installs WHERE instance_id = %(iid)s
            AND mcp_key_token = %(key)s AND user_id = %(user)s AND revoked_at IS NULL))))
) denied ON true
WHERE a.instance_id = %(iid)s AND a.status = 'active' AND a.recert_held_at IS NULL
  AND (a.org_id = m.org_id OR (m.org_id IS NULL AND a.scope_type <> 'org'))
  AND denied.whole IS NOT TRUE
  AND a.valid_from <= now() AND a.valid_until > now()
  AND s.identity_kind = %(kind)s
  -- 중지된 원격 서버는 키에 남겨 MINT 판정이 「[막힘] 중지된 서버」로 답하게 한다(D-014).
  AND (s.status = 'approved' OR (%(kind)s = 'remote' AND s.status = 'suspended'))
  AND ((a.scope_type = 'key' AND (a.scope_id = %(key)s OR a.scope_id IN (
        SELECT key_token FROM mint.endpoint_installs WHERE instance_id = %(iid)s
          AND (%(kind)s = 'stdio' OR mcp_key_token = %(key)s)
          AND user_id = %(user)s AND revoked_at IS NULL)))
    OR (a.scope_type = 'user' AND a.scope_id = %(user)s)
    OR (a.scope_type = 'team' AND a.scope_id = %(team)s)
    OR (a.scope_type = 'org' AND a.scope_id = m.org_id))
ORDER BY a.server_id
"""
APPLICABLE_SQL = _APPLICABLE

# 키를 쓰는 동안 바뀐 결정에 수신 기록을 붙이지 않도록 승인과 같은 시점의 판본을 읽는다.
_WITH_DECISIONS = f"""
SELECT a.*, (
    SELECT CASE WHEN NOT EXISTS (
        SELECT 1 FROM mint.delivery_receipts k
        WHERE k.instance_id = r.instance_id AND k.intake_id = r.intake_id
          AND k.decision_version = r.decision_version
          AND k.stage = 'key_applied' AND k.target = %(key)s
    ) THEN r.decision_version END
    FROM mint.delivery_receipts r
    WHERE r.instance_id = %(iid)s AND r.intake_id = NULLIF(a.intake_id, '')::uuid
      AND r.stage = 'approved'
    ORDER BY r.decision_version DESC LIMIT 1
) AS pending_version
FROM ({_APPLICABLE}) a
ORDER BY a.server_id
"""


def desired_permission(
    conn: psycopg.Connection, instance_id: str, user_id: str, team_id: str | None, key_token: str
) -> Permission:
    """사용자·팀·키 범위의 활성 승인에서 게이트웨이 키가 가져야 할 서버 목록과 도구 맵."""
    return fold_permission(fetchall(conn, _APPLICABLE, applicable_params(
        instance_id, user_id, team_id, key_token)))


def applicable_params(
    instance_id: str, user_id: str, team_id: str | None, key_token: str
) -> dict[str, str]:
    """``_APPLICABLE``의 원격 서버 질의 매개변수(플러그인의 비동기 읽기도 같은 질의를 쓴다)."""
    return {"iid": instance_id, "key": key_token, "user": user_id, "team": team_id or "",
            "kind": "remote"}


def fold_permission(rows: list[dict]) -> Permission:
    """``_APPLICABLE`` 행을 서버 목록과 도구 맵으로 접는다."""
    tools: dict[str, set[str] | None] = {}
    for row in rows:
        server = row["server_id"]
        if row["open_tools"]:
            # LiteLLM은 허용 목록만 받는다. 새 도구를 빠뜨리지 않도록 전체 승인에서는
            # 게이트웨이의 목록·호출 훅과 PC 정책이 차단 대상을 제외한다.
            tools[server] = None
        else:
            names = set(row["tools"] or ()) - set(row.get("blocked_tools") or ())
            if names and tools.setdefault(server, set()) is not None:
                tools[server].update(names)
    return list(tools), {s: sorted(t) for s, t in tools.items() if t}


def local_servers_for(
    conn: psycopg.Connection, instance_id: str, user_id: str, team_id: str | None
) -> set[str]:
    """그 사용자에게 적용되는 활성 승인이 있는 로컬(stdio) 서버(설치 묶음에 넣을 서버)."""
    rows = fetchall(conn, _APPLICABLE, {"iid": instance_id, "key": "", "user": user_id,
                                        "team": team_id or "", "kind": "stdio"})
    return set(fold_permission(rows)[0])


def sync_kit_keys(conn: psycopg.Connection, instance_id: str, client: LiteLLMSync) -> int:
    """활성 설치마다 게이트웨이 키의 권한을 승인에 맞춘다. 바꾼 키 수를 돌려준다."""
    changed = 0
    routes = sorted(KIT_KEY_ROUTES)
    # 설치 묶음 사용자 키: 새로 생긴 단말 경로가 이미 발급된 키에도 열리게 한다.
    for row in fetchall(
        conn,
        "SELECT key_token FROM mint.endpoint_installs WHERE instance_id = %s"
        " AND revoked_at IS NULL",
        (instance_id,),
    ):
        key = client.get_key(row["key_token"])
        if (key is None or "allowed_routes" not in key
                or sorted(key["allowed_routes"] or ()) == routes):
            continue
        try:
            client.update_key_routes(row["key_token"])
        except LiteLLMHttpError as error:
            if error.status == 404:
                continue
            raise
        changed += 1
    # 직원이 만든 앱 키: 게이트웨이 키와 같은 방식으로 승인·팀 소속을 따라간다
    rows = fetchall(
        conn,
        "SELECT user_id, team_id, mcp_key_token, false AS app FROM mint.endpoint_installs"
        " WHERE instance_id = %s AND revoked_at IS NULL AND mcp_key_token IS NOT NULL"
        " UNION ALL"
        " SELECT user_id, team_id, key_token, true FROM mint.endpoint_apps"
        " WHERE instance_id = %s AND revoked_at IS NULL AND expires_at > now()"
        " ORDER BY app",
        (instance_id, instance_id),
    )
    for row in rows:
        token = row["mcp_key_token"]
        current = client.get_key(token)
        if current is None:
            continue  # LiteLLM에서 지워진 키(해제 중)
        approvals = fetchall(
            conn, _APPLICABLE if row["app"] else _WITH_DECISIONS,
            applicable_params(instance_id, row["user_id"], row["team_id"], token),
        )
        servers, tools = _within_team(client, row["team_id"], *fold_permission(approvals))
        marker = f"sync_divergence:kit:{target_ref('key', token)}"
        if not _matches(current, servers, tools):
            try:
                client.update_key_permission(token, servers, tools)
            except LiteLLMHttpError as error:
                if error.status == 404 and target_gone(client, "key", token, error):
                    # 지워진 키 하나가 다른 키의 동기화를 막지 않는다
                    raise_target_missing(conn, instance_id, target_ref("key", token), "write")
                    continue
                raise
            if not _matches(client.get_key(token), servers, tools):
                alerts.raise_alert(
                    conn, instance_id, kind="sync_divergence", severity="high",
                    dedup_key=marker,
                    subject={"target": target_ref("key", token), "reason": "readback_mismatch"},
                )
                continue
            changed += 1
        alerts.resolve(conn, instance_id, marker)
        if not row["app"]:
            _record_key_receipts(conn, instance_id, token, approvals, servers)
    return changed


def _matches(record: dict | None, servers: list[str], tools: dict[str, list[str]]) -> bool:
    if record is None:
        return False
    actual, by_server = permission_of(record)
    return sorted(actual) == sorted(servers) and {
        k: sorted(v) for k, v in by_server.items()
    } == tools


def _record_key_receipts(
    conn, instance_id: str, token: str, approvals: list[dict], servers: list[str]
) -> None:
    applied = set(servers)
    versions = {
        a["intake_id"]: a["pending_version"] for a in approvals
        if a["pending_version"] is not None and a["server_id"] in applied
    }
    if versions:
        conn.execute(
            "INSERT INTO mint.delivery_receipts"
            " (instance_id, intake_id, decision_version, stage, target)"
            " SELECT %s, intake_id, decision_version, 'key_applied', %s"
            " FROM unnest(%s::uuid[], %s::bigint[]) AS d(intake_id, decision_version)"
            " ON CONFLICT DO NOTHING",
            (instance_id, token, list(versions), list(versions.values())),
        )


def _within_team(
    client: LiteLLMSync, team_id: str | None, servers: list[str], tools: dict[str, list[str]]
) -> Permission:
    """LiteLLM은 팀이 서버 목록을 정해 두었으면 팀 소속 키에 그 안의 서버만 준다."""
    allowed = set(permission_of(client.get_team(team_id) if team_id else None)[0])
    if not allowed:
        return servers, tools
    return [s for s in servers if s in allowed], {k: v for k, v in tools.items() if k in allowed}


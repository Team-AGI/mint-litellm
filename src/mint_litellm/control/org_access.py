"""조직 단위 승인. 전체 조직도 조직마다 별도 이용 관계와 승인을 남긴다."""

import json

from mint_litellm.control import orgs, relations
from mint_litellm.control.context import Context
from mint_litellm.control.db.connection import fetchall, fetchone
from mint_litellm.control.errors import conflict
from mint_litellm.control.services.base import enqueue_job
from mint_litellm.types.events import EventKind
from mint_litellm.types.ids import new_uuid7


def lock_groups(ctx: Context) -> None:
    # 조직 생성과 전체 승인이 서로를 놓치지 않게 한다.
    ctx.conn.execute(
        "SELECT pg_advisory_xact_lock(hashtext(%s))", (f"mint-orgs:{ctx.instance_id}",)
    )


def target(ctx: Context, row: dict, scope_type: str, scope_id: str | None) -> dict:
    """신청 원본은 유지하고 승인과 이용 관계에만 지정한 조직을 쓴다."""
    lock_groups(ctx)
    if scope_type == "all":
        first = fetchone(
            ctx.conn,
            "SELECT org_id FROM mint.orgs WHERE instance_id = %s AND status = 'active'"
            " ORDER BY (org_id = %s) DESC, org_id LIMIT 1",
            (ctx.instance_id, row["org_id"]),
        )
        if not first:
            raise conflict("승인할 수 있는 활성 조직이 없습니다.")
        org_id = first["org_id"]
    else:
        org_id = scope_id or row["org_id"]
    orgs.require_active(ctx, org_id)
    return {**row, "org_id": org_id, "all_orgs": scope_type == "all"}


def _relation(ctx: Context, org_id: str, server_id: str, purpose: str) -> str:
    rel = fetchone(
        ctx.conn,
        "SELECT id, status FROM mint.usage_relations WHERE instance_id = %s"
        " AND org_id = %s AND team_id IS NULL AND server_id = %s AND purpose = %s FOR UPDATE",
        (ctx.instance_id, org_id, server_id, purpose),
    )
    if not rel:
        return relations.add(ctx, org_id, server_id, purpose, None)
    if rel["status"] != "active":
        raise conflict("종료한 이용 관계로는 승인할 수 없습니다.")
    return str(rel["id"])


def grant(ctx: Context, org_id: str, source: dict) -> str:
    """같은 목적과 기한·조건으로 조직 사용을 연다. 신청에서 정한 전체 도구 허용도 유지한다."""
    orgs.require_active(ctx, org_id)
    server_id = source["server_id"]
    relation_id = _relation(ctx, org_id, server_id, source["purpose"])
    approval_id = str(new_uuid7())
    approval = fetchone(
        ctx.conn,
        "INSERT INTO mint.approvals (id, instance_id, org_id, relation_id, class, server_id,"
        " tools, scope_type, scope_id, valid_from, valid_until, conditions, basis, granted_by,"
        " requested_by, status) VALUES (%s, %s, %s, %s, %s, %s, %s, 'org', %s, %s, %s,"
        " %s::jsonb, %s::jsonb, %s, %s, %s) RETURNING state_version",
        (
            approval_id,
            ctx.instance_id,
            org_id,
            relation_id,
            source["class"],
            server_id,
            source["tools"],
            org_id,
            source["valid_from"],
            source["valid_until"],
            json.dumps(source["conditions"]),
            json.dumps(source["basis"]),
            source["granted_by"],
            source["requested_by"],
            source["status"],
        ),
    )
    if source["status"] == "pending":
        enqueue_job(ctx, "sync_server", server_id)
    else:
        ctx.emit(
            EventKind.APPROVAL_GRANTED,
            approval_id,
            approval["state_version"],
            {
                "approval_id": approval_id,
                "relation_id": relation_id,
                "server_id": server_id,
                "org_id": org_id,
                "scope_type": "org",
                "scope_id": org_id,
                "tools": source["tools"],
                "class": source["class"],
                "valid_until": source["valid_until"].isoformat(),
                "granted_by": source["granted_by"],
                "requested_by": source["requested_by"],
                "conditions": source["conditions"],
                "basis": source["basis"],
            },
        )
    enqueue_job(ctx, "kit_key_sync", "all")
    return approval_id


def expand(ctx: Context, approval_id: str) -> None:
    source = fetchone(
        ctx.conn,
        "SELECT a.*, r.purpose FROM mint.approvals a JOIN mint.usage_relations r"
        " ON r.id = a.relation_id WHERE a.instance_id = %s AND a.id = %s",
        (ctx.instance_id, approval_id),
    )
    for org in fetchall(
        ctx.conn,
        "SELECT org_id FROM mint.orgs WHERE instance_id = %s AND status = 'active'"
        " AND org_id <> %s ORDER BY org_id",
        (ctx.instance_id, source["org_id"]),
    ):
        grant(ctx, org["org_id"], source)


def inherit(ctx: Context, org_id: str) -> None:
    """새 조직에도 전체 조직 승인만 적용한다. 만료·철회·보류된 승인은 이어받지 않는다."""
    for source in fetchall(
        ctx.conn,
        "SELECT DISTINCT ON (a.basis->>'intake_id') a.*, r.purpose FROM mint.approvals a"
        " JOIN mint.usage_relations r ON r.id = a.relation_id AND r.status = 'active'"
        " JOIN mint.servers s ON s.instance_id = a.instance_id AND s.server_id = a.server_id"
        " WHERE a.instance_id = %s AND a.scope_type = 'org' AND a.basis->>'all_orgs' = 'true'"
        " AND a.status IN ('active','pending') AND a.valid_until > now()"
        " AND a.recert_held_at IS NULL AND s.status IN ('approved','awaiting_approval','suspended')"
        " ORDER BY a.basis->>'intake_id', a.status, a.id",
        (ctx.instance_id,),
    ):
        grant(ctx, org_id, source)


def resync(ctx: Context) -> None:
    """설치·앱 키 및 기존의 키·팀 승인 모두 최신 소속에서 다시 계산한다."""
    if not fetchone(
        ctx.conn,
        "SELECT 1 FROM mint.approvals WHERE instance_id = %s"
        " AND status IN ('active', 'pending') LIMIT 1",
        (ctx.instance_id,),
    ):
        return
    enqueue_job(ctx, "kit_key_sync", "all")
    for row in fetchall(
        ctx.conn,
        "SELECT DISTINCT scope_type, scope_id FROM mint.approvals WHERE instance_id = %s"
        " AND scope_type IN ('key', 'team') AND status IN ('active', 'pending')"
        " ORDER BY scope_type, scope_id",
        (ctx.instance_id,),
    ):
        enqueue_job(ctx, "sync_target", f"{row['scope_type']}:{row['scope_id']}")


def cancel_calls(
    ctx: Context,
    org_id: str,
    *,
    server_id: str | None = None,
    user: str | None = None,
    team: str | None = None,
) -> None:
    """이전 조직에서 아직 보내지 않은 호출과 유효한 단기 허가를 회수한다."""
    # 조직 차단 자체가 회수 근거다. 승인 담당자의 거부도 본인 취소와 같은 결과가 된다.
    where = """
        WHERE instance_id = %(iid)s AND org_id = %(org)s
          AND (%(server)s::text IS NULL OR server_id = %(server)s)
          AND (%(user)s::text IS NULL OR principal_id = %(user)s)
          AND (%(team)s::text IS NULL OR (
            principal_id IN (
              SELECT user_id FROM mint.directory_users WHERE instance_id = %(iid)s
                AND team_ids ? %(team)s AND gone_at IS NULL
              UNION SELECT user_id FROM mint.endpoint_installs WHERE instance_id = %(iid)s
                AND team_id = %(team)s AND revoked_at IS NULL
              UNION SELECT user_id FROM mint.endpoint_apps WHERE instance_id = %(iid)s
                AND team_id = %(team)s AND revoked_at IS NULL)
            AND NOT EXISTS (SELECT 1 FROM mint.org_bindings b WHERE b.instance_id = %(iid)s
                AND b.subject_type = 'user' AND b.subject_id = c.principal_id)))
    """
    args = {"iid": ctx.instance_id, "org": org_id, "server": server_id, "team": team, "user": user}
    calls = fetchall(
        ctx.conn,
        "UPDATE mint.call_approvals c SET status = 'cancelled', decided_at = clock_timestamp(),"
        " decision_reason = '조직 권한 회수'" + where + " AND status IN ('pending','approved')"
        " AND (%(user)s::text IS NULL AND %(team)s::text IS NULL OR principal_type = 'user')"
        " AND coalesce(valid_until,expires_at) > clock_timestamp()"
        " RETURNING id, state_version, server_id, tool, principal_id, principal_type",
        args,
    )
    confirmations = fetchall(
        ctx.conn,
        "UPDATE mint.self_confirmations c SET status = 'cancelled'"
        + where
        + " AND status IN ('pending','confirmed') AND expires_at > clock_timestamp()"
        " RETURNING id, state_version, server_id, tool, principal_id, 'user' AS principal_type,"
        " 'confirmation' AS kind",
        args,
    )
    for row in [*calls, *confirmations]:
        call_id = str(row.pop("id"))
        ctx.emit(
            EventKind.CALL_APPROVAL_CANCELLED,
            call_id,
            row.pop("state_version"),
            {"call_approval_id": call_id, **row},
        )

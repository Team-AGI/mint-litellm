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
    if scope_type == "all":
        lock_groups(ctx)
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

"""조직별로 유효한 승인과 중지를 한 시점에 읽고 바뀐 칸만 일괄 처리한다."""

import hashlib
import json
from typing import Literal

from pydantic import BaseModel, ConfigDict

from mint_litellm.control import approvals, org_access
from mint_litellm.control.context import Context
from mint_litellm.control.db.connection import fetchall, fetchone
from mint_litellm.control.errors import ControlError, conflict
from mint_litellm.control.services.base import require_not_frozen, require_role, service
from mint_litellm.control.services.intakes import NO_EXPIRY
from mint_litellm.types.contracts import ALL_TOOLS


class Change(BaseModel):
    model_config = ConfigDict(extra="forbid")
    org_id: str
    server_id: str
    action: Literal["allow", "suspend", "resume", "revoke"]
    version: str


_CELLS = """
WITH effective AS (
    SELECT a.org_id, a.server_id,
      array_agg(a.id::text ORDER BY a.id) FILTER (WHERE a.scope_type='org') AS grants,
      count(DISTINCT a.scope_id) FILTER (WHERE a.scope_type='user' AND
        coalesce(mint.subject_org(a.instance_id, r.team_id, a.scope_id), a.org_id)
            = a.org_id) AS personal,
      count(*) FILTER (WHERE a.scope_type IN ('key','team')) AS other_grants,
      array_agg(a.id::text || '/' || a.state_version ORDER BY a.id) AS versions
    FROM mint.approvals a JOIN mint.usage_relations r ON r.id=a.relation_id
    WHERE a.instance_id=%(iid)s AND a.status='active' AND r.status='active'
      AND a.recert_held_at IS NULL AND a.valid_from <= now() AND a.valid_until > now()
    GROUP BY a.org_id, a.server_id
)
SELECT o.org_id, o.state_version AS org_version, s.server_id, s.status,
  s.state_version AS server_version, coalesce(e.grants,'{}') AS grants, e.versions,
  coalesce(e.personal,0) AS personal, coalesce(e.other_grants,0) AS other_grants,
  d.suspensions, d.blocks, d.denials
FROM mint.orgs o JOIN mint.servers s ON s.instance_id=o.instance_id
LEFT JOIN effective e ON e.org_id=o.org_id AND e.server_id=s.server_id
CROSS JOIN LATERAL (
    SELECT coalesce(array_agg(n.id::text ORDER BY n.id)
        FILTER (WHERE m.denial_id IS NOT NULL),'{}') AS suspensions,
      count(*) FILTER (WHERE m.denial_id IS NULL) AS blocks,
      array_agg(n.id::text || '/' || n.state_version ORDER BY n.id) AS denials
    FROM mint.denials n LEFT JOIN mint.org_suspensions m ON m.denial_id=n.id
    WHERE n.instance_id=o.instance_id AND n.lifted_at IS NULL AND n.tools IS NULL
      AND (n.server_id IS NULL OR n.server_id=s.server_id)
      AND (n.org_id IS NULL OR n.org_id=o.org_id)
      AND ((n.scope_type='org' AND n.scope_id=o.org_id)
        OR (n.scope_type='server' AND n.scope_id=s.server_id))
) d
WHERE o.instance_id=%(iid)s AND o.status='active' AND s.status IN ('approved','suspended')
  AND (%(servers)s::text[] IS NULL OR s.server_id=ANY(%(servers)s))
ORDER BY s.server_id, o.org_id
"""


def _cells(ctx: Context, servers: list[str] | None = None) -> list[dict]:
    rows = fetchall(ctx.conn, _CELLS, {"iid": ctx.instance_id, "servers": servers})
    for row in rows:
        row["version"] = hashlib.sha256(json.dumps(row, sort_keys=True).encode()).hexdigest()
        for field in ("versions", "denials", "org_version", "server_version"):
            del row[field]
        actions = ["resume"] if row["suspensions"] else ["suspend"]
        if row["grants"]:
            actions.append("revoke")
        elif not row["suspensions"] and not row["blocks"] and row["status"] == "approved":
            actions.append("allow")
        row["actions"] = actions
    return rows


def read(ctx: Context) -> list[dict]:
    require_role(ctx, "org bind")
    return _cells(ctx)


@service("org bind")
def apply(ctx: Context, changes: list[Change]) -> int:
    if not changes:
        return 0
    keys = {(c.org_id, c.server_id) for c in changes}
    if len(keys) != len(changes):
        raise ControlError("한 조직의 같은 서버에는 한 가지 변경만 선택하십시오.")
    org_access.lock_groups(ctx)
    servers = sorted({c.server_id for c in changes})
    ctx.conn.execute(
        "SELECT id FROM mint.servers WHERE instance_id = %s AND server_id = ANY(%s)"
        " ORDER BY server_id FOR UPDATE",
        (ctx.instance_id, servers),
    )
    current = {(r["org_id"], r["server_id"]): r for r in _cells(ctx, servers)}
    for item in changes:
        row = current.get((item.org_id, item.server_id))
        if not row or item.version != row["version"] or item.action not in row["actions"]:
            raise conflict("조직 사용 범위가 바뀌었습니다. 새로고침한 뒤 다시 선택하십시오.")
        _change(ctx, item, row)
    return len(changes)


def _change(ctx: Context, item: Change, row: dict) -> None:
    if item.action == "allow":
        require_not_frozen(ctx)
        org_access.grant(
            ctx,
            item.org_id,
            {
                "server_id": item.server_id,
                "purpose": "조직 구성원 사용",
                "tools": [ALL_TOOLS],
                "valid_from": fetchone(ctx.conn, "SELECT now() AS started")["started"],
                "valid_until": NO_EXPIRY,
                "class": "standard",
                "conditions": {},
                "basis": {"text": "조직 사용 범위에서 허용"},
                "granted_by": ctx.operator.name,
                "requested_by": ctx.operator.name,
                "status": "active",
            },
        )
    elif item.action == "revoke":
        for approval in row["grants"]:
            approvals.revoke(ctx, approval, "조직 허용 해제", False)
    elif item.action == "suspend":
        denial = approvals.create_denial(
            ctx,
            scope_type="org",
            scope_id=item.org_id,
            server_id=item.server_id,
            tools=None,
            reason="조직 사용 중지",
            org_id=item.org_id,
        )
        ctx.conn.execute("INSERT INTO mint.org_suspensions(denial_id) VALUES (%s)", (denial,))
    else:
        for denial in row["suspensions"]:
            approvals.lift_denial(ctx, denial)

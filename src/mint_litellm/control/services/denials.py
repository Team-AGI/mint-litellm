"""거부 서비스."""

from mint_litellm.control import approvals as domain
from mint_litellm.control.context import Context
from mint_litellm.control.db.connection import fetchall
from mint_litellm.control.errors import ControlError, conflict
from mint_litellm.control.services.base import lock_version, service
from mint_litellm.types.contracts import ACTION_DENIAL_PREFIX, ALL_TOOLS


@service("deny")
def deny(
    ctx: Context,
    *,
    scope_type: str,
    scope_id: str,
    server_id: str | None,
    tools: list[str] | None,
    reason: str,
    org_id: str | None,
    action_types: list[str] | None = None,
) -> str:
    return domain.create_denial(
        ctx, scope_type=scope_type, scope_id=scope_id, server_id=server_id, tools=tools,
        reason=reason, org_id=org_id, action_types=action_types,
    )


@service("denial lift")
def lift(ctx: Context, denial_id: str, *, expected_version: int | None = None) -> None:
    lock_version(ctx, "denials", denial_id, expected_version)
    domain.lift_denial(ctx, denial_id)


def selected_tools(names: list[str] | None) -> list[str]:
    """도구 이름만 받는다. 빈 목록을 서버 전체 차단으로 바꾸지 않는다."""
    selected = sorted(set(names or ()))
    if any(
        not name.strip() or len(name) > 128 or name.startswith(ACTION_DENIAL_PREFIX)
        or name == ALL_TOOLS or "\x00" in name
        for name in selected
    ):
        raise ControlError("차단할 도구 이름을 확인하십시오.")
    return selected


def block_at_approval(ctx: Context, intake: dict, names: list[str]) -> None:
    """해제와 재지정을 도구 하나씩 할 수 있게 개별 차단으로 기록한다."""
    server = intake["server_id"]
    for name in names:
        domain.create_denial(
            ctx, scope_type="server", scope_id=server, server_id=server, tools=[name],
            org_id=None, reason="도입 승인 시 차단", intake_id=str(intake["id"]),
        )


def mismatches(ctx: Context, intake_id: str, server_id: str) -> list[dict]:
    """현재 판의 온전한 PC 목록이 도착한 뒤에만 최초 차단 이름과 비교한다."""
    from mint_litellm.control import local_tools

    rows = fetchall(
        ctx.conn,
        "SELECT id, tools, state_version FROM mint.denials WHERE instance_id = %s"
        " AND intake_id = %s AND server_id = %s AND scope_type = 'server'"
        " AND lifted_at IS NULL ORDER BY id",
        (ctx.instance_id, intake_id, server_id),
    )
    if not rows:
        return []
    report = next(iter(local_tools._reported(ctx, server_id)), None)
    if not report or report["truncated"]:
        return []
    names = sorted({t["name"] for t in report["tools"] if isinstance(t, dict)
                    and isinstance(t.get("name"), str)})
    return [
        {**row, "name": row["tools"][0], "choices": names}
        for row in rows if row["tools"][0] not in names
    ]


@service("deny")
def retarget(ctx: Context, intake_id: str, server_id: str, denial_id: str, tool: str) -> None:
    for item in mismatches(ctx, intake_id, server_id):
        if str(item["id"]) == denial_id and tool in item["choices"]:
            lock_version(ctx, "denials", denial_id, item["state_version"])
            domain.lift_denial(ctx, denial_id)
            block_at_approval(
                ctx, {"id": intake_id, "server_id": server_id}, selected_tools([tool]))
            return
    raise conflict("도구 목록이나 차단 대상이 변경되었습니다. 새로고침 후 다시 선택하십시오.")

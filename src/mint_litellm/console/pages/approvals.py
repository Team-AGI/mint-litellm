"""승인·호출별 승인·거부·허용 목록 화면."""

import uuid
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import Response

from mint_litellm.console import api, labels
from mint_litellm.console.core import Actor, page_actor, require_csrf
from mint_litellm.console.pages.common import (
    act,
    lines,
    page_number,
    person_label,
    person_names,
    see_other,
    server_display,
)
from mint_litellm.console.templating import render
from mint_litellm.control import dormant, key_block
from mint_litellm.control.approvals import DEFAULT_CALL_WINDOW
from mint_litellm.control.db.connection import fetchall, fetchone
from mint_litellm.control.errors import AdminCode, AdminError, ControlError
from mint_litellm.control.services import access_requests as access_request_service
from mint_litellm.control.services import allowlists as allowlist_service
from mint_litellm.control.services import approval_metrics, dashboard_reads, exception_holds, reads
from mint_litellm.control.services import approvals as approval_service
from mint_litellm.control.services import call_approval_rules as call_approval_rule_service
from mint_litellm.control.services import call_approvals as call_approval_service
from mint_litellm.control.services import denials as denial_service
from mint_litellm.control.services import recert as recert_service
from mint_litellm.control.services import renewals as renewal_service
from mint_litellm.types.contracts import ONE_SHOT_ACTIONS

router = APIRouter(dependencies=[Depends(require_csrf)])


# --- 승인 대기열·상세 -------------------------------------------------------------------------


def _with_recert(actor: Actor, rows: list[dict]) -> list[dict]:
    """활성 승인마다 재확인 기한과 상태(기한 내·필요·기한 초과·보류)를 붙인다."""
    settings = actor.config.stage2
    period = timedelta(days=settings.recert_days)
    grace = timedelta(days=settings.recert_grace_days)
    now = datetime.now(UTC)
    return [
        {**r, "recert": recert_service.state(r, now, period, grace),
         "recert_due": recert_service.due_at(r, period)}
        for r in rows
    ]


def _with_missing(actor: Actor, rows: list[dict]) -> list[dict]:
    """LiteLLM에서 키·팀이 삭제되어 동기화를 멈춘 승인에 ``target_missing``을 붙인다."""
    gone = {
        r["dedup_key"].removeprefix("sync_target_missing:")
        for r in fetchall(
            actor.conn,
            "SELECT dedup_key FROM mint.alerts WHERE instance_id = %s"
            " AND kind = 'sync_target_missing' AND status <> 'resolved'",
            (actor.instance,),
        )
    }
    return [{**r, "target_missing": f"{r['scope_type']}:{r['scope_id']}" in gone} for r in rows]


def _focus(request: Request) -> str | None:
    """링크로 미리 고른 항목(없으면 None). 형식이 틀리면 ``ValueError``(잘못된 입력)이다."""
    value = request.query_params.get("focus")
    return str(uuid.UUID(value)) if value else None


SLOW_SECONDS = 300  # 호출 승인이 이만큼 기다리면 강조한다(기본 처리 기한)
SLA_MINUTES = (5, 15, 30, 60)
# 탭 순서이자 기본 탭을 고르는 순서: 대기 건이 있는 첫 탭이 열린다(규칙은 대기 개념이 없다).
TABS = ("servers", "calls", "access", "second", "renewals", "rules", "blocks")
TAB_NAMES = {
    "servers": "서버 도입", "calls": "호출", "access": "권한 요청", "second": "예외·2인 확인",
    "renewals": "갱신", "rules": "규칙", "blocks": "차단 제안",
}
# 권한 요청의 사유 코드 → 승인자가 읽는 뜻
ACCESS_REASONS = {
    "DENIED": "관리자 차단에 걸렸습니다",
    "APPROVAL_ABSENT": "이 사람에게 내려진 승인이 없습니다",
    "TOOL_NOT_IN_APPROVAL": "승인 범위에 이 도구가 없습니다",
    "APPROVAL_EXPIRED": "승인 기간이 끝났습니다",
    "APPROVAL_REVOKED": "승인이 철회되었습니다",
    "CALL_APPROVAL_REQUIRED": "이 도구는 호출마다 승인이 필요합니다",
    "CALL_APPROVAL_DENIED": "호출 승인이 거절되었습니다",
}
ACCESS_HOW = {"lift": "access_lifted", "grant": "access_granted", "temp": "access_temp"}
# 공통 알림 표(labels.py)는 이 작업 범위 밖이라 이 화면의 결과 문구만 여기서 더한다.
ACCESS_TABS = ("approvals", "dormant", "denials", "allowlists")

RULE_FIELDS = {  # 규칙 칸 -> 이전 링크의 쿼리 이름
    "org_id": "rule_org", "server_id": "rule_server", "tool_pattern": "rule_tool",
    "action_class": "rule_class", "principal_type": "", "principal_id": "", "window_minutes": "",
}


def _rule_values(request: Request) -> dict[str, str]:
    query = request.query_params
    return {k: query.get(k) or (query.get(old) if old else None) or ""
            for k, old in RULE_FIELDS.items()}


def _slow_total(actor: Actor, sla: int) -> int:
    """처리 기한을 넘긴 대기 호출 전체 수(만료 제외). 목록 쪽수와 무관하다."""
    row = fetchone(
        actor.conn,
        "SELECT count(*) AS n FROM mint.call_approvals WHERE instance_id = %s"
        " AND status = 'pending' AND expires_at > now() AND requested_at <= now() - %s",
        (actor.instance, timedelta(minutes=sla)),
    )
    return row["n"] if row else 0


def approvals_page(
    request: Request, actor: Actor, error=None, status=200, tab=None, focus_id=None
):
    """승인 센터. 탭을 고르지 않으면 대기 건이 있는 첫 탭이 열린다."""
    query = request.query_params
    focus = focus_id or _focus(request)
    calls = reads.call_approvals(actor.conn, actor.instance, page=page_number(request))
    pending = [c for c in calls if c["status"] == "pending"]
    asked = query.get("sla", "")
    sla = int(asked) if asked.isdigit() and int(asked) in SLA_MINUTES else SLOW_SECONDS // 60
    queue = reads.queue(actor.conn, actor.instance)
    intakes = fetchall(
        actor.conn, "SELECT id, server_id, purpose, requested_by, status FROM mint.intakes"
        " WHERE instance_id = %s AND status <> 'decided' ORDER BY created_at", (actor.instance,),
    )
    holds = exception_holds.pending(actor.conn, actor.instance)
    wait = dashboard_reads.pending_wait(actor.conn, actor.instance)
    renewal = renewal_service.candidates(actor.conn, actor.instance)
    access_open = access_request_service.pending(actor.conn, actor.instance)
    waiting = {
        "servers": len({r["server_id"] for r in queue} | {r["server_id"] for r in intakes}),
        "calls": wait["count"], "access": len(access_open),
        "second": len(holds), "renewals": len(renewal["unchanged"]) + len(renewal["changed"]),
        "blocks": key_block.count_waiting(actor.conn, actor.instance),
    }
    tab = tab or (query.get("tab") if query.get("tab") in TABS else None) or next(
        (t for t in TABS if waiting.get(t)), "calls"
    )
    permissions = []
    if tab == "servers":
        by_server = {r["server_id"]: r for r in intakes}
        for row in queue:
            intake = by_server.get(row["server_id"], {})
            row["intake_id"] = intake.get("id")
            row["intake_status"] = intake.get("status")
            row["purpose"] = intake.get("purpose") or row["purpose"]
        queued = {r["server_id"] for r in queue}
        queue += [{**r, "intake_id": r["id"], "intake_status": r["status"],
                   "registered_by": r["requested_by"]}
                  for r in intakes if r["server_id"] not in queued]
        server_display(actor, queue)
        names = person_names(actor)
        for r in queue:
            r["registered_name"] = person_label(names, r.get("registered_by"))
        permissions = [s for s in reads.servers(actor.conn, actor.instance)
                       if s["status"] in ("approved", "suspended")]
        server_display(actor, permissions)
    rules = reads.call_approval_rules(actor.conn, actor.instance)
    blocks = key_block.listing(actor.conn, actor.instance) if tab == "blocks" else []
    ctx = {
        "access_open": access_open, "access_reasons": ACCESS_REASONS,
        "access_selected": next((r for r in access_open if str(r["id"]) == focus), None)
        if tab == "access" else None,
        "grant_days": access_request_service.GRANT_DAYS,
        "temp_minutes": access_request_service.TEMP_MINUTES,
        "holds": holds, "blocks": blocks, "block_view": _block_view,
        "permissions": permissions,
        "tab": tab, "focus": focus, "error": error, "page": page_number(request),
        "rows": calls, "pending": pending, "queue": queue, "renewal": renewal, "rules": rules,
        "pending_total": wait["count"],
        "slow": _slow_total(actor, sla),
        "sla": sla, "sla_options": SLA_MINUTES,
        "wait": wait,
        "done_today": dashboard_reads.decided_today(
            actor.conn, actor.instance, actor.config.time_zone
        ),
        "tabs": [
            (t, TAB_NAMES[t], waiting.get(t) or (
                sum(1 for r in rules if r["status"] == "active") if t == "rules" else 0))
            for t in TABS
        ],
        "can_grant": actor.config.litellm_admin is not None,
        "one_shot": ONE_SHOT_ACTIONS, "orgs": reads.orgs(actor.conn, actor.instance),
        "new": bool(query.get("new")), "rule": _rule_values(request), "impact": None,
        "selected": None, "history": [], "stats": None,
        "range_options": [("24h", "24시간"), ("7d", "7일"), ("30d", "30일")],
    }
    if tab == "calls":
        chosen = query.get("range", "")
        ctx["stats"] = approval_metrics.collect(
            actor.conn, actor.instance,
            chosen if chosen in approval_metrics.RANGES else approval_metrics.DEFAULT_RANGE,
            actor.config.time_zone,
        )
        if focus:
            ctx["selected"] = next((c for c in calls if str(c["id"]) == focus), None) or next(
                iter(reads.call_approvals(actor.conn, actor.instance, only_id=focus)), None
            )
        if ctx["selected"]:
            me = ctx["selected"]
            same = (me["server_id"], me["tool"], me["principal_type"], me["principal_id"])
            ctx["history"] = [
                c for c in calls if c["id"] != me["id"]
                and (c["server_id"], c["tool"], c["principal_type"], c["principal_id"]) == same
            ][:5]
    if tab == "rules" and ctx["new"] and query.get("preview") and ctx["rule"]["org_id"]:
        rule = ctx["rule"]
        ctx["impact"] = call_approval_rule_service.impact(
            actor.conn, actor.instance, org_id=rule["org_id"], action_class=rule["action_class"],
            principal_type=rule["principal_type"] or None,
            principal_id=rule["principal_id"] or None, server_id=rule["server_id"] or None,
            tool_pattern=rule["tool_pattern"] or None,
        )
    return render(request, "approval_center.html", ctx, actor=actor, status=status)


def _block_view(row: dict) -> dict:
    """차단 제안 한 건의 화면 값. 증거에는 값이 없고 종류·건수·식별자만 있다."""
    ev = row["evidence"]
    lines = []
    if ev.get("labels"):
        lines.append("탐지: " + ", ".join(
            "인자 비밀" if k == "input_secret" else labels.pick(labels.SENSITIVE_KIND, k)
            for k in ev["labels"]))
    for key, name in (("calls", "호출"), ("denials", "정책 거부")):
        if ev.get(key):
            lines.append(f"{name} {ev[key]}건")
    if ev.get("server_id"):
        lines.append(f"서버 {ev['server_id']}")
    if ev.get("count"):
        lines.append(f"접속 거절 {ev['count']}건")
    error = labels.pick(labels.KEY_BLOCK_ERROR, row["last_error"]) if row["last_error"] else ""
    return {"lines": lines, "events": len(ev.get("event_ids") or []), "error": error}


@router.get("/approvals")
def approvals(request: Request, actor: Actor = Depends(page_actor)):
    query = request.query_params
    if query.get("filter") == "dormant":
        return see_other(request, "/access", drop=("filter",), tab="dormant")
    if query.get("focus") and not query.get("tab"):
        return see_other(request, "/approvals", tab="renewals")
    return approvals_page(request, actor)


def approval_form_page(
    request: Request, actor: Actor, relation_id: str, error=None, status=200, days=None
):
    relation = reads.relation(actor.conn, actor.instance, relation_id)
    if relation is None:
        raise AdminError(AdminCode.NOT_FOUND, "이용 관계가 없습니다.")
    server_display(actor, [relation])
    high = reads.high_risk_tools(actor.conn, actor.instance, relation["server_id"])
    server = reads.server(actor.conn, actor.instance, relation["server_id"]) or {}
    users = sorted({
        a["scope_id"] for a in server.get("approvals", [])
        if a["status"] == "active" and a["scope_type"] == "user"
    })
    form = {
        "tools": [t["tool"] for t in server.get("tools", [])],
        "users": users,
        "relation": relation,
        "days": days or api.approval_days("standard", [], high),
        "strict_days": api.STRICT_DAYS,
        "max_exception_days": api.EXCEPTION_MAX_DAYS,
        "high": high,
        "can_grant": actor.config.litellm_admin is not None,
        "error": error,
    }
    return render(request, "approval_new.html", form, actor=actor, status=status)


@router.get("/approvals/review")
def approval_form_missing(request: Request, actor: Actor = Depends(page_actor)):
    """이용 관계 없이 열린 승인 양식(막다른 길). 어디서 고르는지 안내한다."""
    return render(request, "approval_new.html", {"relation": None}, actor=actor)


@router.get("/approvals/review/{relation_id}")
def approval_form(relation_id: str, request: Request, actor: Actor = Depends(page_actor)):
    return approval_form_page(request, actor, relation_id)


@router.post("/approvals")
def grant_approval(
    request: Request,
    relation_id: str = Form(...),
    state_version: int = Form(...),
    scope_type: str = Form(...),
    scope_id: str = Form(...),
    tools: str = Form(...),
    approval_class: str = Form("standard", alias="class"),
    basis: str = Form(""),
    requested_by: str = Form(...),
    valid_days: int | None = Form(None),
    second_approver_token: str = Form(""),
    allowed_hosts: str = Form(""),
    allowed_arg_keys: str = Form(""),
    paths_mode: str = Form("unset"),
    allowed_paths: str = Form(""),
    max_result_bytes: int | None = Form(None),
    max_result_items: int | None = Form(None),
    actor: Actor = Depends(page_actor),
):
    def action():
        if approval_class == "exception" and not basis.strip():
            raise ControlError("예외 승인은 승인 사유를 입력해야 합니다.")
        body = api.ApprovalBody(
            state_version=state_version, relation_id=relation_id, scope_type=scope_type,
            scope_id=scope_id, tools=lines(tools), approval_class=approval_class,
            basis=basis.strip() or f"콘솔 승인(신청자 {requested_by})", requested_by=requested_by,
            valid_days=valid_days, second_approver_token=second_approver_token or None,
            allowed_hosts=lines(allowed_hosts), allowed_arg_keys=lines(allowed_arg_keys),
            paths_mode=paths_mode, allowed_paths=lines(allowed_paths),
            max_result_bytes=max_result_bytes, max_result_items=max_result_items,
        )
        api.grant_approval(body, actor)

    def rebuild(**kw):
        return approval_form_page(request, actor, relation_id, days=valid_days, **kw)

    return act(actor, action, "approved", "/approvals?tab=servers", rebuild)


# --- 접근 통제 --------------------------------------------------------------------------------


def denial_source(d: dict) -> str:
    """차단이 어디서 왔는지. 출처 열이 따로 없어 대상 종류·등록자·사유로 가른다."""
    if d["scope_type"] == "server":
        return "서버"
    if str(d["reason"]).startswith("권한 요청"):
        return "권한 요청"
    if d["created_by"] in ("system", "mint", "automation") or str(d["reason"]).startswith("호출"):
        return "호출 기록"
    return "사람"


def access_page(request: Request, actor: Actor, error=None, status=200, tab=None):
    """접근 통제: 승인·미사용·거부·허용 목록 탭."""
    query = request.query_params
    tab = tab or (query.get("tab") if query.get("tab") in ACCESS_TABS else "approvals")
    focus = _focus(request)
    days = actor.config.stage2.dormant_days
    stale = dormant.find(actor.conn, actor.instance, days)
    denials = reads.denials(actor.conn, actor.instance)
    allowlists = reads.allowlists(actor.conn, actor.instance)
    renewal = renewal_service.candidates(actor.conn, actor.instance)
    counts = {
        "active": reads.approvals(actor.conn, actor.instance, status="active"),
        "denials": sum(1 for d in denials if not d["lifted_at"]),
        "allowlists": sum(1 for a in allowlists if a["status"] == "active"),
        "expiring": len(renewal["unchanged"]) + len(renewal["changed"]),
    }
    ctx = {
        "tab": tab, "focus": focus, "error": error, "page": page_number(request),
        "dormant_days": days,
        "denials": [{**d, "source": denial_source(d)} for d in denials], "allowlists": allowlists,
        "new": bool(query.get("new")), "counts": counts, "stale": len(stale),
        "tabs": [
            ("approvals", "승인", len(counts["active"])), ("dormant", "미사용", len(stale)),
            ("denials", "차단", counts["denials"]),
            ("allowlists", "허용 목록", counts["allowlists"]),
        ],
        "rows": [],
        "server": "",
        "servers": [],
    }
    if tab == "approvals":
        rows = reads.approvals(
            actor.conn, actor.instance, status="active", page=page_number(request), only_id=focus
        )
        ctx["rows"] = _with_missing(actor, _with_recert(actor, rows))
    elif tab == "denials" and ctx["new"]:
        from mint_litellm.console.pages.people import directory_people

        ctx["people"] = directory_people(actor)
    elif tab == "dormant":
        server = query.get("server")
        ctx["server"] = server or ""
        ctx["servers"] = sorted({r["server_id"] for r in stale})
        ctx["rows"] = [r for r in stale if not server or r["server_id"] == server]
    return render(request, "access.html", ctx, actor=actor, status=status)


@router.get("/access")
def access(request: Request, actor: Actor = Depends(page_actor)):
    return access_page(request, actor)


@router.post("/approvals/renew")
def renew_expiring(request: Request, actor: Actor = Depends(page_actor)):
    def action():
        _, failed = api.renew_approvals(actor)
        if failed:
            raise ControlError(f"갱신하지 못한 승인이 {len(failed)}건 있습니다. {failed[0]}")

    return act(
        actor, action, "renewed", "/approvals?tab=renewals",
        lambda **kw: approvals_page(request, actor, tab="renewals", **kw),
    )


def _dormant_action(request: Request, actor: Actor, ids: list[str], one) -> Response:
    """미사용 승인 일괄 처리. 항목 값은 ``<승인 식별자>:<상태 버전>``이고 관리자만 쓴다."""

    def action():
        if actor.role != "admin":
            raise AdminError(AdminCode.FORBIDDEN, "일괄 처리는 admin 역할만 할 수 있습니다.")
        for item in ids:
            approval_id, _, version = item.rpartition(":")
            one(approval_id, int(version))

    return act(actor, action, "dormant_done", "/access?tab=dormant",
               lambda **kw: access_page(request, actor, tab="dormant", **kw))


@router.post("/approvals/dormant/keep")
def keep_dormant(
    request: Request, ids: list[str] = Form(default=[]), actor: Actor = Depends(page_actor)
):
    return _dormant_action(
        request, actor, ids,
        lambda i, v: recert_service.confirm(actor.ctx, i, expected_version=v),
    )


@router.post("/approvals/dormant/revoke")
def revoke_dormant(
    request: Request, ids: list[str] = Form(default=[]), actor: Actor = Depends(page_actor)
):
    return _dormant_action(
        request, actor, ids,
        lambda i, v: approval_service.revoke(
            actor.ctx, i, "미사용 승인 정리", False, expected_version=v
        ),
    )


@router.post("/approvals/{approval_id}/recertify")
def recertify_approval(
    approval_id: str,
    request: Request,
    state_version: int = Form(...),
    actor: Actor = Depends(page_actor),
):
    return act(
        actor,
        lambda: recert_service.confirm(actor.ctx, approval_id, expected_version=state_version),
        "recertified", "/access?tab=approvals",
        lambda **kw: access_page(request, actor, tab="approvals", **kw),
    )


@router.post("/approvals/{approval_id}/revoke")
def revoke_approval(
    approval_id: str,
    request: Request,
    state_version: int = Form(...),
    reason: str = Form(""),
    deny: str = Form("0"),
    actor: Actor = Depends(page_actor),
):
    with_denial = deny == "1"
    return act(
        actor,
        lambda: approval_service.revoke(
            actor.ctx, approval_id, reason.strip() or "관리자 승인 철회", with_denial,
            expected_version=state_version
        ),
        "revoked_denied" if with_denial else "revoked", "/access?tab=approvals",
        lambda **kw: access_page(request, actor, tab="approvals", **kw),
    )


@router.post("/denials")
def create_denial(
    request: Request,
    scope_type: str = Form(...),
    scope_id: str = Form(...),
    server_id: str = Form(""),
    tools: str = Form(""),
    reason: str = Form(""),
    actor: Actor = Depends(page_actor),
):
    return act(
        actor,
        lambda: denial_service.deny(
            actor.ctx, scope_type=scope_type, scope_id=scope_id, server_id=server_id or None,
            tools=lines(tools) or None, reason=reason.strip() or "관리자 거부", org_id=None,
        ),
        "denied", "/access?tab=denials",
        lambda **kw: access_page(request, actor, tab="denials", **kw),
    )


@router.post("/denials/{denial_id}/lift")
def lift_denial(
    denial_id: str,
    request: Request,
    state_version: int = Form(...),
    actor: Actor = Depends(page_actor),
):
    return act(
        actor,
        lambda: denial_service.lift(actor.ctx, denial_id, expected_version=state_version),
        "lifted", "/access?tab=denials",
        lambda **kw: access_page(request, actor, tab="denials", **kw),
    )


# --- 호출별 승인 요청 -------------------------------------------------------------------------


@router.post("/call-approval-rules")
def add_call_approval_rule(
    request: Request,
    org_id: str = Form(...),
    action_class: str = Form(...),
    window_minutes: int = Form(30),
    principal_type: str = Form(""),
    principal_id: str = Form(""),
    server_id: str = Form(""),
    tool_pattern: str = Form(""),
    actor: Actor = Depends(page_actor),
):
    return act(
        actor,
        lambda: call_approval_rule_service.add(
            actor.ctx, org_id=org_id, action_class=action_class, window_minutes=window_minutes,
            principal_type=principal_type.strip() or None,
            principal_id=principal_id.strip() or None,
            server_id=server_id.strip() or None,
            tool_pattern=tool_pattern.strip() or None,
        ),
        "rule_added", "/approvals?tab=rules",
        lambda **kw: approvals_page(request, actor, tab="rules", **kw),
    )


@router.post("/call-approval-rules/{rule_id}/disable")
def disable_call_approval_rule(
    rule_id: str,
    request: Request,
    state_version: int = Form(...),
    actor: Actor = Depends(page_actor),
):
    return act(
        actor,
        lambda: call_approval_rule_service.disable(
            actor.ctx, rule_id, expected_version=state_version
        ),
        "rule_disabled", "/approvals?tab=rules",
        lambda **kw: approvals_page(request, actor, tab="rules", **kw),
    )


@router.post("/call-approvals/bulk/{decision}")
def decide_calls(
    decision: str,
    request: Request,
    ids: list[str] = Form(default=[]),
    window_minutes: int = Form(DEFAULT_CALL_WINDOW),
    reason: str = Form(""),
    actor: Actor = Depends(page_actor),
):
    """선택한 대기 요청을 한 번에 승인·거부한다. 항목 값은 ``<식별자>:<상태 버전>``이다.

    승인은 선택한 기간을 쓰되 1회만 되는 동작(쓰기 등)의 요청은 1회로 승인한다.
    """

    def action():
        if decision not in ("approve", "reject"):
            raise AdminError(AdminCode.NOT_FOUND, "알 수 없는 동작입니다.")
        if not ids:
            raise ControlError("선택한 요청이 없습니다.")
        one_shot = {
            str(r["id"]) for r in reads.call_approvals(actor.conn, actor.instance, status="pending")
            if r["action_type"] in ONE_SHOT_ACTIONS
        }
        failed = []
        for item in ids:
            call_id, _, version = item.rpartition(":")
            try:
                if decision == "approve":
                    call_approval_service.approve(
                        actor.ctx, call_id, None, expected_version=int(version),
                        window_minutes=None if call_id in one_shot else window_minutes or None,
                    )
                else:
                    call_approval_service.reject(
                        actor.ctx, call_id, expected_version=int(version), reason=reason
                    )
            except (ControlError, ValueError) as error:
                failed.append(str(error))
        if failed:
            actor.conn.commit()  # 처리된 항목은 남기고 실패한 항목만 알린다
            done = len(ids) - len(failed)
            raise ControlError(f"{done}건 처리, {len(failed)}건 실패: {failed[0]}")

    ok = {"approve": "call_approved", "reject": "call_rejected"}
    return act(actor, action, ok.get(decision, "call_approved"), "/approvals?tab=calls",
               lambda **kw: approvals_page(request, actor, tab="calls", **kw))


@router.post("/call-approvals/{call_id}/{decision}")
def decide_call(
    call_id: str,
    decision: str,
    request: Request,
    state_version: int = Form(...),
    second_approver_token: str = Form(""),
    window_minutes: int = Form(DEFAULT_CALL_WINDOW),
    reason: str = Form(""),
    actor: Actor = Depends(page_actor),
):
    def action():
        if decision == "approve":
            second = api.second_approver(actor, second_approver_token)
            call_approval_service.approve(
                actor.ctx, call_id, second, expected_version=state_version,
                window_minutes=window_minutes or None,
            )
        elif decision == "reject":
            call_approval_service.reject(
                actor.ctx, call_id, expected_version=state_version, reason=reason
            )
        elif decision == "cancel":
            call_approval_service.cancel(actor.ctx, call_id, expected_version=state_version)
        elif decision == "extend":
            call_approval_service.extend(actor.ctx, call_id, expected_version=state_version)
        else:
            raise AdminError(AdminCode.NOT_FOUND, "알 수 없는 동작입니다.")

    ok = {"approve": "call_approved", "reject": "call_rejected", "cancel": "call_cancelled",
          "extend": "call_extended"}
    # 처리한 뒤에는 목록으로 돌아간다. 다음 요청을 말없이 열면 연속 오승인이 나기 쉽다.
    return act(actor, action, ok.get(decision, "call_approved"), "/approvals?tab=calls",
               lambda **kw: approvals_page(request, actor, tab="calls", **kw))


@router.post("/allowlists")
def add_allowlist(
    request: Request,
    kind: str = Form(...),
    value: str = Form(...),
    valid_days: int = Form(90),
    note: str = Form(""),
    actor: Actor = Depends(page_actor),
):
    now = datetime.now(UTC)

    def action():
        api.check_days(valid_days)
        allowlist_service.add(
            actor.ctx, kind, value, now, now + timedelta(days=valid_days), None, note or None
        )

    return act(
        actor,
        action,
        "allowlist_added", "/access?tab=allowlists",
        lambda **kw: access_page(request, actor, tab="allowlists", **kw),
    )


@router.post("/allowlists/{allowlist_id}/lift")
def lift_allowlist(
    allowlist_id: str,
    request: Request,
    state_version: int = Form(...),
    actor: Actor = Depends(page_actor),
):
    return act(
        actor,
        lambda: allowlist_service.lift(actor.ctx, allowlist_id, expected_version=state_version),
        "lifted", "/access?tab=allowlists",
        lambda **kw: access_page(request, actor, tab="allowlists", **kw),
    )


@router.post("/exceptions/{hold_id}/{decision}")
def decide_exception_hold(
    hold_id: str, decision: str, request: Request, actor: Actor = Depends(page_actor)
):
    def action():
        if decision == "confirm":
            api.confirm_exception(actor, hold_id)
        elif decision == "reject":
            api.reject_exception(actor, hold_id)
        else:
            raise AdminError(AdminCode.NOT_FOUND, "알 수 없는 동작입니다.")

    ok = "exception_confirmed" if decision == "confirm" else "exception_rejected"
    return act(actor, action, ok, "/approvals?tab=second",
               lambda **kw: approvals_page(request, actor, tab="second", **kw))


@router.post("/key-blocks/{proposal_id}/{decision}")
def decide_key_block(
    proposal_id: str,
    decision: str,
    request: Request,
    state_version: int = Form(...),
    scope: str = Form("key"),
    reason: str = Form(""),
    actor: Actor = Depends(page_actor),
):
    def action():
        if decision == "approve":
            key_block.approve(actor.ctx, actor.litellm(), proposal_id, scope=scope, reason=reason,
                              expected_version=state_version)
        elif decision == "reject":
            key_block.reject(actor.ctx, proposal_id, reason=reason, expected_version=state_version)
        elif decision == "unblock":
            key_block.request_unblock(
                actor.ctx, actor.litellm(), proposal_id,
                reason=reason.strip() or "관리자 차단 해제",
                acknowledge=True, expected_version=state_version,
            )
        else:
            raise AdminError(AdminCode.NOT_FOUND, "알 수 없는 동작입니다.")

    ok = {"approve": "key_block_approved", "reject": "key_block_rejected",
          "unblock": "key_block_unblock"}
    return act(actor, action, ok.get(decision, "key_block_approved"), "/approvals?tab=blocks",
               lambda **kw: approvals_page(request, actor, tab="blocks", **kw))


# --- 권한 요청(FM-60) -------------------------------------------------------------------------


def _access_page(request: Request, actor: Actor, request_id: str):
    """처리 뒤 같은 서랍을 다시 그리는 함수. 오류·낡은 판본이면 최신 내용이 보인다."""
    return lambda **kw: approvals_page(
        request, actor, tab="access", focus_id=str(uuid.UUID(request_id)), **kw
    )


@router.post("/access-requests/{request_id}/resolve")
def resolve_access_request(
    request_id: str,
    request: Request,
    how: str = Form(...),
    state_version: int = Form(...),
    denial_ids: list[str] = Form([]),
    valid_days: int = Form(30),
    actor: Actor = Depends(page_actor),
):
    def action():
        if how == "lift":
            access_request_service.resolve_lift(
                actor.ctx, request_id, denial_ids, expected_version=state_version
            )
        elif how == "grant":
            access_request_service.resolve_grant(
                actor.ctx, actor.litellm(), request_id, valid_days=valid_days,
                expected_version=state_version,
            )
        elif how == "temp":
            access_request_service.resolve_temp(
                actor.ctx, request_id, expected_version=state_version
            )
        else:
            raise AdminError(AdminCode.NOT_FOUND, "알 수 없는 동작입니다.")

    return act(actor, action, ACCESS_HOW.get(how, "access_granted"), "/approvals?tab=access",
               _access_page(request, actor, request_id))


@router.post("/access-requests/{request_id}/reject")
def reject_access_request(
    request_id: str,
    request: Request,
    state_version: int = Form(...),
    note: str = Form(""),
    actor: Actor = Depends(page_actor),
):
    return act(
        actor,
        lambda: access_request_service.reject(
            actor.ctx, request_id, note, expected_version=state_version
        ),
        "access_rejected", "/approvals?tab=access", _access_page(request, actor, request_id),
    )

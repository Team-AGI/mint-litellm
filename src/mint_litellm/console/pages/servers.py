"""MCP 서버·신청·계약 화면."""

import csv
import io
import os
import re
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import RedirectResponse, Response

from mint_litellm.console import api, compare, labels, pack_view
from mint_litellm.console.core import Actor, page_actor, require_csrf
from mint_litellm.console.labels import Status
from mint_litellm.console.pages import intake_submission
from mint_litellm.console.pages.common import act, person_label, person_names, server_display
from mint_litellm.console.templating import is_root, local_time, render
from mint_litellm.control import intake_checks, source_scan, stage2_config, usage_reader
from mint_litellm.control.db.connection import fetchall, fetchone
from mint_litellm.control.errors import AdminCode, AdminError, ControlError
from mint_litellm.control.operators import separation_enforced
from mint_litellm.control.services import call_review as review_service
from mint_litellm.control.services import contracts as contract_service
from mint_litellm.control.services import denials as denial_service
from mint_litellm.control.services import evidence as evidence_service
from mint_litellm.control.services import exception_holds, local_intakes, reads, revisions
from mint_litellm.control.services import intake_inspections as inspection_service
from mint_litellm.control.services import intakes as intake_service
from mint_litellm.control.services import relations as relation_service
from mint_litellm.control.services import servers as server_service
from mint_litellm.control.services.base import require_role
from mint_litellm.types.contracts import ACTION_DENIAL_PREFIX, DENIABLE_ACTIONS

router = APIRouter(dependencies=[Depends(require_csrf)])

# --- 서버 목록 ---------------------------------------------------------------------------------

ACTIVE_STATUSES = ("approved", "awaiting_approval", "suspended")
# (묶음, 표시, 결정색, 주소에 쓰는 값)
DONUT = (
    ("approved", "승인됨", "allow", "approved"),
    ("awaiting_approval", "승인 대기", "approve", "waiting"),
    ("changed", "변경됨", "block", ""),
    ("suspended", "중지됨", "observe", "stopped"),
    ("other", "그 밖", "other", "other"),
)
FILTERS = {
    "changed": lambda r: r["contract"] in ("changed", "pending"),
    "provisional": lambda r: r["contract"] == "provisional",
    "vuln": lambda r: r["vulns"] > 0,
}
FILTER_NAMES = {"changed": "계약 변경", "provisional": "임시 계약", "vuln": "취약점 조치"}


def contract_state(row: dict, listed: bool) -> str | None:
    """서버 목록의 「계약」 열 값. 계약을 관리하지 않는 서버는 호출마다 추정한 임시 계약을 쓴다."""
    if row["contract_status"] != "managed":
        return None if row["status"] in ("rejected", "terminated") else "provisional"
    if row["deployment_drift"] or row["drifted"]:
        return "changed"
    return "pending" if listed else "ok"


def donut_bucket(row: dict) -> str:
    if row["contract"] == "changed":
        return "changed"
    return row["status"] if row["status"] in ACTIVE_STATUSES else "other"


@router.get("/servers")
def servers(request: Request, actor: Actor = Depends(page_actor)):
    rows = reads.servers(actor.conn, actor.instance)
    server_display(actor, rows)
    listed = {r["server_id"]: r for r in reads.drifted_servers(actor.conn, actor.instance)}
    vulns = reads.server_vuln_counts(actor.conn, actor.instance)
    for r in rows:
        r["contract"] = contract_state(r, r["server_id"] in listed)
        r["plan_status"] = (listed.get(r["server_id"]) or {}).get("plan_status")
        r["vulns"] = vulns.get(r["server_id"], 0)
    counts = {item[0]: 0 for item in DONUT}
    token = {item[3]: item[0] for item in DONUT}
    for r in rows:
        counts[donut_bucket(r)] += 1
    kind, status = request.query_params.get("filter", ""), request.query_params.get("status", "")
    shown = rows
    if kind in FILTERS:
        shown = [r for r in rows if FILTERS[kind](r)]
    elif status:
        shown = [r for r in rows if donut_bucket(r) == token.get(status)]
    numbers = {key: sum(1 for r in rows if test(r)) for key, test in FILTERS.items()}
    donut = {
        "items": [
            {
                "name": label,
                "value": counts[key],
                "decision": decision,
                "href": f"/servers?status={link}" if link else "/servers?filter=changed",
            }
            for key, label, decision, link in DONUT
            if counts[key]
        ]
    }
    ctx = {
        "rows": shown,
        "total": len(rows),
        "donut": donut,
        "numbers": numbers,
        "chips": [("", "전체", len(rows))]
        + [(f"?filter={key}", FILTER_NAMES[key], numbers[key]) for key in FILTERS],
        "kind": kind,
        "status": status,
    }
    return render(request, "servers.html", ctx, actor=actor)


REGISTRY_HEADER = ("MCP 서버", "제공자", "승인 상태", "승인 범위", "만료", "신청자")


@router.get("/servers/export")
def export_registry(actor: Actor = Depends(page_actor)):
    """MCP 서버 등록부(서버별 승인 내역)를 CSV로 내려받는다."""
    rows = reads.servers(actor.conn, actor.instance)
    server_display(actor, rows)
    intake = {
        r["server_id"]: r
        for r in fetchall(
            actor.conn,
            "SELECT DISTINCT ON (server_id) server_id, provider,"
            " coalesce(owner_user_id, requested_by) AS requester FROM mint.intakes"
            " WHERE instance_id = %s ORDER BY server_id, created_at DESC",
            (actor.instance,),
        )
    }
    approved: dict[str, list[dict]] = {}
    for a in fetchall(
        actor.conn,
        "SELECT server_id, scope_type, scope_id, tools, valid_until, status FROM mint.approvals"
        " WHERE instance_id = %s AND status IN ('pending', 'active')"
        " ORDER BY server_id, valid_until DESC, id",
        (actor.instance,),
    ):
        approved.setdefault(a["server_id"], []).append(a)
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(REGISTRY_HEADER)
    for s in rows:
        info = intake.get(s["server_id"]) or {}
        base = (s["server_name"] or s["server_id"], info.get("provider") or "")
        who = info.get("requester") or s["registered_by"] or ""
        for a in approved.get(s["server_id"]) or [None]:
            if a is None:
                state, scope, until = labels.pick(labels.SERVER, s["status"]), "", ""
            else:
                state = labels.pick(labels.APPROVAL, a["status"])
                scope = f"{labels.pick(labels.SCOPE, a['scope_type'])} {a['scope_id']}"
                until = "" if a["valid_until"].year >= 2999 else local_time(a["valid_until"])
            writer.writerow([api.safe_cell(c) for c in (*base, state, scope, until, who)])
    return Response(
        "﻿" + out.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mcp-registry.csv"'},
    )


# --- 서버 상세 ---------------------------------------------------------------------------------

SERVER_TABS = (
    ("overview", "개요"),
    ("contract", "계약"),
    ("security", "보안"),
    ("usage", "이용"),
)
# 이전 주소의 탭 이름은 묶은 탭으로 열린다.
TAB_ALIAS = {"tools": "contract", "packages": "security", "vulns": "security", "evidence": "usage"}


# 통제 직후 「전파 상태」 줄을 보이는 알림(C.7)
PROPAGATING = ("suspended", "resumed", "server_terminating")


def contract_context(request: Request, actor: Actor, server_id: str) -> dict:
    info = contract_service.diff(actor.ctx, server_id)
    rows = compare.changes(info)
    wanted = (request.query_params.get("scope", ""), request.query_params.get("name", ""))
    chosen = next((r for r in rows if (r["scope"], r["name"]) == wanted), None)
    return {
        "rows": rows,
        "chosen": chosen,
        "sides": compare.side_by_side(chosen["approved"], chosen["observed"]) if chosen else None,
        "plan": reads.reapproval_plan(actor.conn, actor.instance, server_id),
        "cand": reads.candidates(actor.conn, actor.instance, server_id),
        "provisional": reads.provisional_contracts(actor.conn, actor.instance, server_id),
        "returned": contract_service.returned_tools(actor.ctx, server_id),
    }


def server_page(
    request: Request, actor: Actor, server_id: str, error=None, status=200, tab: str | None = None
):
    row = reads.server(actor.conn, actor.instance, server_id)
    if row is None:
        raise AdminError(AdminCode.NOT_FOUND, f"서버 {server_id}을(를) 찾을 수 없습니다.")
    server_display(actor, [row])
    names = person_names(actor)
    for approval in row["approvals"]:
        approval["scope_name"] = (
            person_label(names, approval["scope_id"]) if approval["scope_type"] == "user"
            else approval["scope_id"])
    tab = tab or request.query_params.get("tab", "")
    tab = TAB_ALIAS.get(tab, tab)
    tab = tab if tab in dict(SERVER_TABS) else "overview"
    evidence = evidence_service.show(actor.ctx, "server", server_id)
    changed_tools = sum(1 for t in row["tools"] if t["drift"] != "none")
    counts = {
        "contract": changed_tools + bool(row["deployment_drift"]),
        "security": len(row["vulns"]),
        "usage": sum(
            1 for e in evidence if e["gate"] == "approve" and e["state"] in ("missing", "expired")
        ),
    }
    ctx = {
        "s": row,
        "error": error,
        "tab": tab,
        "evidence": evidence,
        "tabs": [(key, label, counts.get(key, 0)) for key, label in SERVER_TABS],
        "changed_tools": changed_tools,
        "critical": sum(1 for v in row["vulns"] if v["severity"] == "critical" or v["exploited"]),
        "active_approvals": sum(1 for a in row["approvals"] if a["status"] == "active"),
        "provisional": row["contract_status"] != "managed",
        "ctl": tool_controls(actor, server_id),
        "propagation": request.query_params.get("ok", "") in PROPAGATING
        or row["status"] in ("suspended", "terminating"),
        "root_target": {"kind": "server", "id": server_id, "status": row["status"]},
        "registered_by_name": _person(actor, row.get("registered_by")),
        # 인증 없이 등록됐는데 마지막 연결 검사가 「자격 필요」였다(직원이 쓸 수 없다)
        "needs_auth": row.get("auth_type") == "none" and (fetchone(
            actor.conn, "SELECT c.reason_code FROM mint.intake_checks c JOIN mint.intakes i"
            " ON i.instance_id = c.instance_id AND i.id = c.intake_id WHERE i.instance_id = %s"
            " AND i.server_id = %s AND c.\"check\" = 'connection' ORDER BY c.ran_at DESC LIMIT 1",
            (actor.instance, server_id)) or {}).get("reason_code") == "CREDENTIALS_REQUIRED",
        # 승인 전 서버의 결정은 신청 상세에서 한다: 가장 최근 신청으로 안내한다
        "latest_intake": fetchone(
            actor.conn, "SELECT id FROM mint.intakes WHERE instance_id = %s AND server_id = %s"
            " ORDER BY created_at DESC LIMIT 1", (actor.instance, server_id)),
        "impact": relation_impacts(actor, row["relations"]) if tab == "usage" else {},
        "proof": relation_proofs(actor, row["relations"]) if tab == "usage" else {},
        "c": contract_context(request, actor, server_id) if tab == "contract" else None,
        "pack": pack_view.view(
            pack_view.read(actor.conn, actor.instance, server_id, approved=True), "decided"
        )
        if row["identity_kind"] == "stdio" and tab == "overview"
        else None,
        "revisions": revisions.history(actor.conn, actor.instance, server_id)
        if row["identity_kind"] == "stdio" and row["status"] == "approved" and tab == "overview"
        else None,
    }
    return render(request, "server_detail.html", ctx, actor=actor, status=status)


@router.post("/servers/{server_id}/revisions/check")
def check_revision(server_id: str, request: Request, actor: Actor = Depends(page_actor)):
    """상류의 새 판본을 지금 확인한다. 있으면 판 갱신 신청을 만들고 그 신청으로 보낸다."""
    found: dict = {}

    def action():
        mode = stage2_config.watch_mode(os.environ.get("MINT_UPSTREAM_WATCH_MODE"))
        found.update(revisions.check(
            actor.ctx, server_id, mode,
            requested_by=actor.ctx.operator.user_id or actor.ctx.operator.name))

    response = act(actor, action, "revision_none", f"/servers/{server_id}",
                   lambda **kw: server_page(request, actor, server_id, **kw))
    if response.status_code != 303:
        return response
    if found.get("created"):
        return RedirectResponse(f"/intakes/{found['created']}?ok=revision_created", 303)
    return RedirectResponse(f"/servers/{server_id}?ok=revision_{found.get('code', 'none')}", 303)


@router.post("/intakes/{intake_id}/pilot")
def pilot_revision(
    intake_id: str, request: Request, users: str = Form(""), days: int = Form(3),
    actor: Actor = Depends(page_actor),
):
    """판 갱신 신청을 정한 사용자에게 먼저 적용한다(쉼표·공백으로 여러 명)."""
    return act(actor, lambda: revisions.pilot(actor.ctx, intake_id, users.replace(",", " ").split(),
                                              days),
               "revision_pilot", f"/intakes/{intake_id}",
               lambda **kw: intake_page(request, actor, intake_id, **kw))


@router.post("/intakes/{intake_id}/pilot/end")
def end_pilot_revision(intake_id: str, request: Request, actor: Actor = Depends(page_actor)):
    return act(actor, lambda: revisions.stop_pilot(actor.ctx, intake_id), "revision_pilot_ended",
               f"/intakes/{intake_id}", lambda **kw: intake_page(request, actor, intake_id, **kw))


@router.post("/servers/{server_id}/revisions/rollback")
def rollback_revision(
    server_id: str, request: Request, reason: str = Form(""),
    actor: Actor = Depends(page_actor),
):
    return act(actor, lambda: revisions.rollback(actor.ctx, server_id, reason),
               "revision_rolled_back", f"/servers/{server_id}",
               lambda **kw: server_page(request, actor, server_id, **kw))


def relation_proofs(actor: Actor, relations: list[dict]) -> dict[str, str]:
    """종료 중인 이용 관계마다 자료 삭제·반환 증빙의 현재 상태."""
    return {
        str(r["id"]): next(
            e["state"] for e in evidence_service.show(actor.ctx, "relation", str(r["id"]))
            if e["key"] == "deletion_proof"
        )
        for r in relations if r["status"] == "terminating"
    }


def relation_impacts(actor: Actor, relations: list[dict]) -> dict[str, dict]:
    """이용 종료 전에 보이는 영향: 거둘 승인 수, 쓰던 사용자 수, 그 사용자들의 연결된 PC 수."""
    found = {}
    for r in relations:
        if r["status"] != "active":
            continue
        rows = fetchall(
            actor.conn,
            "SELECT scope_type, scope_id FROM mint.approvals WHERE instance_id = %s"
            " AND relation_id = %s AND status = 'active'",
            (actor.instance, str(r["id"])),
        )
        users = {a["scope_id"] for a in rows if a["scope_type"] == "user"}
        teams = [a["scope_id"] for a in rows if a["scope_type"] == "team"]
        if teams:
            users |= {
                p["user_id"]
                for p in fetchall(
                    actor.conn,
                    "SELECT user_id FROM mint.directory_users WHERE instance_id = %s"
                    " AND gone_at IS NULL AND team_ids ?| %s",
                    (actor.instance, teams),
                )
            }
        pcs = fetchone(
            actor.conn,
            "SELECT count(*) AS n FROM mint.endpoint_installs WHERE instance_id = %s"
            " AND revoked_at IS NULL AND user_id = ANY(%s)",
            (actor.instance, sorted(users)),
        )["n"] if users else 0
        found[str(r["id"])] = {"approvals": len(rows), "users": len(users), "pcs": pcs}
    return found


def tool_controls(actor: Actor, server_id: str) -> dict:
    """도구·행위별 차단(거부)과 호출별 검토 상태. 관리자에게만 조작 버튼이 보인다."""
    blocked: dict[str, dict] = {}
    actions: dict[str, dict] = {}
    whole = None
    for d in reads.denials(actor.conn, actor.instance, active_only=True):
        if d["scope_type"] != "server" or d["scope_id"] != server_id:
            continue
        if not d["tools"]:
            whole = whole or d
        for tool in d["tools"] or []:
            if tool.startswith(ACTION_DENIAL_PREFIX):
                actions.setdefault(tool[len(ACTION_DENIAL_PREFIX):], d)
            else:
                blocked.setdefault(tool, d)
    return {
        "blocked": blocked,
        "actions": actions,
        "action_choices": [a for a in labels.ACTION if a in DENIABLE_ACTIONS],
        "whole": whole,
        "reviewed": review_service.marked(actor.conn, actor.instance, server_id),
        "can": actor.role == "admin",
        "server_id": server_id,
    }


def safe_next(value: str, fallback: str) -> str:
    return value if value.startswith("/") and not value.startswith("//") else fallback


@router.post("/servers/{server_id}/tools/{operation}")
def tool_control(
    server_id: str,
    operation: str,
    request: Request,
    tool: str = Form(""),
    user: str = Form(""),
    action_type: str = Form(""),
    intake_id: str = Form(""),
    denial_id: str = Form(""),
    reason: str = Form(""),
    next: str = Form(""),
    actor: Actor = Depends(page_actor),
):
    back = safe_next(next, f"/servers/{server_id}?tab=contract")

    def action():
        if actor.role != "admin":
            raise AdminError(AdminCode.FORBIDDEN, "관리자만 바꿀 수 있습니다.")
        if operation == "block":
            denial_service.deny(
                actor.ctx, scope_type="user" if user else "server",
                scope_id=user or server_id, server_id=server_id,
                tools=[tool] if tool else None, reason=reason.strip() or "관리자 차단",
                org_id=None, action_types=[action_type] if action_type else None,
            )
        elif operation == "retarget":
            denial_service.retarget(actor.ctx, intake_id, server_id, denial_id, tool)
        elif operation == "unblock":
            for d in reads.denials(actor.conn, actor.instance, active_only=True):
                if (
                    d["scope_type"] == "server" and d["scope_id"] == server_id
                    and (
                        d["tools"] == [ACTION_DENIAL_PREFIX + action_type] if action_type
                        else d["tools"] == [tool] if tool else not d["tools"]
                    )
                ):
                    denial_service.lift(
                        actor.ctx, str(d["id"]), expected_version=d["state_version"]
                    )
        elif operation in ("review", "unreview"):
            review_service.set_tool(actor.ctx, server_id, tool, operation == "review")
        else:
            raise ValueError(operation)

    ok = {"block": "denied", "unblock": "lifted", "retarget": "denied"}.get(
        operation, "review_changed")
    return act(
        actor, action, ok, back,
        lambda **kw: server_page(request, actor, server_id, tab="contract", **kw),
    )


@router.get("/servers/{server_id}")
def server_detail(server_id: str, request: Request, actor: Actor = Depends(page_actor)):
    return server_page(request, actor, server_id)


def evidence_form(
    actor: Actor,
    subject_id: str,
    kind: str,
    summary: str,
    ref: str,
    valid_days: int | None,
    not_applicable: str,
    sha256: str = "",
) -> Callable[[], None]:
    def action():
        api.attach_evidence(
            actor,
            api.EvidenceBody(
                kind=kind,
                subject_id=subject_id,
                summary=summary,
                ref=ref.strip() or None,
                sha256=sha256.strip() or None,
                valid_days=valid_days,
                not_applicable=bool(not_applicable),
            ),
        )

    return action


@router.post("/servers/{server_id}/evidence")
def attach_server_evidence(
    server_id: str,
    request: Request,
    kind: str = Form(...),
    summary: str = Form(...),
    ref: str = Form(""),
    valid_days: int | None = Form(None),
    not_applicable: str = Form(""),
    sha256: str = Form(""),
    actor: Actor = Depends(page_actor),
):
    return act(
        actor,
        evidence_form(actor, server_id, kind, summary, ref, valid_days, not_applicable, sha256),
        "evidence_attached",
        f"/servers/{server_id}?tab=usage",
        lambda **kw: server_page(request, actor, server_id, tab="usage", **kw),
    )


def back_to(server_id: str, next: str) -> str:
    """중지·재개 뒤에 돌아갈 곳: 목록에서 눌렀으면 목록, 아니면 상세."""
    return next if next in ("/servers", "/approvals?tab=servers") else f"/servers/{server_id}"


@router.post("/servers/{server_id}/suspend")
def suspend_server(
    server_id: str,
    request: Request,
    state_version: int = Form(...),
    next: str = Form(""),
    reason: str = Form(""),
    actor: Actor = Depends(page_actor),
):
    # 중지는 「재개」로 되돌릴 수 있어 확인 창 한 번이면 된다(이름 입력은 이용 종료에만)
    def action():
        server_service.suspend(
            actor.ctx, server_id, expected_version=state_version, reason=reason
        )

    return act(
        actor,
        action,
        "suspended",
        back_to(server_id, next),
        lambda **kw: server_page(request, actor, server_id, **kw),
    )


@router.post("/servers/{server_id}/resume")
def resume_server(
    server_id: str,
    request: Request,
    state_version: int = Form(...),
    next: str = Form(""),
    actor: Actor = Depends(page_actor),
):
    return act(
        actor,
        lambda: server_service.resume(actor.ctx, server_id, expected_version=state_version),
        "resumed",
        back_to(server_id, next),
        lambda **kw: server_page(request, actor, server_id, **kw),
    )


@router.post("/servers/{server_id}/terminate")
def terminate_server(
    server_id: str,
    request: Request,
    state_version: int = Form(...),
    confirm_name: str = Form(""),
    reason: str = Form(""),
    actor: Actor = Depends(page_actor),
):
    def action():
        if actor.role != "admin":
            raise AdminError(AdminCode.FORBIDDEN, "관리자만 서버를 폐기할 수 있습니다.")
        if confirm_name.strip() != server_id:
            raise ControlError("확인란에 서버 식별자를 그대로 입력하십시오.")
        server_service.terminate(
            actor.ctx, server_id, expected_version=state_version, reason=reason.strip()[:500])

    return act(
        actor,
        action,
        "server_terminating",
        f"/servers/{server_id}",
        lambda **kw: server_page(request, actor, server_id, **kw),
    )


def relation_action(server_id: str, relation_id: str, request: Request, actor: Actor, step: str,
                    state_version: int):
    def action():
        if actor.role != "admin":
            raise AdminError(AdminCode.FORBIDDEN, "관리자만 이용을 종료할 수 있습니다.")
        found = reads.relation(actor.conn, actor.instance, relation_id)
        if found is None or found["server_id"] != server_id:
            raise AdminError(AdminCode.NOT_FOUND, "이용 관계를 찾을 수 없습니다.")
        (relation_service.terminate if step == "terminate" else relation_service.finish)(
            actor.ctx, relation_id, expected_version=state_version
        )

    return act(
        actor, action, "relation_terminating" if step == "terminate" else "relation_finished",
        f"/servers/{server_id}?tab=usage",
        lambda **kw: server_page(request, actor, server_id, tab="usage", **kw),
    )


@router.post("/servers/{server_id}/relations/{relation_id}/terminate")
def terminate_relation(
    server_id: str, relation_id: str, request: Request, state_version: int = Form(...),
    actor: Actor = Depends(page_actor),
):
    return relation_action(server_id, relation_id, request, actor, "terminate", state_version)


@router.post("/servers/{server_id}/relations/{relation_id}/evidence")
def attach_relation_evidence(
    server_id: str, relation_id: str, request: Request, summary: str = Form(...),
    ref: str = Form(""), actor: Actor = Depends(page_actor),
):
    def action():
        found = reads.relation(actor.conn, actor.instance, relation_id)
        if found is None or found["server_id"] != server_id:
            raise AdminError(AdminCode.NOT_FOUND, "이용 관계를 찾을 수 없습니다.")
        evidence_form(actor, relation_id, "deletion_proof", summary, ref, None, "")()

    return act(
        actor, action, "evidence_attached", f"/servers/{server_id}?tab=usage",
        lambda **kw: server_page(request, actor, server_id, tab="usage", **kw),
    )


@router.post("/servers/{server_id}/relations/{relation_id}/finish")
def finish_relation(
    server_id: str, relation_id: str, request: Request, state_version: int = Form(...),
    actor: Actor = Depends(page_actor),
):
    return relation_action(server_id, relation_id, request, actor, "finish", state_version)


# --- 신청·수용검증 ----------------------------------------------------------------------------

STAGES = {
    "received": ("received", "checking"),
    "passed": ("passed",),
    "indeterminate": ("indeterminate",),
    "decided": ("decided",),
    "failed": ("failed",),
}
OPEN_STATUSES = ("received", "checking", "passed", "indeterminate", "failed")
STALL = timedelta(hours=24)


def intakes_page(request: Request, actor: Actor, error=None, status=200):
    wanted = request.query_params.get("status") or ""
    source = request.query_params.get("source") or ""
    kind = "revision" if request.query_params.get("kind") == "revision" else ""
    rows = intake_service.list_intakes(actor.ctx)
    revision_count = sum(1 for r in rows if r.get("revision_of"))
    if kind:
        rows = [r for r in rows if r.get("revision_of")]
    source_counts = {k: sum(1 for r in rows if r["source"] == k) for k in labels.SOURCE}
    if source in labels.SOURCE:
        rows = [r for r in rows if r["source"] == source]
    else:
        source = ""
    server_display(actor, rows)
    rows.sort(key=lambda r: (r["created_at"], str(r["id"])))  # 오래된 것 먼저
    now = datetime.now(UTC)
    people = person_names(actor)  # 신청자를 UUID 대신 사람 이름으로
    for r in rows:
        r["requester"] = people.get(r.get("requested_by"))
        r["age"] = (now - r["created_at"]).total_seconds()
        r["stalled"] = r["status"] in OPEN_STATUSES and now - r["created_at"] > STALL
    counts = {key: sum(1 for r in rows if r["status"] in kinds) for key, kinds in STAGES.items()}
    stalled = sum(1 for r in rows if r["stalled"])
    if wanted == "stalled":
        shown = [r for r in rows if r["stalled"]]
    elif wanted:
        shown = [r for r in rows if r["status"] in STAGES.get(wanted, (wanted,))]
    else:
        shown = rows
    funnel = {
        "labels": [labels.INTAKE_STAGE[k] for k in STAGES],
        "values": [counts[k] for k in STAGES],
        "links": [f"/intakes?status={k}" for k in STAGES],
        "horizontal": True,
    }
    ctx = {
        "rows": shown,
        "wanted": wanted,
        "source": source,
        "sources": [(k, labels.SOURCE[k], n) for k, n in source_counts.items() if n],
        "kind": kind,
        "revision_count": revision_count,
        "error": error,
        "total": len(rows),
        "funnel": funnel,
        "waiting": sum(counts[k] for k in ("received", "passed", "indeterminate")),
        "stalled": stalled,
    }
    return render(request, "intakes.html", ctx, actor=actor, status=status)


@router.get("/intakes")
def intakes(request: Request, actor: Actor = Depends(page_actor)):
    return intakes_page(request, actor)


INTAKE_TABS = (
    ("overview", "심사 요약"), ("source", "출처·공급망"), ("info", "신청 내용"),
    ("evidence", "증빙"),
)
PACK_TAB = ("pack", "실행 묶음")


REVIEW_REASONS = frozenset({"REPUTATION_LOW", "MALWARE_SUSPECTED"})


def shown_result(check: dict) -> str:
    """화면에 보이는 검사 결과. 코드 검사의 위험 발견은 「검토 필요」다(상태 계산은 원래 값)."""
    if check_na(check):
        return "n/a"
    inputs = check.get("inputs") if isinstance(check.get("inputs"), dict) else None
    if check.get("check") == "code_scan" and check["result"] == "pass" and (
            source_scan.review_needed(inputs)):
        return "review"
    if check["result"] == "indeterminate" and check.get("reason_code") in REVIEW_REASONS:
        return "review"  # 평판·악성 의심은 조회 실패(판별 불가)와 다르다
    return check["result"]


def check_na(check: dict) -> bool:
    """로컬(stdio·묶음) 신청의 원격 주소 검사: 옛 기록(지원하지 않음 실패)도 해당 없음이다."""
    return check.get("check") == "url_guard" and check.get("reason_code") in (
        "NOT_APPLICABLE", "UNSUPPORTED")


@router.get("/intakes/{intake_id}/sbom.json")
def intake_sbom(intake_id: str, actor: Actor = Depends(page_actor)):
    """신청 실행 묶음의 구성요소 목록(CycloneDX)."""
    from fastapi.responses import JSONResponse


    row = fetchone(
        actor.conn,
        "SELECT i.server_id, d.pack_manifest, d.pack_spec FROM mint.intakes i"
        " JOIN mint.deployment_contracts d ON d.instance_id = i.instance_id"
        " AND d.server_id = i.server_id WHERE i.instance_id = %s AND i.id::text = %s"
        " AND d.pack_manifest IS NOT NULL ORDER BY d.id DESC LIMIT 1",
        (actor.instance, intake_id),
    )
    if row is None:
        raise AdminError(AdminCode.NOT_FOUND, "구성요소 목록이 없습니다.")
    spec = row["pack_spec"] or {}
    doc = source_scan.sbom(row["pack_manifest"], row["server_id"], spec.get("version"))
    name = f"{row['server_id']}-sbom.cdx.json"
    return JSONResponse(doc, headers={"Content-Disposition": f'attachment; filename="{name}"'})


@router.get("/intakes/{intake_id}/checks.json")
def intake_checks_file(intake_id: str, actor: Actor = Depends(page_actor), check: str = ""):
    """신청 검사 결과(발견 항목 포함)를 파일로. ``check``를 주면 그 검사 하나만."""
    from fastapi.encoders import jsonable_encoder
    from fastapi.responses import JSONResponse

    info = intake_service.show(actor.ctx, intake_id)
    rows = [c for c in info["checks"] if not check_na(c) and (not check or c["check"] == check)]
    if not rows:
        raise AdminError(AdminCode.NOT_FOUND, "검사 결과가 없습니다.")
    server_id = info["intake"]["server_id"]
    doc = {
        "server_id": server_id,
        "intake_id": intake_id,
        "checks": [{
            "check": c["check"], "name": labels.pick(labels.CHECK, c["check"]),
            "result": shown_result(c), "reason_code": c.get("reason_code"),
            "method": c.get("method"), "ran_at": c.get("ran_at"),
            "evidence_valid_until": c.get("evidence_valid_until"), "inputs": c.get("inputs"),
        } for c in rows],
    }
    name = f"{server_id}-{check or 'checks'}.json"
    return JSONResponse(jsonable_encoder(doc),
                        headers={"Content-Disposition": f'attachment; filename="{name}"'})


def _person(actor: Actor, user_id: str | None) -> str | None:
    """사용자 식별자의 사람 이름(이메일·아이디). 명부에 없으면 None."""
    if not user_id:
        return None
    row = fetchone(actor.conn, "SELECT email FROM mint.directory_users WHERE instance_id = %s"
                   " AND user_id = %s", (actor.instance, user_id))
    return row and row["email"]


def _pilot(actor: Actor, intake: dict) -> dict | None:
    """선적용 상태에 대상 사용자의 이름(이메일)을 붙인다."""
    pilot = revisions.pilot_status(actor.conn, actor.instance, intake)
    if pilot:
        pilot["names"] = [_person(actor, u) or u for u in pilot["users"]]
    return pilot


def intake_progress(
    intake: dict, lacking: list[str], checks: list[dict] | None = None,
    hold: bool = False, cause: bool = False, seen: int = 0,
) -> list[tuple[str, str]]:
    """진행 표시 4단계(접수·검사·증빙·결정)를 (심각도, 이름)으로."""
    st = intake["status"]
    if intake.get("decision") == "withdrawn":
        return [("ok", "접수"), ("off", "검사 이력 보존"), ("off", "승인 심사 종료"),
                ("off", "신청 철회")]
    checks = [c for c in checks or [] if not check_na(c)] if checks is not None else None
    st = "passed" if st == "failed" and checks is not None and not any(
        c["result"] == "fail" for c in checks) and any(
        c["result"] != "fail" for c in checks) else st
    checked = {
        "failed": ("error", "검사 실패"),
        "received": ("wait", "검사 중"),
        "checking": ("wait", "검사 중"),
        "indeterminate": ("wait", "검사 판별 불가"),
    }.get(st, ("ok", "검사 통과"))
    if st == "decided":
        if any(c["result"] == "fail" for c in checks or []):
            checked = ("error", "검사 실패")
        elif not checks or any(c["result"] == "indeterminate" for c in checks):
            checked = ("wait", "검사 판별 불가")
    if seen and checked[0] == "wait":
        checked = ("ok", f"도구 {seen}개 확인")  # 검사는 못 읽었지만 실제 호출로 발견됐다
    if st in ("received", "checking", "failed") or checked[0] == "error" or cause:
        proof = ("off", "증빙")
    elif st == "decided" and intake.get("decision") in ("approved", "exception"):
        proof = ("off", "증빙 해당 없음")  # 승인된 뒤에는 부족 표시를 남기지 않는다
    else:
        # 승인 단계 증빙은 권고다(승인을 막지 않는다). 빨간 「부족」으로 보이면 검사 실패로 읽힌다.
        proof = ("wait", f"권장 증빙 {len(lacking)}건") if lacking else ("ok", "증빙 충족")
    if st == "decided":
        decision = ("ok", "결정 완료")
    elif hold:
        decision = ("wait", "두 번째 승인 대기")
    else:
        decision = (
            ("off", "결정") if st in ("received", "checking") else ("wait", "결정 대기")
        )
    return [("ok", "접수"), checked, proof, decision]


DELIVERY_STAGES = (
    ("approved", "승인"), ("registry_active", "LiteLLM 등록"), ("key_applied", "키 반영"),
    ("device_received", "PC 수신"), ("started", "시작"), ("discovered", "도구 발견"),
    ("first_response", "첫 응답"),
)


def delivery_progress(
    receipts: list[dict], *, local: bool = False, called: bool = False,
    failure: tuple[str, str] | None = None,
) -> list[tuple[str, str]]:
    """적용 7단계. 단조: 뒤 단계 증거(영수증·호출 기록)가 있으면 앞 단계는 완료.
    로컬 서버는 LiteLLM 등록을 건너뛰고, 실패 단계는 사유와 함께 오류로 보인다."""
    if not receipts and not called:
        return []
    latest = max((r["decision_version"] for r in receipts), default=0)
    done = {r["stage"] for r in receipts if r["decision_version"] == latest}
    if not failure and "start_failed" in done and not called and not done & {
        "discovered", "first_response"
    }:  # 단말이 알린 시작 실패는 시작 단계의 실패로 보인다. 실패한 PC의 「시작」(잠깐 뜬
        # 프로세스)은 세지 않고, 실패를 알리지 않은 다른 PC가 돌고 있으면 실패로 보지 않는다.
        rows = [r for r in receipts if r["decision_version"] == latest]
        failed = {r.get("target") for r in rows if r["stage"] == "start_failed"}
        if not {r.get("target") for r in rows if r["stage"] == "started"} - failed:
            broken = [r.get("reason") for r in rows
                      if r["stage"] == "start_failed" and r.get("reason")]
            failure = ("started", broken[-1] if broken else "사유 없음")
            done.discard("started")
    order = [stage for stage, _ in DELIVERY_STAGES]
    reached = max((order.index(x) for x in done if x in order), default=-1)
    if called:
        reached = len(order) - 1  # 첫 성공 호출이 있으면 단말 보고가 없어도 거기까지 왔다
    if failure and failure[0] in order and failure[0] not in done and not called:
        reached = max(reached, order.index(failure[0]) - 1)  # 실패한 단계 앞은 지났다
    waiting = False
    out = []
    for i, (stage, text) in enumerate(DELIVERY_STAGES):
        if i <= reached and not (local and stage == "registry_active"):
            out.append(("ok", text))
        elif local and stage == "registry_active":
            out.append(("off", f"{text} 해당 없음"))
        elif failure and failure[0] == stage and not called and not waiting:
            waiting = True
            out.append(("error", f"{text} 실패 · {failure[1]}"))
        elif not waiting:
            waiting = True
            out.append(("wait", f"{text} 대기"))
        else:
            out.append(("off", text))
    return out


def minutes_left(inspection: dict, now: datetime) -> str:
    """검사용 승인의 남은 시간(분 단위, 1분 미만은 1분)."""
    return f"{max(1, int((inspection['expires_at'] - now).total_seconds() // 60))}분"


JOB_ERRORS = {
    "litellm_http_400": "LiteLLM이 MCP 서버 등록을 거절했습니다(주소나 이름 확인)",
    "litellm_http_401": "LiteLLM 인증에 실패했습니다",
    "litellm_http_403": "LiteLLM이 요청을 거부했습니다",
    "litellm_unreachable": "LiteLLM에 연결하지 못했습니다",
}


def intake_job_error(conn, instance: str, intake: dict) -> dict | None:
    """검사 작업이 실패해 다시 시도 중이거나 멈췄으면 사유와 횟수(「검사 중」에 가려지지 않게).
    승인된 신청은 LiteLLM 등록 작업(sync_server)의 실패를 본다(「등록 대기」에 가려지지 않게)."""
    if intake["status"] == "decided" and intake.get("decision") in ("approved", "exception"):
        row = fetchone(
            conn, "SELECT status, attempts, max_attempts, last_error_code, run_after FROM mint.jobs"
            " WHERE instance_id = %s AND kind = 'sync_server' AND target_ref = %s"
            " AND status IN ('pending', 'failed') AND last_error_code IS NOT NULL"
            " ORDER BY created_at DESC LIMIT 1",
            (instance, intake["server_id"]),
        )
        if row is None:
            return None
        code = row["last_error_code"]
        return {"text": JOB_ERRORS.get(code, f"LiteLLM 등록 작업이 실패했습니다({code})"),
                "n": row["attempts"], "limit": row["max_attempts"], "what": "LiteLLM 등록",
                "stopped": row["status"] == "failed", "next": row["run_after"]}
    if intake["status"] not in ("received", "checking"):
        return None
    row = fetchone(
        conn, "SELECT status, attempts, max_attempts, last_error_code, run_after FROM mint.jobs"
        " WHERE instance_id = %s AND kind = 'intake_run' AND target_ref = %s"
        " AND last_error_code IS NOT NULL ORDER BY created_at DESC LIMIT 1",
        (instance, str(intake["id"])),
    )
    if row is None:
        return None
    code = row["last_error_code"]
    return {"text": JOB_ERRORS.get(code, f"검사 작업이 실패했습니다({code})"),
            "n": row["attempts"], "limit": row["max_attempts"], "what": "검사",
            "stopped": row["status"] == "failed", "next": row["run_after"]}


REPO_OWNER = re.compile(r"(?:github\.com|gitlab\.com|bitbucket\.org)[/:]([^/\s]+)/([^/\s.]+)")


def source_view(intake: dict, checks: list[dict], pack: dict | None, url: str | None,
                provider_blocked: bool) -> dict:
    """「출처·공급망」 탭의 8줄 점검표(C.6). 수집된 값만 쓰고 검사 전이면 「검사 중」."""
    by = {c["check"]: c for c in checks}

    def inputs(name: str) -> dict:
        got = (by.get(name) or {}).get("inputs")
        return got if isinstance(got, dict) else {}

    src = next((i["source"] for i in map(inputs, ("code_scan", "supply_chain", "sbom"))
                if isinstance(i.get("source"), dict)), {})
    waiting = not checks
    todo = Status("검사 중", "wait")

    def row(label: str, status: Status, value: str, more: list[str] | None = None, link=None):
        return {"label": label, "status": todo if waiting else status,
                "value": "—" if waiting else value, "more": [] if waiting else more or [],
                "link": link}

    repo = (pack or {}).get("source_url") or src.get("repo") or ""
    owner = REPO_OWNER.search(repo)
    host = re.sub(r"^\w+://([^/:]+).*$", r"\1", url or "") if url else ""
    who = f"{owner[1]}/{owner[2]}" if owner else (repo or host or "—")
    commit, tree = src.get("commit"), src.get("tree_sha256")
    sha = (pack or {}).get("sha")
    pinned = [x for x in (
        f"커밋 {commit[:12]}" if commit else "", f"소스 지문 {tree[:12]}" if tree else "",
        f"묶음 {sha[:12]}" if sha else "") if x]
    sbom, vuln_in, code = inputs("sbom"), inputs("dependency_vulns"), inputs("code_scan")
    comps = sbom.get("components")
    files = (pack or {}).get("files") or []
    sbom_check = by.get("sbom")
    levels = ("critical", "high", "medium", "low")
    # 의존성 취약점(OSV) 건수가 있으면 그것을, 없으면 소스 검사(Trivy) 건수를 보인다
    counts = ({f"vuln_{k}": vuln_in.get(k, 0) for k in levels}
              if any(k in vuln_in for k in levels) else code)
    found = [(g, counts.get(f"vuln_{k}", 0)) for k, g in (
        ("critical", "심각"), ("high", "높음"), ("medium", "보통"), ("low", "낮음"))]
    flaws = (code.get("code_high", 0), code.get("secrets", 0),
             code.get("misconfig_high", 0) + code.get("misconfig_critical", 0))
    bad = any(c["result"] == "fail" and c["check"] in ("code_scan", "dependency_vulns")
              for c in checks)
    licenses = code.get("license_findings") or []
    malware, rep = by.get("malware_scan") or {}, by.get("reputation") or {}
    local = intake.get("source") == "endpoint"
    running = intake.get("status") in ("received", "checking")
    absent = ("검사 중입니다" if running and local else "이 검사가 생기기 전에 접수된 신청입니다"
              if local else "로컬 서버만 검사합니다")
    pending = running and local  # 공급망 검사가 아직 결과를 내지 않은 새 신청
    absent_status = todo if pending else Status("판별 불가", "wait")
    net = (pack or {}).get("network")
    net_text = {"none": "차단", "hosts": "허용 호스트만", "any": "제한 없음"}.get(net, "")
    paths = [f"{a['path']} ({'읽기·쓰기' if a.get('mode') == 'rw' else '읽기'})"
             for a in (pack or {}).get("access") or []]
    env = [name for name, _ in (pack or {}).get("env") or []]
    return {
        "waiting": waiting,
        "rows": [
            row("출처·소유자", Status("허용 목록 밖", "error") if provider_blocked
                else Status("허용", "ok"), who, [repo] if repo and repo != who else None),
            row("고정", Status("고정됨", "ok") if pinned else Status("미고정", "wait"),
                " · ".join(pinned) or "커밋·묶음 지문이 없습니다"),
            row("의존성", Status("통과", "ok") if sbom_check and sbom_check["result"] == "pass"
                else absent_status if pending and not sbom_check else Status("판별 불가", "wait"),
                f"구성요소 {comps}개" if comps is not None else (
                    f"묶음 파일 {len(files)}개" if files else
                    "검사 중입니다" if pending and not sbom_check else "구성요소 목록 없음"),
                [f"묶음 파일 {len(files)}개"] if files and comps is not None else None),
            row("라이선스", Status("검토 필요", "wait") if licenses
                else Status("통과", "ok") if src.get("license") else Status("판별 불가", "wait"),
                f"{src.get('license') or '알 수 없음'} · 주의 {len(licenses)}건"),
            row("취약점·코드", Status("실패", "error") if bad else
                Status("검토 필요", "wait") if any(flaws) or counts.get("vuln_high")
                else Status("통과", "ok") if code or vuln_in
                else absent_status if pending else Status("판별 불가", "wait"),
                "검사 중입니다" if pending and not (code or vuln_in)
                else " · ".join(f"{g} {n}" for g, n in found),
                [f"코드 높음 {flaws[0]} · 비밀 의심 {flaws[1]} · 설정 오류 높음 이상 {flaws[2]}"]),
            row("악성 코드", Status("실패", "error") if malware.get("result") == "fail"
                else Status("검토 필요", "wait")
                if malware.get("reason_code") == "MALWARE_SUSPECTED"
                else Status("통과", "ok") if malware.get("result") == "pass"
                else Status("판별 불가", "wait") if malware else absent_status,
                labels.check_reason(malware) if malware else absent),
            row("출처 평판", Status("통과", "ok") if rep.get("result") == "pass"
                else Status("검토 필요", "wait") if rep.get("reason_code") == "REPUTATION_LOW"
                else Status("판별 불가", "wait") if rep else absent_status,
                labels.check_reason(rep) if rep else absent),
            row("권한·네트워크·격리", Status("넓음", "wait") if net == "any"
                else Status("최소", "ok") if net_text else Status("판별 불가", "wait"),
                f"네트워크 {net_text}" if net_text else
                "네트워크 제한이 정해지지 않았습니다" if local else "실행 묶음 없음(원격 서버)",
                [x for x in (("파일 " + ", ".join(paths)) if paths else "",
                             ("환경 변수 " + ", ".join(env)) if env else "") if x],
                "#decision" if pack and pack.get("ready") else None),
        ],
    }


def stuck_step(actor: Actor, intake: dict) -> dict | None:
    """승인 뒤 「키 반영」에서 멈춘 원인: 승인 대상(키·팀)이 LiteLLM에서 사라진 경우."""
    gone = {
        r["dedup_key"].removeprefix("sync_target_missing:")
        for r in fetchall(
            actor.conn, "SELECT dedup_key FROM mint.alerts WHERE instance_id = %s"
            " AND kind = 'sync_target_missing' AND status <> 'resolved'", (actor.instance,))
    }
    for a in reads.approvals(actor.conn, actor.instance, server_id=intake["server_id"],
                             status="active"):
        if f"{a['scope_type']}:{a['scope_id']}" in gone:
            link = f"/approvals/review/{a['relation_id']}" if a["relation_id"] else None
            return {"text": f"원인: 승인 대상 {a['scope_type']} {a['scope_id']}이(가) "
                    "LiteLLM에 없습니다", "href": link}
    return None


def device_reason(check: dict, device_tools: int | None) -> str | None:
    """PC가 도구를 확인한 뒤에는 「처음 띄울 때 확인합니다」 대신 확인한 사실을 보인다."""
    if device_tools is None or check["reason_code"] != "INSPECT_ON_FIRST_RUN":
        return None
    return f"PC에서 실행됐고 호출된 도구 {device_tools}개를 확인했습니다"


def tool_calls(tools: list[dict], seen: list[dict], counted: bool) -> list[dict]:
    """계약 표의 도구별 호출·차단 수. 집계가 있으면 안 불린 도구는 「미호출」, 집계 전이면
    「미집계」, 계약에 없는데 불린 도구는 따로 보인다."""
    by = {t["tool"]: t for t in seen}
    rows = [{**t, "calls": by[t["tool"]]["calls"] if t["tool"] in by else None,
             "blocked": by[t["tool"]]["blocked"] if t["tool"] in by else None,
             "note": None if t["tool"] in by else ("미호출" if counted else "미집계")}
            for t in tools]
    known = {t["tool"] for t in tools}
    return rows + [{"tool": t["tool"], "calls": t["calls"], "blocked": t["blocked"],
                    "note": "계약 밖", "extra": True} for t in seen if t["tool"] not in known]


def review_tools(checks: list[dict]) -> tuple[list[dict], list[dict]]:
    """실행 목록과 소스 선언은 출처를 분리하고, 비교할 수 있는 항목만 대조한다."""
    by = {c["check"]: c.get("inputs") or {} for c in checks}
    static = by.get("code_scan", {}).get("static_tools", [])
    actual = by.get("description_scan", {}).get("runtime_tools", [])
    runtime = {tool["name"]: tool for tool in actual}
    declared = {tool["name"] for tool in static}

    def state(tool: dict) -> str:
        if not actual:
            return "실행 목록 미확인"
        other = runtime.get(tool["name"])
        if not other:
            return "소스에서만 확인"
        if tool.get("arguments") != other.get("arguments"):
            return "입력 이름 차이"
        if tool.get("description_sha256") != other.get("description_sha256"):
            return "설명 차이"
        return "이름·설명·입력 이름 일치"

    return (
        [dict(tool, comparison=state(tool)) for tool in static],
        [
            dict(
                tool,
                comparison="실행 목록에서만 확인"
                if static and tool["name"] not in declared
                else "",
            )
            for tool in actual
        ],
    )


def intake_page(
    request: Request,
    actor: Actor,
    intake_id: str,
    error=None,
    status=200,
    tab: str | None = None,
    decision_form: dict | None = None,
):
    info = intake_service.show(actor.ctx, intake_id)
    now = datetime.now(UTC)
    intake, checks, tools = info["intake"], info["checks"], info["tool_contracts"]
    try:
        entry = actor.litellm().get_server(intake["server_id"]) or {}
    except ControlError:
        entry = {}
    candidate = intake_service.deployment_candidate(actor.conn, actor.instance, intake["server_id"])
    server_name = entry.get("server_name") or entry.get("alias") or intake["server_id"]
    local = intake["source"] == "endpoint"
    intake_tabs = INTAKE_TABS[:2] + (PACK_TAB,) + INTAKE_TABS[2:] if local else INTAKE_TABS
    pack = (
        pack_view.view(
            pack_view.read(actor.conn, actor.instance, intake["server_id"]), intake["status"]
        )
        if local
        else None
    )
    tab = tab or request.query_params.get("tab", "")
    tab = tab if tab in dict(intake_tabs) else "overview"
    stale = any(
        c["check"] in ("connection", "definitions", "inspection")
        and now - c["ran_at"] > intake_service.EVIDENCE_MAX_AGE
        for c in checks
    )
    expiries = [c["evidence_valid_until"] for c in checks if c["evidence_valid_until"]]
    strict = any(t["risk_grade"] in ("high", "critical") for t in tools)
    evidence = evidence_service.show(actor.ctx, "intake", intake_id)
    needed = [e for e in evidence if e["gate"] == "approve"]
    lacking = [e["label"] for e in needed if e["state"] in ("missing", "expired")]
    static_tools, runtime_tools = review_tools(checks)
    levels = ("low", "medium", "high", "critical")
    grades = {t["tool"]: t["risk_grade"] for t in tools if t["risk_grade"] in levels}
    for tool in (*static_tools, *runtime_tools):
        prior = grades.get(tool["name"], "low")
        grades[tool["name"]] = max(prior, tool["risk"], key=levels.index)
    risk = {g: sum(v == g for v in grades.values()) for g in levels}
    status_now = intake["status"]
    if actor.role == "viewer":
        next_step = None
    elif status_now == "received" and not intake["requested_by"] and actor.role == "admin":
        next_step = "신청자 지정"
    elif status_now in ("passed", "indeterminate", "failed"):
        next_step = "결정"
    else:
        next_step = None
    hold = next(iter(exception_holds.pending(actor.conn, actor.instance, intake_id)), None)
    if hold and next_step == "결정":
        next_step = "다른 승인자의 확인"
    approved = intake["status"] == "decided" and intake["decision"] in ("approved", "exception")
    receipts = intake_service.delivery_receipts(actor.ctx, intake_id) if approved else []
    seen = (
        usage_reader.read_tools(actor.conn, actor.instance, intake["server_id"]) if approved else []
    )
    # 검사로 도구 목록을 못 받았으면 설명 검사·위험 등급은 파생 결과다.
    bad = next((c for c in checks if c["check"] == "inspection" and c["result"] != "pass"), None)
    why = labels.pick(labels.CHECK_REASON, bad["reason_code"]) if bad else ""
    lost = bad and not tools and not seen
    first_run = bool(bad) and bad["reason_code"] == "INSPECT_ON_FIRST_RUN"
    decided = intake["status"] == "decided"
    # 결정한 뒤에는 원인 상자를 두지 않는다(적용 단계가 진행 상황을 보인다)
    cause = (f"검사로 도구 목록을 받지 못했습니다 · {why}"
             if lost and not first_run and not decided else None)
    auth_needed = any(c["check"] == "connection" and c.get("reason_code") == "CREDENTIALS_REQUIRED"
                      for c in checks)
    answered = approved and usage_reader.has_response(  # 성공 응답이 돌아온 호출만
        actor.conn, actor.instance, intake["server_id"])
    refused = next((t for t in seen if t["blocked"]), None)
    # npm은 PC가 처음 띄울 때 도구를 받는다: 그 전까지는 실패가 아니라 다음 단계 대기다.
    # 서버 쪽 검사가 도구를 못 받았어도 PC가 아직 서버를 띄우지 않았으면 PC 수신·시작을 기다린다
    # (실패로 보이면 앞 단계까지 완료로 채워져 PC가 받은 것처럼 보인다).
    started = any(r["stage"] in ("started", "discovered", "first_response") for r in receipts)
    failure = ("discovered", why) if lost and not first_run and started else None
    if refused and not answered and not lost:
        failure = ("first_response", labels.outcome_reason(refused.get("reason")))
    # 로컬 서버는 PC가 도구 목록을 보고하지 않으므로 적용 단계(「도구 n개 확인」)와 같이 실제
    # 호출에서 본 도구 수를 쓴다.
    device_seen = len(seen) if any(
        r["stage"] in ("started", "discovered", "first_response") for r in receipts) else None
    delivery = delivery_progress(
        receipts, local=intake["source"] == "endpoint", called=answered, failure=failure,
    )
    inspections = (
        inspection_service.for_intake(actor.conn, actor.instance, intake["id"]) if local else []
    )
    open_inspection = next((x for x in inspections if x["status"] in inspection_service.OPEN), None)
    counted = [c for c in checks if not check_na(c)]
    provider_blocked = intake_checks.provider_limit_enabled() and any(
        c["reason_code"] == "PROVIDER_NOT_ALLOWED" for c in checks)
    key_stage = [i for i, (stage, _) in enumerate(DELIVERY_STAGES) if stage == "key_applied"][0]
    stuck = stuck_step(actor, intake) if approved and delivery and delivery[key_stage][0] != "ok" \
        else None
    url = candidate["url"] if candidate else entry.get("url")
    ctx = {
        "root_target": {"kind": "intake", "id": str(intake["id"]), "status": intake["status"]},
        "source": source_view(intake, checks, pack, url, provider_blocked)
        if tab == "source" else None,
        "stuck": stuck and {**stuck, "index": key_stage},
        "static_tools": static_tools,
        "runtime_tools": runtime_tools,
        "tool_rows": tool_calls(tools, seen, approved),
        "block_choices": sorted(
            {t["tool"] for t in tools} | {t["name"] for t in (*static_tools, *runtime_tools)}
        ),
        "mismatches": denial_service.mismatches(actor.ctx, intake_id, intake["server_id"])
        if approved and local and actor.role == "admin" else [],
        "delivery": delivery,
        "seen": seen,
        "i": intake,
        "inspect": {
            "open": open_inspection,
            "left": None if open_inspection is None else minutes_left(open_inspection, now),
            "latest": inspections[0] if inspections else None,
            "history": inspections,
            "can": local and status_now == "indeterminate" and open_inspection is None
            and bool(pack and pack["ready"]),
            "source": "단말 검사" if any(
                c["method"] == "endpoint:tools_list" and c["reason_code"] == "ENDPOINT_INSPECTED"
                for c in checks) else "검사 컨테이너",
        },
        "server_name": server_name,
        "ctl": tool_controls(actor, intake["server_id"]),
        "server_url": candidate["url"] if candidate else entry.get("url"),
        "checks": [{**c, "shown": shown_result(c), "reason_text": device_reason(c, device_seen)}
                   for c in checks],
        "tools": tools,
        "stale": stale,
        "address_pending": intake["status"] == "decided"
        and intake_service.awaiting_address_report(actor.conn, actor.instance, intake["server_id"]),
        "expires": min(expiries) if expiries else None,
        "days": api.STRICT_DAYS if strict else api.STANDARD_DAYS,
        "strict_days": api.STRICT_DAYS,
        "max_exception_days": api.EXCEPTION_MAX_DAYS,
        "can_assign": actor.config.litellm_admin is not None,
        "error": error,
        "evidence": evidence,
        "lacking": lacking,
        "tab": tab,
        "next_step": next_step,
        "tabs": [
            (key, label, len(lacking) if key == "evidence" else 0) for key, label in intake_tabs
        ],
        "pack": pack,
        "requester_name": _person(actor, intake.get("requested_by") or intake.get("owner_user_id")),
        # 승인 대상 고르기: 사람(아이디)·팀. 관리자가 직접 등록한 신청은 대상을 비워 둔다.
        "people": fetchall(actor.conn, "SELECT user_id, coalesce(email, user_id) AS email"
                           " FROM mint.directory_users WHERE instance_id = %s AND gone_at IS NULL"
                           " ORDER BY email", (actor.instance,)),
        # 팀은 구성원 이름으로 보인다(별칭은 MINT 명부에 없다)
        "teams": fetchall(actor.conn, "SELECT t AS team_id, string_agg(coalesce(email, user_id),"
                          " ', ' ORDER BY email) AS members FROM mint.directory_users,"
                          " jsonb_array_elements_text(team_ids) AS t"
                          " WHERE instance_id = %s AND gone_at IS NULL GROUP BY t ORDER BY 2",
                          (actor.instance,)),
        "active_orgs": [o for o in reads.orgs(actor.conn, actor.instance)
                        if o["status"] == "active"],
        "default_target": "" if intake.get("source") == "operator" and not is_root(actor) else (
            intake.get("owner_user_id") or intake.get("requested_by")
            or (actor.ctx.operator.user_id if is_root(actor) else "")),
        "progress": intake_progress(intake, lacking, checks, hold is not None, cause is not None,
                                 len(seen)),
        "cause": cause,
        "auth_needed": auth_needed,
        "first_run": first_run,
        "retry": intake_service.retry_state(actor.conn, actor.instance, intake),
        "job_error": intake_job_error(actor.conn, actor.instance, intake),
        "decision_form": decision_form or {},
        "revision": revisions.describe(actor.conn, actor.instance, intake),
        "pilot": _pilot(actor, intake) if intake.get("revision_of") else None,
        "hold": hold,
        "provider_blocked": provider_blocked,
        # 화면에 「통과」로 보이는 것만 센다(위험 발견이 있는 코드 검사는 「검토 필요」로 따로 센다)
        "passed": sum(1 for c in counted if shown_result(c) == "pass"),
        "failed": sum(1 for c in counted if c["result"] == "fail"),
        "checks_total": len(counted),
        "risk": risk,
        "high_risk": risk["high"] + risk["critical"],
        "proof": (sum(1 for e in needed if e["state"] not in ("missing", "expired")), len(needed)),
    }
    return render(request, "intake_detail.html", ctx, actor=actor, status=status)


def intake_new_page(request: Request, actor: Actor, form: dict, error=None, status=200):
    return render(request, "intake_new.html", {"f": form, "error": error},
                  actor=actor, status=status)


KEEP = ("owner_user_id", "local", "found")


def discovered_name(value: str) -> str:
    """단말에서 발견한 이름을 신청 이름 규칙(영문·숫자·밑줄)에 맞춘다."""
    name = re.sub(r"[^A-Za-z0-9_]", "_", value).strip("_")[:128]
    return name if name[:1].isalnum() else ""


@router.get("/intakes/new")
def intake_new(request: Request, actor: Actor = Depends(page_actor)):
    query = request.query_params
    form = {"server_url": query.get("server_url", "")[:2048],
            "purpose": query.get("purpose", "")[:256],
            "owner_user_id": query.get("owner_user_id", "")[:256]}
    if query.get("kind") == "stdio":
        form["local"] = "1"
        form["name"] = discovered_name(query.get("server_id", ""))
        form["found"] = " ".join(
            p for p in (query.get("provider", ""), query.get("package", "")) if p)[:256]
        if query.get("provider") in ("uvx", "npx") and not form["server_url"]:
            form["server_url"] = form["found"]  # 발견한 패키지를 신청 주소칸에 채운다
    elif not form["server_url"] and query.get("server_id"):
        candidate = intake_service.deployment_candidate(
            actor.conn, actor.instance, query["server_id"])
        if candidate:
            form["server_url"] = candidate["url"]
        else:
            try:
                entry = actor.litellm().get_server(query["server_id"]) or {}
                form["server_url"] = entry.get("url") or ""
            except ControlError:
                pass
    return intake_new_page(request, actor, form)


@router.post("/intakes")
def create_intake(
    request: Request,
    server_url: str = Form(""),
    purpose: str = Form(...),
    step: str = Form(""),
    name: str = Form(""),
    commit: str = Form(""),
    command: str = Form(""),
    owner_user_id: str = Form(""),
    local: str = Form(""),
    found: str = Form(""),
    actor: Actor = Depends(page_actor),
):
    form = {"server_url": server_url, "purpose": purpose, "owner_user_id": owner_user_id,
            "local": local, "found": found, "name": name}
    target = {}
    if local_intakes.is_local(server_url):
        return repo_intake(request, actor, {**form, "url": server_url, "step": step, "name": name,
                                            "commit": commit, "command": command})

    def action():
        if local:
            raise ControlError("로컬 실행 MCP는 소스 저장소 주소로 신청합니다.")
        target["id"], target["existing"] = intake_submission.submit(
            actor, server_url, purpose, owner_user_id.strip() or None)

    response = act(actor, action, "intake_created", "/intakes",
                   lambda **kw: intake_new_page(request, actor, form, **kw))
    if response.status_code == 303:
        notice = "intake_existing" if target["existing"] else "intake_created"
        response.headers["location"] = f"/intakes/{target['id']}?ok={notice}"
    return response


def repo_intake(request: Request, actor: Actor, form: dict):
    """소스 저장소 주소: 확인 단계는 미리보기를 보이고, 제출 단계는 로컬 신청을 만든다."""
    if form["step"] != "submit":
        try:
            found = local_intakes.resolve(form["url"])
            form = {**form, **found, "step": "submit", "name": form.get("name") or found["name"],
                    "server_url": found.get("url") or form["server_url"]}
        except ControlError as error:
            return intake_new_page(request, actor, form, error=str(error), status=422)
        if form["command"] or not form["url"].startswith("https://"):
            return intake_new_page(request, actor, form)
        form["pending"] = True
    target = {}

    def action():
        require_role(actor.ctx, "intake create")
        user = actor.ctx.operator.user_id
        if not user:
            raise ControlError("로그인한 사용자를 확인할 수 없습니다.")
        owner = intake_submission.known_owner(actor, (form.get("owner_user_id") or "").strip())
        target["id"], target["existing"] = local_intakes.submit_operator(
            actor.ctx, user, form, owner=owner)

    response = act(actor, action, "intake_created", "/intakes",
                   lambda **kw: intake_new_page(request, actor, form, **kw))
    if response.status_code == 303:
        notice = "intake_existing" if target["existing"] else "intake_created"
        response.headers["location"] = f"/intakes/{target['id']}?ok={notice}"
    return response


@router.post("/intakes/{intake_id}/withdraw")
def withdraw_intake(intake_id: str, request: Request, state_version: int = Form(...),
                    reason: str = Form(...), confirm: str = Form(""),
                    actor: Actor = Depends(page_actor)):
    from mint_litellm.control.services import intake_withdrawals

    def action():
        if confirm != "yes":
            raise ControlError("철회 확인란을 선택하십시오.")
        return intake_withdrawals.withdraw(actor.ctx, intake_id, state_version, reason)

    return act(actor, action, "intake_withdrawn", "/intakes/" + intake_id,
               lambda **kw: intake_page(request, actor, intake_id, **kw))


@router.get("/intakes/{intake_id}")
def intake_detail(intake_id: str, request: Request, actor: Actor = Depends(page_actor)):
    return intake_page(request, actor, intake_id)


@router.post("/intakes/{intake_id}/requester")
def assign_requester(
    intake_id: str,
    request: Request,
    user_id: str = Form(...),
    state_version: int = Form(...),
    actor: Actor = Depends(page_actor),
):
    return act(
        actor,
        lambda: intake_service.assign_requester(
            actor.ctx, actor.litellm(), intake_id, user_id, expected_version=state_version
        ),
        "requester_assigned",
        f"/intakes/{intake_id}",
        lambda **kw: intake_page(request, actor, intake_id, **kw),
    )


@router.post("/intakes/{intake_id}/inspect")
def inspect_intake(intake_id: str, request: Request, actor: Actor = Depends(page_actor)):
    return act(actor, lambda: inspection_service.issue(actor.ctx, intake_id),
               "inspection_issued", f"/intakes/{intake_id}",
               lambda **kw: intake_page(request, actor, intake_id, **kw))


@router.post("/intakes/{intake_id}/inspect-revoke")
def revoke_inspection(intake_id: str, request: Request, inspection_id: str = Form(...),
                      actor: Actor = Depends(page_actor)):
    return act(actor, lambda: inspection_service.revoke(actor.ctx, inspection_id),
               "inspection_revoked", f"/intakes/{intake_id}",
               lambda **kw: intake_page(request, actor, intake_id, **kw))


@router.post("/intakes/{intake_id}/evidence")
def attach_intake_evidence(
    intake_id: str,
    request: Request,
    kind: str = Form(...),
    summary: str = Form(...),
    ref: str = Form(""),
    valid_days: int | None = Form(None),
    not_applicable: str = Form(""),
    sha256: str = Form(""),
    actor: Actor = Depends(page_actor),
):
    return act(
        actor,
        evidence_form(actor, intake_id, kind, summary, ref, valid_days, not_applicable, sha256),
        "evidence_attached",
        f"/intakes/{intake_id}?tab=evidence",
        lambda **kw: intake_page(request, actor, intake_id, tab="evidence", **kw),
    )


@router.post("/intakes/{intake_id}/recheck")
def recheck_intake(
    intake_id: str,
    request: Request,
    state_version: int = Form(...),
    url: str = Form(""),
    transport: str = Form(""),
    actor: Actor = Depends(page_actor),
):
    return act(
        actor,
        lambda: intake_service.recheck(
            actor.ctx,
            intake_id,
            expected_version=state_version,
            url=url.strip() or None,
            transport=transport.strip() or None,
        ),
        "rechecked",
        f"/intakes/{intake_id}",
        lambda **kw: intake_page(request, actor, intake_id, **kw),
    )


@router.post("/intakes/{intake_id}/decision")
def decide_intake(
    intake_id: str,
    request: Request,
    decision: str = Form(...),
    state_version: int = Form(...),
    reason: str = Form(""),
    valid_days: int | None = Form(None),
    scope_type: str = Form("user"),
    scope_id: str = Form(""),
    narrow_network: str = Form(""),
    blocked_tools: list[str] = Form([]),
    narrow_files: str = Form(""),
    narrow_file_access: list[str] = Form([]),
    actor: Actor = Depends(page_actor),
):
    def action():
        org_choice = scope_type.startswith("org:")
        body = api.IntakeDecisionBody(
            blocked_tools=blocked_tools or None,
            narrow_network="none" if narrow_network == "none" else None,
            narrow_file_access=narrow_file_access if narrow_files else None,
            state_version=state_version,
            decision=decision,
            reason=reason or ("관리자 거부" if decision == "reject" else None),
            valid_days=valid_days,
            scope_type="org" if org_choice else scope_type,
            scope_id=(scope_type[4:] or None) if org_choice else (scope_id or None),
        )
        (api.hold_exception if decision == "except" else api.decide_intake)(
            actor, intake_id, body)

    ok = "intake_rejected" if decision == "reject" else "intake_approved"
    if decision == "approve" and fetchone(
            actor.conn, "SELECT 1 AS x FROM mint.intakes WHERE instance_id = %s AND id::text = %s"
            " AND revision_of IS NOT NULL", (actor.instance, intake_id)):
        ok = "revision_adopted"
    if decision == "except" and separation_enforced(actor.ctx.operator):
        ok = "exception_requested"
    return act(
        actor,
        action,
        ok,
        f"/intakes/{intake_id}",
        lambda **kw: intake_page(
            request,
            actor,
            intake_id,
            decision_form={
                "blocked_tools": blocked_tools,
                "reason": reason,
                "valid_days": valid_days,
                "scope_type": scope_type,
                "scope_id": scope_id,
            },
            **kw,
        ),
    )


# --- 계약 재승인 -----------------------------------------------------------------------------


@router.post("/contracts/{server_id}/reapprove")
def reapprove_contracts(
    server_id: str,
    request: Request,
    intake_id: str = Form(...),
    state_version: int = Form(...),
    tool_contract_ids: list[str] = Form([]),
    deployment_contract_id: str = Form(""),
    actor: Actor = Depends(page_actor),
):
    return act(
        actor,
        lambda: contract_service.reapprove(
            actor.ctx,
            server_id,
            intake_id,
            tool_contract_ids,
            deployment_id=deployment_contract_id or None,
            expected_version=state_version,
        ),
        "reapproval_planned",
        f"/servers/{server_id}?tab=contract",
        lambda **kw: server_page(request, actor, server_id, tab="contract", **kw),
    )


@router.post("/contracts/{server_id}/ack-return")
def ack_returned_contracts(
    server_id: str,
    request: Request,
    actor: Actor = Depends(page_actor),
):
    return act(
        actor,
        lambda: contract_service.acknowledge_return(actor.ctx, server_id),
        "drift_return_acked",
        f"/servers/{server_id}?tab=contract",
        lambda **kw: server_page(request, actor, server_id, tab="contract", **kw),
    )


@router.post("/contracts/{server_id}/approve-provisional")
def approve_provisional_contracts(
    server_id: str,
    request: Request,
    state_version: int = Form(...),
    actor: Actor = Depends(page_actor),
):
    return act(
        actor,
        lambda: contract_service.approve_provisional(
            actor.ctx, server_id, expected_version=state_version
        ),
        "provisional_approved",
        f"/servers/{server_id}?tab=contract",
        lambda **kw: server_page(request, actor, server_id, tab="contract", **kw),
    )

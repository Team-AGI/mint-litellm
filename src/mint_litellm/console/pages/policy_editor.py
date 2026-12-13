"""관리자 콘솔에서 조직 정책 초안을 편집하고 기존 판본 전환을 호출한다."""

from typing import Literal

from fastapi import APIRouter, Depends, Form, Request

from mint_litellm.console import audit_report
from mint_litellm.console.core import Actor, page_actor
from mint_litellm.console.pages.common import act
from mint_litellm.console.templating import render
from mint_litellm.control.errors import ControlError
from mint_litellm.control.services import policy_editor
from mint_litellm.control.services.base import require_role

router = APIRouter()
PATH = "/policy/editor"


def editor_page(request: Request, actor: Actor, **status):
    saved = policy_editor.draft(actor.ctx)
    source = actor.config.policy_source
    return render(
        request, "policy_editor.html",
        {
            "saved": saved,
            "base_rules": policy_editor.base_catalog(source)["rules"] if source else [],
            "active": audit_report.active_policy(actor),
            "ready": source is not None,
            "actions": {"read": "읽기", "write": "쓰기", "delete": "삭제",
                        "external_send": "외부 전송", "credential_access": "자격 접근"},
            "risks": {"low": "낮음", "medium": "보통", "high": "높음", "critical": "심각"},
            "outcomes": {"Block": "차단", "RequireApproval": "호출별 승인",
                         "Alert": "경고", "Allow": "허용"},
            **({"error": status["error"]} if "error" in status else {}),
        },
        actor=actor, status=status.get("status", 200),
    )


@router.get(PATH)
def editor(request: Request, actor: Actor = Depends(page_actor)):
    return editor_page(request, actor)


@router.post(PATH)
def edit(
    request: Request,
    operation: Literal[
        "start", "base", "save", "delete", "validate", "apply", "restore"
    ] = Form(...),
    revision: int = Form(0, ge=0),
    mode: str = Form(""),
    base_rules: list[str] = Form(default=[]),
    rule_id: str = Form(""),
    name: str = Form(""),
    org: str = Form(""),
    server: str = Form(""),
    tool: str = Form(""),
    action_type: str = Form(""),
    risk_grade: str = Form(""),
    outcome: str = Form(""),
    actor: Actor = Depends(page_actor),
):
    require_role(actor.ctx, "policy activate")

    def action():
        source = actor.config.policy_source
        if source is None:
            raise ControlError("이 콘솔에 정책 엔진이 설정되지 않았습니다.")
        if operation == "start":
            policy_editor.start(actor.ctx, source, mode, revision)
        elif operation == "base":
            policy_editor.select_base(actor.ctx, source, revision, base_rules)
        elif operation == "save":
            policy_editor.save_rule(actor.ctx, revision, rule_id, {
                "name": name, "org": org, "server": server, "tool": tool,
                "action_type": action_type, "risk_grade": risk_grade, "outcome": outcome,
            })
        elif operation == "delete":
            policy_editor.delete_rule(actor.ctx, revision, rule_id)
        elif operation == "validate":
            policy_editor.validate(actor.ctx, source, revision)
        elif operation == "apply":
            policy_editor.apply(actor.ctx, actor.config.database_url, source, revision)
        else:
            policy_editor.restore_default(actor.ctx, actor.config.database_url, source)

    notice = {"validate": "policy_draft_validated", "apply": "policy_applied",
              "restore": "policy_default_restored"}.get(operation, "policy_draft_saved")
    return act(actor, action, notice, PATH, lambda **status: editor_page(request, actor, **status))

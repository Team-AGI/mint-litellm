"""관리자 정책 초안과 선언형 규칙을 기존 OPA 번들에 연결한다."""

import json
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

from psycopg.types.json import Jsonb

from mint_litellm.control import policy_versions
from mint_litellm.control.context import Context
from mint_litellm.control.db.connection import fetchone
from mint_litellm.control.errors import ControlError, conflict
from mint_litellm.control.services import policy
from mint_litellm.control.services.base import require_role, transact
from mint_litellm.types.contracts import ActionType, RiskGrade
from mint_litellm.types.decision import PolicyDecision

MODES = ("overlay", "replace")
MAX_RULES = 50
EDITABLE_FIELDS = ("name", "org", "server", "tool", "action_type", "risk_grade", "outcome")


def base_catalog(source: policy_versions.PolicySource) -> dict:
    try:
        return json.loads((source.root / "policy" / "catalog.json").read_bytes())
    except (OSError, ValueError):
        raise ControlError("기본 정책의 규칙 목록을 읽지 못했습니다.") from None


def draft(ctx: Context, *, lock: bool = False) -> dict | None:
    require_role(ctx, "policy activate")
    return fetchone(
        ctx.conn,
        "SELECT document, revision, validated_sha256 FROM mint.policy_editor_drafts"
        " WHERE instance_id = %s" + (" FOR UPDATE" if lock else ""),
        (ctx.instance_id,),
    )


def _current(ctx: Context, revision: int, *, lock: bool = False) -> dict:
    row = draft(ctx, lock=lock)
    if row is None or row["revision"] != revision:
        raise conflict("다른 변경이 먼저 저장됐습니다. 현재 초안을 확인하고 다시 시도하십시오.")
    return row["document"]


def _write(ctx: Context, revision: int, document: dict) -> None:
    with transact(ctx):
        if revision == 0:
            row = fetchone(
                ctx.conn, "INSERT INTO mint.policy_editor_drafts (instance_id, document)"
                " VALUES (%s, %s) ON CONFLICT DO NOTHING RETURNING revision",
                (ctx.instance_id, Jsonb(document)),
            )
        else:
            row = fetchone(
                ctx.conn, "UPDATE mint.policy_editor_drafts SET document = %s,"
                " revision = revision + 1, validated_sha256 = NULL"
                " WHERE instance_id = %s AND revision = %s RETURNING revision",
                (Jsonb(document), ctx.instance_id, revision),
            )
        if row is None:
            raise conflict("다른 변경이 먼저 저장됐습니다. 현재 초안을 확인하고 다시 시도하십시오.")


def start(ctx: Context, source: policy_versions.PolicySource, mode: str, revision: int) -> None:
    require_role(ctx, "policy activate")
    if mode not in MODES:
        raise ControlError("초안의 정책 구성을 선택하십시오.")
    selected = [rule["id"] for rule in base_catalog(source)["rules"]] if mode == "overlay" else []
    _write(ctx, revision, {"mode": mode, "base_rules": selected, "rules": []})


def select_base(
    ctx: Context, source: policy_versions.PolicySource, revision: int, selected: list[str],
) -> None:
    document = _current(ctx, revision)
    if document["mode"] != "overlay":
        raise ControlError("일부 수정 초안에서 기본 규칙을 선택할 수 있습니다.")
    available = [rule["id"] for rule in base_catalog(source)["rules"]]
    if not set(selected) <= set(available):
        raise ControlError("기본 정책 목록에 없는 규칙입니다.")
    _write(ctx, revision, {**document, "base_rules": [key for key in available if key in selected]})


def rule_values(values: dict[str, str]) -> dict[str, str]:
    rule = {field: values[field].strip() for field in EDITABLE_FIELDS}
    if not 1 <= len(rule["name"]) <= 80:
        raise ControlError("규칙 이름을 1~80자로 입력하십시오.")
    if any(
        len(rule[field]) > 160 or any(ord(c) < 32 for c in rule[field])
        for field in ("name", "org", "server", "tool")
    ):
        raise ControlError("규칙 이름과 적용 범위의 길이 및 제어 문자를 확인하십시오.")
    if (rule["outcome"] not in PolicyDecision
            or (rule["action_type"] and rule["action_type"] not in ActionType)
            or (rule["risk_grade"] and rule["risk_grade"] not in RiskGrade)):
        raise ControlError("정해진 호출 조건과 규칙 동작을 선택하십시오.")
    return rule


def save_rule(ctx: Context, revision: int, rule_id: str, values: dict[str, str]) -> None:
    document = _current(ctx, revision)
    rules = document["rules"]
    rule = rule_values(values)
    if rule_id:
        if not any(r["id"] == rule_id for r in rules):
            raise ControlError("편집할 규칙이 없습니다.")
        rules = [{**rule, "id": rule_id} if r["id"] == rule_id else r for r in rules]
    else:
        if len(rules) >= MAX_RULES:
            raise ControlError(f"조직 규칙을 최대 {MAX_RULES}개까지 작성할 수 있습니다.")
        rules = [*rules, {**rule, "id": "ORG-" + uuid4().hex[:12]}]
    _write(ctx, revision, {**document, "rules": rules})


def delete_rule(ctx: Context, revision: int, rule_id: str) -> None:
    document = _current(ctx, revision)
    rules = [rule for rule in document["rules"] if rule["id"] != rule_id]
    if len(rules) == len(document["rules"]):
        raise ControlError("삭제할 규칙이 없습니다.")
    _write(ctx, revision, {**document, "rules": rules})


@contextmanager
def candidate(
    source: policy_versions.PolicySource, document: dict,
) -> Iterator[policy_versions.PolicySource]:
    catalog = base_catalog(source)
    policy_root = source.root / "policy"
    mode = document["mode"]
    base_rules = document["base_rules"]
    selected = [r for r in catalog["rules"] if r["id"] in base_rules]
    if mode not in MODES or len(selected) != len(base_rules) or (mode == "replace" and selected):
        raise ControlError("선택한 기본 규칙이 바뀌었습니다. 초안의 규칙을 다시 선택하십시오.")
    rules = [{"id": r["id"], "description": r["name"], "output": r["outcome"]}
             for r in document["rules"]]
    with TemporaryDirectory() as work:
        directory = Path(work)
        runtime = directory / "bundle" / "mint"
        (runtime / "data").mkdir(parents=True)
        data = {}
        try:
            if mode == "replace":
                # 판정 규칙 없이 제품의 업무 시간·신청 검사 데이터 계약만 채운다.
                base = policy_root / "bundle" / "mint"
                data.update(json.loads((base / "data" / "data.json").read_bytes()))
                (runtime / "context.rego").write_bytes((base / "context.rego").read_bytes())
            for name in ("decision", "evaluation"):
                (runtime / f"{name}.rego").write_bytes(
                    (policy_root / "editor" / f"{name}.rego.in").read_bytes()
                )
            data["console_editor"] = document
            (runtime / "data" / "data.json").write_text(json.dumps(data), encoding="utf-8")
            (directory / "catalog.json").write_text(
                json.dumps({"rules": selected + rules}, ensure_ascii=False), encoding="utf-8")
        except (OSError, ValueError):
            raise ControlError("정책 편집기에서 후보 번들을 만들지 못했습니다.") from None
        yield replace(
            source, organization_mode=mode, organization_dir=directory, editor_catalog=True,
        )


def _validated(ctx: Context, revision: int, digest: str) -> None:
    with transact(ctx):
        if fetchone(
            ctx.conn, "UPDATE mint.policy_editor_drafts SET validated_sha256 = %s"
            " WHERE instance_id = %s AND revision = %s RETURNING revision",
            (digest, ctx.instance_id, revision),
        ) is None:
            raise conflict("검증 중 초안이 바뀌었습니다. 현재 초안을 다시 검증하십시오.")


def validate(ctx: Context, source: policy_versions.PolicySource, revision: int) -> None:
    document = _current(ctx, revision)
    with candidate(source, document) as prepared_source:
        checked = policy_versions._prepare(prepared_source, "web-check")
    _validated(ctx, revision, checked.bundle_sha256)


def apply(
    ctx: Context, database_url: str, source: policy_versions.PolicySource, revision: int,
) -> None:
    document = _current(ctx, revision, lock=True)
    version = "web-" + uuid4().hex
    with candidate(source, document) as prepared_source:
        policy.activate(ctx, database_url, version, prepared_source)
    row = fetchone(
        ctx.conn, "SELECT bundle_sha256 FROM mint.policy_versions"
        " WHERE instance_id = %s AND id = %s",
        (ctx.instance_id, version),
    )
    if row is not None:
        _validated(ctx, revision, row["bundle_sha256"])


def restore_default(ctx: Context, database_url: str, source: policy_versions.PolicySource) -> None:
    policy.activate(ctx, database_url, "default-" + uuid4().hex, replace(
        source, organization_mode="default", organization_dir=None, shadow_bundle_path=None,
        editor_catalog=False,
    ))

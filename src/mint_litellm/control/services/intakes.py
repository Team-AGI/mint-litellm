"""수용검증 신청 서비스: 신청 생성·신청자 지정·재검사·결정, 그리고 작업 처리기가 쓰는 상태 전이.

모든 상태 변경은 한 트랜잭션(상태 + 사건 + 작업 등록)이다. LiteLLM은 이 안에서 부르지 않는다.
"""

import json
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlsplit

from mint_litellm.control import alerts, intake_checks, org_access
from mint_litellm.control import servers as server_domain
from mint_litellm.control.approvals import _derive_org, build_conditions, check_scope_and_permission
from mint_litellm.control.context import Context, Operator
from mint_litellm.control.db.connection import fetchall, fetchone
from mint_litellm.control.errors import (
    ControlError,
    conflict,
    not_found,
    separation_of_duties,
    stale_evidence,
)
from mint_litellm.control.operators import separation_enforced
from mint_litellm.control.services import denials, evidence
from mint_litellm.control.services.base import (
    Prefetched,
    enqueue_job,
    require_not_frozen,
    require_role,
    transact,
)
from mint_litellm.types.canonical import canonical_text, pin_sha256, sha256
from mint_litellm.types.cli_commands import APPROVER_UP
from mint_litellm.types.contracts import ALL_TOOLS
from mint_litellm.types.decision import normalize_auth_type, url_sha256
from mint_litellm.types.events import EventKind
from mint_litellm.types.exec_contract import ExecContract
from mint_litellm.types.ids import new_uuid7
from mint_litellm.types.jobs import intake_reject_job_key, intake_run_job_key

DATA_GRADES = ("public", "internal", "confidential", "restricted")
READINESS_KEYS = ("credential_notice", "revocation_record", "audit_access_days")
EVIDENCE_MAX_AGE = timedelta(hours=24)
RETRY_LIMIT = 12  # 자동 재시도 상한
RETRY_EVERY = timedelta(minutes=5)
# 묶음은 있으나 서버가 시작되지 않은 검사 사유(판본 맞춤 묶음으로 다시 만들면 풀릴 수 있다)
START_FAILED_REASONS = ("SERVER_DEPS_MISMATCH", "SERVER_START_FAILED")


def start_failed(check: dict) -> bool:
    """검사에서 서버가 시작되지 못했나. 옛 기록(사유 INSPECTION_FAILED, 시작 단계 상세)도 같다."""
    if check["reason_code"] in START_FAILED_REASONS:
        return True
    inputs = check.get("inputs") or {}
    stage = ((inputs.get("detail") or {}).get("stage")) or inputs.get("stage")
    return check["reason_code"] == "INSPECTION_FAILED" and stage == "start"
EXCEPTION_MAX_DAYS = 90
PASSED_REASON = "검사를 통과해 승인했습니다."  # 사유를 적지 않은 일반 승인의 기록 문구
REVIEWED_REASON = "검사를 통과하지 못한 신청을 관리자가 결과를 보고 승인했습니다."


def default_reason(row: dict) -> str:
    """사유 없이 승인했을 때 남기는 문구. 통과하지 않은 신청을 통과로 적지 않는다."""
    return PASSED_REASON if row["status"] == "passed" else REVIEWED_REASON


# 기한을 정하지 않은 승인은 만료되지 않는다(관리자가 명시한 기한만 만료).
NO_EXPIRY = datetime(2999, 12, 31, tzinfo=UTC)
SYSTEM_ACTOR = "intake_run"
_REQUIRED = (
    "purpose", "data_grade", "allowed_resources", "provider", "owner_user_id", "readiness",
    "data_return_terms", "requested_by",
)
# 서버 행이 새 신청으로 이어질 수 있는 상태(재검사 전이가 있는 상태)
_SERVER_REENTRY = ("pending", "awaiting_approval", "rejected")


# --- 읽기 보조 ---------------------------------------------------------------------


def get(ctx: Context, intake_id: str, *, lock: bool = False) -> dict:
    row = fetchone(
        ctx.conn,
        "SELECT * FROM mint.intakes WHERE instance_id = %s AND id = %s"
        + (" FOR UPDATE" if lock else ""),
        (ctx.instance_id, intake_id),
    )
    if row is None:
        raise not_found(f"신청 {intake_id}이(가) 없습니다.")
    return row


def delivery_receipts(ctx: Context, intake_id: str) -> list[dict]:
    """Return recorded delivery stages for an intake."""
    require_role(ctx, "intake show")
    get(ctx, intake_id)
    return fetchall(
        ctx.conn,
        "SELECT decision_version, stage, target, recorded_at, reason FROM mint.delivery_receipts"
        " WHERE instance_id = %s AND intake_id = %s ORDER BY decision_version, recorded_at, stage",
        (ctx.instance_id, intake_id),
    )


def is_complete(row: dict) -> bool:
    return all(row[name] is not None for name in _REQUIRED)


def next_attempt(conn: Any, instance_id: str, intake_id: Any) -> int:
    row = fetchone(
        conn,
        "SELECT coalesce(max(attempt), 0) + 1 AS n FROM mint.intake_checks"
        " WHERE instance_id = %s AND intake_id = %s",
        (instance_id, intake_id),
    )
    return row["n"]


def latest_checks(conn: Any, instance_id: str, intake_id: Any) -> list[dict]:
    """각 검사의 가장 최근 시도 행(검사 순서)."""
    rows = fetchall(
        conn,
        "SELECT DISTINCT ON (\"check\") * FROM mint.intake_checks"
        " WHERE instance_id = %s AND intake_id = %s ORDER BY \"check\", attempt DESC",
        (instance_id, intake_id),
    )
    order = {name: i for i, name in enumerate((*intake_checks.LOCAL_CHECKS, *intake_checks.CHECKS))}
    return sorted(rows, key=lambda r: order[r["check"]])


def retry_state(conn: Any, instance_id: str, intake: dict) -> dict | None:
    """단말 신청의 자동 재시도 상황(마지막·다음 시각, 횟수). 재시도 대상이 아니면 None."""
    if intake["source"] != "endpoint":
        return None
    approved = intake["status"] == "decided"
    if approved and intake["decision"] not in ("approved", "exception"):
        return None
    if approved and fetchone(  # PC에서 도구를 받거나 응답했으면 재시도 대상이 아니다
            conn, "SELECT 1 AS x FROM mint.delivery_receipts WHERE instance_id = %s"
            " AND intake_id = %s AND stage IN ('discovered', 'first_response')",
            (instance_id, intake["id"])):
        return None
    stuck = any(
        c["result"] == "indeterminate" and (
            start_failed(c) if approved and c["check"] == "inspection"
            else not approved and (c["check"] == "pack_build" or (
                c["check"] == "inspection"
                and c["reason_code"] not in ("ENDPOINT_INSPECTED", "INSPECT_ON_FIRST_RUN"))))
        for c in latest_checks(conn, instance_id, intake["id"])
    )
    last = fetchone(conn, "SELECT max(ran_at) AS at FROM mint.intake_checks"
                    " WHERE instance_id = %s AND intake_id = %s", (instance_id, intake["id"]))["at"]
    if not stuck or last is None:
        return None
    tries = next_attempt(conn, instance_id, intake["id"]) - 1
    return {"last": last, "next": last + RETRY_EVERY if tries < RETRY_LIMIT else None,
            "n": tries, "limit": RETRY_LIMIT}


def list_intakes(ctx: Context, status: str | None = None) -> list[dict]:
    require_role(ctx, "intake list")
    return fetchall(
        ctx.conn,
        "SELECT id, server_id, source, status, decision, requested_by, owner_user_id, created_at,"
        " decided_at, state_version, endpoint_key_token IS NOT NULL AS via_pc, revision_of"
        " FROM mint.intakes WHERE instance_id = %s"
        " AND (%s::text IS NULL OR status = %s) ORDER BY created_at DESC, id",
        (ctx.instance_id, status, status),
    )


def show(ctx: Context, intake_id: str) -> dict:
    require_role(ctx, "intake show")
    row = get(ctx, intake_id)
    checks = latest_checks(ctx.conn, ctx.instance_id, row["id"])
    contracts = fetchall(
        ctx.conn,
        "SELECT tool, risk_grade, action_type, status FROM mint.tool_contracts"
        " WHERE instance_id = %s AND server_id = %s AND status IN ('candidate', 'approved')"
        " ORDER BY tool",
        (ctx.instance_id, row["server_id"]),
    )
    return {"intake": row, "checks": checks, "tool_contracts": contracts}


# --- 서버 행과 배포 계약 후보 ----------------------------------------------------------


def _ensure_server(
    ctx: Context, server_id: str, url: str | None, transport: str, auth_type: str,
    issuer: str | None, registered_by: str,
) -> None:
    digest = url_sha256(url or "")
    server = fetchone(
        ctx.conn,
        "SELECT id, status FROM mint.servers WHERE instance_id = %s AND server_id = %s FOR UPDATE",
        (ctx.instance_id, server_id),
    )
    if server is None:
        ctx.conn.execute(
            "INSERT INTO mint.servers (id, instance_id, server_id, status, url_sha256, transport,"
            " auth_type, registered_by, issuer) VALUES (%s, %s, %s, 'pending', %s, %s, %s, %s, %s)",
            (new_uuid7(), ctx.instance_id, server_id, digest, transport, auth_type, registered_by,
             issuer),
        )
        return
    if server["status"] not in _SERVER_REENTRY:
        raise ControlError(
            f"서버 {server_id}는 {server['status']} 상태라 새 수용검증을 시작할 수 없습니다."
        )
    ctx.conn.execute(
        "UPDATE mint.servers SET url_sha256 = %s, transport = %s, auth_type = %s WHERE id = %s",
        (digest, transport, auth_type, server["id"]),
    )


def _deployment_candidate(
    ctx: Context, server_id: str, url: str, transport: str, auth_type: str, issuer: str | None,
    allowed_tools: list[str] | None, image_digest: str | None, source_commit: str | None,
    proposed_by: str | None = None, oauth_scopes: list[str] | None = None,
) -> None:
    """배포 계약 후보를 새로 만든다. 이전 후보는 대체된다."""
    ctx.conn.execute(
        "UPDATE mint.deployment_contracts SET status = 'superseded' WHERE instance_id = %s"
        " AND server_id = %s AND status = 'candidate'",
        (ctx.instance_id, server_id),
    )
    scopes = sorted(oauth_scopes or ())
    values = {
        "url": url, "transport": transport, "auth_type": auth_type, "issuer": issuer,
        "oauth_scopes": scopes, "allowed_tools": allowed_tools, "image_digest": image_digest,
        "source_commit": source_commit,
    }
    text = canonical_text(values)
    ctx.conn.execute(
        "INSERT INTO mint.deployment_contracts (id, instance_id, server_id, canonical_text, sha256,"
        " url, url_sha256, transport, auth_type, issuer, oauth_scopes, allowed_tools, image_digest,"
        " source_commit, proposed_by)"
        " VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
        (new_uuid7(), ctx.instance_id, server_id, text, intake_checks.sha256_hex(text), url,
         url_sha256(url), transport, auth_type, issuer, scopes, allowed_tools, image_digest,
         source_commit, proposed_by),
    )


def deployment_candidate(conn: Any, instance_id: str, server_id: str) -> dict | None:
    return fetchone(
        conn,
        "SELECT * FROM mint.deployment_contracts WHERE instance_id = %s AND server_id = %s"
        " AND status = 'candidate' ORDER BY id DESC LIMIT 1",
        (instance_id, server_id),
    )


def enqueue_run(ctx: Context, row: dict) -> str:
    return _enqueue_run(ctx, row)


def _enqueue_run(ctx: Context, row: dict, mode: str = "") -> str:
    """수용검증 작업을 등록한다. 시도 번호가 같으면 한 작업이다."""
    if not mode and row.get("source") in ("staff", "endpoint"):
        mode = row["source"]
    target = f"{row['id']}/{mode}" if mode else str(row["id"])
    if mode == "reject":  # 같은 신청의 LiteLLM 거절 전달은 어느 경로에서든 한 작업이다
        return enqueue_job(ctx, "intake_run", target, intake_reject_job_key(row["id"]))
    attempt = next_attempt(ctx.conn, ctx.instance_id, row["id"])
    return enqueue_job(ctx, "intake_run", target, intake_run_job_key(row["id"], attempt))


# --- 신청 생성 ---------------------------------------------------------------------------


def _validated_inputs(
    purpose: str, data_grade: str, allowed_resources: Any, provider: str | None,
    owner_user_id: str | None, readiness: dict, data_return_terms: str,
) -> dict:
    if allowed_resources is None or provider is None or owner_user_id is None:
        raise ControlError("허용 자원, 제공자, 책임자는 신청에 미리 채워진 값이 없으면 필요합니다.")
    if not 1 <= len(purpose.strip()) <= 256:
        raise ControlError("목적은 1자 이상 256자 이하여야 합니다.")
    if data_grade not in DATA_GRADES:
        raise ControlError(f"자료 등급은 {', '.join(DATA_GRADES)} 중 하나여야 합니다.")
    if not isinstance(allowed_resources, (list, dict)):
        raise ControlError("허용 자원은 JSON 배열이나 객체여야 합니다.")
    if not provider.strip() or not owner_user_id.strip() or not data_return_terms.strip():
        raise ControlError("제공자, 책임자, 자료 삭제·반환 조건은 비어 있을 수 없습니다.")
    if not isinstance(readiness, dict) or set(readiness) != set(READINESS_KEYS):
        raise ControlError(
            "종료 준비도는 " + ", ".join(READINESS_KEYS) + " 세 항목을 모두 가져야 합니다."
        )
    return {
        "purpose": purpose.strip(), "data_grade": data_grade,
        "allowed_resources": allowed_resources, "provider": provider.strip(),
        "owner_user_id": owner_user_id.strip(), "readiness": readiness,
        "data_return_terms": data_return_terms.strip(),
    }


def create(
    ctx: Context,
    litellm: Any,
    server_id: str,
    *,
    url: str | None = None,
    org_id: str | None = None,
    purpose: str,
    data_grade: str,
    allowed_resources: Any = None,
    provider: str | None = None,
    owner_user_id: str | None = None,
    readiness: dict,
    data_return_terms: str,
    image_digest: str | None = None,
    source_commit: str | None = None,
    expected_version: int | None = None,
) -> str:
    """신청을 만든다. 같은 서버에 제출에서 온 ``received`` 신청이 있으면 그 신청의 입력을 채운다."""
    require_role(ctx, "intake create")
    prior = fetchone(
        ctx.conn,
        "SELECT provider, owner_user_id, allowed_resources FROM mint.intakes"
        " WHERE instance_id = %s AND server_id = %s AND status = 'received'",
        (ctx.instance_id, server_id),
    )
    if prior is not None:  # 제출에서 미리 채워진 값은 다시 받지 않는다
        provider = provider or prior["provider"]
        owner_user_id = owner_user_id or prior["owner_user_id"]
        if allowed_resources is None:
            allowed_resources = prior["allowed_resources"]
    inputs = _validated_inputs(
        purpose, data_grade, allowed_resources, provider, owner_user_id, readiness,
        data_return_terms,
    )
    existing = fetchone(
        ctx.conn,
        "SELECT id FROM mint.intakes WHERE instance_id = %s AND server_id = %s"
        " AND status <> 'decided'",
        (ctx.instance_id, server_id),
    )
    facts = Prefetched(litellm)
    if existing is None:
        facts.prefetch("get_server", server_id)
    with transact(ctx):
        existing = fetchone(
            ctx.conn,
            "SELECT * FROM mint.intakes WHERE instance_id = %s AND server_id = %s"
            " AND status <> 'decided' FOR UPDATE",
            (ctx.instance_id, server_id),
        )
        if existing is not None:
            return _fill(ctx, existing, inputs, image_digest, source_commit, expected_version)
        entry = facts.get_server(server_id)
        if entry is None:
            raise ControlError(f"LiteLLM에 서버 {server_id}이(가) 없습니다.")
        if ctx.operator.user_id is None:
            raise ControlError("신청자는 LiteLLM 사용자에 결속된 운영자여야 합니다.")
        org = org_id or _derive_org(ctx, None, ctx.operator.user_id)
        if org is None:
            raise ControlError(
                "조직을 정할 수 없습니다. --org를 지정하거나 기본 조직을 설정하십시오."
            )
        resolved = url or entry.get("url")
        transport = "openapi" if entry.get("spec_path") else entry.get("transport") or ""
        if not transport:
            raise ControlError(f"서버 {server_id}의 전송 방식을 읽을 수 없습니다.")
        if not resolved and transport not in ("stdio", "openapi"):
            raise ControlError(
                "제어 평면 키에는 서버 URL이 응답되지 않습니다. "
                "--url로 계약 값에 쓸 URL을 지정하십시오."
            )
        auth_type = normalize_auth_type(entry.get("auth_type"))
        issuer = entry.get("issuer")
        _ensure_server(ctx, server_id, resolved, transport, auth_type, issuer, ctx.operator.name)
        if resolved:
            _deployment_candidate(ctx, server_id, resolved, transport, auth_type, issuer, None,
                                  image_digest, source_commit,
                                  oauth_scopes=intake_checks.oauth_scopes_of(entry))
        intake_id = new_uuid7()
        row = fetchone(
            ctx.conn,
            "INSERT INTO mint.intakes (id, instance_id, org_id, server_id, source, purpose,"
            " data_grade, allowed_resources, provider, owner_user_id, readiness, data_return_terms,"
            " requested_by) VALUES (%s, %s, %s, %s, 'operator', %s, %s, %s::jsonb, %s, %s,"
            " %s::jsonb, %s, %s) RETURNING *",
            (intake_id, ctx.instance_id, org, server_id, inputs["purpose"], inputs["data_grade"],
             json.dumps(inputs["allowed_resources"]), inputs["provider"], inputs["owner_user_id"],
             json.dumps(inputs["readiness"]), inputs["data_return_terms"], ctx.operator.user_id),
        )
        ctx.emit(EventKind.INTAKE_RECEIVED, intake_id, row["state_version"],
                 {"intake_id": str(intake_id), "server_id": server_id, "source": "operator",
                  "requested_by": ctx.operator.user_id})
        _enqueue_run(ctx, row)
        return str(intake_id)


def _fill(
    ctx: Context, existing: dict, inputs: dict, image_digest: str | None,
    source_commit: str | None, expected_version: int | None,
) -> str:
    if existing["status"] != "received":
        raise conflict(f"서버 {existing['server_id']}에 결정되지 않은 신청이 이미 있습니다"
                       f"({existing['status']}).")
    if expected_version is not None and existing["state_version"] != expected_version:
        raise conflict(f"신청의 상태 버전이 요청({expected_version})과 다릅니다"
                       f"(현재 {existing['state_version']}).")
    row = fetchone(
        ctx.conn,
        "UPDATE mint.intakes SET purpose = %s, data_grade = %s, allowed_resources = %s::jsonb,"
        " provider = %s, owner_user_id = %s, readiness = %s::jsonb, data_return_terms = %s"
        " WHERE id = %s RETURNING *",
        (inputs["purpose"], inputs["data_grade"], json.dumps(inputs["allowed_resources"]),
         inputs["provider"], existing["owner_user_id"] or inputs["owner_user_id"],
         json.dumps(inputs["readiness"]), inputs["data_return_terms"], existing["id"]),
    )
    if image_digest or source_commit:
        cand = deployment_candidate(ctx.conn, ctx.instance_id, existing["server_id"])
        if cand is not None:
            _deployment_candidate(ctx, existing["server_id"], cand["url"], cand["transport"],
                                  cand["auth_type"], cand["issuer"], cand["allowed_tools"],
                                  image_digest, source_commit,
                                  oauth_scopes=cand["oauth_scopes"])
    if row["requested_by"] is not None:
        _enqueue_run(ctx, row)
    return str(row["id"])


# --- 제출 수신(작업 처리기) ----------------------------------------------------------------


def receive_submission(ctx: Context, item: dict) -> str | None:
    """LiteLLM 제출 한 건을 신청(``received``)으로 만든다. 이미 신청이 있으면 None."""
    server_id = item.get("server_id")
    if not isinstance(server_id, str) or not server_id:
        return None
    submitted_by = (item.get("submitted_by") or "").strip() or None
    with transact(ctx):
        open_one = fetchone(
            ctx.conn,
            "SELECT 1 AS x FROM mint.intakes WHERE instance_id = %s AND server_id = %s"
            " AND (status <> 'decided' OR decided_at >= %s::timestamptz)",
            (ctx.instance_id, server_id,
             item.get("submitted_at") or datetime.min.replace(tzinfo=UTC)),
        )
        if open_one:
            return None
        org = _derive_org(ctx, None, submitted_by)
        if org is None:
            return None  # 조직을 정할 수 없으면 다음 조회에서 다시 본다
        url = item.get("url") or None
        transport = "openapi" if item.get("spec_path") else item.get("transport") or "http"
        auth_type = normalize_auth_type(item.get("auth_type"))
        issuer = item.get("issuer") or None
        server = fetchone(
            ctx.conn,
            "SELECT status FROM mint.servers WHERE instance_id = %s AND server_id = %s",
            (ctx.instance_id, server_id),
        )
        if server is not None and server["status"] not in _SERVER_REENTRY:
            return None
        _ensure_server(ctx, server_id, url, transport, auth_type, issuer, SYSTEM_ACTOR)
        if url:
            allowed = [t for t in (item.get("allowed_tools") or []) if isinstance(t, str)]
            _deployment_candidate(ctx, server_id, url, transport, auth_type, issuer,
                                  allowed or None, None, None,
                                  oauth_scopes=intake_checks.oauth_scopes_of(item))
        intake_id = new_uuid7()
        # 제출에서 알 수 있는 입력(주소의 호스트, 도구 목록)은 미리 채운다. 나머지는 사람이 정한다.
        tools = [t for t in (item.get("allowed_tools") or []) if isinstance(t, str)]
        provider = urlsplit(url).hostname if url else None
        row = fetchone(
            ctx.conn,
            "INSERT INTO mint.intakes (id, instance_id, org_id, server_id, source, requested_by,"
            " owner_user_id, provider, allowed_resources) VALUES (%s, %s, %s, %s, 'submission',"
            " %s, %s, %s, %s::jsonb) RETURNING state_version",
            (intake_id, ctx.instance_id, org, server_id, submitted_by, submitted_by, provider,
             json.dumps(tools) if tools else None),
        )
        ctx.emit(EventKind.INTAKE_RECEIVED, intake_id, row["state_version"],
                 {"intake_id": str(intake_id), "server_id": server_id, "source": "submission",
                  "requested_by": submitted_by})
        alerts.raise_alert(
            ctx.conn, ctx.instance_id, kind="intake_pending", severity="medium",
            dedup_key=f"intake_pending:{intake_id}",
            subject={"intake_id": str(intake_id), "server_id": server_id,
                     "requested_by": submitted_by})
        return str(intake_id)


# --- 신청자 지정·재검사 -----------------------------------------------------------------------


def assign_requester(
    ctx: Context, litellm: Any, intake_id: str, user_id: str, *, expected_version: int | None = None
) -> None:
    require_role(ctx, "intake assign")
    facts = Prefetched(litellm).prefetch("get_user", user_id)
    with transact(ctx):
        row = get(ctx, intake_id, lock=True)
        if expected_version is not None and row["state_version"] != expected_version:
            raise conflict(f"신청의 상태 버전이 요청({expected_version})과 다릅니다"
                           f"(현재 {row['state_version']}).")
        if row["status"] != "received" or row["requested_by"] is not None:
            raise conflict("신청자를 지정할 수 있는 것은 신청자가 비어 있는 received 신청뿐입니다.")
        user = facts.get_user(user_id)
        if user is None or user.get("user_role") == "service_account":
            raise ControlError(f"LiteLLM에서 사람 사용자 {user_id}을(를) 찾을 수 없습니다.")
        if user_id == ctx.operator.user_id:
            raise separation_of_duties("운영자 본인을 신청자로 지정할 수 없습니다.")
        updated = fetchone(
            ctx.conn,
            "UPDATE mint.intakes SET requested_by = %s,"
            " owner_user_id = coalesce(owner_user_id, %s) WHERE id = %s RETURNING *",
            (user_id, user_id, row["id"]),
        )
        ctx.emit(EventKind.INTAKE_REQUESTER_ASSIGNED, row["id"], updated["state_version"],
                 {"intake_id": str(row["id"]), "server_id": row["server_id"],
                  "requested_by": user_id, "assigned_by": ctx.operator.name})
        if is_complete(updated):
            _enqueue_run(ctx, updated)


def recheck(
    ctx: Context, intake_id: str, *, registry_first: bool = False,
    expected_version: int | None = None, url: str | None = None, transport: str | None = None,
) -> str:
    """재검사 작업을 등록한다. ``registry_first``는 제출 서버를 레지스트리에 올린 뒤 검사한다.

    승인된 신청(``decided``, 승인·예외)은 ``evidence`` 모드로 받는다. 이 재검사는 서버에
    드리프트가 있으면 후보 계약과 결속된 증거를 저장하고, 신청 상태는 ``decided``로 둔다.
    ``url``(과 ``transport``)은 LiteLLM이 서버 URL을 돌려주지 않을 때 운영자가 주는 새 배포 주소로,
    관측된 배포 URL 해시와 같을 때만 받아 배포 후보로 저장한다.
    """
    require_role(ctx, "intake recheck")
    with transact(ctx):
        # 잠금 순서는 서버 행 → 신청 행이다(재승인 계획 등록과 같다). 승인된 신청만 서버 행을 먼저
        # 잠근다: 결정 전 신청의 결정·검사 경로는 신청 행 → 서버 행 순서를 쓴다.
        peek = get(ctx, intake_id)
        if peek["status"] == "decided":
            fetchone(
                ctx.conn,
                "SELECT 1 AS x FROM mint.servers WHERE instance_id = %s AND server_id = %s"
                " FOR UPDATE",
                (ctx.instance_id, peek["server_id"]),
            )
        row = get(ctx, intake_id, lock=True)
        if expected_version is not None and row["state_version"] != expected_version:
            raise conflict(f"신청의 상태 버전이 요청({expected_version})과 다릅니다"
                           f"(현재 {row['state_version']}).")
        approved = row["status"] == "decided" and row["decision"] in ("approved", "exception")
        if row["status"] not in ("received", "passed", "indeterminate", "failed") and not approved:
            raise conflict(f"{row['status']} 상태의 신청은 재검사할 수 없습니다.")
        if approved:
            server = fetchone(
                ctx.conn,
                "SELECT contract_status, status FROM mint.servers"
                " WHERE instance_id = %s AND server_id = %s",
                (ctx.instance_id, row["server_id"]),
            )
            if (server is None or server["contract_status"] != "managed"
                    or server["status"] in ("rejected", "terminating", "terminated")):
                raise conflict("관리 중인 승인 서버의 신청만 재검사할 수 있습니다.")
        if not is_complete(row):
            raise ControlError("필수 입력이 모두 채워져야 검사할 수 있습니다(intake create).")
        if (url is not None or transport is not None) and not approved:
            raise ControlError("--url은 승인된 신청의 재검사에만 쓸 수 있습니다.")
        if approved and (url is not None or transport is not None):
            _operator_deployment_candidate(ctx, row["server_id"], url, transport)
        if registry_first and (approved or not (row["source"] == "submission"
                                                and row["needs_registry_credentials"])):
            raise ControlError(
                "레지스트리 등록 후 검사는 자격이 필요한 제출 신청"
                "(CREDENTIALS_REQUIRED)에만 쓸 수 있습니다."
            )
        return _enqueue_run(ctx, row, "evidence" if approved else "registry" if registry_first
                            else "")


def enqueue_drift_recheck(ctx: Context, server_id: str) -> str | None:
    """서버를 승인한 가장 최근 신청의 재검사(``evidence``)를 등록한다. 작업 실행기가 부른다.

    같은 시도 번호는 한 작업이라 처리 전에 드리프트가 여러 번 기록돼도 작업은 하나다. 승인한
    신청이 없거나 입력이 비어 있으면 아무것도 하지 않는다(None).
    """
    row = fetchone(
        ctx.conn,
        "SELECT * FROM mint.intakes WHERE instance_id = %s AND server_id = %s"
        " AND status = 'decided' AND decision IN ('approved', 'exception')"
        " ORDER BY decided_at DESC, id DESC LIMIT 1",
        (ctx.instance_id, server_id),
    )
    if row is None or not is_complete(row):
        return None
    return _enqueue_run(ctx, row, "evidence")


def drift_pending(conn: Any, instance_id: str, server_id: str) -> bool:
    """서버에 재승인을 기다리는 드리프트(배포·도구 변경·추가)가 있는가."""
    row = fetchone(
        conn,
        "SELECT ((s.deployment_drift"
        " OR EXISTS (SELECT 1 FROM mint.tool_contracts t WHERE t.instance_id = s.instance_id"
        "   AND t.server_id = s.server_id AND t.status = 'approved' AND t.drift <> 'none')"
        " OR EXISTS (SELECT 1 FROM mint.contract_observations o WHERE o.instance_id = s.instance_id"
        "   AND o.server_id = s.server_id AND o.kind = 'tool' AND o.change_seq > 0"
        "   AND NOT EXISTS (SELECT 1 FROM mint.tool_contracts t"
        "     WHERE t.instance_id = o.instance_id AND t.id = o.entity_id)))"
        # 재승인 계획이 진행 중이면 후보를 바꾸지 않는다(확정 중 후보 교체 방지)
        " AND NOT EXISTS (SELECT 1 FROM mint.contract_reapproval_plans p"
        "   WHERE p.instance_id = s.instance_id AND p.server_id = s.server_id"
        "   AND p.status = 'pending')) AS pending"
        " FROM mint.servers s WHERE s.instance_id = %s AND s.server_id = %s",
        (instance_id, server_id),
    )
    return bool(row and row["pending"])


def approved_deployment(conn: Any, instance_id: str, server_id: str) -> dict | None:
    return fetchone(
        conn,
        "SELECT * FROM mint.deployment_contracts WHERE instance_id = %s AND server_id = %s"
        " AND status = 'approved' ORDER BY version DESC LIMIT 1",
        (instance_id, server_id),
    )


def store_deployment_candidate(
    ctx: Context, server_id: str, approved: dict, entry: dict, *, keep_same: bool = False,
    only_if_none: bool = False, proposed_by: str | None = None,
) -> bool:
    """서버 값(``entry``)이 승인된 배포 계약과 다르면 배포 후보를 만든다.

    ``entry``는 url·transport·auth_type·issuer를 가진 사전이다.

    허용 도구·이미지 지문·소스 커밋은 승인본을 그대로 잇는다. URL이 없으면 만들지 않는다. 값이
    같을 때는 ``keep_same``이어야 같은 값의 후보를 만든다(OAuth 흐름 재검사: 값은 그대로 두고
    검사만 다시 해 재승인한다). ``only_if_none``이면 이미 배포 후보가 있을 때 만들지 않는다.
    재승인 계획이 진행 중이면 만들지 않는다(확인과 교체는 한 트랜잭션, 서버 행 잠금 아래).
    만들었으면 참.
    """
    url = entry.get("url")
    if not url:
        return False
    transport = "openapi" if entry.get("spec_path") else entry.get("transport") or approved[
        "transport"]
    auth_type = normalize_auth_type(entry.get("auth_type"))
    issuer = entry.get("issuer") or None
    scopes = (
        sorted(entry["oauth_scopes"]) if "oauth_scopes" in entry
        else intake_checks.oauth_scopes_of(entry)
    )
    if not keep_same and (url, transport, auth_type, issuer, scopes) == (
        approved["url"], approved["transport"], approved["auth_type"], approved["issuer"],
        sorted(approved["oauth_scopes"])
    ):
        return False
    with transact(ctx):
        if not server_free_of_plan(ctx, server_id):
            return False
        if only_if_none and deployment_candidate(ctx.conn, ctx.instance_id, server_id):
            return False
        _deployment_candidate(ctx, server_id, url, transport, auth_type, issuer,
                              approved["allowed_tools"], approved["image_digest"],
                              approved["source_commit"], proposed_by, oauth_scopes=scopes)
    return True


def observed_identity(conn: Any, instance_id: str, server_id: str) -> dict:
    """게이트웨이가 보고한 서버 신원 해시(``url_sha256``·``transport``). 보고 전에는 빈 사전."""
    row = fetchone(
        conn,
        "SELECT canonical_text FROM mint.contract_observations WHERE instance_id = %s"
        " AND server_id = %s AND kind = 'deployment' AND scope = 'server' AND name = 'identity'",
        (instance_id, server_id),
    )
    return json.loads(row["canonical_text"]) if row else {}


def observed_new_address(conn: Any, instance_id: str, server_id: str) -> str | None:
    """게이트웨이가 보고한, 승인된 배포 계약과 다른 주소의 관측 해시. 없으면 None.

    승인된 주소와 같은 해시(재승인 뒤 남은 관측)는 바뀐 주소가 아니다. 배포 변경 표지는 이 관측이
    생긴 뒤에야 켜지므로 표지로는 판단할 수 없다.
    """
    approved = approved_deployment(conn, instance_id, server_id)
    seen = observed_identity(conn, instance_id, server_id).get("url_sha256")
    if approved is None or seen is None or seen == sha256(approved["url_sha256"]):
        return None
    return seen


def awaiting_address_report(conn: Any, instance_id: str, server_id: str) -> bool:
    """바뀐 주소의 관측 해시가 아직 없어 주소를 받을 수 없는가(입력칸을 닫는 조건)."""
    return observed_new_address(conn, instance_id, server_id) is None


def _operator_deployment_candidate(
    ctx: Context, server_id: str, url: str | None, transport: str | None
) -> None:
    """운영자가 준 새 주소·전송 방식을 관측값과 대조해 배포 후보로 저장한다(제시자를 기록)."""
    if not url:
        raise ControlError("--transport는 --url과 함께 줘야 합니다.")
    if not server_free_of_plan(ctx, server_id):
        raise conflict("재승인 계획이 진행 중이라 새 주소를 받을 수 없습니다.")
    approved = approved_deployment(ctx.conn, ctx.instance_id, server_id)
    hashes = observed_identity(ctx.conn, ctx.instance_id, server_id)
    if approved is None or observed_new_address(ctx.conn, ctx.instance_id, server_id) is None:
        raise ControlError("게이트웨이가 새 주소를 아직 보고하지 않아 주소를 받을 수 없습니다."
                           " 1~2분 뒤 다시 시도하십시오.")
    # 플러그인은 레지스트리 값(이미 URL 해시)의 정규 해시를 기록한다(전송 방식과 같은 규칙)
    if sha256(url_sha256(url)) != hashes["url_sha256"]:
        raise ControlError("입력한 주소가 관측된 배포 URL과 다릅니다(해시 불일치).")
    transport = transport or approved["transport"]
    # 전송 방식이 관측됐으면 그 해시와, 아니면 승인된 전송 방식과 같아야 한다
    if "transport" in hashes:
        matches = sha256(transport) == hashes["transport"]
    else:
        matches = transport == approved["transport"]
    if not matches:
        raise ControlError("입력한 전송 방식이 관측값(또는 승인된 값)과 다릅니다.")
    store_deployment_candidate(
        ctx, server_id, approved,
        {"url": url, "transport": transport,
         "auth_type": approved["auth_type"], "issuer": approved["issuer"],
         "oauth_scopes": approved["oauth_scopes"]},
        keep_same=True, proposed_by=ctx.operator.user_id,
    )


# --- 작업 처리기가 쓰는 전이 --------------------------------------------------------------------


def _server_to(ctx: Context, server_id: str, target: str, sources: tuple[str, ...]) -> None:
    ctx.conn.execute(
        "UPDATE mint.servers SET status = %s WHERE instance_id = %s AND server_id = %s"
        " AND status = ANY(%s)",
        (target, ctx.instance_id, server_id, list(sources)),
    )


def begin_checking(ctx: Context, intake_id: str) -> dict | None:
    """``received|passed|indeterminate`` → ``checking``. 필수 입력이 없으면 None(그대로 둔다)."""
    with transact(ctx):
        row = get(ctx, intake_id, lock=True)
        if row["status"] == "checking":
            return row
        if row["status"] not in ("received", "passed", "indeterminate", "failed") or (
                not is_complete(row)):
            return None
        updated = fetchone(ctx.conn,
                           "UPDATE mint.intakes SET status = 'checking' WHERE id = %s RETURNING *",
                           (row["id"],))
        _server_to(ctx, row["server_id"], "validating", _SERVER_REENTRY)
        return updated


def server_approved(conn: Any, instance_id: str, server_id: str) -> bool:
    row = fetchone(conn, "SELECT status FROM mint.servers WHERE instance_id = %s"
                   " AND server_id = %s", (instance_id, server_id))
    return bool(row and row["status"] == "approved")


def skip_checks(ctx: Context, intake_id: str) -> None:
    """이미 승인된 서버의 이용 신청: 검사 없이 결정 대기로 올린다(관리자가 한 번 승인한다)."""
    with transact(ctx):
        row = get(ctx, intake_id, lock=True)
        if row["status"] == "checking":
            ctx.conn.execute(
                "UPDATE mint.intakes SET status = 'passed' WHERE id = %s", (row["id"],))


def contract_binding(conn: Any, instance_id: str, server_id: str) -> str:
    """현재 후보 계약 전체의 증거 해시. 재승인이 요구하는 ``contract_sha256``과 같은 식이다."""
    tools = fetchall(
        conn,
        "SELECT tool, sha256 FROM mint.tool_contracts WHERE instance_id = %s AND server_id = %s"
        " AND status = 'candidate' AND source = 'intake'",
        (instance_id, server_id),
    )
    deployment = deployment_candidate(conn, instance_id, server_id)
    return sha256({"tools": {t["tool"]: t["sha256"] for t in tools},
                   "deployment": deployment["sha256"] if deployment else None})


def record_check(
    ctx: Context, intake: dict, attempt: int, check: str, outcome: intake_checks.Outcome,
    bound: str | None = None,
) -> dict:
    """검사 한 행과 사건을 한 트랜잭션에 쓴다. 같은 시도의 같은 검사는 한 번만 기록된다.

    ``bound``는 후보 계약에 결속하는 해시다. 통과한 검사에 증거 해시가 없으면 입력 해시로 채운다.
    """
    days = intake_checks.EVIDENCE_DAYS.get(check, intake_checks.DEFAULT_EVIDENCE_DAYS)
    inputs = dict(outcome.inputs)
    if bound:
        inputs["contract_sha256"] = bound
    evidence = outcome.evidence_sha256
    if evidence is None and outcome.result == "pass":
        evidence = intake_checks.sha256_hex(intake_checks.jcs(inputs))
    row_id = new_uuid7()
    with transact(ctx):
        ctx.conn.execute(
            "INSERT INTO mint.intake_checks (id, instance_id, intake_id, \"check\", attempt,"
            " result, reason_code, method, inputs, evidence_ref, evidence_sha256,"
            " evidence_valid_until)"
            " VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s,"
            " now() + make_interval(days => %s))",
            (row_id, ctx.instance_id, intake["id"], check, attempt, outcome.result, outcome.reason,
             outcome.method, json.dumps(inputs), outcome.evidence_ref,
             evidence, days),
        )
        ctx.emit(EventKind.INTAKE_CHECKED, row_id, attempt,
                 {"intake_id": str(intake["id"]), "check": check, "attempt": attempt,
                  "result": outcome.result, "reason_code": outcome.reason})
    return {"id": row_id}


def existing_check(
    conn: Any, instance_id: str, intake_id: Any, check: str, attempt: int
) -> dict | None:
    return fetchone(
        conn,
        "SELECT * FROM mint.intake_checks WHERE instance_id = %s AND intake_id = %s"
        " AND \"check\" = %s AND attempt = %s",
        (instance_id, intake_id, check, attempt),
    )


def server_free_of_plan(ctx: Context, server_id: str) -> bool:
    """서버 행을 잠그고(재승인 계획 등록과 같은 잠금) 진행 중인 재승인 계획이 없는가.

    후보를 바꾸는 쪽은 이 확인과 교체를 같은 트랜잭션에서 한다. 계획이 진행 중이면 후보를
    바꾸지 않는다(확정 중 후보 교체 방지).
    """
    fetchone(
        ctx.conn,
        "SELECT 1 AS x FROM mint.servers WHERE instance_id = %s AND server_id = %s FOR UPDATE",
        (ctx.instance_id, server_id),
    )
    return fetchone(
        ctx.conn,
        "SELECT 1 AS x FROM mint.contract_reapproval_plans WHERE instance_id = %s"
        " AND server_id = %s AND status = 'pending'",
        (ctx.instance_id, server_id),
    ) is None


def store_candidates(ctx: Context, server_id: str, defs: list[dict]) -> bool:
    """수집한 도구 정의를 후보 계약으로 둔다. 이전 후보는 대체된다.

    재승인 계획이 진행 중이면 아무것도 바꾸지 않고 거짓을 돌려준다.
    """
    with transact(ctx):
        if not server_free_of_plan(ctx, server_id):
            return False
        ctx.conn.execute(
            "UPDATE mint.tool_contracts SET status = 'superseded' WHERE instance_id = %s"
            " AND server_id = %s AND status = 'candidate' AND source = 'intake'",
            (ctx.instance_id, server_id),
        )
        for d in defs:
            text = canonical_text(d)
            ctx.conn.execute(
                "INSERT INTO mint.tool_contracts (id, instance_id, server_id, credential_scope,"
                " tool, canonical_text, sha256, pin_sha256, source) VALUES"
                " (%s, %s, %s, 'server', %s, %s, %s, %s, 'intake')",
                (new_uuid7(), ctx.instance_id, server_id, d["name"], text,
                 intake_checks.sha256_hex(text), pin_sha256(d)),
            )
    return True


def store_grades(ctx: Context, server_id: str, graded: dict[str, tuple[str, str]]) -> None:
    with transact(ctx):
        for tool, (action, grade) in graded.items():
            ctx.conn.execute(
                "UPDATE mint.tool_contracts SET action_type = %s, risk_grade = %s"
                " WHERE instance_id = %s AND server_id = %s AND tool = %s AND status = 'candidate'"
                " AND source = 'intake'",
                (action, grade, ctx.instance_id, server_id, tool),
            )


def _supersede_candidates(ctx: Context, server_id: str) -> None:
    ctx.conn.execute(
        "UPDATE mint.tool_contracts SET status = 'superseded' WHERE instance_id = %s"
        " AND server_id = %s AND status = 'candidate'", (ctx.instance_id, server_id))
    ctx.conn.execute(
        "UPDATE mint.deployment_contracts SET status = 'superseded' WHERE instance_id = %s"
        " AND server_id = %s AND status = 'candidate'", (ctx.instance_id, server_id))


def _decided(ctx: Context, row: dict, decision: str, reason: str, extra: dict,
             explicit_network: bool = False) -> dict:
    forced = row["status"] == "checking" or (
        row["status"] == "received" and decision != "rejected"
    )
    if forced:
        from mint_litellm.control.services.root_controls import require_root

        require_root(ctx)
        ctx.conn.execute("SET LOCAL mint.root_force = 'on'")
    updated = fetchone(
        ctx.conn,
        "UPDATE mint.intakes SET status = 'decided', decision = %s, decided_by = %s,"
        " decision_reason = %s, decided_at = now(),"
        " network_legacy = network_legacy AND NOT %s WHERE id = %s RETURNING *",
        (decision, ctx.operator.name, reason, explicit_network, row["id"]),
    )
    if forced:
        ctx.conn.execute("SET LOCAL mint.root_force = 'off'")
    if decision in ("approved", "exception"):
        ctx.conn.execute(
            "INSERT INTO mint.delivery_receipts (instance_id, intake_id, decision_version, stage)"
            " VALUES (%s, %s, %s, 'approved') ON CONFLICT DO NOTHING",
            (ctx.instance_id, row["id"], updated["state_version"]),
        )
    ctx.emit(EventKind.INTAKE_DECIDED, row["id"], updated["state_version"],
             {"intake_id": str(row["id"]), "server_id": row["server_id"], "decision": decision,
              "reason": reason, "decided_by": ctx.operator.name, **extra})
    return updated


def conclude(ctx: Context, intake_id: str, *, needs_registry_credentials: bool) -> str:
    """최근 검사 행으로 판정한다. 실패면 같은 트랜잭션에서 자동 거절한다. 판정을 돌려준다."""
    with transact(ctx):
        row = get(ctx, intake_id, lock=True)
        checks = latest_checks(ctx.conn, ctx.instance_id, row["id"])
        failed = [c for c in checks if c["result"] == "fail"]
        verdict = ("failed" if failed else
                   "indeterminate" if any(c["result"] == "indeterminate" for c in checks)
                   or len(checks) < len(
                       intake_checks.LOCAL_CHECKS if row["source"] == "endpoint"
                       else intake_checks.CHECKS)
                   else "passed")
        if row["status"] == "decided" and row["decision"] in ("rejected", "withdrawn"):
            # 검사 중 철회·강제 반려: 남은 검사는 결정을 보고 멈추고, 그 사이 만든 후보는 거둔다
            _supersede_candidates(ctx, row["server_id"])
            return "decided"
        if row["status"] == "decided":  # 검사 도중 root가 이미 승인한 신청
            return "decided"
        if row["status"] != "checking":
            raise conflict(f"checking이 아닌 신청({row['status']})은 판정할 수 없습니다.")
        ctx.conn.execute(
            "UPDATE mint.intakes SET status = %s, needs_registry_credentials = %s WHERE id = %s",
            (verdict, needs_registry_credentials, row["id"]),
        )
        # 검사 실패도 자동으로 끝내지 않는다. 결과를 근거로 보이고 관리자가 승인·거부한다.
        _server_to(ctx, row["server_id"], "awaiting_approval", ("validating",))
        return verdict


def enqueue_reject(ctx: Context, row: dict) -> str:
    """결정된 거절의 LiteLLM 전달 작업을 등록한다. 신청마다 하나로 수렴한다."""
    return _enqueue_run(ctx, row, "reject")


def reject_forbidden_address(
    ctx: Context, server_id: str, check: Callable[[dict | None, str], intake_checks.Outcome]
) -> bool:
    """제출 신청(``received``)의 주소가 거부 대상 IP이면 운영자 입력 없이 바로 거절한다.

    신청 행을 먼저 잠근 뒤(``begin_checking``·``create``와 같은 순서, 서버 행은 뒤따르는 갱신이
    잠근다) 그 시점의 배포 후보로 ``check(후보, 조직)``을 판정하므로 운영자 입력·후보 교체·검사
    시작과 겹치지 않는다. 검사 한 행과 거절을 남기고 서버를 닫는다.
    제출이므로 LiteLLM 거절은 작업이 한다. 거절했으면 참.
    """
    with transact(ctx):
        row = fetchone(
            ctx.conn,
            "SELECT * FROM mint.intakes WHERE instance_id = %s AND server_id = %s"
            " AND source = 'submission' AND status = 'received' FOR UPDATE",
            (ctx.instance_id, server_id),
        )
        if row is None:
            return False
        outcome = check(deployment_candidate(ctx.conn, ctx.instance_id, server_id), row["org_id"])
        if outcome.reason != "IP_FORBIDDEN":
            return False
        record_check(ctx, row, next_attempt(ctx.conn, ctx.instance_id, row["id"]), "url_guard",
                     outcome, contract_binding(ctx.conn, ctx.instance_id, server_id))
        updated = _decided(ctx, row, "rejected", f"check_failed:url_guard:{outcome.reason}",
                           {"automatic": True})
        _server_to(ctx, server_id, "validating", _SERVER_REENTRY)
        _server_to(ctx, server_id, "rejected", ("validating",))
        _supersede_candidates(ctx, server_id)
        _enqueue_run(ctx, updated, "reject")
        return True


# --- 결정 ---------------------------------------------------------------------------------


def _assigner_user_id(ctx: Context, intake_id: Any) -> str | None:
    """「신청자 지정」을 한 운영자의 사용자 식별자. 지정한 운영자는 그 신청을 승인할 수 없다."""
    row = fetchone(
        ctx.conn,
        "SELECT o.user_id FROM mint.events e JOIN mint.operators o"
        " ON o.instance_id = e.instance_id AND o.name = e.actor"
        " WHERE e.instance_id = %s AND e.kind = 'intake_requester_assigned'"
        " AND e.payload->>'intake_id' = %s ORDER BY e.inserted_at DESC LIMIT 1",
        (ctx.instance_id, str(intake_id)),
    )
    return row["user_id"] if row else None


def _require_separation(
    ctx: Context, row: dict, second: Operator | None, exception: bool
) -> dict | None:
    if not separation_enforced(ctx.operator):  # 직무 분리는 설정을 켰을 때만(최상위 관리자 제외)
        return None
    user = ctx.operator.user_id
    if user is None or user == row["requested_by"]:
        raise separation_of_duties("신청자와 같은 사용자는 그 신청을 결정할 수 없습니다.")
    if user == _assigner_user_id(ctx, row["id"]):
        raise separation_of_duties("신청자를 지정한 운영자는 그 신청을 결정할 수 없습니다.")
    if not exception:
        return None
    if second is None:
        raise separation_of_duties("예외 승인은 다른 사용자의 두 번째 승인자가 필요합니다.")
    if (second.role not in {r.value for r in APPROVER_UP}
            or second.user_id in (None, user, row["requested_by"],
                                  _assigner_user_id(ctx, row["id"]))):
        raise separation_of_duties(
            "요청한 사람과 다른 승인자가 확인해야 합니다."
        )
    return {"name": second.name, "user_id": second.user_id}


def _require_fresh_evidence(ctx: Context, row: dict) -> None:
    for c in latest_checks(ctx.conn, ctx.instance_id, row["id"]):
        if c["check"] in ("connection", "definitions", "inspection") and (
            datetime.now(UTC) - c["ran_at"] > EVIDENCE_MAX_AGE
        ):
            raise stale_evidence(
                f"{c['check']} 증거가 24시간을 넘었습니다. 재검사한 뒤 결정하십시오."
            )


def decide(
    ctx: Context,
    intake_id: str,
    decision: str,
    *,
    reason: str | None = None,
    valid_until: datetime | None = None,
    scope_type: str | None = None,
    scope_id: str | None = None,
    team_id: str | None = None,
    allowed_hosts: list[str] | None = None,
    second: Operator | None = None,
    expected_version: int | None = None,
    litellm: Callable[[], Any] | None = None,
    narrow_network: str | None = None,
    narrow_file_access: list[str] | None = None,
    early: bool = False,
    blocked_tools: list[str] | None = None,
) -> dict:
    """``approve``(통과), ``except``(판별 불가, 사유 필수·2인·유효 기간 90일 이내), ``reject``.

    ``early``는 Root 강제 조치용이다. 접수·검사 중인 신청도 반려하거나 검사를 생략하고 예외
    승인한다(남은 검사는 결정을 보고 멈춘다).
    """
    require_role(ctx, f"intake {decision}")
    if decision not in ("approve", "except", "reject"):
        raise ValueError(decision)
    if decision != "reject":
        require_not_frozen(ctx)
    reason = (reason or "").strip() or None
    if narrow_network not in (None, "none"):
        raise ControlError("네트워크는 none으로만 좁힐 수 있습니다.")
    if decision in ("except", "reject") and reason is None:
        raise ControlError("사유가 필요합니다(--reason).")
    from mint_litellm.control.services import root_controls

    with transact(ctx):
        if early:
            root_controls.require_root(ctx)
        row = get(ctx, intake_id, lock=True)
        if expected_version is not None and row["state_version"] != expected_version:
            raise conflict(f"신청의 상태 버전이 요청({expected_version})과 다릅니다"
                           f"(현재 {row['state_version']}).")
        if row["status"] == "decided" and (row["decision"] in ("approved", "exception")) == (
                decision != "reject") and row["decision"] != "withdrawn":
            return row  # 같은 결정의 재전송·동시 클릭은 이미 내려진 결정을 그대로 돌려준다
        waiting = ("passed", "indeterminate", "failed")  # 검사 결과와 무관하게 관리자가 결정한다
        root = root_controls.is_root(ctx)
        in_progress = row["status"] in ("received", "checking")
        if in_progress and root and (early or decision in ("approve", "reject")):
            if decision != "reject" and not is_complete(row):
                row = root_controls.complete_submission(ctx, row)
        elif row["status"] not in waiting:
            raise conflict(f"{row['status']} 상태의 신청은 {decision}할 수 없습니다.")
        second_info = _require_separation(ctx, row, second, decision == "except")
        checks = latest_checks(ctx.conn, ctx.instance_id, row["id"])
        if decision == "reject":
            if in_progress and not early:
                return _root_reject(ctx, row, reason)
            return _reject(ctx, row, reason)
        keys_open = any(c["reason_code"] == "ALL_KEYS_NOT_CLOSED" for c in checks)
        if keys_open and not root:
            raise conflict(
                "승인한 제출 서버의 allow_all_keys를 끄지 못해 진행할 수 없습니다. "
                "LiteLLM에서 서버를 정리하거나 재검사하십시오."
            )
        now = datetime.now(UTC)
        if valid_until is not None:
            if valid_until <= now:
                raise ControlError("valid-until이 이미 지났습니다.")
            if decision == "except" and valid_until > now + timedelta(days=EXCEPTION_MAX_DAYS):
                raise ControlError(
                    f"예외 승인의 유효 기간은 {EXCEPTION_MAX_DAYS}일을 넘을 수 없습니다."
                )
        provider = intake_checks.provider_limit_enabled() and any(
            c["reason_code"] == "PROVIDER_NOT_ALLOWED" for c in checks
        )
        if root and not early and (in_progress or provider or keys_open):
            reason = reason or ("검사를 마치기 전에 승인했습니다." if in_progress
                                else default_reason(row))
            root_controls.record(
                ctx, "intake_except", row["server_id"], reason,
                impact={"status": row["status"], "provider": provider, "keys_open": keys_open},
                refs={"intake_id": str(row["id"])},
            )
        if in_progress:
            _server_to(ctx, row["server_id"], "validating", ("pending", "rejected"))
            _server_to(ctx, row["server_id"], "awaiting_approval", ("validating",))
        blocked = denials.selected_tools(blocked_tools)
        if blocked and row.get("revision_of"):
            raise ControlError("판 갱신에서는 기존 도구 차단을 유지합니다.")
        result = _approve(
            ctx,
            row,
            decision,
            reason,
            valid_until,
            scope_type,
            scope_id,
            team_id,
            second_info,
            checks,
            None if root else litellm,
            allowed_hosts,
            narrow_network,
            narrow_file_access,
            blocked,
        )
        if blocked and not result.get("approval_pending"):
            denials.block_at_approval(ctx, row, blocked)
        return result


def _root_reject(ctx: Context, row: dict, reason: str) -> dict:
    from mint_litellm.control.services import root_controls

    root_controls.require_root(ctx)
    root_controls.record(ctx, "intake_reject", row["server_id"], reason,
                         refs={"intake_id": str(row["id"])})
    return _reject(ctx, row, reason)


def _reject(ctx: Context, row: dict, reason: str) -> dict:
    updated = _decided(ctx, row, "rejected", reason, {"automatic": False})
    if row.get("revision_of"):  # 거부한 판 갱신의 선적용도 끝낸다
        from mint_litellm.control.services import revisions

        revisions.end_pilot(ctx, row["server_id"], "거부", str(row["id"]))
    # 접수·검사 중 강제 반려(Root)면 서버는 아직 「접수·검사 중」이다: 그 상태에서도 반려로 닫는다
    _server_to(ctx, row["server_id"], "rejected", ("awaiting_approval", "validating", "pending"))
    _supersede_candidates(ctx, row["server_id"])
    if row["source"] == "submission":
        # LiteLLM 거절은 외부 쓰기라 작업이 한다(되돌림 보호)
        _enqueue_run(ctx, updated, "reject")
    return updated


def _approve(
    ctx: Context, row: dict, decision: str, reason: str | None, valid_until: datetime,
    scope_type: str | None, scope_id: str | None, team_id: str | None, second_info: dict | None,
    checks: list[dict],
    litellm: Callable[[], Any] | None = None,
    allowed_hosts: list[str] | None = None,
    narrow_network: str | None = None,
    narrow_file_access: list[str] | None = None,
    blocked_tools: list[str] | None = None,
) -> dict:
    server_id = row["server_id"]
    scope_type = scope_type or "user"
    if scope_type not in ("key", "user", "team", "org", "all"):
        raise ControlError("승인 범위를 확인하십시오.")
    if scope_type in ("org", "all"):
        row = org_access.target(ctx, row, scope_type, scope_id)
        scope_id = row["org_id"]
        team_id = None
    else:
        scope_id = scope_id or row["owner_user_id"] or row["requested_by"]
    if row["source"] == "endpoint":
        if not _pack_ready(ctx, server_id):
            return _defer_approval(ctx, row, decision, reason, valid_until, scope_type, scope_id,
                                   team_id, narrow_network, narrow_file_access, blocked_tools)
        if row.get("revision_of"):  # 판 갱신: 사용 범위는 그대로, 실행·도구 계약만 새 판으로
            from mint_litellm.control.services import revisions

            return revisions.adopt(ctx, row, decision, reason, second_info, narrow_network,
                                   narrow_file_access)
        if scope_type == "all":
            scope_type = "org"
        return _approve_local(ctx, row, decision, reason, valid_until, scope_type, scope_id,
                              team_id, second_info, checks, litellm, narrow_network,
                              narrow_file_access)
    if scope_type == "all":
        scope_type = "org"
    if narrow_network is not None or narrow_file_access is not None:
        raise ControlError("실행 권한 좁히기는 단말 신청에만 쓸 수 있습니다.")
    tools = fetchall(
        ctx.conn,
        "SELECT id, tool, risk_grade, action_type FROM mint.tool_contracts WHERE instance_id = %s"
        " AND server_id = %s AND status = 'candidate' AND source = 'intake' ORDER BY tool",
        (ctx.instance_id, server_id),
    )
    # 도구 후보·위험 등급·배포 후보는 있으면 계약으로 승인하고, 없어도 승인한다(검사 결과는 근거).
    if any(c["check"] == "definitions" and c["reason_code"] == "LIMIT_EXCEEDED" for c in checks):
        tools = []  # 정의 수집이 상한을 넘었으면 후보를 계약으로 올리지 않는다
    if any(t["risk_grade"] is None or t["action_type"] is None for t in tools):
        tools = []
    if valid_until is None:
        valid_until = NO_EXPIRY
    deployment = deployment_candidate(ctx.conn, ctx.instance_id, server_id)
    managed = bool(tools) and deployment is not None
    allowlist_ids = sorted(
        {a for c in checks for a in (c["inputs"] or {}).get("allowlist_ids", [])}
    )
    # 예외 승인은 증빙이 없어도 막지 않되, 누락을 결정 기록에 남긴다
    lacking = ([e["key"] for e in evidence.missing(ctx, "approve", "intake", str(row["id"]))]
               if decision == "except" else [])
    updated = _decided(
        ctx, row, "exception" if decision == "except" else "approved",
        reason or default_reason(row),
        {"second_approver": None if second_info is None else second_info["name"],
         **({"missing_evidence": lacking} if lacking else {})},
    )
    # 후보 계약 승인
    if managed:
        for tool in tools:
            version = fetchone(ctx.conn,
                               "UPDATE mint.tool_contracts SET status = 'approved' WHERE id = %s"
                               " RETURNING version", (tool["id"],))["version"]
            ctx.emit(EventKind.CONTRACT_APPROVED, tool["id"], version,
                     {"server_id": server_id, "tool": tool["tool"],
                      "risk_grade": tool["risk_grade"], "action_type": tool["action_type"],
                      "intake_id": str(row["id"])})
        version = fetchone(ctx.conn,
                           "UPDATE mint.deployment_contracts SET status = 'approved'"
                           " WHERE id = %s RETURNING version", (deployment["id"],))["version"]
        ctx.emit(EventKind.DEPLOYMENT_CONTRACT_APPROVED, deployment["id"], version,
                 {"server_id": server_id, "sha256": deployment["sha256"],
                  "intake_id": str(row["id"])})
        # 서버 행에 계약 값을 복사한다(정본은 servers 열)
        ctx.conn.execute(
            "UPDATE mint.servers SET url_sha256 = %s, transport = %s, auth_type = %s, issuer = %s,"
            " contract_status = 'managed', basis_allowlist_ids = %s::uuid[], data_grade = %s"
            " WHERE instance_id = %s AND server_id = %s",
            (deployment["url_sha256"], deployment["transport"], deployment["auth_type"],
             deployment["issuer"], allowlist_ids, row["data_grade"], ctx.instance_id, server_id),
        )
    elif not server_approved(ctx.conn, ctx.instance_id, server_id):
        # 계약 없이 승인: 서버는 기본 통과로 두고 계약은 관측으로 채워진다
        # (이미 승인된 서버에 이용 범위만 더하는 신청은 서버 값을 건드리지 않는다)
        ctx.conn.execute(
            "UPDATE mint.servers SET basis_allowlist_ids = %s::uuid[], data_grade = %s"
            " WHERE instance_id = %s AND server_id = %s",
            (allowlist_ids, row["data_grade"], ctx.instance_id, server_id),
        )
    # 이용 관계와 승인(pending)
    relation = fetchone(
        ctx.conn,
        "SELECT id FROM mint.usage_relations WHERE instance_id = %s AND org_id = %s"
        " AND server_id = %s AND purpose = %s AND team_id IS NOT DISTINCT FROM %s FOR UPDATE",
        (ctx.instance_id, row["org_id"], server_id, row["purpose"], team_id),
    )
    if relation is None:
        relation_id = new_uuid7()
        rel = fetchone(
            ctx.conn,
            "INSERT INTO mint.usage_relations (id, instance_id, org_id, team_id, purpose,"
            " server_id) VALUES (%s, %s, %s, %s, %s, %s) RETURNING state_version",
            (relation_id, ctx.instance_id, row["org_id"], team_id, row["purpose"], server_id),
        )
        ctx.emit(EventKind.RELATION_CREATED, relation_id, rel["state_version"],
                 {"relation_id": str(relation_id), "org_id": row["org_id"], "team_id": team_id,
                  "purpose": row["purpose"], "server_id": server_id})
    else:
        relation_id = relation["id"]
    if litellm is not None and scope_type != "org":
        check_scope_and_permission(
            ctx, litellm(),
            {"server_id": server_id, "team_id": team_id, "org_id": row["org_id"]},
            scope_type, scope_id,
        )
    conditions = build_conditions(
        high_risk_tools=[],  # 호출별 승인은 관리자가 명시한 도구만(위험 등급으로 걸지 않는다)
        business_hours_only=False,
        business_hours=None,
        require_consent=None,
        allowed_hosts=allowed_hosts,
    )
    basis = {
        "text": reason or default_reason(row),
        "intake_id": str(row["id"]),
        "allowlist_ids": allowlist_ids,
    }
    if row.get("all_orgs"):
        basis["all_orgs"] = True
    if second_info:
        basis["second_approver"] = second_info["name"]
    if lacking:
        basis["missing_evidence"] = lacking
    approval_id = new_uuid7()
    ctx.conn.execute(
        "INSERT INTO mint.approvals (id, instance_id, org_id, relation_id, class, server_id, tools,"
        " scope_type, scope_id, valid_from, valid_until, conditions, basis, granted_by,"
        " requested_by, status) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, now(), %s, %s::jsonb,"
        " %s::jsonb, %s, %s, 'pending')",
        (approval_id, ctx.instance_id, row["org_id"], relation_id,
         "exception" if decision == "except" else "standard", server_id,
         [t["tool"] for t in tools] or [ALL_TOOLS], scope_type, scope_id, valid_until,
         json.dumps(conditions),
         json.dumps(basis, ensure_ascii=False), ctx.operator.name, row["requested_by"]),
    )
    enqueue_job(ctx, "sync_server", server_id)
    if scope_type in ("key", "team"):
        enqueue_job(ctx, "sync_target", f"{scope_type}:{scope_id}")
    enqueue_job(ctx, "kit_key_sync", "all")
    if row.get("all_orgs"):
        org_access.expand(ctx, str(approval_id))
    return {**updated, "approval_id": str(approval_id), "relation_id": str(relation_id)}


def _pack_ready(ctx: Context, server_id: str) -> bool:
    deployment = deployment_candidate(ctx.conn, ctx.instance_id, server_id)
    return bool(deployment and isinstance(deployment["exec_contract"], dict)
                and (deployment["pack_sha256"] or deployment["exec_contract"].get("npm")))


def _defer_approval(
    ctx: Context, row: dict, decision: str, reason: str | None, valid_until: datetime | None,
    scope_type: str, scope_id: str, team_id: str | None, narrow_network: str | None,
    narrow_file_access: list[str] | None, blocked_tools: list[str] | None = None,
) -> dict:
    """묶음이 아직 없어도 승인은 받는다. 기록해 두고 묶음 만들기를 이어 가면 끝에서 적용한다."""
    plan = {"decision": decision, "reason": reason, "scope_type": scope_type,
            "scope_id": scope_id, "team_id": team_id, "narrow_network": narrow_network,
            "narrow_file_access": narrow_file_access, "blocked_tools": blocked_tools,
            "approver": ctx.operator.name, "approver_id": ctx.operator.user_id,
            "approver_role": ctx.operator.role,
            "valid_until": valid_until.isoformat() if valid_until else None}
    updated = fetchone(
        ctx.conn, "UPDATE mint.intakes SET approve_when_ready = %s::jsonb WHERE id = %s"
        " RETURNING *", (json.dumps(plan), row["id"]))
    _enqueue_run(ctx, updated)
    return {**updated, "approval_pending": True}


def apply_deferred_approval(
    ctx: Context, intake_id: str, litellm: Callable[[], Any] | None = None
) -> str | None:
    """보류된 승인을 묶음이 준비됐을 때 적용한다. 적용했으면 ``applied``, 아직이면 None.

    적용이 끝내 실패하면 사유를 돌려주며(``failed:...``) 보류는 풀린다.
    """
    row = get(ctx, intake_id)
    plan = row.get("approve_when_ready")
    if plan is None or row["status"] not in ("passed", "indeterminate", "failed"):
        return None
    if not _pack_ready(ctx, row["server_id"]):
        return None
    until = plan["valid_until"]
    try:
        with transact(ctx):
            applied = fetchone(
                ctx.conn, "UPDATE mint.intakes SET approve_when_ready = NULL WHERE id = %s"
                " AND approve_when_ready = %s::jsonb"
                " AND status IN ('passed','indeterminate','failed')"
                " RETURNING id", (row["id"], json.dumps(plan)))
            if not applied:
                return None
            if plan.get("approver"):
                ctx = Context(ctx.conn, ctx.instance_id, Operator(
                    plan["approver"], plan["approver_role"], plan["approver_id"]), ctx.emitted)
            decide(ctx, intake_id, plan["decision"], reason=plan["reason"],
                   blocked_tools=plan.get("blocked_tools"),
                   valid_until=datetime.fromisoformat(until) if until else None,
                   scope_type=plan["scope_type"], scope_id=plan["scope_id"],
                   team_id=plan["team_id"], litellm=litellm,
                   narrow_network=plan["narrow_network"],
                   narrow_file_access=plan["narrow_file_access"])
    except ControlError as error:
        with transact(ctx):
            ctx.conn.execute(
                "UPDATE mint.intakes SET approve_when_ready = NULL WHERE id = %s"
                " AND approve_when_ready = %s::jsonb", (row["id"], json.dumps(plan)))
        return f"failed:{error}"
    return "applied"


def _narrowed(
    contract: ExecContract, network: str | None, file_access: list[str] | None
) -> ExecContract:
    """승인자가 실행 권한을 좁힌 계약(해시가 새로 정해진다). 넓히는 값은 거절한다."""
    doc = contract.model_dump(mode="json")
    if network is not None:
        if network != "none":
            raise ControlError("네트워크는 none으로만 좁힐 수 있습니다.")
        doc["network"], doc["allowed_hosts"] = "none", []
    if file_access is not None:
        declared = {f["path"]: f for f in doc.get("file_access") or []}
        extra = sorted(set(file_access) - set(declared))
        if extra:
            raise ControlError(f"선언하지 않은 경로는 더할 수 없습니다: {extra[0][:64]}")
        doc["file_access"] = [declared[p] for p in sorted(set(file_access))]
    return ExecContract.model_validate(doc)


def _approve_local(
    ctx: Context, row: dict, decision: str, reason: str | None, valid_until: datetime | None,
    scope_type: str, scope_id: str, team_id: str | None, second_info: dict | None,
    checks: list[dict], litellm: Callable[[], Any] | None,
    narrow_network: str | None = None, narrow_file_access: list[str] | None = None,
) -> dict:
    """단말 신청(로컬 서버) 승인: 계약 등록, 서버 승인, 범위 승인, 키 동기화 등록을 한 트랜잭션으로.

    LiteLLM에는 서버가 없으므로 승인은 바로 활성이다. 도구 후보가 없으면(검사로 목록을 받지
    못한 판별 불가) 단말이 보고한 도구 이름을 상한으로 삼고 판정은 임시 계약이 맡는다.
    """
    server_id = row["server_id"]
    deployment = deployment_candidate(ctx.conn, ctx.instance_id, server_id)
    if (deployment is None or not isinstance(deployment["exec_contract"], dict)
            or not (deployment["pack_sha256"] or deployment["exec_contract"].get("npm"))):
        raise ControlError("실행 묶음을 준비하는 중입니다.")
    try:
        contract = _narrowed(ExecContract.model_validate(
            {k: v for k, v in deployment["exec_contract"].items() if k != "identity_kind"}),
            narrow_network, narrow_file_access)
    except ValueError:
        raise ControlError("실행 계약이 올바르지 않아 묶음을 다시 만듭니다.") from None
    if contract.npm is not None:
        if deployment["pack_sha256"] or contract.executable != "npx":
            raise ControlError("실행 계약이 npm 패키지와 맞지 않습니다.")
    elif contract.pack is None or contract.pack.sha256 != deployment["pack_sha256"]:
        raise ControlError("실행 계약이 묶음과 맞지 않아 묶음을 다시 만듭니다.")

    tools = fetchall(
        ctx.conn,
        "SELECT id, tool, risk_grade, action_type FROM mint.tool_contracts WHERE instance_id = %s"
        " AND server_id = %s AND status = 'candidate' AND source = 'intake' ORDER BY tool",
        (ctx.instance_id, server_id),
    )
    if any(t["risk_grade"] is None or t["action_type"] is None for t in tools):
        tools = []  # 등급이 없는 후보는 계약으로 올리지 않는다(판정은 임시 계약이 맡는다)
    names = [t["tool"] for t in tools]
    if not names:
        observed = (deployment["pack_spec"] or {}).get("observed_tools") or []
        names = sorted({t["name"] for t in observed
                        if isinstance(t, dict) and isinstance(t.get("name"), str)})
    names = names or [ALL_TOOLS]
    if valid_until is None:
        valid_until = NO_EXPIRY
    allowlist_ids = sorted(
        {a for c in checks for a in (c["inputs"] or {}).get("allowlist_ids", [])})
    lacking = ([e["key"] for e in evidence.missing(ctx, "approve", "intake", str(row["id"]))]
               if decision == "except" else [])
    updated = _decided(
        ctx, row, "exception" if decision == "except" else "approved",
        reason or default_reason(row),
        {"second_approver": None if second_info is None else second_info["name"],
         **({"missing_evidence": lacking} if lacking else {})},
        explicit_network=narrow_network is not None,  # 관리자가 정한 차단은 값으로 남는다
    )
    # 계약 등록이 서버 행의 계약 값을 정한다(등록 사건이 단말 배포 근거가 된다)
    server_domain.register_local(ctx, server_id, contract)
    for tool in tools:
        version = fetchone(ctx.conn,
                           "UPDATE mint.tool_contracts SET status = 'approved' WHERE id = %s"
                           " RETURNING version", (tool["id"],))["version"]
        ctx.emit(EventKind.CONTRACT_APPROVED, tool["id"], version,
                 {"server_id": server_id, "tool": tool["tool"], "risk_grade": tool["risk_grade"],
                  "action_type": tool["action_type"], "intake_id": str(row["id"])})
    version = fetchone(
        ctx.conn,
        "UPDATE mint.deployment_contracts SET status = 'approved', exec_contract_sha256 = %s,"
        " exec_contract_version = %s, exec_contract = %s::jsonb WHERE id = %s RETURNING version",
        (contract.sha256(), contract.schema_version, json.dumps(contract.document()),
         deployment["id"]))["version"]
    ctx.emit(EventKind.DEPLOYMENT_CONTRACT_APPROVED, deployment["id"], version,
             {"server_id": server_id, "sha256": deployment["sha256"],
              "pack_sha256": deployment["pack_sha256"], "intake_id": str(row["id"])})
    relation = fetchone(
        ctx.conn,
        "SELECT id FROM mint.usage_relations WHERE instance_id = %s AND org_id = %s"
        " AND server_id = %s AND purpose = %s AND team_id IS NOT DISTINCT FROM %s FOR UPDATE",
        (ctx.instance_id, row["org_id"], server_id, row["purpose"], team_id),
    )
    if relation is None:
        relation_id = new_uuid7()
        rel = fetchone(
            ctx.conn,
            "INSERT INTO mint.usage_relations (id, instance_id, org_id, team_id, purpose,"
            " server_id) VALUES (%s, %s, %s, %s, %s, %s) RETURNING state_version",
            (relation_id, ctx.instance_id, row["org_id"], team_id, row["purpose"], server_id),
        )
        ctx.emit(EventKind.RELATION_CREATED, relation_id, rel["state_version"],
                 {"relation_id": str(relation_id), "org_id": row["org_id"], "team_id": team_id,
                  "purpose": row["purpose"], "server_id": server_id})
    else:
        relation_id = relation["id"]
    if litellm is not None and scope_type != "org":
        check_scope_and_permission(
            ctx, litellm(),
            {"server_id": server_id, "team_id": team_id, "org_id": row["org_id"]},
            scope_type, scope_id,
        )
    conditions = build_conditions(
        high_risk_tools=[], business_hours_only=False, business_hours=None,
        require_consent=None)
    basis = {"text": reason or default_reason(row), "intake_id": str(row["id"]),
             "allowlist_ids": allowlist_ids}
    if row.get("all_orgs"):
        basis["all_orgs"] = True
    if second_info:
        basis["second_approver"] = second_info["name"]
    if lacking:
        basis["missing_evidence"] = lacking
    approval_id = new_uuid7()
    klass = "exception" if decision == "except" else "standard"
    granted = fetchone(
        ctx.conn,
        "INSERT INTO mint.approvals (id, instance_id, org_id, relation_id, class, server_id, tools,"
        " scope_type, scope_id, valid_from, valid_until, conditions, basis, granted_by,"
        " requested_by, status) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, now(), %s, %s::jsonb,"
        " %s::jsonb, %s, %s, 'active') RETURNING state_version",
        (approval_id, ctx.instance_id, row["org_id"], relation_id, klass, server_id, names,
         scope_type, scope_id, valid_until, json.dumps(conditions),
         json.dumps(basis, ensure_ascii=False), ctx.operator.name, row["requested_by"]),
    )
    ctx.emit(
        EventKind.APPROVAL_GRANTED, approval_id, granted["state_version"],
        {"approval_id": str(approval_id), "relation_id": str(relation_id),
         "server_id": server_id, "org_id": row["org_id"], "scope_type": scope_type,
         "scope_id": scope_id, "tools": names, "class": klass,
         "valid_until": valid_until.isoformat(), "requested_by": row["requested_by"],
         "granted_by": ctx.operator.name,
         "second_approver": None if second_info is None else second_info["name"],
         "conditions": conditions, "basis": basis},
    )
    managed = ", contract_status = 'managed'" if tools else ""
    server = fetchone(
        ctx.conn,
        "UPDATE mint.servers SET status = 'approved', data_grade = %s,"
        " basis_allowlist_ids = %s::uuid[]" + managed
        + " WHERE instance_id = %s AND server_id = %s AND status = 'awaiting_approval'"
        " RETURNING id, state_version",
        (row["data_grade"], allowlist_ids, ctx.instance_id, server_id),
    )
    if server is None:
        raise conflict("서버가 승인 대기 상태가 아니라 승인할 수 없습니다.")
    ctx.emit(EventKind.SERVER_APPROVED, server["id"], server["state_version"],
             {"server_id": server_id, "first_approval_id": str(approval_id),
              "basis_allowlist_ids": allowlist_ids})
    enqueue_job(ctx, "kit_key_sync", "all")
    if row.get("all_orgs"):
        org_access.expand(ctx, str(approval_id))
    return {**updated, "approval_id": str(approval_id), "relation_id": str(relation_id)}

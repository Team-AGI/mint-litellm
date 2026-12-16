"""로컬 서버의 판 갱신: 상류의 새 판본 감지, 같은 서버 이름의 판 갱신 신청, 채택·되돌리기.

판 갱신 신청은 ``intakes.revision_of``가 지금 운영 중인 판을 승인한 신청을 가리키는 보통 신청이다.
검사·묶음 만들기·결정 화면은 새 신청과 같고, 승인만 「채택」으로 바뀐다. 채택은 서버 이름과
승인·사용 범위를 그대로 두고 실행 계약과 도구 계약만 새 판으로 바꾼다. 바로 앞 판은
``KEEP_DAYS`` 동안 되돌릴 수 있다.
"""

import json
import re
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import quote

from mint_litellm.control.context import Context, Operator
from mint_litellm.control.db.connection import fetchall, fetchone
from mint_litellm.control.errors import ControlError, conflict, not_found
from mint_litellm.control.servers import HANDOVER_SECONDS
from mint_litellm.control.services.base import require_role, transact
from mint_litellm.types.canonical import canonical_text
from mint_litellm.types.events import EventKind
from mint_litellm.types.exec_contract import ExecContract
from mint_litellm.types.ids import new_uuid7

KEEP_DAYS = 7
WATCH_ACTOR = "upstream-watch"
MODES = ("tags", "head")
_COMMIT = re.compile(r"[0-9a-f]{40}")
_STABLE = re.compile(r"^v?(\d+(?:\.\d+){0,3})$")  # 정식 판본만(시험판은 감시하지 않는다)


# --- 읽기 --------------------------------------------------------------------------------


def current(conn: Any, instance: str, server_id: str) -> dict | None:
    """운영 중인 판: 승인 상태인 로컬 배포 계약과, 서버를 가장 최근에 승인한 신청의 값.

    되돌린 판은 신청 없이 계약만 다시 승인되므로 판은 계약으로 정하고 신청 값(목적·조직·담당)은
    가장 최근 승인 신청에서 읽는다.
    """
    contract = fetchone(
        conn,
        "SELECT id AS contract_id, pack_spec, exec_contract FROM mint.deployment_contracts"
        " WHERE instance_id = %s AND server_id = %s AND status = 'approved'"
        " AND identity_kind = 'stdio' ORDER BY version DESC, id DESC LIMIT 1",
        (instance, server_id),
    )
    intake = fetchone(
        conn,
        "SELECT id AS intake_id, purpose, data_grade, org_id, owner_user_id, requested_by,"
        " readiness, data_return_terms, decided_at FROM mint.intakes WHERE instance_id = %s"
        " AND server_id = %s AND status = 'decided' AND decision IN ('approved', 'exception')"
        " ORDER BY decided_at DESC, id DESC LIMIT 1",
        (instance, server_id),
    )
    if contract is None or intake is None:
        return None
    return {**intake, **contract}


def version_of(spec: dict | None) -> str:
    return str((spec or {}).get("version") or "")


def compare_url(spec: dict | None, old: str, new: str) -> str | None:
    """이전·새 판본을 견주는 공개 화면 주소(만들 수 없으면 None)."""
    spec = spec or {}
    index, name = spec.get("index"), str(spec.get("name") or "")
    if index == "git" and str(spec.get("git", "")).startswith("https://github.com/"):
        return f"{spec['git']}/compare/{old}...{new}"
    if index == "npm" and name:
        return f"https://www.npmjs.com/package/{name}?activeTab=versions"
    if index == "pypi" and name:
        return f"https://pypi.org/project/{quote(name)}/#history"
    return None


def short(version: str) -> str:
    return version[:12] if _COMMIT.fullmatch(version) else version


def describe(conn: Any, instance: str, intake: dict) -> dict | None:
    """판 갱신 신청이면 이전·새 판본과 비교 주소. 아니면 None."""
    if not intake.get("revision_of"):
        return None
    rows = {r["id"]: r["pack_spec"] for r in fetchall(
        conn,
        "SELECT id, pack_spec FROM mint.deployment_contracts WHERE instance_id = %s"
        " AND id = ANY(%s)",
        (instance, [intake["revision_of"], intake["id"]]),
    )}
    old_spec, new_spec = rows.get(intake["revision_of"]), rows.get(intake["id"])
    if intake.get("status") != "decided":  # 검토 중이면 지금 운영 판과 견준다(되돌림 뒤 포함)
        now = current(conn, instance, intake["server_id"])
        old_spec = (now or {}).get("pack_spec") or old_spec
    old, new = version_of(old_spec), version_of(new_spec)
    return {"from": old, "to": new, "from_short": short(old), "to_short": short(new),
            "compare_url": compare_url(new_spec or old_spec, old, new),
            "origin": "watch" if intake.get("requested_by") == WATCH_ACTOR else "request"}


def pending(conn: Any, instance: str) -> list[dict]:
    """검토를 기다리는 판 갱신 신청(검사를 마친 것). 결정 화면은 보통 신청과 같다."""
    rows = fetchall(
        conn,
        "SELECT * FROM mint.intakes WHERE instance_id = %s AND revision_of IS NOT NULL"
        " AND status IN ('passed', 'indeterminate') ORDER BY created_at",
        (instance,),
    )
    return [{**r, "revision": describe(conn, instance, r)} for r in rows]


def history(conn: Any, instance: str, server_id: str) -> dict:
    """서버의 판: 운영 판, 판 갱신 신청들(최신순), 되돌릴 수 있는 앞 판."""
    now = current(conn, instance, server_id)
    rows = fetchall(
        conn,
        "SELECT i.*, d.pack_spec FROM mint.intakes i LEFT JOIN mint.deployment_contracts d"
        " ON d.instance_id = i.instance_id AND d.id = i.id"
        " WHERE i.instance_id = %s AND i.server_id = %s AND i.revision_of IS NOT NULL"
        " ORDER BY i.created_at DESC LIMIT 20",
        (instance, server_id),
    )
    items = [{"intake_id": str(r["id"]), "status": r["status"], "decision": r["decision"],
              "version": version_of(r["pack_spec"]), "short": short(version_of(r["pack_spec"])),
              "requested_by": r["requested_by"], "created_at": r["created_at"],
              "decided_at": r["decided_at"], "decided_by": r["decided_by"],
              "reason": r["decision_reason"]} for r in rows]
    back = rollback_target(conn, instance, server_id, now)
    return {
        "current": None if now is None else {
            "contract_id": str(now["contract_id"]), "version": version_of(now["pack_spec"]),
            "short": short(version_of(now["pack_spec"])), "index": now["pack_spec"].get("index"),
            "source": now["pack_spec"].get("git") or now["pack_spec"].get("name"),
            "since": now["decided_at"]},
        "revisions": items,
        "rollback": back,
    }


def rollback_target(conn: Any, instance: str, server_id: str, now: dict | None) -> dict | None:
    """되돌릴 수 있는 앞 판: 운영 판을 판 갱신으로 채택한 지 ``KEEP_DAYS`` 안이면 그 앞 계약."""
    if now is None:
        return None
    adopted = fetchone(
        conn,
        "SELECT payload -> 'revision' ->> 'previous_contract' AS previous, inserted_at"
        " FROM mint.events WHERE instance_id = %s AND kind = %s AND payload ->> 'intake_id' = %s"
        " AND payload -> 'revision' ->> 'action' = 'adopt' ORDER BY inserted_at DESC LIMIT 1",
        (instance, EventKind.DEPLOYMENT_CONTRACT_APPROVED.value, str(now["contract_id"])),
    )
    if adopted is None or not adopted["previous"]:
        return None
    until = adopted["inserted_at"] + timedelta(days=KEEP_DAYS)
    if until <= datetime.now(UTC):
        return None
    prior = fetchone(
        conn,
        "SELECT id, pack_spec, exec_contract FROM mint.deployment_contracts"
        " WHERE instance_id = %s AND server_id = %s AND id = %s AND status = 'superseded'",
        (instance, server_id, adopted["previous"]),
    )
    if prior is None or not isinstance(prior["exec_contract"], dict):
        return None
    version = version_of(prior["pack_spec"])
    return {"contract_id": str(prior["id"]), "version": version, "short": short(version),
            "until": until}


# --- 판 갱신 신청 ------------------------------------------------------------------------


def respec(old: dict, version: str, fetch: Callable[[str], bytes | None] | None) -> dict:
    """운영 판의 명세에서 판본만 바꾼 새 명세. npm은 그 판본의 무결성 해시를 다시 받는다."""
    from mint_litellm.control.services import package_refs

    keep = {k: old[k] for k in ("file_access", "network", "allowed_hosts", "env_names", "env",
                                "source_url", "branch", "subdirectory")
            if k in old}
    index = old.get("index")
    if index == "git":
        if not _COMMIT.fullmatch(version):
            raise ControlError("커밋은 40자리 소문자 16진수여야 합니다.")
        spec = {k: v for k, v in old.items() if k != "observed_tools"}
        return {**spec, "version": version, **keep, "observed_tools": []}
    if index == "npm":
        if fetch is None:
            from mint_litellm.control.services.local_intakes import _fetch as fetch
        try:
            pinned = package_refs.npm_pin(old["name"], version, list(old.get("argv") or []), fetch)
        except (OSError, ValueError):
            raise ControlError("패키지 저장소에서 그 판본을 확인하지 못했습니다.") from None
        if pinned is None:
            raise ControlError(f"{old['name']}@{version}을(를) 찾지 못했습니다.")
        return {**pinned, "command": old.get("command") or pinned["command"], **keep,
                "observed_tools": []}
    if index == "pypi":
        spec = {k: v for k, v in old.items() if k != "observed_tools"}
        return {**spec, "version": version, **keep, "observed_tools": []}
    raise ControlError("판 갱신은 저장소·npm·PyPI로 신청한 로컬 서버에만 쓸 수 있습니다.")


def create(
    ctx: Context, server_id: str, version: str, *, requested_by: str,
    fetch: Callable[[str], bytes | None] | None = None, skip_rejected: bool = False,
) -> str | None:
    """같은 서버 이름의 판 갱신 신청을 만들고 검사를 건다. 만든 신청 식별자.

    열린 신청이 이미 있거나 같은 판본이면 None이다. ``skip_rejected``(상류 감시)는 한 번 거부한
    판본을 다시 올리지 않는다.
    """
    from mint_litellm.control.services import intakes

    with transact(ctx):
        conn = ctx.conn
        conn.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))",
                     (f"{ctx.instance_id}:endpoint-server:{server_id}",))
        server = fetchone(conn, "SELECT status, identity_kind FROM mint.servers"
                          " WHERE instance_id = %s AND server_id = %s FOR UPDATE",
                          (ctx.instance_id, server_id))
        if server is None:
            raise not_found(f"서버 {server_id}이(가) 없습니다.")
        if server["identity_kind"] != "stdio" or server["status"] != "approved":
            raise conflict("판 갱신은 운영 중인 로컬 서버에만 쓸 수 있습니다.")
        if fetchone(conn, "SELECT 1 AS x FROM mint.intakes WHERE instance_id = %s"
                    " AND server_id = %s AND status <> 'decided'", (ctx.instance_id, server_id)):
            return None
        base = current(conn, ctx.instance_id, server_id)
        if base is None or not isinstance(base["pack_spec"], dict):
            raise conflict("운영 중인 판의 신청 명세를 찾지 못했습니다.")
        if version == version_of(base["pack_spec"]):
            return None
        if skip_rejected and fetchone(
            conn,
            "SELECT 1 AS x FROM mint.intakes i JOIN mint.deployment_contracts d"
            " ON d.instance_id = i.instance_id AND d.id = i.id WHERE i.instance_id = %s"
            " AND i.server_id = %s AND i.revision_of IS NOT NULL AND i.decision = 'rejected'"
            " AND d.pack_spec ->> 'version' = %s UNION ALL"
            # 채택했다가 앞 판으로 되돌린 판본도 거부한 것으로 본다
            " SELECT 1 FROM mint.events WHERE instance_id = %s AND kind = %s"
            " AND payload ->> 'server_id' = %s AND payload -> 'revision' ->> 'action' = 'rollback'"
            " AND payload -> 'revision' ->> 'from' = %s",
            (ctx.instance_id, server_id, version, ctx.instance_id,
             EventKind.DEPLOYMENT_CONTRACT_APPROVED.value, server_id, version),
        ):
            return None
        spec = respec(base["pack_spec"], version, fetch)
        text = canonical_text(spec)
        identifier = new_uuid7()
        row = fetchone(
            conn,
            "INSERT INTO mint.intakes (id, instance_id, org_id, server_id, source, purpose,"
            " data_grade, allowed_resources, provider, owner_user_id, readiness,"
            " data_return_terms, requested_by, revision_of) VALUES (%s, %s, %s, %s, 'endpoint',"
            " %s, %s, '[]'::jsonb, %s, %s, %s::jsonb, %s, %s, %s) RETURNING *",
            (identifier, ctx.instance_id, base["org_id"], server_id, base["purpose"],
             base["data_grade"], spec["index"], base["owner_user_id"],
             json.dumps(base["readiness"] or {}), base["data_return_terms"], requested_by,
             base["intake_id"]),
        )
        conn.execute(
            "INSERT INTO mint.deployment_contracts (id, instance_id, server_id, canonical_text,"
            " sha256, transport, auth_type, proposed_by, identity_kind, pack_spec)"
            " VALUES (%s, %s, %s, %s, encode(sha256(convert_to(%s, 'UTF8')), 'hex'), 'stdio',"
            " 'none', %s, 'stdio', %s::jsonb)",
            (identifier, ctx.instance_id, server_id, text, text, ctx.operator.name,
             json.dumps(spec)),
        )
        ctx.emit(EventKind.INTAKE_RECEIVED, identifier, row["state_version"],
                 {"intake_id": str(identifier), "server_id": server_id, "source": "endpoint",
                  "requested_by": requested_by, "revision_of": str(base["intake_id"]),
                  "revision": {"from": version_of(base["pack_spec"]), "to": version}})
        intakes.enqueue_run(ctx, row)
        return str(identifier)


# --- 채택·되돌리기 ----------------------------------------------------------------------


def _carry(old: dict | None, new: ExecContract, network: str | None,
           paths: list[str] | None) -> tuple[str | None, list[str] | None]:
    """앞 판에서 승인자가 좁힌 실행 권한을 새 판에도 잇는다(이번 결정에서 정한 값이 먼저)."""
    old = old or {}
    if network is None and old.get("network") == "none" and new.network != "none":
        network = "none"
    if paths is None and "file_access" in old:
        kept = sorted(f["path"] for f in old.get("file_access") or [])
        declared = sorted(f.path for f in new.file_access or [])
        if set(kept) < set(declared):
            paths = kept
    return network, paths


def adopt(
    ctx: Context, row: dict, decision: str, reason: str | None, second_info: dict | None,
    narrow_network: str | None, narrow_file_access: list[str] | None,
) -> dict:
    """판 갱신 신청 승인: 같은 서버에서 실행 계약·도구 계약을 새 판으로 바꾼다.

    승인(사용 범위)·서버 상태·사용 관계는 그대로다. 운영 판이 그사이 바뀌었으면 거절한다.
    ``intakes.decide``의 트랜잭션 안에서 불린다.
    """
    from mint_litellm.control import servers as server_domain
    from mint_litellm.control.services import intakes

    conn, server_id = ctx.conn, row["server_id"]
    base = current(conn, ctx.instance_id, server_id)
    if base is None or str(base["intake_id"]) != str(row["revision_of"]):
        raise conflict("운영 중인 판이 바뀌었습니다. 판 갱신을 다시 신청하십시오.")
    deployment = intakes.deployment_candidate(conn, ctx.instance_id, server_id)
    if deployment is None or str(deployment["id"]) != str(row["id"]):
        raise ControlError("실행 묶음을 준비하는 중입니다.")
    try:
        candidate = ExecContract.model_validate(
            {k: v for k, v in deployment["exec_contract"].items() if k != "identity_kind"})
        network, paths = _carry(base["exec_contract"], candidate, narrow_network,
                                narrow_file_access)
        contract = intakes._narrowed(candidate, network, paths)
    except ValueError:
        raise ControlError("실행 계약이 올바르지 않아 묶음을 다시 만듭니다.") from None
    if contract.npm is None and (contract.pack is None
                                 or contract.pack.sha256 != deployment["pack_sha256"]):
        raise ControlError("실행 계약이 묶음과 맞지 않아 묶음을 다시 만듭니다.")
    tools = fetchall(
        conn,
        "SELECT id, tool, risk_grade, action_type FROM mint.tool_contracts WHERE instance_id = %s"
        " AND server_id = %s AND status = 'candidate' AND source = 'intake' ORDER BY tool",
        (ctx.instance_id, server_id),
    )
    if any(t["risk_grade"] is None or t["action_type"] is None for t in tools):
        tools = []  # 등급이 없으면 도구 계약은 앞 판 그대로 둔다(판정은 임시 계약이 맡는다)
    old, new = version_of(base["pack_spec"]), version_of(deployment["pack_spec"])
    change = {"of": str(row["revision_of"]), "from": old, "to": new,
              "previous_contract": str(base["contract_id"])}
    updated = intakes._decided(
        ctx, row, "exception" if decision == "except" else "approved",
        reason or f"판 갱신 채택 {short(old)} → {short(new)}",
        {"second_approver": None if second_info is None else second_info["name"],
         "revision": change},
        explicit_network=narrow_network is not None,
    )
    replaced: list[str] = []
    if tools:
        replaced = [str(r["id"]) for r in fetchall(
            conn,
            "UPDATE mint.tool_contracts SET status = 'superseded' WHERE instance_id = %s"
            " AND server_id = %s AND status = 'approved' RETURNING id",
            (ctx.instance_id, server_id),
        )]
        for tool in tools:
            version = fetchone(conn, "UPDATE mint.tool_contracts SET status = 'approved'"
                               " WHERE id = %s RETURNING version", (tool["id"],))["version"]
            ctx.emit(EventKind.CONTRACT_APPROVED, tool["id"], version,
                     {"server_id": server_id, "tool": tool["tool"],
                      "risk_grade": tool["risk_grade"], "action_type": tool["action_type"],
                      "intake_id": str(row["id"])})
        conn.execute("UPDATE mint.servers SET contract_status = 'managed'"
                     " WHERE instance_id = %s AND server_id = %s", (ctx.instance_id, server_id))
    conn.execute("UPDATE mint.deployment_contracts SET status = 'superseded' WHERE id = %s",
                 (base["contract_id"],))
    version = fetchone(
        conn,
        "UPDATE mint.deployment_contracts SET status = 'approved', exec_contract_sha256 = %s,"
        " exec_contract_version = %s, exec_contract = %s::jsonb WHERE id = %s RETURNING version",
        (contract.sha256(), contract.schema_version, json.dumps(contract.document()),
         deployment["id"]))["version"]
    ctx.emit(EventKind.DEPLOYMENT_CONTRACT_APPROVED, deployment["id"], version,
             {"server_id": server_id, "sha256": deployment["sha256"],
              "pack_sha256": deployment["pack_sha256"], "intake_id": str(row["id"]),
              "revision": {**change, "action": "adopt", "replaced_tools": replaced}})
    server_domain.register_local(ctx, server_id, contract, alert=False)
    end_pilot(ctx, server_id, "채택", str(row["id"]))
    return updated


# --- 선적용 ------------------------------------------------------------------------------

PILOT_DAYS = 3
PILOT_MAX_DAYS = 14


def pilot(ctx: Context, intake_id: str, users: list[str], days: int = PILOT_DAYS) -> dict:
    """검사를 마친 판 갱신 신청을 정한 사용자에게만 먼저 적용한다(서버당 하나, ``days``일).

    대상 사용자의 PC는 다음 보고에서 후보 판을 받고, 판정은 그 사용자에게만 후보 계약을
    승인본으로 본다. 앞 판에서 승인자가 좁힌 실행 권한은 선적용에도 잇는다.
    """
    from mint_litellm.control.services import intakes

    require_role(ctx, "intake approve")
    if not 1 <= int(days) <= PILOT_MAX_DAYS:
        raise ControlError(f"선적용 기간은 1~{PILOT_MAX_DAYS}일입니다.")
    with transact(ctx):
        conn = ctx.conn
        row = intakes.get(ctx, intake_id, lock=True)
        server_id = row["server_id"]
        conn.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))",
                     (f"{ctx.instance_id}:endpoint-server:{server_id}",))
        if not row.get("revision_of") or row["status"] not in ("passed", "indeterminate"):
            raise conflict("검사를 마친 판 갱신 신청만 선적용할 수 있습니다.")
        base = current(conn, ctx.instance_id, server_id)
        if base is None or str(base["intake_id"]) != str(row["revision_of"]):
            raise conflict("운영 중인 판이 바뀌었습니다. 판 갱신을 다시 신청하십시오.")
        deployment = intakes.deployment_candidate(conn, ctx.instance_id, server_id)
        if (deployment is None or str(deployment["id"]) != str(row["id"])
                or not isinstance(deployment["exec_contract"], dict)
                or not (deployment["pack_sha256"] or deployment["exec_contract"].get("npm"))):
            raise ControlError("실행 묶음을 준비하는 중입니다.")
        candidate = ExecContract.model_validate(
            {k: v for k, v in deployment["exec_contract"].items() if k != "identity_kind"})
        network, paths = _carry(base["exec_contract"], candidate, None, None)
        contract = intakes._narrowed(candidate, network, paths)
        people = sorted({u.strip() for u in users if u and u.strip()})
        if not people and row["requested_by"] and row["requested_by"] != WATCH_ACTOR:
            people = [row["requested_by"]]
        if not people:
            raise ControlError("선적용할 사용자를 고르십시오.")
        known = {r["user_id"] for r in fetchall(
            conn, "SELECT user_id FROM mint.directory_users WHERE instance_id = %s"
            " AND user_id = ANY(%s) AND gone_at IS NULL", (ctx.instance_id, people))}
        if set(people) - known:
            raise ControlError(f"명부에 없는 사용자입니다: {sorted(set(people) - known)[0]}")
        moved = fetchone(
            conn,
            "UPDATE mint.servers SET exec_pilot_sha256 = %s, exec_pilot_contract = %s::jsonb,"
            " exec_pilot_until = now() + make_interval(days => %s), exec_pilot_users = %s,"
            " exec_pilot_intake = %s, local_tools_since = CASE WHEN exec_pilot_intake IS NULL"
            " THEN local_tools_since ELSE now() + make_interval(secs => %s) END"
            " WHERE instance_id = %s AND server_id = %s"
            " RETURNING id, state_version, exec_pilot_until",
            (contract.sha256(), json.dumps(contract.document()), int(days), people, row["id"],
             HANDOVER_SECONDS, ctx.instance_id, server_id),
        )
        until = moved["exec_pilot_until"]
        ctx.emit(EventKind.REVISION_PILOT, moved["id"], moved["state_version"],
                 {"intake_id": str(row["id"]), "server_id": server_id, "action": "start",
                  "users": people, "until": until.isoformat(), "sha256": contract.sha256(),
                  "version": version_of(deployment["pack_spec"])})
        return {"server_id": server_id, "users": people, "until": until}


def end_pilot(ctx: Context, server_id: str, reason: str, intake_id: str | None = None) -> bool:
    """선적용을 끝낸다(``intake_id``가 있으면 그 신청의 선적용일 때만). 끝냈으면 참."""
    row = fetchone(
        ctx.conn,
        "SELECT exec_pilot_intake FROM mint.servers WHERE instance_id = %s AND server_id = %s"
        " FOR UPDATE", (ctx.instance_id, server_id))
    running = (row or {}).get("exec_pilot_intake")
    if running is None or (intake_id is not None and str(running) != str(intake_id)):
        return False
    moved = fetchone(
        ctx.conn,
        "UPDATE mint.servers SET exec_pilot_sha256 = NULL, exec_pilot_contract = NULL,"
        " exec_pilot_until = NULL, exec_pilot_users = '{}', exec_pilot_intake = NULL,"
        " local_tools_since = now() + make_interval(secs => %s)"
        " WHERE instance_id = %s AND server_id = %s RETURNING id, state_version",
        (HANDOVER_SECONDS, ctx.instance_id, server_id))
    ctx.emit(EventKind.REVISION_PILOT, moved["id"], moved["state_version"],
             {"intake_id": str(running), "server_id": server_id, "action": "end",
              "reason": reason})
    return True


def stop_pilot(ctx: Context, intake_id: str) -> bool:
    """관리자가 선적용을 끝낸다."""
    from mint_litellm.control.services import intakes

    require_role(ctx, "intake approve")
    with transact(ctx):
        row = intakes.get(ctx, intake_id)
        if not end_pilot(ctx, row["server_id"], "관리자 종료", str(row["id"])):
            raise conflict("이 신청은 선적용 중이 아닙니다.")
    return True


def pilot_status(conn: Any, instance: str, intake: dict) -> dict | None:
    """이 판 갱신 신청의 선적용(대상·끝 시각·기간 중 대상 사용자의 호출·차단 수). 없으면 None."""
    from mint_litellm.control import usage_reader

    server = fetchone(
        conn,
        "SELECT exec_pilot_users, exec_pilot_until, exec_pilot_intake FROM mint.servers"
        " WHERE instance_id = %s AND server_id = %s",
        (instance, intake["server_id"]),
    )
    if not server or str(server.get("exec_pilot_intake")) != str(intake["id"]):
        return None
    started = fetchone(
        conn,
        "SELECT inserted_at FROM mint.events WHERE instance_id = %s AND kind = %s"
        " AND payload ->> 'intake_id' = %s AND payload ->> 'action' = 'start'"
        " ORDER BY inserted_at DESC LIMIT 1",
        (instance, EventKind.REVISION_PILOT.value, str(intake["id"])),
    )
    since = started["inserted_at"] if started else datetime.now(UTC)
    calls = blocked = 0
    for user in server["exec_pilot_users"]:
        for r in usage_reader.read_ledger(conn, instance, since, datetime.now(UTC), user):
            if r["server_id"] == intake["server_id"]:
                calls, blocked = calls + int(r["calls"]), blocked + int(r["blocked"])
    return {"users": list(server["exec_pilot_users"]), "until": server["exec_pilot_until"],
            "active": server["exec_pilot_until"] > datetime.now(UTC), "since": since,
            "calls": calls, "blocked": blocked}


def rollback(ctx: Context, server_id: str, reason: str) -> dict:
    """채택한 판 갱신을 앞 판으로 되돌린다(채택 뒤 ``KEEP_DAYS`` 안).

    계약은 한 방향(후보 → 승인 → 대체)으로만 바뀌므로 앞 판 계약을 새 행으로 복사해 승인한다.
    도구 계약은 그대로 두며, 앞 판과 정의가 다른 도구는 기존 변경 감지가 막는다.
    """
    from mint_litellm.control import servers as server_domain

    require_role(ctx, "intake approve")
    reason = reason.strip()
    if not reason:
        raise ControlError("사유가 필요합니다.")
    with transact(ctx):
        conn = ctx.conn
        conn.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))",
                     (f"{ctx.instance_id}:endpoint-server:{server_id}",))
        now = current(conn, ctx.instance_id, server_id)
        target = rollback_target(conn, ctx.instance_id, server_id, now)
        if now is None or target is None:
            raise conflict(f"되돌릴 수 있는 앞 판이 없습니다(채택 뒤 {KEEP_DAYS}일 안에만 됩니다).")
        prior = fetchone(conn, "SELECT * FROM mint.deployment_contracts WHERE id = %s",
                         (target["contract_id"],))
        contract = ExecContract.model_validate(
            {k: v for k, v in prior["exec_contract"].items() if k != "identity_kind"})
        copy = new_uuid7()
        conn.execute(
            "INSERT INTO mint.deployment_contracts SELECT (jsonb_populate_record("
            "NULL::mint.deployment_contracts, to_jsonb(d) || jsonb_build_object("
            "'id', %s::text, 'status', 'candidate', 'version', 1))).*"
            " FROM mint.deployment_contracts d WHERE d.id = %s",
            (str(copy), prior["id"]),
        )
        conn.execute("UPDATE mint.deployment_contracts SET status = 'superseded' WHERE id = %s",
                     (now["contract_id"],))
        version = fetchone(conn, "UPDATE mint.deployment_contracts SET status = 'approved'"
                           " WHERE id = %s RETURNING version", (copy,))["version"]
        old, new = version_of(now["pack_spec"]), target["version"]
        ctx.emit(EventKind.DEPLOYMENT_CONTRACT_APPROVED, copy, version,
                 {"server_id": server_id, "sha256": prior["sha256"],
                  "pack_sha256": prior["pack_sha256"], "intake_id": str(copy),
                  "revision": {"action": "rollback", "from": old, "to": new, "reason": reason,
                               "rolled_back": str(now["contract_id"]),
                               "restored": str(prior["id"])}})
        server_domain.register_local(ctx, server_id, contract, alert=False)
        return {"server_id": server_id, "from": old, "to": new}


# --- 상류 감시 ---------------------------------------------------------------------------


def _json(fetch: Callable[[str], bytes | None], url: str) -> Any:
    raw = fetch(url)
    return json.loads(raw) if raw else None


def _version(text: str) -> tuple[int, ...] | None:
    found = _STABLE.match(text.strip())
    return tuple(int(part) for part in found.group(1).split(".")) if found else None


def latest(spec: dict, mode: str, fetch: Callable[[str], bytes | None]) -> str | None:
    """상류의 새 판본(운영 판보다 앞선 것). 없거나 확인하지 못하면 None."""
    index, name, now = spec.get("index"), str(spec.get("name") or ""), version_of(spec)
    times: dict = {}
    if index == "npm":
        doc = _json(fetch, f"https://registry.npmjs.org/{quote(name, safe='@/')}") or {}
        newest = str((doc.get("dist-tags") or {}).get("latest") or "")
        times = doc.get("time") or {}
    elif index == "pypi":
        doc = _json(fetch, f"https://pypi.org/pypi/{quote(name)}/json") or {}
        newest = str((doc.get("info") or {}).get("version") or "")
        times = {v: (files[0] or {}).get("upload_time_iso_8601")
                 for v, files in (doc.get("releases") or {}).items() if files}
    elif index == "git":
        return _git_latest(spec, mode, fetch)
    else:
        return None
    if not newest or newest == now or _version(newest) is None:
        return None
    # 레지스트리의 최신 정식 판본이 지금 판보다 늦게 게시됐으면 앞선 판이다(판본 체계가 바뀌어도
    # 맞다). 게시 시각이 없으면 판본 번호로 견준다.
    old_at, new_at = str(times.get(now) or ""), str(times.get(newest) or "")
    if old_at and new_at:
        return newest if new_at > old_at else None
    a, b = _version(now), _version(newest)
    return newest if a is not None and b > a else None


def _git_latest(spec: dict, mode: str, fetch: Callable[[str], bytes | None]) -> str | None:
    base = str(spec.get("git") or "")
    if not base.startswith("https://github.com/"):
        return None
    repo = base.removeprefix("https://github.com/")
    api = f"https://api.github.com/repos/{repo}"
    now = version_of(spec)
    if mode == "head":
        branch = spec.get("branch") or (_json(fetch, api) or {}).get("default_branch") or "HEAD"
        head = _json(fetch, f"{api}/commits/{quote(branch, safe='')}") or {}
        picks = [str(head.get("sha") or "")]
    else:
        tags = [(v, t["commit"]["sha"]) for t in (_json(fetch, f"{api}/tags?per_page=100") or [])
                if isinstance(t, dict) and (v := _version(str(t.get("name") or "")))]
        # 번호 체계(달력 판본·의미 판본)마다 높은 두 개만 견준다. 체계가 바뀐 저장소에서 큰 번호가
        # 오래된 커밋일 수 있다.
        picks = []
        for calendar in (True, False):
            group = sorted((t for t in tags if (t[0][0] >= 1000) == calendar), reverse=True)
            picks += [sha for _, sha in group[:2]]
    best, steps = None, 0
    for sha in dict.fromkeys(picks):
        if not _COMMIT.fullmatch(sha) or sha == now:
            continue
        diff = _json(fetch, f"{api}/compare/{now}...{sha}") or {}
        if diff.get("status") == "ahead" and int(diff.get("ahead_by") or 1) > steps:
            best, steps = sha, int(diff.get("ahead_by") or 1)
    return best  # 운영 커밋보다 가장 많이 앞선 것(뒤처진 태그로는 되돌리지 않는다)


def watched(conn: Any, instance: str) -> list[dict]:
    """감시 대상: 운영 중인 로컬 서버 중 저장소·npm·PyPI로 신청한 것."""
    rows = fetchall(
        conn,
        "SELECT s.server_id FROM mint.servers s WHERE s.instance_id = %s"
        " AND s.status = 'approved' AND s.identity_kind = 'stdio' ORDER BY s.server_id",
        (instance,),
    )
    out = []
    for row in rows:
        base = current(conn, instance, row["server_id"])
        spec = (base or {}).get("pack_spec")
        if isinstance(spec, dict) and spec.get("index") in ("git", "npm", "pypi"):
            out.append({"server_id": row["server_id"], "spec": spec})
    return out


def check(ctx: Context, server_id: str, mode: str,
          fetch: Callable[[str], bytes | None] | None = None,
          requested_by: str = WATCH_ACTOR) -> dict:
    """한 서버의 상류를 지금 확인하고 새 판본이면 판 갱신 신청을 만든다."""
    if fetch is None:
        from mint_litellm.control.services.local_intakes import _fetch as fetch
    base = current(ctx.conn, ctx.instance_id, server_id)
    spec = (base or {}).get("pack_spec")
    if not isinstance(spec, dict):
        raise conflict("운영 중인 판의 신청 명세를 찾지 못했습니다.")
    try:
        newest = latest(spec, mode, fetch)
    except (OSError, ValueError, KeyError, TypeError):
        return {"created": None, "code": "unreachable",
                "message": "상류를 확인하지 못했습니다. 잠시 뒤 다시 시도하십시오."}
    if newest is None:
        return {"created": None, "code": "none", "message": "새 판본이 없습니다."}
    made = create(ctx, server_id, newest, requested_by=requested_by, fetch=fetch,
                  skip_rejected=requested_by == WATCH_ACTOR)
    if made is None:
        return {"created": None, "code": "pending",
                "message": f"새 판본 {short(newest)}은(는) 이미 검토 중이거나 거부되었습니다."}
    return {"created": made, "code": "created",
            "message": f"새 판본 {short(newest)}을(를) 검사합니다."}


def run(job: Any) -> None:
    """작업 ``upstream_watch``: 운영 중인 로컬 서버의 상류를 확인한다(서버마다 실패는 건너뛴다)."""
    ctx = Context(job.conn, job.instance_id, Operator(WATCH_ACTOR, "admin", None))
    mode = getattr(job.settings, "upstream_watch_mode", "tags") if job.settings else "tags"
    for item in watched(job.conn, job.instance_id):
        job.checkpoint()
        try:
            check(ctx, item["server_id"], mode)
        except ControlError:
            continue

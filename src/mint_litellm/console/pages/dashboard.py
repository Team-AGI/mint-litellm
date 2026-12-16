"""대시보드·호출 기록·경보·정책 화면."""

from datetime import UTC, datetime, timedelta
from urllib.parse import parse_qsl, quote, urlencode
from uuid import UUID

from fastapi import APIRouter, Depends, Form, Query, Request
from fastapi.responses import RedirectResponse

from mint_litellm.console import alert_view, audit_report, labels
from mint_litellm.console.core import Actor, can, page_actor, require_csrf
from mint_litellm.console.labels import Status
from mint_litellm.console.pages.common import act, server_names
from mint_litellm.console.pages.endpoints_admin import endpoint_view
from mint_litellm.console.templating import RANGES, local_time, render, span
from mint_litellm.control import endpoint_kits, jobs, usage_reader
from mint_litellm.control import status as control_status
from mint_litellm.control.db.connection import fetchall, fetchone
from mint_litellm.control.errors import AdminCode, AdminError, ControlError
from mint_litellm.control.services import access_requests as access_request_service
from mint_litellm.control.services import alerts as alert_service
from mint_litellm.control.services import approval_metrics, dashboard_reads, reads
from mint_litellm.control.services import denials as denial_service
from mint_litellm.control.services import policy as policy_service
from mint_litellm.control.services import settings as settings_service
from mint_litellm.types.errors import REASON_EXPLANATIONS
from mint_litellm.types.reason_codes import parse_reason_code
from mint_litellm.types.settings import Mode

router = APIRouter(dependencies=[Depends(require_csrf)])

SLOW_WAIT_SECONDS = 300
LEDGER_DEFAULT_RANGE = "24h"
RANGE_BY_HOURS = {dashboard_reads.HOURS[key]: text for key, text in RANGES}


# --- 공통 -----------------------------------------------------------------------------------


def choices(path: str, params: dict[str, str], key: str, options, current: str):
    """한 가지 값을 고르는 링크 묶음. 다른 조건은 그대로 두고 ``key``만 바꾼다."""
    out = []
    for value, text in options:
        merged = {k: v for k, v in params.items() if v and k != key}
        if value:
            merged[key] = value
        query = urlencode(merged)
        out.append((text, f"{path}?{query}" if query else path, value == current))
    return out


def percent(part: int, whole: int) -> str:
    return f"{round(100 * part / whole)}%" if whole else "—"


def card(label, value, href=None, note=None, level=None, trend=None):
    return {
        "label": label,
        "value": value,
        "href": href,
        "note": note,
        "level": level,
        "trend": trend,
    }


def range_name(value: str, default: str = dashboard_reads.DEFAULT_RANGE) -> str:
    return value if value in dashboard_reads.HOURS else default


def trend_chart(series: dict, previous: dict | None = None, links: bool = True) -> dict:
    chart = {
        "kind": "stacked",
        "labels": series["labels"],
        "series": [
            {"name": labels.OUTCOME_BUCKET[b], "data": series[b], "decision": b}
            for b in dashboard_reads.BUCKETS
        ],
    }
    if previous:
        chart["previous"] = previous["total"]
    if links and series["unit"] == "day":
        chart["links"] = [f"/ledger?since={d}&until={d}" for d in series["days"]]
    return chart


def reason_donut(reasons: list[dict], blocked: int) -> dict:
    merged: dict[str, int] = {}
    for r in reasons:
        name = labels.outcome_reason(r["code"])
        merged[name] = merged.get(name, 0) + r["n"]
    items = [
        {"name": name, "value": n, "href": "/ledger?result=deny"}
        for name, n in sorted(merged.items(), key=lambda kv: -kv[1])[:8]
    ]
    rest = blocked - sum(i["value"] for i in items)
    if rest > 0:
        items.append({"name": "기타", "value": rest, "href": "/ledger?result=deny"})
    return {"kind": "donut", "items": items}


# --- 대시보드 -------------------------------------------------------------------------------


def dashboard_cards(o, series, previous, coverage, hours):
    total, blocked = sum(series["total"]), sum(series["block"])
    before, blocked_before = sum(previous["total"]), sum(previous["block"])
    if total >= 5 and before >= 5:
        rate_note = f"전 기간 대비 {100 * blocked / total - 100 * blocked_before / before:+.0f}%p"
    else:
        rate_note = f"호출 {total}건 중 {blocked}건" if total else "호출 없음"
    # 승인 대기·경보는 위의 「지금 처리할 일」에서 한 번만 보인다.
    return [
        card(
            "차단률",
            percent(blocked, total),
            "/ledger?result=deny",
            rate_note,
        ),
        card(
            f"호출 수({RANGE_BY_HOURS.get(hours, '')})",
            total,
            "/ledger",
            f"전 기간 {before}" if before else None,
        ),
        card(
            "적용 엔드포인트",
            percent(coverage["managed"], coverage["total"]),
            "/endpoints",
            f"{coverage['managed']}/{coverage['total']}대" if coverage["total"] else None,
        ),
    ]


def status_dots(o, workers, zone):
    def stamp(value):
        return Status(local_time(value, zone), "ok") if value else Status("기록 없음", "wait")

    dots = []
    workers, stale = control_status.split_live_workers(workers)
    unverified = sum(1 for w in workers if not w["passed"])
    if workers:
        verified = len(workers) - unverified
        dots.append(
            {
                "name": "집행 처리기",
                "status": Status(
                    (
                        f"{verified}/{len(workers)} 정상"
                        if not unverified
                        else f"{unverified}개 확인 불가"
                    )
                    + (f" · 이전 실행 {stale}개" if stale else ""),
                    "error" if unverified else "ok",
                ),
                "title": "",
            }
        )
        # 같은 LiteLLM이 워커마다 반복되므로 판본·등급이 같은 것끼리 한 줄로 합친다.
        # 복제본마다 판본이 다르면(업그레이드 중 등) 서로 다른 줄로 모두 보인다.
        distinct: dict[tuple, dict] = {}
        for w in workers:
            x = w["litellm"]
            if x:
                key = (x.get("version"), x.get("grade"), x.get("tested"),
                       tuple(x.get("missing") or ()))
                distinct.setdefault(key, x)
        for x in reversed(list(distinct.values())):
            dots.insert(
                0,
                {
                    "name": "LiteLLM",
                    "status": labels.litellm_badge(x),
                    "title": labels.litellm_missing(x),
                },
            )
    dots.append({"name": "원장 봉인", "status": stamp(o["last_seal"]), "title": ""})
    dots.append({"name": "내보내기", "status": stamp(o["last_export"]), "title": ""})
    late = o["unhandled_jobs"]
    if o["jobs_failed"]:
        queue = Status(f"실패 {o['jobs_failed']}", "error")
    elif late:
        queue = Status(f"지연 {late}", "error")
    else:
        queue = Status(f"대기 {o['jobs_pending']}", "ok")
    longest = f"최장 대기 {span(o['unhandled_oldest_seconds'])}" if late else ""
    dots.append({"name": "작업", "status": queue, "title": longest})
    return dots


def todo_items(actor: Actor, o: dict, wait: dict) -> list[dict]:
    """「지금 처리할 일」: 0건은 빼고 항목마다 해당 화면(필터 적용)으로 보낸다. 중복 없음."""
    conn, instance = actor.conn, actor.instance
    out: list[dict] = []

    def add(count, text, href, level="warn", why=None):
        if count:
            out.append({"text": text.format(n=count), "href": href, "level": level, "why": why})

    alerts = o["alerts"]
    add(
        alerts.get("critical", 0) + alerts.get("high", 0), "치명·높음 경보 {n}건",
        "/alerts?status=open", "error" if alerts.get("critical") else "warn",
    )
    view = endpoint_view(endpoint_kits.installs(conn, instance), [], datetime.now(UTC))
    add(view["count"].get("violation", 0), "격리 위반 PC {n}대",
        "/endpoints?tab=installs&state=violation", "error")
    add(view["count"].get("stale", 0), "보고 끊긴 PC {n}대", "/endpoints?tab=installs&state=stale")
    if actor.role in ("admin", "approver"):
        waiting = (o["pending_calls"] + o["pending_servers"] + o.get("pending_holds", 0)
                   + o["reapproval"])
        slow = (wait["average_seconds"] or 0) >= SLOW_WAIT_SECONDS
        add(
            waiting, "승인 대기 신청 {n}건", "/approvals", "error" if slow else "warn",
            f"호출 {o['pending_calls']} · MCP 서버 {o['pending_servers']}"
            f" · 예외 {o.get('pending_holds', 0)} · 갱신 {o['reapproval']}",
        )
        add(len(access_request_service.pending(conn, instance)), "권한 요청 {n}건",
            "/approvals?tab=access")
        # 승인 센터에 이미 올라온 서버의 신청은 위 「승인 대기」에서 센다.
        intakes = fetchone(
            conn,
            "SELECT count(*) AS n FROM mint.intakes i WHERE i.instance_id = %s"
            " AND i.status IN ('received', 'checking', 'passed', 'indeterminate')"
            " AND i.revision_of IS NULL"
            " AND NOT EXISTS (SELECT 1 FROM mint.servers s WHERE s.instance_id = i.instance_id"
            " AND s.server_id = i.server_id AND s.status = 'awaiting_approval')",
            (instance,),
        )
        add(intakes["n"], "도입 신청 검토 {n}건", "/intakes")
        revisions = fetchone(
            conn,
            "SELECT count(*) AS n FROM mint.intakes WHERE instance_id = %s"
            " AND revision_of IS NOT NULL AND status IN ('passed', 'indeterminate')",
            (instance,),
        )
        add(revisions["n"], "판 갱신 검토 {n}건", "/intakes?kind=revision")
    if actor.role == "admin":
        signup = fetchone(
            conn,
            "SELECT count(*) AS n FROM mint.signup_requests WHERE instance_id = %s"
            " AND status = 'pending' AND decided_at IS NULL",
            (instance,),
        )
        add(signup["n"], "가입 요청 {n}건", "/signup-requests")
    return out


@router.get("/")
def dashboard(
    request: Request,
    range_value: str = Query(dashboard_reads.DEFAULT_RANGE, alias="range"),
    actor: Actor = Depends(page_actor),
):
    name = range_name(range_value)
    hours = dashboard_reads.hours_of(name)
    zone, conn, instance = actor.config.time_zone, actor.conn, actor.instance
    o = reads.overview(conn, instance, sorted(jobs.HANDLERS), zone)
    workers = control_status.enforcement_states(actor.ctx)
    series = dashboard_reads.decision_series(conn, instance, hours, zone)
    previous = dashboard_reads.decision_series(conn, instance, hours, zone, shift=hours)
    wait = dashboard_reads.pending_wait(conn, instance)
    metrics = approval_metrics.collect(
        conn, instance, name if name in approval_metrics.RANGES else "24h", zone
    )
    top = dashboard_reads.top_servers(conn, instance, hours)
    order = ("critical", "high", "medium", "low")
    alert_bars = {
        "kind": "bars",
        "horizontal": True,
        "labels": [labels.ALERT_SEVERITY[k].text for k in order],
        "values": [o["alerts"].get(k, 0) for k in order],
        "links": [f"/alerts?status=open&severity={k}" for k in order],
    }
    month = usage_reader.build(
        conn, instance, server_names(actor.config.litellm_admin), "month",
    )
    latency = dashboard_reads.latency_series(conn, instance, hours, zone)
    cards = dashboard_cards(
        o, series, previous, dashboard_reads.endpoint_coverage(conn, instance), hours,
    )
    cards += [
        card("이번 달 호출", month["calls"], "/reports/usage"),
        card("이번 달 차단", month["blocked"], "/ledger?result=deny"),
        card(
            "MINT 판정 지연(중앙값·95%)",
            f"{latency['median']:g} · {latency['tail']:g} ms" if latency["count"] else "—",
            None,
            f"판정 {latency['count']}건" if latency["count"] else None,
        ),
    ]
    ctx = {
        "range": name,
        "ranges": choices("/", {}, "range", RANGES, name),
        "todo": todo_items(actor, o, wait),
        "cards": cards,
        "trend": trend_chart(series, previous),
        "trend_has_data": sum(series["total"]) > 0,
        "reasons": reason_donut(
            dashboard_reads.block_reasons(conn, instance, hours), sum(series["block"])
        ),
        "servers": {
            "kind": "bars",
            "horizontal": True,
            "labels": [r["server_id"] for r in top],
            "values": [r["calls"] for r in top],
            "links": [f"/ledger?server_id={quote(r['server_id'])}" for r in top],
        },
        "alert_bars": alert_bars,
        "alert_total": sum(alert_bars["values"]),
        "approval_cards": [
            card(
                "중앙 처리 시간",
                span(metrics["median_seconds"]),
                None,
                f"90%는 {span(metrics['p90_seconds'])} 이내" if metrics["p90_seconds"] else None,
            ),
            card("오늘 처리", dashboard_reads.decided_today(conn, instance, zone), "/approvals"),
            card(
                "들어온 승인 요청",
                metrics["opened"],
                None,
                f"사람 {metrics['approved_by_person']} · 규칙 {metrics['approved_by_rule']}",
            ),
        ],
        "approval_trend": {
            "kind": "bars",
            "labels": metrics["series"]["labels"],
            "values": metrics["series"]["values"],
        },
        "approval_has_data": sum(metrics["series"]["values"]) > 0,
        "latency_trend": {
            "kind": "lines",
            "labels": latency["labels"],
            "unit": "ms",
            "series": [
                {"name": "중앙값", "data": latency["p50"]},
                {"name": "95%", "data": latency["p95"]},
            ],
        },
        "latency_has_data": bool(latency["count"]),
        "dots": status_dots(o, workers, zone),
    }
    return render(request, "dashboard.html", ctx, actor=actor)


# --- 호출 기록 ------------------------------------------------------------------------------


def ledger_targets(row: dict, subject: dict) -> dict:
    if row["kind"] != "decision_evaluated" or row["result"] not in ("allow", "deny", "stop"):
        return {}
    if not row.get("server_id"):
        return {}
    payload = row.get("payload") or {}
    return {
        "tool": payload.get("tool"),
        "user": subject.get("principal_id") if subject.get("principal_type") == "user" else None,
    }


LEDGER_KEEP = (
    "since", "until", "kind", "actor", "server_id", "result", "ref", "invocation", "range",
)


def ledger_back(text: str, **extra: str) -> str:
    """차단 뒤 돌아갈 호출 기록 주소. 걸어 둔 조건만 남기고 다른 값은 버린다."""
    kept = [(k, v) for k, v in parse_qsl(text) if k in LEDGER_KEEP and v]
    query = urlencode([*kept, *extra.items()])
    return f"/ledger?{query}" if query else "/ledger"


@router.post("/ledger/{event_id}/block")
def block_from_ledger(event_id: str, request: Request, target: str = Form(...),
                      back: str = Form(""), actor: Actor = Depends(page_actor)):
    made: list[str] = []

    def action():
        row = dashboard_reads.event(actor.conn, actor.instance, str(UUID(event_id)))
        if row is None:
            raise AdminError(AdminCode.NOT_FOUND, "기록을 찾을 수 없습니다.")
        subject = fetchone(
            actor.conn, "SELECT subject FROM mint.events WHERE instance_id = %s AND event_id = %s",
            (actor.instance, event_id),
        )["subject"] or {}
        targets = ledger_targets(row, subject)
        if target not in ("tool", "user") or not targets.get(target):
            raise ControlError("차단할 대상을 확인할 수 없습니다.")
        sid = row["server_id"]
        made.append(denial_service.deny(
            actor.ctx, scope_type="server" if target == "tool" else "user",
            scope_id=sid if target == "tool" else targets["user"], server_id=sid,
            tools=[targets["tool"]] if target == "tool" else None,
            reason="호출 기록에서 관리자 차단", org_id=None,
        ))

    result = act(actor, action, "denied", "/ledger",
                 lambda **kw: render(request, "error.html", {
                     **kw, "title": "차단 처리 확인", "message": kw["error"],
                     "back_href": "/ledger", "back_name": "호출 기록",
                     "reference": actor.request_id,
                 }, actor=actor, status=kw["status"]))
    if made:  # 결과 띠의 「되돌리기」가 이 차단을 가리킨다
        return RedirectResponse(ledger_back(back, denial=str(made[0])), status_code=303)
    return result


@router.post("/ledger/denials/{denial_id}/undo")
def undo_block(denial_id: str, request: Request, state_version: int = Form(...),
               back: str = Form(""), actor: Actor = Depends(page_actor)):
    def action():
        denial_service.lift(
            actor.ctx, str(UUID(denial_id)), expected_version=state_version
        )

    return act(actor, action, "lifted", ledger_back(back),
               lambda **kw: render(request, "error.html", {
                   **kw, "title": "차단 해제 확인", "message": kw["error"],
                   "back_href": "/ledger", "back_name": "호출 기록", "reference": actor.request_id,
               }, actor=actor, status=kw["status"]))


def ledger_reason(row: dict) -> str | None:
    """막힌 호출 행의 사유. 호출자가 보는 첫 줄과 같은 낱말을 쓴다(없으면 사유 이름)."""
    if row["kind"] != "decision_evaluated" or row.get("result") not in ("deny", "stop"):
        return None
    payload = row.get("payload") or {}
    code = (payload.get("stop") or {}).get("reason_code") or next(
        (f.get("reason_code") for f in payload.get("findings") or [] if f.get("reason_code")), ""
    )
    if not code:
        return None
    try:
        family, _ = parse_reason_code(code)
    except ValueError:
        return labels.outcome_reason(code)
    return REASON_EXPLANATIONS.get(family) or labels.outcome_reason(code)


def undo_band(actor: Actor, denial: str) -> dict | None:
    """방금 건 차단의 「되돌리기」 띠. 이미 풀렸거나 만든 사람이 아니어도 풀 수 있는 역할만 본다."""
    if not denial or not can(actor, "denial lift"):
        return None
    try:
        key = str(UUID(denial))
    except ValueError:
        return None
    return fetchone(
        actor.conn,
        "SELECT id, server_id, tools, state_version FROM mint.denials WHERE instance_id = %s"
        " AND id = %s AND lifted_at IS NULL",
        (actor.instance, key),
    )


def ledger_cards(series, previous):
    total, blocked = sum(series["total"]), sum(series["block"])
    before, blocked_before = sum(previous["total"]), sum(previous["block"])
    surge = (
        total >= 5 and before >= 5 and 100 * blocked / total - 100 * blocked_before / before >= 20
    )
    return [
        card(
            "호출 수", total, None, f"이전 기간 {before}" if before else None, None, series["total"]
        ),
        card(
            "차단",
            blocked,
            "/ledger?result=deny",
            percent(blocked, total) if total >= 5 else None,
            "danger" if surge else None,
        ),
        card("승인 필요", sum(series["approve"]), None),
    ]


def _spend_records(config, payload) -> list[dict]:
    """호출 기록 상세에 보일 LiteLLM 지출 기록의 MINT 기록. 켜지 않았거나 못 읽으면 빈 목록."""
    call_id = payload.get("litellm_call_id") if isinstance(payload, dict) else None
    if not (config.spend_lookup and config.litellm_admin and isinstance(call_id, str) and call_id):
        return []
    try:
        rows = config.litellm_admin.spend_guardrail(call_id)
        return [{"label": labels.SPEND_OUTCOME.get(r.get("outcome"), "기록됨")} for r in rows]
    except Exception:
        return []


def person_labels(actor: Actor, ids: set) -> dict[str, str]:
    """주체 식별자 -> 명부의 이메일. 명부에 있는 사람만 담는다."""
    ids = {i for i in ids if i}
    if not ids:
        return {}
    emails = {
        r["user_id"]: r["email"] for r in fetchall(
            actor.conn,
            "SELECT user_id, email FROM mint.directory_users WHERE instance_id = %s"
            " AND user_id = ANY(%s) AND email IS NOT NULL",
            (actor.instance, list(ids)),
        )
    }
    return emails


@router.get("/ledger")
def ledger(
    request: Request,
    since: str = "",
    until: str = "",
    kind: str = "",
    actor_name: str = Query("", alias="actor"),
    server_id: str = "",
    result: str = "",
    ref: str = "",
    invocation: str = "",
    range_value: str = Query("", alias="range"),
    open_id: str = Query("", alias="open"),
    denial: str = "",
    page: int = 1,
    actor: Actor = Depends(page_actor),
):
    zone = actor.config.zone

    def day(text: str, end: bool = False) -> datetime | None:
        if not text:
            return None
        parsed = datetime.fromisoformat(text)
        parsed = parsed.replace(tzinfo=zone) if parsed.tzinfo is None else parsed.astimezone(zone)
        return (parsed + timedelta(days=1)) if end and "T" not in text else parsed

    error = None
    bad_filter = False
    try:
        begin, finish = day(since), day(until, end=True)
    except ValueError:
        begin = finish = None
        since = until = ""
        error = "날짜는 연-월-일 형식으로 입력하십시오."
    try:
        invocation_id = str(UUID(invocation)) if invocation else None
    except ValueError:
        invocation_id, invocation = None, ""
        error = "호출 식별자 형식이 올바르지 않습니다."
        bad_filter = True
    now = datetime.now(zone)
    first = now - timedelta(days=reads.LEDGER_DEFAULT_DAYS)
    picked = range_value if range_value in dashboard_reads.HOURS and not begin else ""
    if not picked and not (range_value or begin or ref.strip() or invocation_id):
        picked = LEDGER_DEFAULT_RANGE  # 처음 열면 최근 24시간
    if picked:
        start = now - timedelta(hours=dashboard_reads.hours_of(picked))
    else:
        start = begin or first.replace(hour=0, minute=0, second=0, microsecond=0)
    ref = ref.strip()
    try:
        if ref:
            reads.parse_ref(ref)
    except ValueError:
        ref = ""
        error = "판정 참조 형식이 올바르지 않습니다."
        bad_filter = True
    # 판정 참조로 찾을 때 기간을 바꾸지 않았다면 기간 제한 없이 찾는다.
    unbounded = bool(ref) and (not begin or since == first.strftime("%Y-%m-%d"))
    rows = reads.ledger(
        actor.conn,
        actor.instance,
        since=None if unbounded else start,
        until=finish,
        kind=kind or None,
        actor=actor_name or None,
        server_id=server_id or None,
        result=result or None,
        ref=ref or None,
        page=page,
        invocation_id=invocation_id,
        peek=True,
    )
    more = len(rows) > reads.PAGE_SIZE
    rows = [] if bad_filter else rows[: reads.PAGE_SIZE]  # 잘못된 조건이면 표를 비운다
    subjects = {
        str(r["event_id"]): r["subject"] or {} for r in fetchall(
            actor.conn,
            "SELECT event_id, subject FROM mint.events WHERE instance_id = %s"
            " AND event_id = ANY(%s::uuid[])",
            (actor.instance, [r["event_id"] for r in rows]),
        )
    } if rows else {}
    for row in rows:
        row["targets"] = ledger_targets(row, subjects.get(str(row["event_id"]), {}))
        row["reason_text"] = ledger_reason(row)
    more = more and not bad_filter
    filters = reads.ledger_filters(actor.conn, actor.instance)
    people = person_labels(actor, {r["actor"] for r in rows} | set(filters["actors"]))
    query = {
        "since": since,
        "until": until,
        "kind": kind,
        "actor": actor_name,
        "server_id": server_id,
        "result": result,
        "ref": ref,
        "invocation": invocation,
    }
    params = {**query, "range": picked}
    qs = urlencode({k: v for k, v in params.items() if v})
    # 내보내기는 화면과 같은 조건(해석된 시작·끝 시각 포함)으로 받는다.
    exported = {
        "since": None if unbounded else start.isoformat(),
        "until": finish.isoformat() if finish else None,
        "kind": kind, "actor": actor_name, "server_id": server_id, "result": result,
        "ref": ref, "invocation": invocation_id,
    }
    export_qs = urlencode({k: v for k, v in exported.items() if v})
    # 시간대 차트는 지금까지의 같은 길이 기간이다. 날짜를 직접 정했으면 그 날짜부터 지금까지다.
    if picked:
        hours = dashboard_reads.hours_of(picked)
    elif begin:
        hours = dashboard_reads.since_hours(start, now)
    else:
        hours = dashboard_reads.hours_of(dashboard_reads.DEFAULT_RANGE)
    current = picked or ("" if begin else dashboard_reads.DEFAULT_RANGE)
    conn, instance, name = actor.conn, actor.instance, actor.config.time_zone
    # 카드·차트도 표와 같은 조건(주체·서버·결과·호출)을 따른다
    cond = {"actor": actor_name, "server_id": server_id, "result": result,
            "invocation_id": invocation_id}
    series = dashboard_reads.decision_series(conn, instance, hours, name, **cond)
    previous = dashboard_reads.decision_series(conn, instance, hours, name, shift=hours, **cond)
    blocked = sum(series["block"])
    shown = None
    if open_id:
        try:
            shown = dashboard_reads.event(conn, instance, str(UUID(open_id)))
        except ValueError:
            shown = None
        if shown is None:
            raise AdminError(AdminCode.NOT_FOUND, "기록을 찾을 수 없습니다.")
        day_text = f"{shown['inserted_at'].astimezone(zone):%Y-%m-%d}"
        shown["same_call"] = (
            f"/ledger?{urlencode({'invocation': shown['invocation_id'], 'since': day_text})}"
            if shown.get("invocation_id")
            else None
        )
        shown["spend_records"] = _spend_records(actor.config, shown.get("payload"))
        people = person_labels(actor, {shown["actor"]})
    ctx = {
        "rows": rows,
        "more": more,
        "filters": filters,
        "people": people,
        "q": query,
        "start": start,
        "start_day": start.strftime("%Y-%m-%d"),
        "page": page,
        "servers": [s["server_id"] for s in reads.servers(actor.conn, actor.instance)],
        "error": error,
        "qs": qs,
        "export_qs": export_qs,
        "range": current,
        "ranges": choices("/ledger", params, "range", RANGES, current),
        "results": choices(
            "/ledger", params, "result",
            [("deny", "차단"), ("", "전체"), *(
                (k, v) for k, v in labels.RESULT_FILTER.items() if k != "deny"
            ), ("error", "오류")],
            result,
        ),
        "cards": ledger_cards(series, previous),
        "trend": trend_chart(series, previous),
        "trend_has_data": sum(series["total"]) > 0,
        "reasons": reason_donut(
            dashboard_reads.block_reasons(conn, instance, hours, **cond), blocked
        ),
        "ev": shown,
        "views": choices(
            "/ledger", params, "kind",
            [("", "전체 기록"), ("decision_evaluated", "호출 판정")], kind,
        ),
        "undo": undo_band(actor, denial),
        "back": qs,
    }
    return render(request, "ledger.html", ctx, actor=actor, status=400 if error else 200)


# --- 경보 -----------------------------------------------------------------------------------


def alerts_page(
    request: Request,
    actor: Actor,
    q: dict[str, str],
    page: int = 1,
    open_id: str = "",
    error=None,
    status=200,
):
    rows = reads.alerts(
        actor.conn,
        actor.instance,
        status=q["status"],
        severity=q["severity"],
        kind=q["kind"],
        server_id=q["server_id"],
        page=page,
    )
    zone = actor.config.time_zone
    for row in rows:
        row["summary"] = alert_view.summary(row["kind"], row["subject"])
        row["operational"] = row["kind"] in alert_view.OPERATIONAL
    qs = urlencode({k: v for k, v in q.items() if v})
    stats = dashboard_reads.alert_stats(actor.conn, actor.instance)
    order = ("critical", "high", "medium", "low")
    ctx = {
        "rows": rows,
        "page": page,
        "zone": zone,
        "qs": qs,
        "error": error,
        "filters": reads.alert_filters(actor.conn, actor.instance),
        "q": q,
        "statuses": choices(
            "/alerts",
            q,
            "status",
            [("", "전체"), *((k, v.text) for k, v in labels.ALERT_STATUS.items())],
            q["status"],
        ),
        "severities": choices(
            "/alerts",
            q,
            "severity",
            [("", "전체"), *((k, labels.ALERT_SEVERITY[k].text) for k in order)],
            q["severity"],
        ),
        "cards": [
            card(
                labels.ALERT_SEVERITY[k].text,
                stats["severity"].get(k, 0),
                f"/alerts?status=open&severity={k}",
                None,
                "danger"
                if k == "critical" and stats["severity"].get(k)
                else ("wait" if k == "high" and stats["severity"].get(k) else None),
            )
            for k in order
        ]
        + [card("가장 오래 열린 경보", span(stats["oldest_seconds"]), "/alerts?status=open")],
        "kinds": {
            "kind": "bars",
            "horizontal": True,
            "labels": [labels.pick(labels.ALERT_KIND, r["kind"]) for r in stats["kinds"]],
            "values": [r["n"] for r in stats["kinds"]],
            "links": [f"/alerts?status=open&kind={r['kind']}" for r in stats["kinds"]],
        },
        "stats": stats,
    }
    if open_id:
        try:
            row = reads.alert(actor.conn, actor.instance, str(UUID(open_id)))
        except ValueError:
            row = None
        if row is None:
            raise AdminError(AdminCode.NOT_FOUND, "경보를 찾을 수 없습니다.")
        ctx.update(
            a=row,
            summary=alert_view.summary(row["kind"], row["subject"]),
            operational=row["kind"] in alert_view.OPERATIONAL,
            fields=alert_view.subject_rows(row["subject"], zone),
            link=alert_view.link(row["kind"], row["subject"]),
        )
    return render(request, "alerts.html", ctx, actor=actor, status=status)


@router.get("/alerts")
def alerts_list(
    request: Request,
    status: str = "",
    severity: str = "",
    kind: str = "",
    server_id: str = "",
    page: int = 1,
    open_id: str = Query("", alias="open"),
    actor: Actor = Depends(page_actor),
):
    q = {"status": status, "severity": severity, "kind": kind, "server_id": server_id}
    return alerts_page(request, actor, q, page, open_id)


@router.post("/alerts/{alert_id}/acknowledge")
def alert_acknowledge(alert_id: str, request: Request, actor: Actor = Depends(page_actor)):
    empty = {"status": "", "severity": "", "kind": "", "server_id": ""}
    return act(
        actor,
        lambda: alert_service.acknowledge(actor.ctx, alert_id),
        "alert_acknowledged",
        f"/alerts?open={alert_id}",
        lambda **kw: alerts_page(request, actor, empty, 1, alert_id, **kw),
    )


# --- 정책 -----------------------------------------------------------------------------------


def policy_page(request: Request, actor: Actor, error=None, status=200):
    name = range_name(request.query_params.get("range", ""))
    hours = dashboard_reads.hours_of(name)
    shadow = reads.policy_shadow(actor.conn, actor.instance)
    active = audit_report.active_policy(actor)
    rules = (active["catalog"] or {}).get("rules", [])
    # 활성 판본이 없을 때만 배포판 이름을 참조한다. 검증에 실패한 조직 판본은 대체하지 않는다.
    names_from = rules
    if active["state"] == "none":
        source = actor.config.policy_source
        catalog = audit_report.load_catalog(source.root if source else None)
        names_from = (catalog or {}).get("rules", [])
    setting = reads.settings(actor.conn, actor.instance)
    totals = dashboard_reads.decision_totals(actor.conn, actor.instance, hours)
    ceiling = actor.config.control.mode_ceiling.value
    cards = [
        card("판정", totals["total"], "/ledger"),
        card("차단", totals["block"], "/ledger?result=deny"),
        card("승인 필요", totals["approve"], None),
        card(
            "모드",
            labels.pick(labels.MODE, setting["mode"]) if setting else "—",
            None,
            f"환경 상한 {labels.pick(labels.MODE, ceiling)}",
        ),
    ]
    tiles = None
    if shadow:
        t, st = shadow["totals"], shadow["stats"]
        tiles = [
            card(
                "허용에서 차단",
                t["allow_to_deny"],
                None,
                f"평가 {st['evaluated']}건",
                "danger" if t["allow_to_deny"] else None,
            ),
            card("차단에서 허용", t["deny_to_allow"], None),
            card("그 밖의 변경", t["other"], None),
            card(
                "평가 오류",
                st["errors"],
                None,
                f"건너뜀 {st['skipped']}건",
                "wait" if st["errors"] else None,
            ),
        ]
    ctx = {
        "active_policy": active,
        "active_rules": rules,
        "versions": reads.policy_versions(actor.conn, actor.instance),
        "shadow": shadow,
        "shadow_day": shadow and f"{shadow['set_at'].astimezone(actor.config.zone):%Y-%m-%d}",
        "s": setting,
        "ceiling": ceiling,
        "blocked_24h": dashboard_reads.decision_totals(actor.conn, actor.instance, 24)["block"],
        "error": error,
        "range": name,
        "ranges": choices("/policy", {}, "range", RANGES, name),
        "cards": cards,
        "tiles": tiles,
        "effect": dashboard_reads.policy_effect(actor.conn, actor.instance, hours),
        "names": {r["id"]: r["description"] for r in names_from if r.get("description")},
    }
    return render(request, "policy.html", ctx, actor=actor, status=status)


@router.get("/policy")
def policy(request: Request, actor: Actor = Depends(page_actor)):
    return policy_page(request, actor)


@router.post("/policy/shadow/apply")
def apply_shadow(request: Request, version: str = Form(...), actor: Actor = Depends(page_actor)):
    def action():
        source = actor.config.policy_source
        if source is None:
            raise ControlError("이 콘솔에서는 정책 판본을 적용할 수 없습니다.")
        policy_service.activate(actor.ctx, actor.config.database_url, version, source)

    return act(
        actor, action, "policy_applied", "/policy", lambda **kw: policy_page(request, actor, **kw)
    )


@router.post("/policy/shadow/cancel")
def cancel_shadow(request: Request, actor: Actor = Depends(page_actor)):
    return act(
        actor,
        lambda: policy_service.shadow_cancel(actor.ctx),
        "shadow_cancelled",
        "/policy",
        lambda **kw: policy_page(request, actor, **kw),
    )


@router.post("/policy/mode")
def set_mode(
    request: Request,
    mode: str = Form(...),
    state_version: int = Form(...),
    actor: Actor = Depends(page_actor),
):
    return act(
        actor,
        lambda: settings_service.set_mode(
            actor.ctx, Mode(mode), actor.config.control.mode_ceiling, expected_version=state_version
        ),
        "mode_set",
        "/policy",
        lambda **kw: policy_page(request, actor, **kw),
    )

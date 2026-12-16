"""화면 표시 규칙: 한국어 표시명, 조직 시간대, 키보드 이동, 대비. 데이터베이스가 필요 없다."""

import re
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import pytest

from mint_litellm.console import labels
from mint_litellm.console.core import ConsoleConfig
from mint_litellm.console.templating import MENU, STAFF_MENU, local_time, templates
from mint_litellm.control import alerts, sync_state
from mint_litellm.control.errors import ControlError
from mint_litellm.control.services import intakes
from mint_litellm.types.events import EventKind

CONSOLE = Path(__file__).parents[3] / "src" / "mint_litellm" / "console"
Y = "2026-"
ENV = {
    "MINT_DATABASE_URL": "postgresql://x/y", "MINT_LITELLM_URL": "http://x",
    "MINT_EXPORT_DIR": "/tmp/x", "MINT_EXPORT_HMAC_KEY": "A" * 43,
}


def render(name: str, **context) -> str:
    actor = SimpleNamespace(
        csrf="t", role="admin", user_id="u", session=SimpleNamespace(operator_name="n"),
    )
    base = {"actor": actor, "path": "/ledger", "notice": None, "error": None, "zone_label": "z"}
    return templates.get_template(name).render({**base, **context})


def endpoints_html(rows, **context) -> str:
    """엔드포인트 화면. 첫 줄의 드로어를 연 상태로 그린다."""
    from mint_litellm.console.pages.endpoints_admin import STATES, VIOLATIONS, endpoint_view

    view = endpoint_view(rows, [], datetime(2026, 11, 4, tzinfo=UTC))
    return render(
        "endpoints.html", **view, tab="installs", state="", STATES=STATES, VIOLATIONS=VIOLATIONS,
        selected=view["rows"][0] if rows else None, **context,
    )


def ledger_html(rows=(), **context) -> str:
    return render(
        "ledger.html", rows=list(rows), filters={"kinds": ["decision_evaluated"], "actors": [
            "intake_run", "worker", "acc-1"]},
        q={k: "" for k in ("since", "until", "kind", "actor", "server_id", "result")},
        start=datetime(2026, 11, 3, tzinfo=UTC), start_day=f"{Y}11-03", page=1,
        servers=["srv"], **context,
    )


# --- 표시명 -----------------------------------------------------------------------------------


def test_every_event_kind_has_a_korean_name():
    assert {k.value for k in EventKind} == set(labels.EVENT_KIND)
    assert all(re.search("[가-힣]", text) for text in labels.EVENT_KIND.values())


def test_system_actors_are_shown_with_korean_names():
    for name in (intakes.SYSTEM_ACTOR, alerts.AUTO_ACTOR, sync_state.ACTOR, "worker",
                 "session_verify", "contract-observer", "init", "bootstrap"):
        assert re.search("[가-힣]", labels.actor(name)), name
    assert labels.actor("acc-1") == "acc-1" and labels.actor(None) == "—"


def test_the_result_filter_has_one_option_per_name():
    assert len(set(labels.RESULT_FILTER.values())) == len(labels.RESULT_FILTER)
    assert set(labels.RESULT_FILTER) <= set(labels.RESULT)


def test_the_menu_is_grouped_and_never_says_drift():
    items = [item for _, group in MENU + STAFF_MENU for item in group]
    assert len(MENU) == 6 and len(items) == 22
    assert items.count(("/orgs", "조직", None)) == 1
    for _, text, _ in items:
        assert "드리프트" not in text


def test_no_screen_text_says_drift():
    for path in (CONSOLE / "templates").glob("*.html"):
        assert "드리프트" not in path.read_text(encoding="utf-8"), path.name


# --- 시간대 -----------------------------------------------------------------------------------


def test_times_are_shown_in_the_organisation_time_zone():
    moment = datetime(2026, 11, 3, 0, 4, tzinfo=UTC)
    assert local_time(moment) == f"{Y}11-03 09:04"
    assert local_time(moment, "UTC") == f"{Y}11-03 00:04"
    assert local_time(moment, "America/New_York") == f"{Y}11-02 19:04"
    assert local_time(moment.replace(tzinfo=None)) == f"{Y}11-03 09:04"
    assert local_time(f"{Y}11-03T00:04:00+00:00") == f"{Y}11-03 09:04"
    assert local_time(None) == "—" and local_time("") == "—"
    assert "UTC" not in local_time(moment)


def test_the_time_zone_defaults_to_seoul_and_can_be_set():
    assert ConsoleConfig.from_env(ENV).time_zone == "Asia/Seoul"
    assert ConsoleConfig.from_env({**ENV, "MINT_CONSOLE_TIME_ZONE": " UTC "}).time_zone == "UTC"
    with pytest.raises(ControlError, match="MINT_CONSOLE_TIME_ZONE"):
        ConsoleConfig.from_env({**ENV, "MINT_CONSOLE_TIME_ZONE": "Mars/Base"})


def test_a_template_renders_times_in_the_zone_of_the_app():
    row = {"inserted_at": datetime(2026, 11, 3, 0, 4, tzinfo=UTC), "kind": "org_created",
           "actor": "worker", "server_id": None, "result": None}
    html = ledger_html([row])
    assert f"{Y}11-03 09:04" in html and "UTC" not in html


# --- 원장 화면 --------------------------------------------------------------------------------


def test_the_ledger_shows_no_raw_values_or_identifier_column():
    row = {"inserted_at": datetime(2026, 11, 3, tzinfo=UTC), "kind": "alert_resolved",
           "actor": "intake_run", "server_id": "srv", "result": "stop",
           "source_key": "alert:01a1c4b3:2:alert_resolved"}
    html = ledger_html([row])
    assert "intake_run" in html  # 선택 값(value)으로만 남는다
    shown = re.sub(r"<[^>]+>", "\n", html)
    assert "intake_run" not in shown and "alert_resolved" not in shown
    assert "수용검증" in shown and "작업 실행기" in shown and "경보 해결" in shown
    assert "<code>" not in html and "alert:01a1c4b3" not in html
    assert "<th>키</th>" not in html and "조회 범위" not in html


def test_the_result_is_chosen_by_the_segments_not_a_second_select():
    html = ledger_html()
    assert '<select name="result"' not in html
    assert re.search(r'<input type="hidden" name="result" value="[^"]*">', html)


def test_the_ledger_filters_are_plain_controls_in_the_natural_tab_order():
    html = ledger_html()
    assert re.search(r'<input type="date" name="since"', html)
    assert re.search(r'<input type="date" name="until"', html)
    form = re.search(r"<form method=\"get\".*?</form>", html, re.S).group(0)
    assert "tabindex" not in form
    names = re.findall(r"<(?:input|select|button|a)\b[^>]*", form)
    assert [re.search(r'name="(\w+)"', n).group(1) for n in names[:7]] == [
        "range", "since", "until", "kind", "actor", "server_id", "result"]


def test_time_and_kind_cells_do_not_wrap():
    row = {"inserted_at": datetime(2026, 11, 3, tzinfo=UTC), "kind": "decision_evaluated",
           "actor": None, "server_id": None, "result": "allow", "event_id": "e1"}
    html = ledger_html([row])
    assert html.count('<td class="nowrap">') == 2
    cells = (f'<td class="nowrap"><a href="/ledger?open=e1">{Y}11-03 09:00</a></td>'
             '<td class="nowrap">호출 판정</td>')
    assert cells in html


# --- 모든 화면 공통 ---------------------------------------------------------------------------


def test_no_template_has_positive_tab_order_or_raw_code_cells_or_inline_style_and_handlers():
    allowed_code: set[str] = set()
    for path in (CONSOLE / "templates").glob("*.html"):
        text = path.read_text(encoding="utf-8")
        assert not re.search(r'tabindex="[1-9]', text), path.name
        assert not re.search(r'\sstyle="|\son[a-z]+="', text), path.name
        if path.name not in allowed_code:
            assert "<code>" not in text, path.name


def test_detail_screens_do_not_show_raw_codes():
    server = (CONSOLE / "templates" / "_server_tools.html").read_text(encoding="utf-8")
    assert "s.status }}</code>" not in server and "t.risk_grade }}" not in server
    intake = (CONSOLE / "templates" / "intake_detail.html").read_text(encoding="utf-8")
    assert "reason_code | blank" not in intake


def test_both_layouts_wrap_the_menu_for_full_height_and_show_the_time_zone():
    for name in ("base.html", "staff_base.html"):
        text = (CONSOLE / "templates" / name).read_text(encoding="utf-8")
        assert '<body class="shell"' in text and '<div class="menu">' in text
        assert "{{ zone_label }}" in text


# --- 대비 -------------------------------------------------------------------------------------


def luminance(color: str) -> float:
    channels = [int(color[i:i + 2], 16) / 255 for i in (1, 3, 5)]
    r, g, b = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in channels]
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def ratio(foreground: str, background: str) -> float:
    high, low = sorted((luminance(foreground), luminance(background)), reverse=True)
    return (high + 0.05) / (low + 0.05)


def test_every_text_color_has_at_least_4_5_contrast_on_every_surface():
    css = (CONSOLE / "static" / "console.css").read_text(encoding="utf-8")
    tokens = dict(re.findall(r"--([\w-]+):\s*(#[0-9a-f]{6});", css[:css.index("* { box-sizing")]))
    surfaces = [tokens[n] for n in ("bg", "bg-subtle", "hover", "accent-soft", "danger-soft",
                                    "ok-soft")]
    for name in ("text", "muted", "placeholder", "accent", "ok", "wait", "danger", "off"):
        for surface in surfaces:
            assert ratio(tokens[name], surface) >= 4.5, (name, surface)
    for name in ("accent", "danger"):  # 단추 바탕 위의 글자
        assert ratio(tokens["on-accent"], tokens[name]) >= 4.5, name


def test_the_decided_badge_is_readable():
    css = (CONSOLE / "static" / "console.css").read_text(encoding="utf-8")
    tokens = dict(re.findall(r"--([\w-]+):\s*(#[0-9a-f]{6});", css))
    assert labels.INTAKE["decided"].level == "off"
    assert ".badge.off { color: var(--off); }" in css
    assert ratio(tokens["off"], tokens["bg"]) >= 4.5


def test_the_endpoint_install_screens_show_korean_states_only():
    rows = [
        {"user_id": "u1", "team_id": "team-a", "state": state, "claude_version": None,
         "mcp_servers": ["srv"], "issued_at": datetime(2026, 11, 3, tzinfo=UTC),
         "reported_at": None}
        for state in ("managed", "user", "pending", "removed", "revoked")
    ]  # fmt: skip
    pages = {
        "endpoints.html": endpoints_html(rows),
        "staff_endpoint.html": render("staff_endpoint.html", rows=rows, active=True),
    }
    for name, html in pages.items():
        for text in ("관리형", "관리되지 않음", "보고 전", "제거됨", "연결 해제"):
            assert text in html, (name, text)
        for enum in ("managed", "pending", "removed", "revoked"):
            assert enum not in html, (name, enum)
        assert "team-a" in html
    assert "설치 명령 만들기" in render("staff_endpoint.html", rows=[], active=False)
    assert "설치 명령 만들기" in pages["staff_endpoint.html"]
    assert "./install.sh" not in pages["staff_endpoint.html"]


# --- 경보 화면 --------------------------------------------------------------------------------

ALERT_ID = "0197c0de-0000-7000-8000-000000000001"


def alert_row(**cols):
    row = {
        "id": ALERT_ID, "kind": "sync_divergence", "severity": "high", "status": "open",
        "subject": {"server_id": "srv", "reason": "registry_missing", "unknown_key": "x"},
        "first_at": datetime(2026, 11, 3, tzinfo=UTC), "last_at": datetime(2026, 11, 3, tzinfo=UTC),
        "count": 2, "acknowledged_by": None, "resolved_at": None, "server_id": "srv",
        "summary": "요약", "link": ("/servers/srv", "서버 상세"),
    }
    return {**row, **cols}


def alerts_html(rows=()):
    return render(
        "alerts.html", rows=list(rows), page=1,
        filters={"kinds": ["job_failed"], "servers": ["srv"]},
        q={k: "" for k in ("status", "severity", "kind", "server_id")},
    )


def test_every_raised_alert_kind_has_a_korean_name():
    import mint_litellm.control as control
    from mint_litellm.types.events import AlertKind

    found = set(re.findall(r'kind="([a-z_]+)"', "".join(
        p.read_text(encoding="utf-8") for p in Path(control.__file__).parent.rglob("*.py")
    )))
    found |= {k.value for k in AlertKind}
    found |= {"approval_recert_due", "approval_recert_held", "package_vulnerable",
              "package_vuln_due", "vuln_feed_unreachable",
              "dep_graph_unreachable"}
    assert found - {"exec", "deployment", "negative_state", "checkpoint"} <= set(labels.ALERT_KIND)
    assert all(re.search("[가-힣]", t) for t in labels.ALERT_KIND.values())


def test_the_alert_list_shows_korean_values_and_a_link():
    html = alerts_html([alert_row()])
    shown = re.sub(r"<[^>]+>", "\n", html)
    for raw in ("sync_divergence", "registry_missing", "open", "high"):
        assert raw not in shown
    assert "LiteLLM 설정 불일치" in shown and "높음" in shown and "열림" in shown
    assert f'href="/alerts?open={ALERT_ID}"' in html
    assert 'href="/servers/srv"' in alert_detail_html()
    assert "<code>" not in html and "<th>키</th>" not in html


def test_the_alert_list_has_an_empty_state():
    assert "조건에 맞는 경보가 없습니다" in alerts_html()


def alert_detail_html(status="open", role="admin", **cols):
    from mint_litellm.console import alert_view

    row = alert_row(status=status, **cols)
    actor = SimpleNamespace(csrf="t", role=role, session=SimpleNamespace(operator_name="n"))
    return render(
        "alerts.html", rows=[], page=1, qs="", actor=actor,
        filters={"kinds": [], "servers": []},
        q={k: "" for k in ("status", "severity", "kind", "server_id")},
        a=row, summary=alert_view.summary(row["kind"], row["subject"]),
        fields=alert_view.subject_rows(row["subject"], "Asia/Seoul"),
        link=alert_view.link(row["kind"], row["subject"]),
    )


def test_the_alert_drawer_is_labelled_without_raw_keys_or_json():
    html = alert_detail_html()
    shown = re.sub(r"<[^>]+>", "\n", html)
    assert "레지스트리에 없음" in shown and "unknown_key" not in shown
    assert "registry_missing" not in shown and "server_id" not in shown and "{" not in shown
    assert '/acknowledge"' in html


def test_acknowledge_is_only_offered_to_admins_on_open_alerts():
    assert "/acknowledge" not in alert_detail_html(role="viewer")
    assert "/acknowledge" not in alert_detail_html(status="acknowledged", acknowledged_by="kim")


def test_nested_subject_values_are_flattened_to_korean_lines():
    from mint_litellm.console import alert_view

    rows = dict(alert_view.subject_rows({
        "axes": {"exec": {"verdict": "widened", "added": ["a"], "removed": []}},
        "valid_until": "2026-11-03T00:00:00+00:00", "exploited": True,
        "packages": [{"ecosystem": "npm", "name": "x", "version": None}],
    }, "Asia/Seoul"))
    assert rows["축별 변화"] == ["실행: 판정: 확대, 추가: a, 제거: —"]
    assert rows["유효 기한"] == [f"{Y}11-03 09:00"] and rows["악용 확인"] == ["예"]
    assert rows["패키지"] == ["제공처: npm · 이름: x · 버전: —"]


def test_the_menu_has_the_alert_screen_with_a_badge_for_urgent_alerts():
    assert ("/alerts", "경보", "alerts") in [i for _, group in MENU for i in group]
    assert ">3</span>" in render("alerts.html", rows=[], page=1, badges={"alerts": 3},
                                 filters={"kinds": [], "servers": []},
                                 q={k: "" for k in ("status", "severity", "kind", "server_id")})


# --- 재발 방지 정적 검사 ----------------------------------------------------------------------

TEMPLATES = sorted((CONSOLE / "templates").glob("*.html"))
BANNED = {
    "파일 이름": re.compile(r"\.py\b"),
    "파일 줄 번호": re.compile(r"\.(?:py|sql|rego|md):\d+"),
    "개발 문구": re.compile("부분 구현|한계|" + "TO" + "DO|FIX" + "ME"),
    "국가·위치 입력": re.compile(
        r'name="[^"]*(?:국가|지역|거주|country|residen|location)[^"]*"', re.I
    ),
}
SENTENCE = re.compile(r"<(p|small)\b[^>]*>(.*?)</\1>", re.S)
# 40자를 넘는 설명 문장(빈 상태 제외)을 템플릿별로 이만큼까지만 허용한다. 화면을 정비하는 쪽에서
# 줄여 나가며, 늘리지는 못한다.
LONG_SENTENCE_ALLOWED = {
}


def long_sentences(text: str) -> int:
    count = 0
    for match in SENTENCE.finditer(text):
        plain = re.sub(r"\{[{%].*?[}%]\}|<[^>]+>", "", match.group(2)).strip()
        count += len(plain) > 40
    return count


@pytest.mark.parametrize("label", BANNED)
def test_no_template_shows_dev_text_file_locations_or_location_inputs(label):
    hits = [p.name for p in TEMPLATES if BANNED[label].search(p.read_text(encoding="utf-8"))]
    assert hits == [], f"{label}: {hits}"


def test_explanatory_sentences_do_not_grow():
    over = {}
    for path in TEMPLATES:
        found = long_sentences(path.read_text(encoding="utf-8"))
        if found > LONG_SENTENCE_ALLOWED.get(path.name, 0):
            over[path.name] = found
    assert over == {}


def test_css_colours_live_in_tokens_only():
    css = (CONSOLE / "static" / "console.css").read_text(encoding="utf-8")
    first_rule = css.index("* { box-sizing")
    outside = css[first_rule:]
    assert re.findall(r"#[0-9a-fA-F]{3,8}\b", outside) == []
    for token in ("--row-h:", "--row-h-compact:", "--pad-card:", "--gap:", "--w-wide:"):
        assert token in css
    assert "color-scheme: light;" in css and "prefers-color-scheme: dark" not in css


def test_chart_kinds_and_shell_macros_exist():
    script = (CONSOLE / "static" / "console.js").read_text(encoding="utf-8")
    for kind in ("stacked", "donut", "bars"):
        assert re.search(rf"\b{kind}: function", script)
    macros = (CONSOLE / "templates" / "macros.html").read_text(encoding="utf-8")
    for name in ("kpi", "drawer", "tabs", "confirm_dialog", "filter_bar", "spark", "bullet",
                 "chart", "nav"):
        assert f"{{% macro {name}(" in macros


def test_shell_macros_render():
    from jinja2 import Environment, FileSystemLoader

    env = Environment(loader=FileSystemLoader(CONSOLE / "templates"), autoescape=True)
    env.filters["to_json"] = templates.env.filters["to_json"]
    env.globals.update(RANGES=(("24h", "24시간"),), ICONS={}, nav_active=lambda p, h: p == h)
    ui = env.get_template("macros.html").module
    assert "polyline" in str(ui.spark([1, 3, 2]))
    assert "bullet" in str(ui.bullet(3, 5))
    assert 'data-chart="' in str(ui.chart("donut", {"items": []}))
    assert "aria-current" in str(ui.tabs([("a", "가", 2)], "a", "/x"))
    assert "value" in str(ui.kpi("라벨", "1", href="/x", trend=[1, 2]))


def test_navigation_collapses_and_approval_tabs_precede_metrics(world):
    client = world.session_client("admin")
    html = client.get("/approvals").text
    assert 'id="sidebar" class="sidebar"' in html and 'data-sidebar-toggle' in html
    assert html.index('class="tabs"') < html.index("응답 대기 호출")


def test_templates_use_the_one_argument_join_filter():
    """콘솔 ``join`` 필터는 인자를 받지 않는다(구분자 고정). 인자를 주면 화면이 500이 된다."""
    import re
    from pathlib import Path

    folder = Path(__file__).resolve().parents[3] / "src/mint_litellm/console/templates"
    pattern = re.compile(r"\|\s*join\(")
    used = [p.name for p in folder.glob("*.html") if pattern.search(p.read_text("utf-8"))]
    assert used == []


def test_ai_tool_screens_show_korean_labels_and_the_four_pause_states():
    from mint_litellm.console.pages.endpoints_admin import STATES, VIOLATIONS
    from mint_litellm.control.endpoint_coverage import coverage_view

    at = datetime(2026, 11, 4, tzinfo=UTC)
    row = {
        "user_id": "u1", "team_id": None, "state": "managed", "key_alias": "mint-kit-a",
        "reported_at": at, "issued_at": at, "paused_at": at, "paused_ack": 1, "pause_gen": 1,
        "paused_ack_at": None, "claude_version": None, "mcp_servers": [],
        "ai_clients": [{"client": "claude_desktop", "coverage": "unmanaged"}],
        "plaintext_keys": [{"client": "cursor", "entry": "gh", "kind": "github", "where": "env"}],
        "offline_calls": [{"count": 2}, {"count": 1}], "group": "applied", "violations": set(),
        "pause_view": {"paused": True, "blocked_at": at, "received": None, "runner_at": None},
    }
    ai = coverage_view([row], [])
    common = dict(
        rows=[row], mcp=[], count={"applied": 1, "unapplied": 0, "stale": 0, "violation": 0},
        donut={}, bars={}, state="", STATES=STATES, VIOLATIONS=VIOLATIONS, kind="", ai=ai,
    )
    page = render("endpoints.html", **common, tab="ai-tools", selected=None,
                  client=ai["clients"][0])
    for text in ("Claude Desktop", "관리되지 않음", "연결 복구", "재개", "평문 키"):
        assert text in page, text
    detail = render("endpoints.html", **common, tab="installs", selected=row, client=None)
    for text in ("서버 차단", "수신 대기", "확인 전", "확인되지 않음", "장애 중 통과한 호출",
                 "3건", "환경 변수", "GitHub"):
        assert text in detail, text
    for enum in ("claude_desktop", "unmanaged", "github", "env<"):
        assert enum not in detail, enum


def test_the_staff_endpoint_screen_lists_tools_servers_and_keys():
    at = datetime(2026, 11, 4, tzinfo=UTC)
    install = {"key_alias": "mint-kit-a"}
    page = render(
        "staff_endpoint.html", active=True,
        rows=[{"user_id": "u", "team_id": None, "state": "managed", "claude_version": None,
               "mcp_servers": [], "issued_at": at, "reported_at": at, "gateway": False}],
        tools=[{"client": "cursor", "coverage": "pre_call", "connection": "failed",
                "restart_needed": False, "install": install},
               {"client": "windsurf", "coverage": "local_only", "connection": "hook",
                "restart_needed": True, "install": install}],
        servers=[{"name": "docs", "harness": "codex", "excluded": False, "ask": None},
                 {"name": "notes", "harness": "claude", "excluded": False,
                  "ask": {"purpose": "x", "sent_at": None, "intake": None}},
                 {"name": "git", "harness": "claude", "excluded": True,
                  "ask": {"purpose": None, "sent_at": None,
                          "intake": {"status": "checking", "decision": None}}}],
        keys=[{"client": "cursor", "entry": "gh", "kind": "openai", "where": "headers"}],
    )
    for text in ("연결 실패", "연결 복구", "새 세션부터 적용", "신청 대기", "검사 중",
                 "알림에서 제외", "알림에서 제외됨", "키 보관 방법 보기", "OpenAI", "헤더"):
        assert text in page, text
    assert 'name="purpose"' in page

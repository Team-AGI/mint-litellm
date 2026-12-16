"""소스 선언과 실제 실행 목록을 구분하고, 도구별로 근거를 표시한다."""

from mint_litellm.console import labels
from mint_litellm.console.pages.servers import review_tools
from mint_litellm.console.templating import templates
from mint_litellm.control.intake_checks import static_reviews, tool_review


def test_static_and_runtime_review_show_differences_and_escape_locations():
    declared = static_reviews(
        [
            {"name": "send_mail", "marker": True, "path": "<bad>.ts", "line": 8},
            {"name": "store", "path": "server.py", "line": 12},
        ]
    )
    actual = [
        tool_review("send_mail", ["recipient"], {}, False),
        tool_review("execute", ["command"], {}, False),
    ]
    static, runtime = review_tools(
        [
            {"check": "code_scan", "inputs": {"static_tools": declared}},
            {"check": "description_scan", "inputs": {"runtime_tools": actual}},
        ]
    )
    html = templates.env.get_template("_intake_tool_review.html").render(
        L=labels, static_tools=static, runtime_tools=runtime
    )
    for expected in (
        "소스 선언",
        "실행 목록",
        "위반",
        "참고",
        "POL-I-04",
        "POL-E-13",
        "외부 전송",
        "실행",
        "입력 이름 차이",
        "소스에서만 확인",
        "실행 목록에서만 확인",
        "&lt;bad&gt;.ts:8",
        "server.py:12",
    ):
        assert expected in html
    assert "<bad>" not in html


def test_unavailable_tool_listing_is_not_reported_as_a_mismatch():
    declared = static_reviews([{"name": "get", "path": "a.py", "line": 3}])
    static, runtime = review_tools([{"check": "code_scan", "inputs": {"static_tools": declared}}])
    assert not runtime and static[0]["comparison"] == "실행 목록 미확인"

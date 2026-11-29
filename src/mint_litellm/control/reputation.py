"""로컬 신청의 출처 평판: 패키지 발행 이력·출처 저장소·발행 증명과 OpenSSF Scorecard.

조회처는 deps.dev 형식 API(설정 ``MINT_DEPS_GRAPH_URL``, 의존 그래프와 같은 주소)이다.

- 패키지: ``GET /v3/systems/{npm|pypi}/packages/{이름}``(판본·발행 시각)
- 판본: ``.../versions/{판본}``(폐기 표시·발행 증명·출처 저장소)
- 저장소: ``GET /v3/projects/{github.com/소유자/저장소}``(Scorecard·별·포크)

신호 하나라도 있으면 「확인 필요」(판별 불가)로 두고 관리자가 결과를 보고 결정한다. 평판만으로
거절하지 않는다. 조회처가 응답하지 않아도 같은 「확인 필요」이고 다른 검사는 그대로 진행한다.
"""

import re
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote

import httpx

from mint_litellm.control.depgraph import SYSTEM, _quote_name
from mint_litellm.control.intake_checks import Outcome

METHOD = "reputation:deps.dev"
NEW_DAYS = 30
LOW_SCORE = 4.0
# 0~3점이면 따로 보이는 Scorecard 항목(유지 관리·코드 검토·위험한 워크플로·바이너리·토큰 권한)
WATCHED = ("Maintained", "Code-Review", "Dangerous-Workflow", "Binary-Artifacts",
           "Token-Permissions")
_REPO = re.compile(r"(?:git\+)?https?://(github\.com|gitlab\.com)/([^/\s]+)/([^/\s#?]+?)(?:\.git)?/?$")


def _project_of(url: str | None) -> str | None:
    match = _REPO.match(url or "")
    return f"{match[1]}/{match[2]}/{match[3]}".lower() if match else None


def _source_repo(doc: dict) -> str | None:
    """판본 응답에서 출처 저장소. 발행 증명(검증됨) > 출처 관계 > SOURCE_REPO 링크 순."""
    for a in doc.get("attestations") or []:
        if a.get("verified") and _project_of(a.get("sourceRepository")):
            return _project_of(a["sourceRepository"])
    for r in doc.get("relatedProjects") or []:
        if r.get("relationType") == "SOURCE_REPO":
            return str((r.get("projectKey") or {}).get("id") or "").lower() or None
    return next((_project_of(x.get("url")) for x in doc.get("links") or []
                 if x.get("label") == "SOURCE_REPO" and _project_of(x.get("url"))), None)


def _when(text: str | None) -> datetime | None:
    try:
        return datetime.fromisoformat(str(text).replace("Z", "+00:00"))
    except ValueError:
        return None


def collect(spec: dict, base: str, client: Callable[[], Any] | None = None,
            now: datetime | None = None) -> dict:
    """평판 자료를 모은다. 조회처가 응답하지 않으면 ``{"error": "REPUTATION_UNREACHABLE"}``."""
    now = now or datetime.now(UTC)
    index = spec.get("index")
    info: dict = {"signals": []}
    try:
        with (client or (lambda: httpx.Client(timeout=10)))() as http:
            def get(path: str) -> dict | None:
                response = http.get(base.rstrip("/") + path)
                if response.status_code == 404:
                    return None
                response.raise_for_status()
                return response.json()

            project = _project_of(spec.get("git"))
            if index in SYSTEM:
                name, version = str(spec.get("name") or ""), str(spec.get("version") or "")
                root = f"/v3/systems/{SYSTEM[index]}/packages/{_quote_name(index, name)}"
                info |= {"ecosystem": index, "package": name, "version": version}
                package = get(root)
                if package is None:
                    info["signals"].append("NO_RECORD")
                    return info
                dates = [d for d in (_when(v.get("publishedAt"))
                                     for v in package.get("versions") or []) if d]
                info["versions"] = len(package.get("versions") or [])
                if dates:
                    first = min(dates)
                    info["first_release"] = first.date().isoformat()
                    info["age_days"] = (now - first).days
                    if info["age_days"] < NEW_DAYS:
                        info["signals"].append("NEW_PACKAGE")
                release = get(f"{root}/versions/{quote(version, safe='')}") or {}
                info["provenance"] = any(a.get("verified")
                                         for a in release.get("attestations") or [])
                if release.get("isDeprecated"):
                    info["signals"].append("DEPRECATED_VERSION")
                project = _source_repo(release) or project
            if not project:
                info["signals"].append("NO_SOURCE_REPO")
                return info
            info["repo"] = project
            found = get(f"/v3/projects/{quote(project, safe='')}")
            if found is None:
                if index not in SYSTEM:  # 저장소 출처인데 조회처가 모르는 저장소
                    info["signals"].append("NO_RECORD")
                return info
            info["stars"] = found.get("starsCount")
            info["forks"] = found.get("forksCount")
            card = found.get("scorecard") or {}
            if isinstance(card.get("overallScore"), (int, float)):
                info["scorecard"] = round(float(card["overallScore"]), 1)
                info["scorecard_date"] = str(card.get("date") or "")[:10] or None
                info["weak_checks"] = [
                    c["name"] for c in card.get("checks") or []
                    if c.get("name") in WATCHED and isinstance(c.get("score"), int)
                    and 0 <= c["score"] <= 3]
                if info["scorecard"] < LOW_SCORE:
                    info["signals"].append("LOW_SCORECARD")
    except (httpx.HTTPError, ValueError, TypeError, KeyError, AttributeError):
        return {"error": "REPUTATION_UNREACHABLE"}
    return info


def outcome(spec: dict | None, base: str | None, client: Callable[[], Any] | None = None,
            now: datetime | None = None) -> Outcome:
    spec = spec or {}
    if spec.get("index") not in (*SYSTEM, "git"):
        return Outcome("indeterminate", "SOURCE_UNAVAILABLE", METHOD)
    if not base:  # 조회처를 끈 설치(내부망): 평판 없이 다른 검사로 판단한다
        return Outcome("indeterminate", "REPUTATION_DISABLED", METHOD)
    info = collect(spec, base, client, now)
    if "error" in info:
        return Outcome("indeterminate", info["error"], METHOD)
    if info["signals"]:
        return Outcome("indeterminate", "REPUTATION_LOW", METHOD, info)
    return Outcome("pass", None, METHOD, info)


if __name__ == "__main__":
    import json
    import sys

    eco, name, version = (sys.argv[1:4] + [""] * 3)[:3]
    out = outcome({"index": eco, "name": name, "version": version, "git": name},
                  "https://api.deps.dev")
    print(out.result, out.reason, json.dumps(out.inputs, ensure_ascii=False))

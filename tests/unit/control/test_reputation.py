"""로컬 신청의 출처 평판(deps.dev 형식 조회처를 흉내 낸 응답)."""

from datetime import UTC, datetime, timedelta

import httpx

from mint_litellm.control import reputation

NOW = datetime(2025, 6, 30, tzinfo=UTC)
RECENT = (NOW - timedelta(days=9)).isoformat()
BASE = "https://deps.test"
SPEC = {"index": "pypi", "name": "Good_Pkg", "version": "1.2.0"}


def _client(routes: dict[str, dict | None]):
    def handler(request: httpx.Request) -> httpx.Response:
        doc = routes.get(request.url.raw_path.decode())
        return httpx.Response(404) if doc is None else httpx.Response(200, json=doc)
    return lambda: httpx.Client(transport=httpx.MockTransport(handler))


def _routes(first="2024-01-01T00:00:00Z", deprecated=False, score=7.5, repo=True):
    release = {"isDeprecated": deprecated, "attestations": [
        {"verified": True, "sourceRepository": "https://github.com/acme/good"}] if repo else []}
    return {
        "/v3/systems/pypi/packages/good-pkg": {"versions": [
            {"publishedAt": first}, {"publishedAt": RECENT}]},
        "/v3/systems/pypi/packages/good-pkg/versions/1.2.0": release,
        "/v3/projects/github.com%2Facme%2Fgood": {"starsCount": 120, "forksCount": 9, "scorecard": {
            "overallScore": score, "date": "2025-06-01T00:00:00Z",
            "checks": [{"name": "Maintained", "score": 2}, {"name": "SAST", "score": 0}]}},
    }


def test_an_established_package_with_a_verified_source_passes():
    out = reputation.outcome(SPEC, BASE, _client(_routes()), NOW)
    assert out.result == "pass" and out.inputs["provenance"] is True
    assert out.inputs["repo"] == "github.com/acme/good" and out.inputs["scorecard"] == 7.5
    assert out.inputs["weak_checks"] == ["Maintained"]
    assert out.inputs["first_release"] == "2024-01-01T00:00:00Z"[:10]


def test_new_deprecated_unsourced_or_low_scored_packages_need_review():
    cases = {
        "NEW_PACKAGE": _routes(first=RECENT),
        "DEPRECATED_VERSION": _routes(deprecated=True),
        "LOW_SCORECARD": _routes(score=3.1),
        "NO_SOURCE_REPO": _routes(repo=False),
    }
    for signal, routes in cases.items():
        out = reputation.outcome(SPEC, BASE, _client(routes), NOW)
        assert (out.result, out.reason) == ("indeterminate", "REPUTATION_LOW"), signal
        assert signal in out.inputs["signals"]
    unknown = reputation.outcome(SPEC, BASE, _client({}), NOW)
    assert unknown.inputs["signals"] == ["NO_RECORD"]


def test_an_unreachable_or_disabled_feed_is_indeterminate_never_a_failure():
    def down(request):
        raise httpx.ConnectError("down")
    broken = lambda: httpx.Client(transport=httpx.MockTransport(down))  # noqa: E731
    assert reputation.outcome(SPEC, BASE, broken, NOW).reason == "REPUTATION_UNREACHABLE"
    assert reputation.outcome(SPEC, None).reason == "REPUTATION_DISABLED"
    assert reputation.outcome({"index": "docker"}, BASE).reason == "SOURCE_UNAVAILABLE"


def test_a_repository_source_is_looked_up_by_its_project():
    spec = {"index": "git", "git": "https://github.com/Acme/Good.git", "version": "a" * 40}
    out = reputation.outcome(spec, BASE, _client(_routes()), NOW)
    assert out.result == "pass" and out.inputs["stars"] == 120
    gone = reputation.outcome(spec, BASE, _client({}), NOW)
    assert gone.inputs["signals"] == ["NO_RECORD"]

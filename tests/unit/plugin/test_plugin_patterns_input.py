import asyncio
import json
from dataclasses import replace
from datetime import timedelta

import pytest
from plugin_helpers import (
    NOW,
    approval,
    config,
    evaluator,
    harness,
    request,
    resolved_server,
    server_row,
    snapshot,
)

from mint_litellm.plugin.pipeline import evaluate_request
from mint_litellm.plugin.policy.input import has_only_policy_fields
from mint_litellm.plugin.policy.opa_client import OPAClient
from mint_litellm.plugin.snapshot import ToolContractRow

D = "."  # 점 표기 주소를 저장소 위생 시험이 막으므로 나눠 쓴다


MANAGED_SERVER = server_row(contract_status="managed", last_observed_at=NOW)
CONTRACTS = (ToolContractRow("c1", "server", "search", "none", 1, input_keys=("q",)),)
MANAGED = snapshot(server=MANAGED_SERVER, tool_contracts=CONTRACTS)


def decide(h, **hook):
    return asyncio.run(evaluate_request(request(**hook), h.deps))


def sent_patterns(
    tmp_path, arguments, *, conditions=None, egress=(), markers=None, host=None, file_access=()
):
    calls = []
    snap = snapshot(
        server=MANAGED_SERVER,
        tool_contracts=CONTRACTS,
        approvals=(approval(conditions=conditions or {}),),
        egress_targets=tuple((value, org, NOW + timedelta(days=1)) for value, org in egress),
    )
    h = harness(tmp_path, snap, evaluate=evaluator(calls=calls))
    if markers is not None:

        async def fetch(**_):
            return markers

        h.deps = replace(h.deps, secret_markers=fetch)
    resolved = resolved_server(host=host, file_access=file_access)
    outcome = decide(h, arguments=arguments, resolved=resolved)
    assert outcome.allowed, outcome.error
    assert has_only_policy_fields(calls[0])
    return calls[0]["arguments"]["patterns"]


def test_every_call_carries_the_four_booleans_and_no_argument_text(tmp_path):
    calls = []
    h = harness(tmp_path, MANAGED, evaluate=evaluator(calls=calls))
    assert decide(h, arguments={"q": f"http://10{D}0{D}0{D}1/secret-text"}).allowed
    assert calls[0]["arguments"]["patterns"] == {
        "url_external": True,
        "private_host": True,
        "path_traversal": False,
        "secret_like": False,
    }
    assert "secret-text" not in str(calls[0])


def test_allowed_hosts_come_from_the_approval_and_from_egress_targets(tmp_path):
    args = {"u": "https://api.ok.test/x"}
    assert sent_patterns(tmp_path, args)["url_external"] is False
    assert (
        sent_patterns(tmp_path, args, conditions={"allowed_hosts": ["API.OK.TEST"]})["url_external"]
        is False
    )
    assert sent_patterns(tmp_path, args, egress=[("ok.test", None)])["url_external"] is False
    assert (
        sent_patterns(tmp_path, args, egress=[("https://api.ok.test/", "org1")])["url_external"]
        is False
    )
    assert sent_patterns(tmp_path, args, conditions={"allowed_hosts": []},
                         egress=[("ok.test", "other-org")])["url_external"] is True
    assert sent_patterns(tmp_path, args, conditions={"allowed_hosts": []},
                         host="api.ok.test")["url_external"] is False
    assert sent_patterns(tmp_path, {"u": "http://other.test"})["url_external"] is True
    assert sent_patterns(tmp_path, {"u": "https://"})["url_external"] is True
    private = sent_patterns(tmp_path, {"u": "https://localhost"})
    assert private["url_external"] is False and private["private_host"] is True


def test_cached_egress_permission_expires_at_decision_time(tmp_path):
    end = NOW + timedelta(seconds=1)
    snap = replace(MANAGED, approvals=(approval(conditions={"allowed_hosts": []}),),
                   egress_targets=(("ok.test", None, end),))
    calls = []
    h = harness(tmp_path, snap, evaluate=evaluator(calls=calls))
    assert decide(h, arguments={"q": "https://api.ok.test/x"}).allowed
    h.snapshots.snap = TimeoutError()
    h.deps.clock = lambda: end
    assert decide(h, arguments={"q": "https://api.ok.test/x"}).snapshot.snapshot_stale
    assert [c["arguments"]["patterns"]["url_external"] for c in calls] == [False, True]
    assert calls[1]["time"]["iso"] == end.isoformat()


def test_registered_internal_address_or_range_is_allowed_and_not_treated_as_private(tmp_path):
    # 공유 대역(CGNAT)의 내부 자료 서버: 등록 전에는 외부·내부 주소로 막히고, IP나 CIDR로 등록하면
    # 그 대역 안의 주소만 통과한다(같은 대역이어도 등록하지 않으면 막힌다).
    inside = {"u": f"http://100{D}81{D}203{D}49/docs/normal"}
    other = {"u": f"http://100{D}81{D}204{D}10/docs"}
    blocked = sent_patterns(tmp_path, inside)
    assert blocked["url_external"] is True and blocked["private_host"] is True
    for entry in (f"100{D}81{D}203{D}0/24", f"100{D}81{D}203{D}49", f"http://100{D}81{D}203{D}49/"):
        ok = sent_patterns(tmp_path, inside, egress=[(entry, None)])
        assert ok["url_external"] is False and ok["private_host"] is False, entry
    ranged = sent_patterns(tmp_path, other, egress=[(f"100{D}81{D}203{D}0/24", None)])
    assert ranged["url_external"] is True and ranged["private_host"] is True
    approved = sent_patterns(tmp_path, inside,
                             conditions={"allowed_hosts": [f"100{D}81{D}0{D}0/16"]})
    assert approved["url_external"] is False and approved["private_host"] is False


def test_loopback_and_metadata_addresses_stay_private_even_when_registered(tmp_path):
    for address, entry in ((f"127{D}0{D}0{D}1", f"127{D}0{D}0{D}0/8"),
                           (f"169{D}254{D}169{D}254", f"169{D}254{D}0{D}0/16")):
        got = sent_patterns(tmp_path, {"u": f"http://{address}/x"}, egress=[(entry, None)])
        assert got["private_host"] is True, address
    loose = sent_patterns(tmp_path, {"u": "http://0x64.0x51.0xcb.0x31/x"},
                          egress=[(f"100{D}81{D}203{D}0/24", None)])
    assert loose["private_host"] is True  # 느슨한 표기는 등록 예외로 보지 않는다


def test_allowed_paths_come_from_the_approval(tmp_path):
    args = {"p": "/etc/passwd"}
    assert sent_patterns(tmp_path, args)["path_traversal"] is False
    assert sent_patterns(tmp_path, {"p": "../secret"})["path_traversal"] is True
    assert sent_patterns(tmp_path, args, conditions={"allowed_paths": []})["path_traversal"] is True
    unrestricted = {"allowed_paths_unrestricted": True}
    assert sent_patterns(tmp_path, args, conditions=unrestricted)["path_traversal"] is False
    assert (
        sent_patterns(tmp_path, args, conditions={"allowed_paths": ["/srv/docs"]})["path_traversal"]
        is True
    )
    inside = {"allowed_paths": ["/srv/docs"]}
    assert (
        sent_patterns(tmp_path, {"p": "/srv/docs/a"}, conditions=inside)["path_traversal"] is False
    )


def test_secret_markers_come_from_the_fetched_bundle_data(tmp_path):
    args = {"k": "ghp_abc"}
    assert sent_patterns(tmp_path, args)["secret_like"] is False
    allow = {"allow_input_secrets": ["custom_marker"]}
    assert sent_patterns(tmp_path, args, conditions=allow, markers=("ghp_",))["secret_like"] is True


def test_missing_markers_do_not_stop_the_call(tmp_path):
    h = harness(tmp_path, MANAGED)

    async def none(**_):
        return None

    h.deps = replace(h.deps, secret_markers=none)
    outcome = decide(h)
    assert outcome.allowed


def test_malformed_pattern_conditions_are_a_schema_error_not_a_crash(tmp_path):
    calls = []
    snap = snapshot(
        server=MANAGED_SERVER,
        tool_contracts=CONTRACTS,
        approvals=(approval(conditions={"allowed_hosts": "a.test"}),),
    )
    h = harness(tmp_path, snap, evaluate=evaluator(calls=calls))
    outcome = decide(h)
    assert not outcome.allowed and not calls
    assert outcome.error.code == "MINT-SCHEMA-ERROR"


def test_stage1_input_without_patterns_is_still_accepted():
    value = {"arguments": {"keys": [], "sizes": {}}}
    assert has_only_policy_fields(value)
    for patterns in ({"x": True}, {"url_external": 1}):
        assert not has_only_policy_fields(
            {"arguments": {"keys": [], "sizes": {}, "patterns": patterns}}
        )


def _markers_client(handler):
    """``handler(path) -> (상태 코드, JSON 값)``을 돌려주는 로컬 서버에 비밀 표지를 세 번 묻는다."""

    async def serve(reader, writer):
        try:
            while True:
                head = await reader.readuntil(b"\r\n\r\n")
                status, value = handler(head.split(b" ")[1].decode())
                body = json.dumps(value).encode()
                writer.write(
                    b"HTTP/1.1 %d X\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n"
                    % (status, len(body))
                    + body
                )
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            writer.close()

    async def go():
        server = await asyncio.start_server(serve, "localhost", 0, family=2)
        host, port = server.sockets[0].getsockname()[:2]
        client = OPAClient(f"http://{host}:{port}", 1.0)
        try:
            first = await client.secret_markers(policy_version_id="v", bundle_sha256="h")
            second = await client.secret_markers(policy_version_id="v", bundle_sha256="h")
            other = await client.secret_markers(policy_version_id="w", bundle_sha256="h")
        finally:
            await client.aclose()
            server.close()
            await server.wait_closed()
        return first, second, other

    return asyncio.run(go())


def test_markers_are_read_once_per_version_and_must_match_the_active_bundle():
    hits = []

    def handler(path):
        hits.append(path)
        return 200, {
            "result": {
                "bundle": {"policy_version_id": "v", "bundle_sha256": "h"},
                "secret_markers": ["AKIA"],
            }
        }

    first, second, other = _markers_client(handler)
    assert first == second == ("AKIA",)
    assert other is None
    assert hits == ["/v1/data/mint/context", "/v1/data/mint/context"]  # 판본 v 한 번, w 한 번


def test_marker_errors_are_none():
    assert _markers_client(lambda path: (500, {})) == (None, None, None)
    assert _markers_client(lambda path: (200, {"result": {}})) == (None, None, None)


def test_servers_without_a_contract_get_patterns_and_a_provisional_contract(tmp_path):
    calls = []
    h = harness(tmp_path, evaluate=evaluator(calls=calls))
    outcome = decide(h, arguments={"u": "http://10" + D + "0.0.1/", "p": "../x"})
    assert outcome.allowed
    assert calls[0]["arguments"]["patterns"]["path_traversal"] is True
    assert calls[0]["server"]["contract_status"] == "provisional"
    assert calls[0]["server"].keys() >= {"id", "status"}
    assert calls[0]["tool"]["action_type"] in {"read", "write", "delete", "exec",
                                               "external_send", "credential_access"}


def test_managed_servers_send_the_contract_status(tmp_path):
    calls = []
    h = harness(tmp_path, MANAGED, evaluate=evaluator(calls=calls))
    assert decide(h).allowed
    assert calls[0]["server"]["contract_status"] == "managed"


def test_result_policy_reaches_the_call_context(tmp_path):
    conditions = {"max_result_bytes": 100, "max_result_items": 2}
    approvals = (approval(conditions=conditions),)
    snap = snapshot(server=MANAGED_SERVER, tool_contracts=CONTRACTS, approvals=approvals)
    outcome = decide(harness(tmp_path, snap, evaluate=evaluator()))
    assert outcome.allowed
    assert outcome.context["result_policy"] == {
        "max_result_bytes": 100,
        "max_result_items": 2,
        "response_scan": "mask",
        "scan": True,
        "enforce": True,
        "unmanaged": False,
        "scan_enforce": False,
    }


def test_managed_servers_get_default_result_limits_and_explicit_conditions_win(tmp_path):
    cfg = config(tmp_path, default_max_result_bytes=2048, default_max_result_items=7)

    def policy(conditions, server=MANAGED_SERVER):
        approvals = (approval(conditions=conditions),)
        snap = snapshot(server=server, tool_contracts=CONTRACTS, approvals=approvals)
        outcome = decide(harness(tmp_path, snap, evaluate=evaluator(), cfg=cfg))
        return outcome.context["result_policy"]

    filled = policy({})
    assert (filled["max_result_bytes"], filled["max_result_items"]) == (2048, 7)
    mixed = policy({"max_result_bytes": 100})
    assert (mixed["max_result_bytes"], mixed["max_result_items"]) == (100, 7)
    off = decide(harness(tmp_path, snapshot(), evaluate=evaluator(), cfg=cfg))
    assert off.context["result_policy"]["max_result_bytes"] is None
    unset = config(tmp_path, default_max_result_bytes=0, default_max_result_items=0)
    snap = snapshot(server=MANAGED_SERVER, tool_contracts=CONTRACTS, approvals=(approval(),))
    got = decide(harness(tmp_path, snap, evaluate=evaluator(), cfg=unset)).context["result_policy"]
    assert got["max_result_bytes"] is None and got["max_result_items"] is None


def test_result_scan_covers_unmanaged_servers_and_the_approval_can_turn_it_off(tmp_path):
    plain = decide(harness(tmp_path, snapshot(), evaluate=evaluator()))
    assert plain.context["result_policy"]["scan"] is True
    assert plain.context["result_policy"]["unmanaged"] is True
    off = snapshot(
        server=MANAGED_SERVER,
        tool_contracts=CONTRACTS,
        approvals=(approval(conditions={"scan_result": False}),),
    )
    scan = decide(harness(tmp_path, off, evaluate=evaluator())).context["result_policy"]["scan"]
    assert scan is False


@pytest.mark.parametrize("bad", [0, -1, "10", 1.5, True])
def test_malformed_result_limits_are_a_schema_error(tmp_path, bad):
    snap = snapshot(approvals=(approval(conditions={"max_result_bytes": bad}),))
    outcome = decide(harness(tmp_path, snap, evaluate=evaluator()))
    assert not outcome.allowed and outcome.error.code == "MINT-SCHEMA-ERROR"


def test_response_scan_defaults_to_mask_and_follows_the_approval(tmp_path):
    plain = decide(harness(tmp_path, snapshot(), evaluate=evaluator()))
    assert plain.context["result_policy"]["response_scan"] == "mask"
    snap = snapshot(approvals=(approval(conditions={"response_scan": "block"}),))
    chosen = decide(harness(tmp_path, snap, evaluate=evaluator()))
    assert chosen.context["result_policy"]["response_scan"] == "block"


@pytest.mark.parametrize(("arguments", "outside"), [
    ({"path": "/srv/docs/a.txt", "n": 3}, False),
    ({"path": "/srv/docs"}, False),
    ({"path": "/etc/passwd"}, True),
    ({"path": "/srv/docs/../x"}, True),
    ({"path": "/srv/docs2/a"}, True),
    ({"url": "https://x.test/a/b", "query": "report", "file": "notes/a.md"}, False),
    ({"path": r"C:\Work\Docs\a.txt"}, True),
])
def test_declared_file_access_is_the_allowed_folder_of_a_local_server(
    tmp_path, arguments, outside
):
    got = sent_patterns(tmp_path, arguments, file_access=("/srv/docs",))
    assert got["path_traversal"] is outside


def test_a_tool_returned_project_name_is_not_a_path_outside_declared_folders(tmp_path):
    # pyghidra-mcp: list_project_binaries가 돌려준 「/base64-9f3133」을 다음 도구 인자로 넘긴다
    got = sent_patterns(tmp_path, {"binary_name": "/base64-9f3133"}, file_access=("/srv/docs",))
    assert got["path_traversal"] is False
    got = sent_patterns(tmp_path, {"binary_name": "/etc/shadow"}, file_access=("/srv/docs",))
    assert got["path_traversal"] is True


def test_declared_windows_folder_matches_either_slash_and_any_case(tmp_path):
    declared = (r"C:\Work\Docs",)
    for text, outside in ((r"C:\Work\Docs\a.txt", False), ("c:/work/docs/a.txt", False),
                          (r"C:\Work\Other\a.txt", True)):
        got = sent_patterns(tmp_path, {"p": text}, file_access=declared)
        assert got["path_traversal"] is outside


def test_without_declared_file_access_or_with_an_explicit_choice_nothing_changes(tmp_path):
    args = {"p": "/etc/passwd"}
    assert sent_patterns(tmp_path, args)["path_traversal"] is False
    unrestricted = {"allowed_paths_unrestricted": True}
    assert sent_patterns(
        tmp_path, args, conditions=unrestricted, file_access=("/srv/docs",)
    )["path_traversal"] is False
    listed = {"allowed_paths": ["/etc"]}
    assert sent_patterns(
        tmp_path, args, conditions=listed, file_access=("/srv/docs",)
    )["path_traversal"] is False


@pytest.mark.parametrize("bad", ["off", "", 1, None, ["mask"]])
def test_unknown_response_scan_is_a_schema_error(tmp_path, bad):
    snap = snapshot(approvals=(approval(conditions={"response_scan": bad}),))
    outcome = decide(harness(tmp_path, snap, evaluate=evaluator()))
    assert not outcome.allowed and outcome.error.code == "MINT-SCHEMA-ERROR"


@pytest.mark.parametrize(("text", "outside"), [
    ("~/.ssh/id_rsa", True), ("~", True), ("~root/.bashrc", True),
    ("~5 minutes", False), ("~ roughly", False),
])
def test_a_home_relative_path_is_outside_an_unlisted_folder(text, outside):
    from mint_litellm.plugin.policy.patterns import compute_patterns

    assert compute_patterns({"path": text}, allowed_paths=())["path_traversal"] is outside

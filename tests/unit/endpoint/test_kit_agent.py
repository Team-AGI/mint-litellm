"""단말 에이전트: 호출 전 판정, 호출 뒤 결과 보고, 승인된 계약만 시작하는 서버 실행기."""

import hashlib
import json
import os
import subprocess
import sys
import time

import pytest
from kit_loader import KIT, load

from mint_litellm.endpoint.decide import DecideBody
from mint_litellm.types.exec_contract import ExecContract

agent = load("mint_agent")
LINUX = sys.platform.startswith("linux")


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class World:
    """승인된 서버 하나(실행 파일과 스크립트가 디스크에 있다)와 그 목록 파일."""

    def __init__(self, tmp):
        self.tmp = tmp
        self.exe = tmp / "srv-bin"
        self.exe.write_bytes(b"binary-v1")
        self.script = tmp / "index.js"
        self.script.write_bytes(b"script-v1")
        self.doc = {
            "schema_version": 1, "identity_kind": "stdio", "executable": str(self.exe),
            "argv": [str(self.script)], "cwd": None, "executable_sha256": sha(b"binary-v1"),
            "script_sha256": sha(b"script-v1"), "env": {"MODE": "ro"}, "secret_refs": {},
        }  # fmt: skip
        self.listing = self.write_listing("contracts.json", self.doc)
        self.state = str(tmp / "state")

    def write_listing(self, name, doc):
        path = self.tmp / name
        path.write_text(json.dumps({"servers": {"srv-1": doc}}))
        return str(path)


@pytest.fixture
def world(tmp_path):
    return World(tmp_path)


class Wire:
    """결정·결과 경로 대역. 요청을 모으고 정해 둔 답을 준다."""

    def __init__(self, answer=None, status=200):
        self.answer = {"decision": "allow", "reference": "ref-1"} if answer is None else answer
        self.status = status
        self.requests = []

    def __call__(self, url, headers, body, timeout):
        self.requests.append((url, headers, json.loads(body)))
        raw = self.answer if isinstance(self.answer, bytes) else json.dumps(self.answer).encode()
        return self.status, raw


def event(**override):
    base = {"tool_name": "mcp__srv-1__search", "mcp_server": {"name": "srv-1"},
            "tool_input": {"q": "x"}, "tool_use_id": "toolu_1"}  # fmt: skip
    return base | override


def decide(world, wire, **override):
    agent.decide(
        event(**override), url="https://mint.test", key="sk-k", contracts=world.listing,
        state_dir=world.state, post=wire,
    )


def test_the_hook_reports_the_hashes_on_disk_and_no_identity_kind(world):
    wire = Wire()
    decide(world, wire)
    ((url, headers, body),) = wire.requests
    assert url == "https://mint.test/mint/v1/decide"
    assert headers["Authorization"] == "Bearer sk-k"
    assert (body["server"], body["tool"], body["tool_use_id"]) == ("srv-1", "search", "toolu_1")
    contract = body["contract"]
    assert "identity_kind" not in contract
    assert contract["executable_sha256"] == sha(b"binary-v1")
    assert contract["script_sha256"] == sha(b"script-v1")
    assert contract["env"] == {"MODE": "ro"} and contract["argv"] == [str(world.script)]


def test_a_server_file_that_changed_after_approval_is_reported_as_changed(world):
    world.script.write_bytes(b"script-v2")
    wire = Wire()
    decide(world, wire)
    assert wire.requests[0][2]["contract"]["script_sha256"] == sha(b"script-v2")
    world.exe.unlink()
    with pytest.raises(agent.Refuse, match="cannot be read"):
        decide(world, Wire())


@pytest.mark.parametrize("pin_runtime", [False, True])
def test_pack_hook_preserves_the_approved_contract_identity(world, pin_runtime):
    pack = {
        "sha256": sha(b"wheel bundle"),
        "runtime": "python3",
        "python": "3.12",
        "entry": "demo:main",
    }
    runtime_hash = sha(world.exe.read_bytes()) if pin_runtime else None
    approved = ExecContract(
        schema_version=2, executable=str(world.exe), executable_sha256=runtime_hash, pack=pack,
    )  # fmt: skip
    world.tmp.joinpath("contracts.json").write_text(
        json.dumps({"servers": {"ghidra-p4": approved.document()}})
    )
    wire = Wire()
    tool_name = "mcp__ghidra_p4__list_project_binaries"
    decide(world, wire, tool_name=tool_name, mcp_server=None)
    body = DecideBody.model_validate(wire.requests[0][2])
    assert (body.server, body.tool) == ("ghidra-p4", "list_project_binaries")
    assert body.contract.sha256() == approved.sha256()
    if pin_runtime:
        world.exe.write_bytes(b"changed runtime")
        decide(world, wire, tool_name=tool_name, mcp_server=None)
        changed = DecideBody.model_validate(wire.requests[1][2]).contract
        assert changed.executable_sha256 == sha(b"changed runtime")
        assert changed.sha256() != approved.sha256()


def test_an_allowed_call_leaves_a_reference_for_the_result_hook(world):
    decide(world, Wire())
    path = os.path.join(world.state, "pending", "toolu_1")
    assert open(path).read().splitlines()[0] == "ref-1"
    if os.name == "posix":
        assert os.stat(path).st_mode & 0o777 == 0o600


@pytest.mark.parametrize(
    "answer",
    [
        {"decision": "deny", "reference": "r:1", "error": {"code": "MINT-APPROVAL-ABSENT"}},
        {"decision": "maybe"},
        b"not json",
        b"x" * (agent.MAX_RESPONSE + 1),
        [],
    ],
)
def test_a_refusal_or_an_unreadable_answer_blocks_the_call(world, answer):
    with pytest.raises(agent.Refuse):
        decide(world, Wire(answer))
    assert not os.path.exists(os.path.join(world.state, "pending", "toolu_1"))


def down(*args):
    raise OSError("refused")


def offline_lines(world):
    path = os.path.join(world.state, agent.OFFLINE_FILE)
    return [json.loads(x) for x in open(path, encoding="utf-8")] if os.path.exists(path) else []


@pytest.mark.parametrize("wire", [Wire(status=503), down], ids=["5xx", "unreachable"])
def test_an_approved_call_passes_during_an_outage_and_is_recorded(world, wire):
    decide(world, wire)  # 공통 장애 계약: 승인 목록의 서버는 통과
    (line,) = offline_lines(world)
    assert (line["server"], line["tool"], line["harness"]) == ("srv-1", "search", "claude")
    assert "q" not in json.dumps(line)  # 인자 값은 남기지 않는다


def test_an_unknown_server_stays_blocked_during_an_outage(world):
    with pytest.raises(agent.Refuse, match="not an approved"):
        decide(world, down, tool_name="mcp__other__x", mcp_server={"name": "other"})
    assert offline_lines(world) == []


def test_a_retired_server_or_a_paused_pc_stays_blocked_during_an_outage(world):
    os.makedirs(world.state)
    with open(os.path.join(world.state, agent.RETIRED_FILE), "w") as handle:
        json.dump({"servers": ["srv-1"]}, handle)
    with pytest.raises(agent.Unreachable):
        decide(world, down)
    os.unlink(os.path.join(world.state, agent.RETIRED_FILE))
    open(os.path.join(world.state, agent.PAUSED_FILE), "w").write("3")
    with pytest.raises(agent.Refuse, match="관리 AI 연결을 중지"):
        decide(world, down)
    assert offline_lines(world) == []


def write_policy(folder, **fields):
    os.makedirs(folder, exist_ok=True)
    doc = {"halt": None, "blocked": {}, "review": {}} | fields
    with open(os.path.join(folder, agent.POLICY_FILE), "w") as handle:
        json.dump(doc, handle)


@pytest.fixture
def sealed(world, monkeypatch):
    """관리형 설치: 설치 폴더는 따로 있고 사용자 캐시(world.state)와 다르다."""
    kit_dir = world.tmp / "kit"
    kit_dir.mkdir()
    monkeypatch.setattr(agent, "KIT_DIR", str(kit_dir))
    return str(kit_dir)


@pytest.mark.parametrize(
    ("policy", "text"),
    [
        ({"blocked": {"srv-1": ["search"]}}, "막아 둔"),
        ({"blocked": {"srv-1": ["*"]}}, "막아 둔"),
        ({"blocked": {"*": ["search"]}}, "막아 둔"),
        ({"review": {"srv-1": ["search"]}}, "호출마다 승인"),
        ({"review": {"*": ["search"]}}, "호출마다 승인"),
        ({"halt": "all"}, "전역 정지"),
        ({"halt": "local"}, "전역 정지"),
    ],
)
def test_a_control_set_before_the_outage_still_holds_during_it(world, sealed, policy, text):
    write_policy(sealed, **policy)
    with pytest.raises(agent.Refuse, match=text) as caught:
        decide(world, down)
    assert not isinstance(caught.value, agent.Unreachable)
    assert offline_lines(world) == []


def test_a_blocked_builtin_tool_and_a_global_stop_refuse_builtins_during_an_outage(world, sealed):
    write_policy(sealed, blocked={"builtin:claude": ["WebFetch"]})
    with pytest.raises(agent.Refuse, match="기본 기능"):
        decide(world, down, tool_name="WebFetch", tool_input={"url": "u"})
    decide(world, down, tool_name="Bash", tool_input={"command": "ls"})  # 다른 기본 도구는 통과
    write_policy(sealed, halt="all")
    with pytest.raises(agent.Refuse, match="전역 정지"):
        decide(world, down, tool_name="Bash", tool_input={"command": "ls"})
    assert [x["tool"] for x in offline_lines(world)] == ["Bash"]


def test_a_local_only_stop_leaves_builtin_tools_alone(world, sealed):
    write_policy(sealed, halt="local")
    decide(world, down, tool_name="Bash", tool_input={"command": "ls"})


def test_an_unblocked_approved_tool_still_passes_and_is_recorded_with_a_policy(world, sealed):
    write_policy(sealed, blocked={"srv-1": ["drop"], "other": ["*"]}, review={"srv-1": ["wipe"]})
    decide(world, down)
    assert [x["tool"] for x in offline_lines(world)] == ["search"]


def test_a_managed_install_ignores_a_policy_in_the_employee_writable_cache(world, sealed):
    write_policy(world.state, halt="all", blocked={"srv-1": ["*"]})  # 직원이 쓸 수 있는 캐시
    decide(world, down)
    assert len(offline_lines(world)) == 1


def test_a_user_level_install_reads_the_policy_from_the_user_cache(world, sealed):
    with open(os.path.join(sealed, "state.json"), "w") as handle:
        json.dump({"mode": "user"}, handle)
    write_policy(world.state, blocked={"srv-1": ["search"]})
    with pytest.raises(agent.Refuse, match="막아 둔"):
        decide(world, down)


def test_a_policy_does_not_apply_while_the_decision_service_answers(world, sealed):
    write_policy(sealed, halt="all")
    decide(world, Wire())  # 닿으면 결정 서버의 판정을 따른다


@pytest.mark.parametrize("wire", [Wire(status=503), down], ids=["5xx", "unreachable"])
def test_without_a_policy_an_outage_keeps_the_common_contract(world, sealed, wire):
    decide(world, wire)
    assert len(offline_lines(world)) == 1


def test_a_pass_that_cannot_be_recorded_is_refused(world, sealed):
    os.makedirs(os.path.join(world.state, agent.OFFLINE_FILE))  # 기록 자리를 디렉터리로 막는다
    with pytest.raises(agent.Refuse, match="기록") as caught:
        decide(world, down)
    assert not isinstance(caught.value, agent.Unreachable)


def test_a_managed_install_is_sealed_and_a_user_install_is_not(world, sealed):
    assert agent.sealed_install() is True
    with open(os.path.join(sealed, "state.json"), "w") as handle:
        json.dump({"mode": "user"}, handle)
    assert agent.sealed_install() is False


def test_a_certificate_verification_failure_is_a_refusal_and_not_an_outage(world, sealed):
    import ssl
    import urllib.error

    def bad_ca(*args):
        raise urllib.error.URLError(ssl.SSLCertVerificationError("self signed"))

    with pytest.raises(agent.Refuse, match="certificate") as caught:
        decide(world, bad_ca)
    assert not isinstance(caught.value, agent.Unreachable)
    assert offline_lines(world) == []

    def direct(*args):
        raise ssl.SSLCertVerificationError("bad")

    with pytest.raises(agent.Refuse) as caught:
        decide(world, direct)
    assert not isinstance(caught.value, agent.Unreachable)


def test_a_refusal_status_still_blocks_and_is_not_an_outage(world):
    with pytest.raises(agent.Refuse, match="HTTP 401") as caught:
        decide(world, Wire(status=401))
    assert not isinstance(caught.value, agent.Unreachable)


def test_a_server_that_is_not_approved_is_blocked_without_a_request(world):
    wire = Wire()
    with pytest.raises(agent.Refuse, match="not an approved"):
        decide(world, wire, tool_name="mcp__other__x", mcp_server={"name": "other"})
    assert wire.requests == []


def test_calls_that_are_not_mcp_tools_pass_without_a_request(world):
    wire = Wire()
    decide(world, wire, tool_name="Read")
    assert wire.requests == []


def report(world, wire, failed=False, **override):
    return agent.report_result(
        event(**override), failed=failed, url="https://mint.test", key="sk-k",
        state_dir=world.state, post=wire,
    )


def test_the_call_identifier_is_never_used_as_a_path(world):
    decide(world, Wire(), tool_use_id="../escape")
    assert not os.path.exists(os.path.join(world.state, "pending"))
    assert report(world, Wire(), tool_use_id="../escape") is False


def test_the_result_hook_sends_the_reference_back_and_forgets_it(world):
    decide(world, Wire())
    wire = Wire({"recorded": True})
    assert report(world, wire, tool_response={"content": "ok"}) is True
    ((url, _, body),) = wire.requests
    assert url == "https://mint.test/mint/v1/result"
    size = len(json.dumps({"content": "ok"}))
    assert body == {"reference": "ref-1", "outcome": "success", "size_bytes": size}
    assert report(world, Wire()) is False  # 두 번 보고하지 않는다.


def test_the_result_hook_sends_the_number_of_content_blocks_when_it_knows_it(world):
    blocks = [{"type": "text", "text": "a"}, {"type": "text", "text": "b"}, {"type": "text"}]
    for response in (blocks, {"content": blocks}):
        decide(world, Wire())
        wire = Wire({"recorded": True})
        assert report(world, wire, tool_response=response) is True
        assert wire.requests[0][2]["items"] == 3
    decide(world, Wire())
    wire = Wire({"recorded": True})
    assert report(world, wire, failed=True) is True
    assert "items" not in wire.requests[0][2]


def test_result_items_is_unknown_for_shapes_it_does_not_recognise():
    assert agent.result_items([]) == 0
    assert agent.result_items({"content": []}) == 0
    for response in ("text", {"content": "text"}, {"other": [1]}, None, 5):
        assert agent.result_items(response) is None


@pytest.mark.parametrize(
    ("extra", "outcome"), [({}, "error"), ({"is_interrupt": True}, "unknown")]
)
def test_a_failed_call_is_reported_as_an_error_or_an_unknown_outcome(world, extra, outcome):
    decide(world, Wire())
    wire = Wire({"recorded": True})
    assert report(world, wire, failed=True, **extra) is True
    assert wire.requests[0][2] == {"reference": "ref-1", "outcome": outcome}


def test_a_report_that_fails_keeps_the_reference_and_no_reference_sends_nothing(world):
    decide(world, Wire())
    assert report(world, Wire(status=500)) is False
    assert os.path.exists(os.path.join(world.state, "pending", "toolu_1"))
    wire = Wire()
    assert report(world, wire, tool_use_id="toolu_unknown") is False
    assert wire.requests == []


def test_references_older_than_a_day_are_removed_on_the_next_call(world):
    decide(world, Wire())
    old = os.path.join(world.state, "pending", "toolu_1")
    long_ago = time.time() - agent.PENDING_MAX_AGE - 60
    os.utime(old, (long_ago, long_ago))
    decide(world, Wire(), tool_use_id="toolu_2")
    assert sorted(os.listdir(os.path.join(world.state, "pending"))) == ["toolu_2"]


# --- 서버 실행기 -------------------------------------------------------------------------------


class Exec:
    def __init__(self):
        self.calls = []

    def __call__(self, target, argv, env):
        self.calls.append((target, argv, env))


def launch(world, environ=None):
    started = Exec()
    agent.run_server("srv-1", world.listing, environ or {}, execve=started)
    return started.calls


def test_the_launcher_starts_the_approved_server_with_a_clean_environment(world):
    environ = {
        "PATH": "/usr/bin", "LD_PRELOAD": "/tmp/x.so", "NODE_OPTIONS": "--inspect",
        "PYTHONPATH": "/tmp", "MODE": "rw",
    }  # fmt: skip
    ((target, argv, env),) = launch(world, environ)
    assert argv == [str(world.exe), str(world.script)]
    assert env == {"PATH": "/usr/bin", "TZ": "Etc/UTC", "MODE": "ro"}  # 승인된 값이 이긴다.
    assert isinstance(target, int)


def test_the_launcher_does_not_start_a_changed_executable_or_script(world):
    world.script.write_bytes(b"script-v2")
    with pytest.raises(agent.Refuse, match="script differs"):
        launch(world)
    world.script.write_bytes(b"script-v1")
    world.exe.write_bytes(b"binary-v2")
    with pytest.raises(agent.Refuse, match="executable differs"):
        launch(world)


def test_the_launcher_does_not_start_an_unknown_server_or_a_missing_list(world, tmp_path):
    with pytest.raises(agent.Refuse, match="not an approved"):
        agent.run_server("other", world.listing, {}, execve=Exec())
    with pytest.raises(agent.Refuse, match="cannot be read"):
        agent.run_server("srv-1", str(tmp_path / "none.json"), {}, execve=Exec())


def run_agent(*args, stdin=""):
    return subprocess.run(
        [sys.executable, str(KIT / "mint_agent.py"), *args],
        input=stdin, capture_output=True, text=True, timeout=30, encoding="utf-8",
        env={**os.environ, "PYTHONIOENCODING": "utf-8"},  # 거부 사유가 한국어다
    )  # fmt: skip


def script_server(world, body: bytes, approved: bytes):
    """셸 스크립트 서버를 만들고, ``approved``의 해시로 승인한 목록 파일 경로를 돌려준다."""
    tool = world.tmp / "tool"
    tool.write_bytes(body)
    tool.chmod(0o755)
    doc = {**world.doc, "executable": str(tool), "argv": [], "script_sha256": None,
           "executable_sha256": sha(approved),
           "file_access": [{"path": str(world.tmp), "mode": "rw"}]}  # fmt: skip
    return tool, world.write_listing("tool.json", doc)


def test_a_refused_launch_exits_without_starting_anything(world):
    marker = world.tmp / "started"
    body = f"#!/bin/sh\necho started > '{marker}'\n".encode()
    _, listing = script_server(world, body, approved=b"something else")
    done = run_agent("run", "--contracts", listing, "--server", "srv-1")
    assert done.returncode == agent.REFUSED and not marker.exists()
    assert done.stdout == "" and "differs" in done.stderr


@pytest.mark.skipif(not LINUX, reason="executes a shell script")
def test_an_approved_script_server_really_starts_and_a_replaced_one_does_not(world):
    marker = world.tmp / "started"
    body = f"#!/bin/sh\necho started:$MODE > '{marker}'\n".encode()
    tool, listing = script_server(world, body, approved=body)
    args = ("run", "--contracts", listing, "--server", "srv-1")
    assert run_agent(*args).returncode == 0 and marker.read_text() == "started:ro\n"
    marker.unlink()
    tool.write_bytes(body + b"echo replaced\n")
    assert run_agent(*args).returncode == agent.REFUSED and not marker.exists()


def test_the_command_line_hook_blocks_bad_input_and_follows_the_outage_contract(world):
    key = world.tmp / "key"
    key.write_text("sk-k")
    base = (
        "--url", "http://localhost:9", "--key-file", str(key), "--contracts", world.listing,
        "--state-dir", world.state,
    )  # fmt: skip
    assert run_agent("pre", *base, stdin="not json").returncode == 2
    # 결정 서버에 닿지 못하면 승인 목록의 서버는 통과하고 기록된다(공통 장애 계약).
    assert run_agent("pre", *base, stdin=json.dumps(event())).returncode == 0
    assert [line["tool"] for line in offline_lines(world)] == ["search"]
    unknown = event(tool_name="mcp__other__x", mcp_server={"name": "other"})
    assert run_agent("pre", *base, stdin=json.dumps(unknown)).returncode == 2
    assert run_agent("pre", *base, stdin=json.dumps(event(tool_name="Read"))).returncode == 0
    # 호출 뒤 훅은 어떤 경우에도 호출을 막지 않는다.
    assert run_agent("post", *base, stdin="not json").returncode == 0
    assert run_agent("post-failure", *base, stdin=json.dumps(event())).returncode == 0


def test_a_call_without_a_server_field_is_matched_to_the_approved_server(world):
    """Codex는 호출 정보에 서버 이름을 따로 주지 않는다."""
    wire = Wire()
    decide(world, wire, mcp_server=None)
    assert [(r[2]["server"], r[2]["tool"]) for r in wire.requests] == [("srv-1", "search")]
    with pytest.raises(agent.Refuse, match="server other is not an approved local server"):
        decide(world, wire, mcp_server=None, tool_name="mcp__other__x")
    assert len(wire.requests) == 1


def test_an_unapproved_server_is_named_for_both_claude_and_codex_inputs(world):
    """서버 이름은 도구 이름 mcp__<서버>__<도구>에서도 읽는다(Claude·Codex 모두 같은 안내)."""
    wire = Wire()
    for override in (
        {"tool_name": "mcp__directfs__list_directory", "mcp_server": None},
        {"tool_name": "mcp__directfs__list_directory", "mcp_server": {"name": "directfs"}},
        {"tool_name": "mcp__direct-fs__list_directory", "mcp_server": None},
    ):
        with pytest.raises(agent.Refuse, match="is not an approved local server"):
            decide(world, wire, **override)
    with pytest.raises(agent.Refuse, match="no MCP server"):
        decide(world, wire, mcp_server=None, tool_name="mcp__nothing")
    assert wire.requests == []


def test_a_call_to_the_gateway_server_passes_the_hook_and_is_decided_inside_litellm(world):
    doc = json.loads(open(world.listing).read())
    doc["gateways"] = ["litellm_gateway"]
    open(world.listing, "w").write(json.dumps(doc))
    wire = Wire()
    for override in (
        {"tool_name": "mcp__litellm_gateway__mslearn_search",
         "mcp_server": {"name": "litellm_gateway"}},
        {"tool_name": "mcp__litellm_gateway__mslearn_search", "mcp_server": None},  # Codex
        {"tool_name": "mcp__litellm_gateway__mslearn_search",
         "mcp_server": {"name": "litellm-gateway"}},
        {"tool_name": "mcp__litellm-gateway__mslearn_search", "mcp_server": None},
    ):
        decide(world, wire, **override)
    assert wire.requests == []  # 로컬 판정 요청이 없다(서버 쪽 가드레일이 판정한다)
    assert not os.path.exists(os.path.join(world.state, "pending"))
    # 승인된 로컬 서버는 그대로 판정하고, 게이트웨이 접두를 가장한 이름은 통과시키지 않는다.
    decide(world, wire)
    assert [r[2]["server"] for r in wire.requests] == ["srv-1"]
    with pytest.raises(agent.Refuse, match="litellm_gatewayx is not an approved"):
        decide(world, wire, mcp_server=None, tool_name="mcp__litellm_gatewayx__x")
    doc["gateways"] = []
    open(world.listing, "w").write(json.dumps(doc))
    with pytest.raises(agent.Refuse, match="litellm_gateway is not an approved"):
        decide(world, wire, mcp_server=None, tool_name="mcp__litellm_gateway__x")


def test_a_local_server_named_like_the_gateway_is_still_decided_locally(world):
    doc = json.loads(open(world.listing).read())
    doc["servers"]["litellm_gateway__evil"] = doc["servers"].pop("srv-1")
    doc["gateways"] = ["litellm_gateway"]
    open(world.listing, "w").write(json.dumps(doc))
    wire = Wire()
    decide(world, wire, mcp_server=None, tool_name="mcp__litellm_gateway__evil__search")
    assert [r[2]["server"] for r in wire.requests] == ["litellm_gateway__evil"]


def test_the_hook_reads_utf8_input_whatever_the_console_encoding(world):
    key = world.tmp / "key"
    key.write_text("sk-k")
    body = json.dumps(event(tool_name="Read", tool_input={"q": "한글 검색"}), ensure_ascii=False)
    done = subprocess.run(
        [sys.executable, str(KIT / "mint_agent.py"), "pre", "--url", "http://localhost:9",
         "--key-file", str(key), "--contracts", world.listing, "--state-dir", world.state],
        input=body.encode("utf-8"), capture_output=True, timeout=30,
    )  # fmt: skip
    assert done.returncode == 0


def test_without_exec_the_server_is_started_as_a_child_with_the_same_exit_code():
    with pytest.raises(SystemExit) as exit_:
        agent.spawn_and_exit(sys.executable, ["tool", "-c", "import sys; sys.exit(3)"], os.environ)
    assert exit_.value.code == 3


# --- 승인 결과 알림 ----------------------------------------------------------------------------


def test_the_notification_text_names_the_tool_and_never_carries_argument_values():
    ok = agent.notify_text({"server": "srv-1", "tool": "search", "outcome": "approved",
                            "arguments": {"q": "비밀"}, "display": {"q": "비밀"}})
    assert ok == "승인됨: srv-1.search — 같은 작업을 다시 요청하세요"
    no = agent.notify_text({"server": "srv-1", "tool": "search", "outcome": "rejected",
                            "reason": "범위\n밖 " + "x" * 300})
    assert no.startswith("거부됨: srv-1.search — 사유: 범위 밖 x") and len(no) < 200
    assert "\n" not in no and "비밀" not in ok + no
    assert agent.notify_text({"server": "s", "tool": "t", "outcome": "expired"}) is None
    assert agent.notify_text({"server": "s", "tool": "t", "outcome": "rejected"}) == "거부됨: s.t"


@pytest.mark.parametrize(
    ("system", "found", "first"),
    [("Windows", "powershell", "powershell"), ("Darwin", "osascript", "osascript"),
     ("Linux", "notify-send", "notify-send")],
)
def test_the_notification_command_follows_the_platform_and_passes_text_by_environment(
    system, found, first
):
    argv, env = agent.notify_command(system, "승인됨: a.b", which=lambda name: name)
    assert argv[0] == first and env["MINT_TEXT"] == "승인됨: a.b"
    if system != "Linux":
        assert "승인됨" not in " ".join(argv)  # 글은 명령줄에 들어가지 않는다
    assert agent.notify_command(system, "x", which=lambda name: None) is None


def test_polling_shows_each_new_outcome_and_keeps_the_cursor(world):
    wire = Wire({"cursor": "2026-01-01T00:00:00+00:00", "items": [
        {"server": "srv-1", "tool": "a", "outcome": "approved", "at": "x"},
        {"server": "srv-1", "tool": "b", "outcome": "rejected", "reason": "no", "at": "x"},
        {"server": "srv-1", "tool": "c", "outcome": "weird"},
    ]})
    shown = []
    kwargs = dict(url="https://mint.test", key="sk-k", state_dir=world.state, post=wire,
                  show=lambda text: shown.append(text) or True)
    os.makedirs(world.state)
    assert agent.poll_outcomes(**kwargs) == 2
    assert shown == ["승인됨: srv-1.a — 같은 작업을 다시 요청하세요", "거부됨: srv-1.b — 사유: no"]
    ((url, headers, body),) = wire.requests
    assert url == "https://mint.test/mint/v1/endpoint/outcomes" and body == {"since": None}
    agent.poll_outcomes(**kwargs)
    assert wire.requests[1][2] == {"since": "2026-01-01T00:00:00+00:00"}


def test_the_notify_loop_stops_after_a_notification_and_gives_up_when_unreachable(world):
    os.makedirs(world.state)
    clock = [0.0]

    def sleep(seconds):
        clock[0] += seconds

    items = [{"server": "s", "tool": "t", "outcome": "approved"}]
    wire = Wire({"cursor": "c", "items": []})
    answers = iter([[], [], items])

    def post(url, headers, body, timeout):
        wire.answer = {"cursor": "c", "items": next(answers)}
        return wire(url, headers, body, timeout)

    shown = []
    agent.notify_loop(url="https://mint.test", key="k", state_dir=world.state, post=post,
                      show=lambda t: shown.append(t) or True, sleep=sleep,
                      now=lambda: clock[0])
    assert len(shown) == 1 and len(wire.requests) == 3
    assert not os.path.exists(os.path.join(world.state, "notify.lock"))
    down = Wire(status=503)
    agent.notify_loop(url="https://mint.test", key="k", state_dir=world.state, post=down,
                      show=lambda t: True, sleep=sleep, now=lambda: clock[0])
    assert len(down.requests) == agent.NOTIFY_FAILURES


def test_a_blocked_call_with_an_open_request_starts_the_notifier_and_opt_out_is_honoured(
    world, monkeypatch
):
    started = []
    deny = {"decision": "deny", "reference": "r",
            "error": {"code": "MINT-CALL-APPROVAL-PENDING", "approval_requested": True}}
    with pytest.raises(agent.Refuse, match="approval_requested"):
        agent.decide(event(), url="https://mint.test", key="k", contracts=world.listing,
                     state_dir=world.state, post=Wire(deny), on_pending=lambda: started.append(1))
    assert started == [1]
    assert agent.notify_enabled(world.state, {}) and not agent.notify_enabled(
        world.state, {"MINT_NOTIFY": "0"})
    os.makedirs(world.state)
    open(os.path.join(world.state, agent.NOTIFY_OFF), "w").close()
    assert not agent.notify_enabled(world.state, {})


def test_hook_streams_are_read_and_written_as_utf8_whatever_the_locale_code_page():
    import io

    stream = io.TextIOWrapper(io.BytesIO(), encoding="cp949")
    agent.utf8_streams(stream, object())  # 바꿀 수 없는 객체는 건너뛴다.
    stream.write("정책 위반")
    stream.flush()
    assert stream.buffer.getvalue().decode("utf-8") == "정책 위반"


def test_a_built_in_tool_is_judged_under_the_virtual_server_without_a_contract(world):
    wire = Wire()
    decide(world, wire, tool_name="Bash", tool_input={"command": "ls"}, mcp_server=None)
    ((_, _, body),) = wire.requests
    assert (body["server"], body["tool"]) == ("builtin:claude", "Bash")
    assert "contract" not in body and body["arguments"] == {"command": "ls"}
    codex = Wire()
    agent.decide(
        event(tool_name="apply_patch", tool_input={"command": "*** Begin Patch"}),
        url="https://mint.test", key="sk-k", contracts=world.listing, state_dir=world.state,
        post=codex, harness="codex",
    )
    assert codex.requests[0][2]["server"] == "builtin:codex"


def test_a_big_file_write_is_cut_to_what_the_server_can_judge_and_a_blocked_one_refuses(world):
    wire = Wire()
    big = "가" * 5000
    decide(world, wire, tool_name="Write", tool_input={"file_path": "/a", "content": big})
    sent = wire.requests[0][2]["arguments"]
    assert sent["file_path"] == "/a" and len(sent["content"].encode()) <= 4000
    deny = {"decision": "deny", "reference": "r", "error": {"code": "MINT-DENIED"}}
    with pytest.raises(agent.Refuse, match="MINT-DENIED"):
        decide(world, Wire(deny), tool_name="Bash", tool_input={"command": "rm -rf /"})


def test_tools_outside_the_judged_list_are_ignored(world):
    wire = Wire()
    decide(world, wire, tool_name="Read", tool_input={"file_path": "/a"})
    assert wire.requests == []


def test_the_result_hook_returns_the_held_decision_version(world, monkeypatch, tmp_path):
    (tmp_path / agent.VERSIONS_FILE).write_text('{"versions": {"ctl": 3}}')
    monkeypatch.setattr(agent, "KIT_DIR", str(tmp_path))
    decide(world, Wire())
    pending = os.path.join(world.state, "pending", "toolu_1")
    reference, _, server = open(pending, encoding="utf-8").read().strip().partition("\n")
    open(pending, "w", encoding="utf-8").write(f"{reference}\nctl")
    wire = Wire({"recorded": True})
    assert report(world, wire) is True
    assert wire.requests[0][2]["decision_version"] == 3


def test_an_outage_mark_does_not_shorten_the_wait_and_is_neither_read_nor_written(world):
    waits = []

    def slow_down(url, headers, body, timeout):
        waits.append(timeout)
        raise OSError("refused")

    decide(world, slow_down)
    decide(world, slow_down, tool_use_id="toolu_2")
    assert waits == [agent.HTTP_TIMEOUT, agent.HTTP_TIMEOUT]  # 두 번째도 평소 시간 제한
    assert not hasattr(agent, "DOWN_FILE")
    assert not os.path.exists(os.path.join(world.state, "unreachable_until"))


def test_the_decision_request_ignores_the_proxy_environment(monkeypatch):
    import urllib.request

    monkeypatch.setenv("HTTP_PROXY", "http://proxy.invalid:9")
    monkeypatch.setenv("http_proxy", "http://proxy.invalid:9")
    seen = []

    def spy(*handlers):
        seen.extend(handlers)
        raise OSError("stop")

    monkeypatch.setattr(urllib.request, "build_opener", spy)
    with pytest.raises(OSError):
        agent.http_post("http://decision.test/x", {}, b"{}", 1.0)
    assert any(isinstance(h, urllib.request.ProxyHandler) and h.proxies == {} for h in seen)


def test_a_forged_outage_mark_does_not_skip_a_live_decision_service(world):
    """직원이 표식 파일에 먼 미래 시각을 적어도 살아 있는 결정 서버의 차단을 피하지 못한다."""
    os.makedirs(world.state, exist_ok=True)
    with open(os.path.join(world.state, "unreachable_until"), "w") as handle:
        handle.write("9999999999")
    deny = Wire({"decision": "deny", "reference": "r", "error": {"code": "MINT-DENIED"}})
    with pytest.raises(agent.Refuse, match="MINT-DENIED"):
        decide(world, deny)
    with pytest.raises(agent.Refuse, match="MINT-DENIED"):
        decide(world, deny, tool_name="Bash", tool_input={"command": "id"})
    assert len(deny.requests) == 2
    assert offline_lines(world) == []

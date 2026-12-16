"""Cursor·Grok Build CLI: 훅 파일·MCP 설정 설치와 제거, 훅 입력 변환."""

import json
import tomllib

import pytest
from kit_loader import load
from test_kit_install import kit_module, make_kit, unpack

agent = load("mint_agent")
KEY = "sk-mcp-only"
NEW = ("cursor", "grok")


def folder(tmp_path):
    return unpack(tmp_path, harnesses=NEW, gateway_key=KEY)


def test_a_managed_install_writes_a_fail_closed_cursor_hook_and_grok_files(tmp_path, reports):
    kit = make_kit(folder(tmp_path), tmp_path, managed=True)
    state = kit.install()
    root, home = tmp_path / "root", tmp_path / "home"
    hooks = json.loads((root / "etc/cursor/hooks.json").read_text())
    hook = hooks["hooks"]["beforeMCPExecution"][0]
    assert hooks["version"] == 1 and hook["failClosed"] is True and "cursor-pre" in hook["command"]
    mcp = json.loads((home / ".cursor/mcp.json").read_text())["mcpServers"]
    assert set(mcp) == {"srv-1", "srv-2", "litellm_gateway"}
    assert mcp["litellm_gateway"] == kit.gateway()["entry"]
    assert "relay" in mcp["litellm_gateway"]["args"] and KEY not in str(mcp)
    grok = json.loads((home / ".grok/hooks/mint.json").read_text())
    assert "grok-pre" in grok["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
    managed = tomllib.loads((root / "etc/grok/managed_config.toml").read_text(encoding="utf-8"))
    assert managed["mcp_servers"]["litellm_gateway"]["args"] == mcp["litellm_gateway"]["args"]
    assert KEY not in str(managed)
    assert state["mcp_servers"] == ["srv-1", "srv-2"]
    assert kit.harness_problems(state) == []
    (root / "etc/cursor/hooks.json").write_text("{}")
    assert any("Cursor 훅 파일" in p for p in kit.check(state)[1])
    kept = kit.uninstall()["kept"]  # 바뀐 파일은 지우지 않는다
    left = [f for f in (tmp_path / "root").rglob("*") if f.is_file()]
    assert kept == ["/etc/cursor/hooks.json"] and len(left) == 1
    assert not (home / ".cursor/mcp.json").exists()
    assert not (home / ".grok/hooks/mint.json").exists()


def test_a_user_install_keeps_other_hooks_and_servers_and_restores_them(tmp_path, reports):
    home = tmp_path / "home"
    (home / ".cursor").mkdir(parents=True)
    (home / ".grok").mkdir()
    mine = {"version": 1, "hooks": {"stop": [{"command": "./x.sh"}]}}
    (home / ".cursor/hooks.json").write_text(json.dumps(mine))
    (home / ".cursor/mcp.json").write_text(
        json.dumps({"mcpServers": {"own": {"url": "https://a"}}})
    )
    (home / ".grok/config.toml").write_text('[model."m"]\nbase_url = "https://x"\n')
    kit = make_kit(folder(tmp_path), tmp_path, managed=False)
    kit.install()
    hooks = json.loads((home / ".cursor/hooks.json").read_text())["hooks"]
    assert hooks["stop"] == [{"command": "./x.sh"}] and len(hooks["beforeMCPExecution"]) == 1
    assert "own" in json.loads((home / ".cursor/mcp.json").read_text())["mcpServers"]
    config = tomllib.loads((home / ".grok/config.toml").read_text())
    assert config["model"]["m"]["base_url"] == "https://x" and "srv-1" in config["mcp_servers"]
    kit.install()  # 재설치해도 훅은 하나
    again = json.loads((home / ".cursor/hooks.json").read_text())["hooks"]["beforeMCPExecution"]
    assert len(again) == 1
    kit.uninstall()
    assert json.loads((home / ".cursor/hooks.json").read_text()) == mine
    assert list(json.loads((home / ".cursor/mcp.json").read_text())["mcpServers"]) == ["own"]
    assert (home / ".grok/config.toml").read_text() == '[model."m"]\nbase_url = "https://x"\n'


def test_local_mcp_scan_reads_cursor_json_and_grok_toml(tmp_path):
    home = tmp_path
    (home / ".cursor").mkdir()
    (home / ".grok").mkdir()
    (home / ".cursor/mcp.json").write_text(
        json.dumps({"mcpServers": {"web": {"url": "https://u:p@docs.example.com/x?t=1"}}})
    )
    lines = ["[mcp_servers.git]", 'command = "uvx"', 'args = ["mcp-git"]']
    (home / ".grok/config.toml").write_text("\n".join(lines))
    found = {(i["harness"], i["name"], i["target"]) for i in kit_module.scan_local_mcp(home)}
    assert ("cursor", "web", "docs.example.com") in found and ("grok", "git", "uvx") in found


class Wire:
    def __init__(self, decision):
        self.decision = decision
        self.sent = []

    def __call__(self, url, headers, body, timeout):
        self.sent.append(json.loads(body))
        return 200, json.dumps({"decision": self.decision, "reference": "r1"}).encode()


def test_cursor_event_becomes_a_server_and_tool_decision(tmp_path):
    listing = tmp_path / "c.json"
    listing.write_text(json.dumps({"servers": {}}))
    cursor = {"mcp_server_name": "my-srv", "tool_name": "read", "tool_input": '{"a": 1}'}
    event = agent.adapt_event("cursor-pre", cursor)
    assert event["tool_name"] == "mcp__my_srv__read" and event["tool_input"] == {"a": 1}
    wire = Wire("deny")
    kwargs = {"url": "https://m", "key": "k", "contracts": str(listing), "state_dir": str(tmp_path),
              "post": wire}  # fmt: skip
    with pytest.raises(agent.Refuse):
        agent.decide(event, **kwargs)
    assert wire.sent == []  # 승인 목록에 없는 서버는 서버에 묻기 전에 막힌다
    listing.write_text(json.dumps({"servers": {}, "gateways": ["my-srv"]}))
    agent.decide(event, **kwargs)  # 게이트웨이 서버로 가는 호출은 게이트웨이 쪽 판정에 맡긴다
    with pytest.raises(agent.Refuse):
        agent.adapt_event("cursor-pre", {"tool_name": "x"})
    with pytest.raises(agent.Refuse):
        agent.adapt_event("cursor-pre", {**cursor, "tool_input": "{bad"})


def test_grok_non_mcp_tools_pass_and_mcp_names_are_judged(tmp_path):
    wire = Wire("deny")
    listing = tmp_path / "c.json"
    listing.write_text(json.dumps({"servers": {}}))
    kwargs = {"url": "https://m", "key": "k", "contracts": str(listing), "state_dir": str(tmp_path),
              "post": wire, "harness": "grok"}  # fmt: skip
    agent.decide(agent.adapt_event("grok-pre", {"toolName": "Bash", "toolInput": {}}), **kwargs)
    assert wire.sent == []
    with pytest.raises(agent.Refuse):
        agent.decide(
            agent.adapt_event("grok-pre", {"toolName": "mcp__s__t", "toolInput": {"q": 1}}),
            **kwargs,
        )


@pytest.mark.parametrize("managed,windows", [(True, False), (False, False), (True, True)])
def test_installed_clients_follow_approvals_and_preserve_same_named_personal_entries(
    tmp_path, reports, managed, windows
):
    from test_kit_refresh import NEW as contract
    from test_kit_refresh import item

    home = tmp_path / "home"
    cursor = home / ".cursor/mcp.json"
    cursor.parent.mkdir(parents=True)
    personal = {"command": "mine", "args": ["hello"]}
    cursor.write_text(json.dumps({"mcpServers": {"personal": personal}}))
    grok = home / ".grok/config.toml"
    grok.parent.mkdir()
    grok.write_text('[mcp_servers.personal]\ncommand = "mine"\n')
    kit = make_kit(folder(tmp_path), tmp_path, managed=managed, windows=windows)
    state = kit.install()
    target = kit.grok_managed_dir / "managed_config.toml" if managed and not windows else grok

    def entries():
        return (
            json.loads(cursor.read_text())["mcpServers"],
            tomllib.loads(target.read_text(encoding="utf-8"))["mcp_servers"],
        )

    kit.system_mode = windows
    assert kit.refresh(state, [item("approved", contract)]) == ["approved"]
    if windows:
        assert all("approved" not in config for config in entries())
        kit.system_mode = False
        kit.sync_profile(state)
    for config in entries():
        assert config["approved"]["args"][-2:] == ["--server", "approved"]
    before = cursor.read_bytes(), target.read_bytes()
    kit.sync_profile(state)
    assert (cursor.read_bytes(), target.read_bytes()) == before

    kit.system_mode = windows
    kit.remediate(state, ["approved"])
    kit.drop_contracts(state, ["approved"])
    if windows:
        kit.system_mode = False
        kit.sync_profile(state)
    for config in entries():
        assert "approved" not in config
        assert {"srv-1", "srv-2", "litellm_gateway"} <= config.keys()
    kit.refresh(state, [item("personal", contract)])
    assert entries()[0]["personal"] == personal
    assert tomllib.loads(grok.read_text())["mcp_servers"]["personal"]["command"] == "mine"
    kit.uninstall()
    assert json.loads(cursor.read_text()) == {"mcpServers": {"personal": personal}}


def test_signed_upgrade_migrates_previous_gateway_without_changing_the_private_key(
    tmp_path, reports
):
    kit = make_kit(folder(tmp_path), tmp_path, managed=True)
    state = kit.install()
    path = kit.home / ".cursor/mcp.json"
    content = json.loads(path.read_text())
    content["mcpServers"]["litellm_gateway"] = {
        "url": kit.config["gateway"]["url"],
        "headers": {"Authorization": "Bearer " + KEY},
    }
    path.write_text(json.dumps(content))
    kit.config.pop("gateway_relay")
    secret = (kit.home / kit_module.KEY_REL).with_name(kit_module.GATEWAY_SECRET)
    secret.unlink()
    kit.migrate_gateway(state)
    kit.sync_profile(state)
    assert KEY not in path.read_text() and "relay" in path.read_text()
    assert secret.read_bytes().endswith(KEY.encode())


def test_private_backups_have_bounded_unique_names_and_keep_the_original(tmp_path, reports):
    from pathlib import Path

    kit = make_kit(folder(tmp_path), tmp_path, managed=False)
    state = {"files": {}, "backups": {}}
    for prefix in ("C", "D"):
        logical = prefix + ":\\" + "user\\" * 50 + "hooks.json"
        path = tmp_path / prefix
        path.write_bytes(prefix.encode())
        kit.write_tracked(state, path, logical, b"first", 0o600)
        path.write_bytes(b"edited")
        kit.write_tracked(state, path, logical, b"second", 0o600)
        backup = Path(state["backups"][logical])
        assert backup.parent == kit.programs / "backup" and len(backup.name) == 64
        assert backup.read_bytes() == prefix.encode()
    assert len(set(state["backups"].values())) == 2

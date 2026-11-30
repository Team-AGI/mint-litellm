"""다른 MCP 관리 도구가 관리 파일을 되돌려 MINT 항목이 빠졌을 때 보고가 다시 넣는다."""

import json
import tomllib

import pytest
from test_kit_install import kit_module, make_kit, unpack

BOTH = ("claude", "codex")
OTHER_CLAUDE = {"command": "other", "args": ["--serve"]}
OTHER_TABLE = '[mcp_servers."other-tool"]\nidentity = { command = "other" }\n'


def paths(kit):
    return kit.managed_dir / "managed-mcp.json", kit.codex_managed_dir / "requirements.toml"


@pytest.fixture(params=[False, True], ids=["linux", "windows"])
def setup(request, tmp_path, reports):
    windows = request.param
    folder = unpack(tmp_path, harnesses=BOTH, platform="windows" if windows else "linux")
    kit = make_kit(folder, tmp_path, managed=True, windows=windows)
    return kit, kit.install()


def servers(kit):
    return json.loads(paths(kit)[0].read_text())["mcpServers"]


def test_a_server_missing_from_the_claude_file_is_added_back_and_others_are_kept(setup):
    kit, state = setup
    claude, _ = paths(kit)
    data = json.loads(claude.read_text())
    del data["mcpServers"]["srv-2"]
    data["mcpServers"]["other"] = OTHER_CLAUDE
    claude.write_text(json.dumps(data))
    assert any("srv-2" in p and "Claude" in p for p in kit.check(state)[1])
    assert kit.heal_managed(state) == ["claude"]
    after = servers(kit)
    assert sorted(after) == ["other", "srv-1", "srv-2"] and after["other"] == OTHER_CLAUDE
    assert after["srv-2"]["args"][-2:] == ["--server", "srv-2"]
    assert not [p for p in kit.check(state)[1] if "Claude" in p]
    assert kit.heal_managed(state) == []  # 이미 맞으면 쓰지 않는다


def test_a_same_named_entry_of_another_tool_is_not_overwritten(setup):
    kit, state = setup
    claude, _ = paths(kit)
    data = json.loads(claude.read_text())
    data["mcpServers"]["srv-2"] = OTHER_CLAUDE
    claude.write_text(json.dumps(data))
    kit.heal_managed(state)
    assert servers(kit)["srv-2"] == OTHER_CLAUDE


def test_a_deleted_claude_file_is_rebuilt_from_the_approved_servers(setup):
    kit, state = setup
    claude, _ = paths(kit)
    claude.unlink()
    assert kit.heal_managed(state) == ["claude"]
    assert sorted(servers(kit)) == ["srv-1", "srv-2"]
    assert not [p for p in kit.check(state)[1] if "Claude" in p]


def test_a_deleted_codex_file_is_rebuilt_with_identities_and_hooks(setup):
    kit, state = setup
    _, codex = paths(kit)
    codex.unlink()
    assert any("Codex 관리 파일이 없거나" in p and "자동으로" in p for p in kit.check(state)[1])
    assert kit.heal_managed(state) == ["codex"]
    parsed = tomllib.loads(codex.read_text(encoding="utf-8"))
    assert sorted(parsed["mcp_servers"]) == ["srv-1", "srv-2"]
    assert parsed["allow_managed_hooks_only"] is True
    assert set(parsed["hooks"]) >= {"PreToolUse", "PostToolUse"}
    assert not [p for p in kit.check(state)[1] if "Codex" in p]
    assert kit.codex_requirements_foreign(state) is None


def test_codex_tables_missing_without_another_tools_marks_are_added(setup):
    kit, state = setup
    _, codex = paths(kit)
    text = codex.read_text(encoding="utf-8")
    start = text.index('[mcp_servers."srv-2"]')
    end = text.index("[", start + 1)
    codex.write_text(text[:start] + text[end:], encoding="utf-8")  # 신원 표 하나만 빠졌다
    assert kit.heal_managed(state) == ["codex"]
    parsed = tomllib.loads(codex.read_text(encoding="utf-8"))
    assert sorted(parsed["mcp_servers"]) == ["srv-1", "srv-2"]
    assert parsed["hooks"]["PreToolUse"]  # 훅은 그대로 한 번만 있다
    assert len(parsed["hooks"]["PreToolUse"]) == 1
    assert kit.codex_requirements_foreign(state) is None


def test_a_codex_file_another_tool_still_manages_is_reported_not_fixed(setup):
    kit, state = setup
    _, codex = paths(kit)
    other = '# other product\n' + OTHER_TABLE
    codex.write_text(other, encoding="utf-8")
    assert kit.heal_managed(state) == []
    assert codex.read_text(encoding="utf-8") == other
    problems = kit.check(state)[1]
    assert any("다른 관리 도구가 Codex 관리 파일을 바꿔" in p for p in problems)
    assert not any("Codex 관리 파일이 없거나" in p for p in problems)


def test_another_tools_hook_also_keeps_the_codex_file_untouched(setup):
    kit, state = setup
    _, codex = paths(kit)
    other = (
        '[[hooks.PreToolUse]]\nmatcher = "x"\n\n[[hooks.PreToolUse.hooks]]\n'
        'type = "command"\ncommand = "other-tool pre"\n'
    )
    codex.write_text(other, encoding="utf-8")
    assert kit.heal_managed(state) == []
    assert codex.read_text(encoding="utf-8") == other


def test_foreign_marks_ignore_our_tables_and_hooks(setup):
    kit, state = setup
    text = paths(kit)[1].read_text(encoding="utf-8")
    names = kit.codex_known_names(state)
    assert kit_module.codex_foreign_marks(text, names) == []
    assert kit_module.codex_foreign_marks(text + OTHER_TABLE, names) == [
        '[mcp_servers."other-tool"]'
    ]


def test_an_unwritable_reporter_skips_quietly(setup, monkeypatch):
    kit, state = setup
    claude, _ = paths(kit)
    claude.unlink()

    def refuse(*_a, **_k):
        raise PermissionError("denied")

    monkeypatch.setattr(kit_module, "write_atomic", refuse)
    assert kit.heal_managed(state) == []
    assert not claude.exists()


def test_a_user_level_install_is_not_touched(tmp_path, reports):
    folder = unpack(tmp_path, harnesses=BOTH)
    kit = make_kit(folder, tmp_path, managed=False)
    state = kit.install()
    assert kit.heal_managed(state) == [] and kit.managed_gaps(state) == []

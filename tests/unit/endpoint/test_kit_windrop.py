"""폐기·범위 밖 서버는 SYSTEM 보고에서도 계약·상태·관리 파일에서 빠지고 이용 종료로 보인다."""

import json

from test_kit_install import CONTRACT, kit_module, make_kit, unpack

BOTH = ("claude", "codex")


def kit_for(tmp_path, monkeypatch, *, windows, harnesses=BOTH):
    monkeypatch.delenv("ProgramFiles", raising=False)
    monkeypatch.delenv("ProgramData", raising=False)
    folder = unpack(tmp_path, platform="windows" if windows else "linux", harnesses=harnesses)
    kit = make_kit(folder, tmp_path, managed=True, windows=windows)
    return kit, kit.install()


def report(kit, monkeypatch, answer, *, system):
    (kit.programs / "reporter.key").write_text("sk-copy\n")
    (kit.home / ".config/mint").mkdir(parents=True, exist_ok=True)
    (kit.home / ".config/mint/key").write_text("sk-user\n")
    monkeypatch.setenv("HOME", str(kit.home))
    monkeypatch.setenv("USERPROFILE", str(kit.home))
    monkeypatch.setattr(kit_module, "windows_system", lambda: system)
    monkeypatch.setattr(kit_module, "untrusted_run", lambda *a, **k: None)
    monkeypatch.setattr(kit_module, "post", lambda u, k, p, c: answer)
    monkeypatch.setattr(kit_module, "process_entries", lambda windows: [])
    monkeypatch.setattr(kit_module, "capture", lambda command: "")
    monkeypatch.setattr(kit_module, "Kit", lambda *a, **k: kit)
    return kit_module.report_installed(
        kit.programs, home=kit.home, user="tester", sleep=lambda s: None, now=lambda: 9.0
    )


def claude_servers(kit):
    return json.loads((kit.managed_dir / "managed-mcp.json").read_text())["mcpServers"]


def contract_names(kit):
    return json.loads((kit.programs / "contracts.json").read_text())["servers"]


def state_servers(kit):
    return json.loads((kit.programs / "state.json").read_text())["mcp_servers"]


def item(name):
    contract = {k: v for k, v in CONTRACT.items() if k != "identity_kind"}
    return {"name": name, "version": kit_module.contract_version(contract), "contract": contract}


def test_a_system_report_removes_a_server_the_answer_no_longer_lists(
    tmp_path, monkeypatch, reports
):
    kit, _ = kit_for(tmp_path, monkeypatch, windows=True)
    # 폐기·회수 목록에는 없지만 승인 범위(desired)에서 빠졌다.
    answer = {"recorded": True, "desired": [item("srv-2")]}
    assert report(kit, monkeypatch, answer, system=True) == 0
    assert sorted(claude_servers(kit)) == ["srv-2"] and sorted(contract_names(kit)) == ["srv-2"]
    assert state_servers(kit) == ["srv-2"]


def test_a_system_report_removes_a_retired_server_everywhere(tmp_path, monkeypatch, reports):
    kit, _ = kit_for(tmp_path, monkeypatch, windows=True)
    answer = {"recorded": True, "retired": ["srv-1"], "desired": [item("srv-2")]}
    assert report(kit, monkeypatch, answer, system=True) == 0
    assert "srv-1" not in claude_servers(kit) and "srv-1" not in contract_names(kit)
    assert state_servers(kit) == ["srv-2"]


def test_the_linux_report_behaves_the_same_way(tmp_path, monkeypatch, reports):
    kit, _ = kit_for(tmp_path, monkeypatch, windows=False)
    answer = {"recorded": True, "retired": ["srv-1"], "desired": [item("srv-2")]}
    assert report(kit, monkeypatch, answer, system=False) == 0
    assert sorted(claude_servers(kit)) == ["srv-2"] and state_servers(kit) == ["srv-2"]


def test_a_list_that_may_be_cut_short_removes_nothing(tmp_path, monkeypatch, reports):
    kit, _ = kit_for(tmp_path, monkeypatch, windows=True)
    full = [item(f"x-{i}") for i in range(kit_module.MAX_PENDING)]
    assert report(kit, monkeypatch, {"recorded": True, "desired": full}, system=True) == 0
    assert "srv-1" in contract_names(kit) and "srv-1" in claude_servers(kit)


def test_the_users_codex_block_loses_a_server_that_left_the_contract_file(
    tmp_path, monkeypatch, reports
):
    monkeypatch.delenv("ProgramFiles", raising=False)
    monkeypatch.delenv("ProgramData", raising=False)
    folder = unpack(tmp_path, platform="windows", harnesses=BOTH)
    kit = make_kit(folder, tmp_path, managed=True, windows=True)
    config = tmp_path / "home/.codex/config.toml"
    config.parent.mkdir(parents=True)
    config.write_text('[mcp_servers."mine"]\ncommand = "x"\n', encoding="utf-8")
    state = kit.install()
    assert kit.drop_contracts(state, ["srv-1"]) == ["srv-1"]  # SYSTEM 보고기가 한 일
    assert kit.sync_codex_block(state)["dropped"] == ["srv-1"]  # 사용자 작업이 이어 맞춘다
    text = config.read_text(encoding="utf-8")
    assert '"srv-1"' not in text and '"srv-2"' in text and '"mine"' in text


def test_a_server_without_a_permit_that_the_key_no_longer_reaches_shows_as_ended(
    tmp_path, monkeypatch, reports
):
    kit, state = kit_for(tmp_path, monkeypatch, windows=False, harnesses=("claude",))
    path = kit.programs / "contracts.json"
    listing = json.loads(path.read_text())
    listing["servers"]["srv-1"] = {**listing["servers"]["srv-1"], "npm": {"name": "x"}}
    path.write_text(json.dumps(listing))

    class Gateway:
        def json(self, method, path):
            return 200, {"servers": [{"server_id": "srv-2"}], "user": "u"}

    model = kit_module.build_model(kit, state, Gateway())
    rows = {s["name"]: s["state"] for s in model["servers"]}
    assert rows["srv-1"] == kit_module.S_ENDED and rows["srv-2"] == kit_module.S_READY
    (kit.programs / "retired.json").write_text(json.dumps({"servers": ["srv-2"]}))
    assert "srv-2" not in kit_module.status_lines(kit, state)[2]

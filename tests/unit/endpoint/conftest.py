"""단말 키트 시험이 함께 쓰는 고정물."""

import argparse

import pytest
from test_kit_install import kit_module, unpack


@pytest.fixture(autouse=True)
def plain_argparse(monkeypatch):
    # 운영자 CLI(mint_litellm.cli)는 가져올 때 argparse 문구를 한국어로 바꾼다.
    # 키트는 PC에서 따로 돌므로 같은 시험 프로세스에서도 원래 문구로 둔다.
    monkeypatch.setattr(argparse, "_", lambda message: message)


@pytest.fixture
def folder(tmp_path):
    return unpack(tmp_path)


@pytest.fixture
def reports(monkeypatch):
    sent = []

    def post(url, key, payload, ca_file):
        sent.append((url, key, payload))
        return True

    monkeypatch.setattr(kit_module, "post", post)
    monkeypatch.setattr(kit_module, "claude_version", lambda home: None)
    monkeypatch.setattr(kit_module, "codex_version", lambda home: None)
    monkeypatch.setattr(kit_module, "find_claude", lambda home: None)
    monkeypatch.setattr(kit_module, "scan_processes", lambda windows: [])
    monkeypatch.setattr(kit_module, "scan_outside", lambda windows: [])
    monkeypatch.setattr(kit_module, "scan_autostart", lambda home, windows, user: [])
    return sent

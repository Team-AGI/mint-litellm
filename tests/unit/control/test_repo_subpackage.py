"""루트에 실행 정의가 없는 저장소: 아래 폴더의 npm 패키지를 레지스트리 판본으로 고정한다."""

import importlib.util
import json
import sys
from pathlib import Path

from mint_litellm.control.services import local_intakes

SHA = "a" * 40
API = "https://api.github.com/repos/o/r"
RAW = f"https://raw.githubusercontent.com/o/r/{SHA}/"
INTEGRITY = "sha512-" + "A" * 86 + "=="


def fake(repo_url="git+https://github.com/o/r.git"):
    pages = {
        API: {"default_branch": "main"},
        f"{API}/commits/main": {"sha": SHA},
        f"{API}/git/trees/{SHA}?recursive=1": {"tree": [
            {"type": "blob", "path": "README.md"},
            {"type": "blob", "path": "packages/cli/package.json"},
            {"type": "blob", "path": "packages/mcp/package.json"},
        ]},
        RAW + "packages/cli/package.json": {"name": "o-cli", "bin": {"o": "x.js"}},
        RAW + "packages/mcp/package.json": {"name": "@o/r-mcp", "bin": {"r": "x.js"}},
        "https://registry.npmjs.org/@o/r-mcp": {"repository": {"url": repo_url}},
        "https://registry.npmjs.org/o-cli": {"repository": {"url": repo_url}},
        "https://registry.npmjs.org/@o/r-mcp/latest": {
            "name": "@o/r-mcp", "version": "1.2.0", "bin": {"r": "x.js"},
            "dist": {"integrity": INTEGRITY}},
    }

    def fetch(url):
        return json.dumps(pages[url]).encode() if url in pages else None

    return fetch


def test_the_server_pins_the_mcp_package_from_a_subfolder():
    found = local_intakes.resolve("https://github.com/o/r", fetch=fake())
    assert found["command"] == "npx -y @o/r-mcp@1.2.0" and found["kind"] == "npm"
    assert "packages/mcp/package.json" in found["note"]


def test_a_package_published_from_another_repository_is_not_used():
    found = local_intakes.resolve("https://github.com/o/r",
                                  fetch=fake("git+https://github.com/someone/else.git"))
    assert found["command"] == "" and "실행 명령" in found["note"]


def test_the_kit_turns_the_repository_into_the_npm_command():
    path = Path(__file__).resolve().parents[3] / "src/mint_litellm/endpoint/kit/mint_kit.py"
    spec = importlib.util.spec_from_file_location("mint_kit_subpkg", path)
    kit = importlib.util.module_from_spec(spec)
    sys.modules["mint_kit_subpkg"] = kit
    spec.loader.exec_module(kit)
    plain = fake()

    def fetch(url):
        body = plain(url)
        if body is None:
            raise kit.urllib.error.HTTPError(url, 404, "no", {}, None)
        return body

    assert kit.repo_command("https://github.com/o/r", fetch=fetch) == ["npx", "-y", "@o/r-mcp"]


def test_repository_retry_fixes_the_commit_and_uses_only_the_selected_subdirectory():
    from mint_litellm.control import source_scan

    url = "https://github.com/o/r/tree/stable/services/a"
    spec = local_intakes.build_payload({"url": url, "purpose": "자료 조회"})["spec"]
    assert spec == {"index": "repository", "source_url": url}
    pages = {f"{API}/commits/stable": json.dumps({"sha": SHA}).encode(),
             RAW + "pyproject.toml": b'[project.scripts]\nwrong = "other:run"'}
    partial = local_intakes.resolve_pending(spec, pages.get)
    assert partial["index"] == "repository" and partial["version"] == SHA
    assert source_scan.scan_request(partial, None) == {
        "kind": "git", "repo": "https://github.com/o/r", "commit": SHA,
        "subdirectory": "services/a",
    }
    pages.clear()
    pages[RAW + "services/a/pyproject.toml"] = b'[project.scripts]\nright = "app:run"'
    ready = local_intakes.resolve_pending(partial, pages.get)
    assert (ready["index"], ready["command"], ready["branch"]) == ("git", "right", "stable")
    assert ready["source_url"] == url and ready["subdirectory"] == "services/a"
    assert ready["version"] == SHA


def test_a_folder_cannot_be_replaced_with_a_different_build_root():
    import pytest

    from mint_litellm.control.errors import ControlError

    url = "https://github.com/o/r/tree/main/services/b"
    command = f"uvx --from git+https://github.com/o/r@{SHA} other"
    with pytest.raises(ControlError):
        local_intakes.build_payload({"url": url, "purpose": "검사", "commit": SHA,
                                     "command": command})


def test_a_named_npm_subfolder_uses_the_release_of_that_folder_and_commit_only():
    url = "https://github.com/o/r/tree/main/packages/mcp"
    release = {"name": "@o/mcp", "bin": {"mcp": "a.js"}, "version": "1.2.0", "gitHead": SHA,
               "dist": {"integrity": INTEGRITY},
               "repository": {"url": "git+https://github.com/o/r.git", "directory": "packages/mcp"}}
    registry = "https://registry.npmjs.org/@o/mcp/1.2.0"
    pages = {f"{API}/commits/main": json.dumps({"sha": SHA}).encode(),
             RAW + "packages/mcp/package.json": json.dumps(release).encode(),
             registry: json.dumps(release).encode()}
    pending = {"index": "repository", "source_url": url}
    ready = local_intakes.resolve_pending(pending, pages.get)
    assert ready["index"] == "npm" and ready["integrity"] == INTEGRITY
    assert ready["subdirectory"] == "packages/mcp" and ready["commit"] == SHA
    pages[registry] = json.dumps(release | {"gitHead": "b" * 40}).encode()
    assert local_intakes.resolve_pending(pending, pages.get)["index"] == "repository"

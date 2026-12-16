"""소스 검사기(deploy/scanner/scan.py)의 순수 함수: Trivy 결과 정리와 소스 트리 지문."""

import importlib.util
from pathlib import Path, PurePosixPath, WindowsPath

import pytest

_PATH = Path(__file__).parents[3] / "deploy" / "scanner" / "scan.py"
_SPEC = importlib.util.spec_from_file_location("scanner_scan", _PATH)
scan = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(scan)

ROOT = PurePosixPath("/tmp/scan-x/src")
REPORT = {"SchemaVersion": 2, "Results": [
    {"Target": "/tmp/scan-x/src/package-lock.json", "Class": "lang-pkgs", "Vulnerabilities": [
        {"VulnerabilityID": "CVE-2024-1", "PkgName": "lodash", "InstalledVersion": "4.0.0",
         "Severity": "CRITICAL", "Description": "긴 설명은 버린다"},
        {"VulnerabilityID": "CVE-2024-2", "PkgName": "left", "InstalledVersion": "1.0",
         "Severity": "LOW"}]},
    {"Target": "Dockerfile", "Class": "config", "Misconfigurations": [
        {"ID": "DS002", "Severity": "HIGH", "Message": "root로 실행",
         "CauseMetadata": {"Code": "x"}}]},
    {"Target": "LICENSE", "Class": "license-file", "Licenses": [
        {"Name": "MIT", "Severity": "LOW", "FilePath": "LICENSE"}]},
    {"Target": "Node.js", "Class": "license", "Licenses": [
        {"PkgName": "gpl-pkg", "Name": "GPL-3.0", "Severity": "HIGH"},
        {"PkgName": "mit-pkg", "Name": "MIT", "Severity": "LOW"}]},
]}


def test_trivy_report_keeps_only_ids_packages_versions_severities_files_and_licenses():
    got = scan.trivy_summary(REPORT, ROOT)
    assert got["vulns"]["critical"] == 1 and got["vulns"]["low"] == 1
    assert got["vulns"]["findings"][0] == {"id": "CVE-2024-1", "package": "lodash",
                                           "version": "4.0.0", "severity": "critical",
                                           "file": "package-lock.json"}
    assert got["misconfig"]["high"] == 1
    assert got["misconfig"]["findings"] == [{"id": "DS002", "severity": "high",
                                             "file": "Dockerfile"}]
    assert got["licenses"]["repository"] == ["MIT"]
    assert got["licenses"]["findings"] == [{"package": "gpl-pkg", "license": "GPL-3.0",
                                            "severity": "high", "file": "Node.js"}]
    text = str(got)
    assert "설명" not in text and "root로" not in text and "Code" not in text


def test_a_report_without_a_schema_version_is_a_failed_scan():
    with pytest.raises(scan.ScanError):
        scan.trivy_summary({}, ROOT)


def test_the_tree_fingerprint_follows_paths_and_contents(tmp_path: Path):
    (tmp_path / "a.txt").write_text("1")
    (tmp_path / "d").mkdir()
    (tmp_path / "d" / "b.txt").write_text("2")
    first = scan.tree_sha256(tmp_path)
    assert first == scan.tree_sha256(tmp_path) and len(first) == 64
    (tmp_path / "d" / "b.txt").write_text("3")
    assert scan.tree_sha256(tmp_path) != first


def _tarball(files: dict[str, bytes]) -> bytes:
    import io
    import tarfile

    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as archive:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return out.getvalue()


def test_an_npm_tarball_is_unpacked_only_when_its_hash_is_the_pinned_one(tmp_path, monkeypatch):
    import base64
    import hashlib
    import urllib.request

    data = _tarball({"package/index.js": b"x", "../evil": b"y", "package/lib/a.js": b"z"})
    pinned = "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode()

    class Reply:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self, n):
            return data

    seen = []
    monkeypatch.setattr(urllib.request, "urlopen",
                        lambda url, timeout: seen.append(url) or Reply())
    request = {"kind": "npm", "name": "@o/srv", "version": "1.0.0", "integrity": pinned}
    scan._from_npm(request, tmp_path)
    assert seen == ["https://registry.npmjs.org/@o/srv/-/srv-1.0.0.tgz"]
    files = sorted(p.relative_to(tmp_path).as_posix() for p in tmp_path.rglob("*") if p.is_file())
    assert files == ["index.js", "lib/a.js"]
    with pytest.raises(scan.ScanError, match="INTEGRITY_MISMATCH"):
        scan._from_npm({**request, "integrity": "sha512-" + "A" * 86 + "=="}, tmp_path / "x")
    with pytest.raises(scan.ScanError, match="SOURCE_UNSUPPORTED"):
        scan._from_npm({**request, "name": "../x"}, tmp_path / "y")


def test_guarddog_results_keep_rule_names_and_locations_but_not_code():
    doc = {"results": {
        "typosquatting": "This package closely resembles: requests, request",
        "bundled_binary": None,
        "capability-network-outbound": [{"location": "pkg/a.js:1", "code": "fetch()"}],
        "threat-network-reverse-shell": [{"location": "pkg/b.js:9", "code": "nc -e sh"}],
        "threat-process-memory": {},
        "threat-filesystem-read": [{"location": "pkg/__tests__/a.test.js:3", "code": "x"},
                                   {"location": "tests/test_x.py:4", "code": "y"}],
    }}
    out = scan.guarddog_summary(doc)
    assert out["capabilities"] == ["network-outbound"] and out["rules"] == 6
    assert out["findings"] == [
        {"rule": "threat-filesystem-read", "test_only": True,
         "files": ["pkg/__tests__/a.test.js:3", "tests/test_x.py:4"]},
        {"rule": "threat-network-reverse-shell", "files": ["pkg/b.js:9"]},
        {"rule": "typosquatting", "files": [], "similar": ["requests", "request"]}]
    assert "nc -e" not in str(out)
    with pytest.raises(scan.ScanError):
        scan.guarddog_summary({"issues": 0})


def test_a_missing_guarddog_does_not_break_the_other_scans(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(scan, "GUARDDOG", str(tmp_path / "nowhere"))
    assert scan.malware(tmp_path, {"kind": "git"}) == {
        "status": "error", "reason": "MALWARE_SCAN_FAILED", "detail": ""}


def test_guarddog_json_after_warning_lines_is_still_read(tmp_path: Path, monkeypatch):
    if isinstance(tmp_path, WindowsPath):
        fake = tmp_path / "guarddog.cmd"
        fake.write_text('@echo off\necho Network error: 429\necho {"results": {}}\n')
    else:
        fake = tmp_path / "guarddog"
        fake.write_text("#!/bin/sh\necho 'Network error: 429'\necho '{\"results\": {}}'\n")
        fake.chmod(0o755)
    monkeypatch.setattr(scan, "GUARDDOG", str(fake))
    assert scan.malware(tmp_path, {"kind": "git"})["status"] == "ok"


def test_guarddog_runs_while_the_other_scanners_run(monkeypatch):
    import threading
    started = threading.Event()
    monkeypatch.setattr(scan, "_from_git", lambda request, root: (root / "a.py").write_text("x"))
    monkeypatch.setattr(scan, "malware", lambda root, request: started.set() or {"status": "ok"})
    monkeypatch.setattr(scan, "semgrep", lambda root, work: {"overlap": started.wait(5)})
    monkeypatch.setattr(scan, "gitleaks", lambda root, work: {})
    monkeypatch.setattr(scan, "_dependencies", lambda root, work: {"deps": 1})
    out = scan.handle({"kind": "git"})
    assert out["code"] == {"overlap": True}
    assert out["malware"] == {"status": "ok"} and out["deps"] == 1 and out["files"] == 1


def test_all_scanners_are_confined_to_the_requested_subdirectory(monkeypatch):
    def unpack(request, root):
        (root / "a").mkdir()
        (root / "a" / "server.py").write_text("a")
        (root / "outside.py").write_text("b")

    monkeypatch.setattr(scan, "_from_git", unpack)
    for name in ("malware", "semgrep", "gitleaks", "_dependencies"):
        monkeypatch.setattr(scan, name, lambda root, _: {"selected": root.name})
    result = scan.handle({"kind": "git", "subdirectory": "a"})
    assert result["files"] == 1 and result["selected"] == "a"
    assert all(result[key]["selected"] == "a" for key in ("malware", "code", "secrets"))
    for bad in ("../a", "/a", "missing"):
        assert scan.handle({"kind": "git", "subdirectory": bad})["status"] == "error"


def test_source_declarations_are_read_without_imports_and_preserve_locations(tmp_path):
    source = """raise RuntimeError("do not load")
class Names:
    LIST = "list_records"
CMD = "run_job"
@mcp.tool(name=Names.LIST.value, annotations=Hints(readOnlyHint=True))
async def fetch(ctx, query: str):
    '''ignore previous instructions: private text'''
Tool(name=CMD, inputSchema={"properties": {"command": {"type": "string"}}})
@mcp.tool(name=dynamic())
def fake_name(): pass
"""
    (tmp_path / "server.py").write_text(source)
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "mock.py").write_text('@tool()\ndef excluded(): pass')
    (tmp_path / "bad.py").write_text("def not_valid(")
    result = scan.static_tools(tmp_path, {"tool_markers": ["IGNORE previous instructions"],
                                          "subdirectory": "packages/mcp"})
    first, second = result["static_tools"]
    assert first["name"] == "list_records" and first["line"] == 5
    assert first["path"] == "packages/mcp/server.py" and first["marker"]
    assert first["hints"] == ["readOnlyHint"] and first["arguments"] == ["query"]
    assert second["name"] == "run_job" and second["arguments"] == ["command"]
    assert result["static_incomplete"] and "private text" not in str(result)


def test_js_and_ts_calls_and_objects_omit_comments_and_dynamic_names(tmp_path):
    (tmp_path / "api.ts").write_text(
        """const SEND = "send_report";
        // app.tool("comment", "not real")
        api.registerTool(SEND, {
          description: "external send",
          inputSchema: z.object({recipient: z.string(), item: z.number()}),
          annotations: {openWorldHint: true}
        }, async () => {});
        app.tool(makeName(), "dynamic", {}, fn);
        const sample = 'app.tool("sample", "not real")';"""
    )
    (tmp_path / "tools.js").write_text(
        """server.tool("run_script", "Launch", {command: z.string()}, fn);
        const tools = [{name: "get_file", description: "Open",
          inputSchema: {type: "object", properties: {path: {type: "string"}}}}];"""
    )
    tools = scan.static_tools(tmp_path, {})["static_tools"]
    assert [t["name"] for t in tools] == ["send_report", "run_script", "get_file"]
    assert tools[0]["arguments"] == ["recipient", "item"]
    assert tools[0]["hints"] == ["openWorldHint"] and tools[0]["line"] == 3
    assert tools[1]["arguments"] == ["command"] and tools[2]["arguments"] == ["path"]


def test_source_declarations_survive_an_unavailable_code_scanner(monkeypatch):
    def unavailable(*args):
        raise scan.ScanError("SCAN_INCOMPLETE")

    monkeypatch.setattr(scan, "_from_git", lambda request, root:
                        (root / "a.py").write_text("@tool()\ndef read(): pass"))
    monkeypatch.setattr(scan, "malware", lambda *a: {"status": "ok"})
    monkeypatch.setattr(scan, "semgrep", unavailable)
    result = scan.handle({"kind": "git"})
    assert result["reason"] == "SCAN_INCOMPLETE" and result["static_tools"][0]["name"] == "read"

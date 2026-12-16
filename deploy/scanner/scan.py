"""공유 볼륨의 소스 검사 요청을 처리한다(코드·비밀·취약점·설정 오류·라이선스·악성 패키지 검사).

요청: /scan/<id>/request.json
  {"kind": "git", "repo": "https://github.com/조직/저장소", "commit": "<40자>"}
  {"kind": "wheel", "pack_sha256": "<묶음 해시>", "wheel": "<묶음 안 휠 파일 이름>"}
  {"kind": "npm", "name": "@범위/이름", "version": "1.2.3", "integrity": "sha512-..."}
결과: 같은 폴더의 result.json. 비밀 값과 코드 줄은 담지 않는다(규칙·파일·줄 번호만).
"""

import ast
import base64
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import threading
import time
import unicodedata
import urllib.request
import zipfile
from pathlib import Path, PurePosixPath

REQUESTS = Path("/scan")
PACKS = Path("/packs")
RULES = Path("/opt/mint/rules")
MAX_SOURCE = 200 * 1024 * 1024
MAX_FILES = 50000
TIMEOUT = 180
FINDINGS = 50
ALIVE = REQUESTS / ".alive"
LEVELS = ("critical", "high", "medium", "low", "unknown")
_SHA = re.compile(r"[0-9a-f]{40}")
_REPO = re.compile(r"https://github\.com/([A-Za-z0-9._-]{1,100})/([A-Za-z0-9._-]{1,100})")
_NPM_NAME = re.compile(r"(@[a-z0-9][a-z0-9._-]{0,100}/)?[a-z0-9][a-z0-9._-]{0,100}")
_NPM_VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?")
_INTEGRITY = re.compile(r"sha512-[A-Za-z0-9+/]{86}==")
SEVERITY = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}


class ScanError(Exception):
    pass


def _safe(name: str) -> PurePosixPath | None:
    path = PurePosixPath(name)
    if path.is_absolute() or ".." in path.parts or "\\" in name:
        return None
    return path


def _from_git(request: dict, target: Path) -> None:
    match = _REPO.fullmatch(str(request.get("repo", "")))
    commit = str(request.get("commit", ""))
    if not match or not _SHA.fullmatch(commit):
        raise ScanError("SOURCE_UNSUPPORTED")
    url = f"https://codeload.github.com/{match[1]}/{match[2]}/tar.gz/{commit}"
    with urllib.request.urlopen(url, timeout=60) as response:  # noqa: S310 (고정 호스트)
        data = response.read(MAX_SOURCE + 1)
    if len(data) > MAX_SOURCE:
        raise ScanError("SOURCE_TOO_LARGE")
    _unpack(data, target)


def _unpack(data: bytes, target: Path) -> None:
    """tar.gz를 풀고 첫 폴더(저장소-커밋·package)는 벗긴다. 링크·장치·윗폴더 탈출은 풀지 않는다."""
    total = 0
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        members = archive.getmembers()
        if len(members) > MAX_FILES:
            raise ScanError("SOURCE_TOO_LARGE")
        for member in members:
            path = _safe(member.name)
            if path is None or not member.isfile() or len(path.parts) < 2:
                continue
            total += member.size
            if total > MAX_SOURCE:
                raise ScanError("SOURCE_TOO_LARGE")
            dest = target.joinpath(*path.parts[1:])
            dest.parent.mkdir(parents=True, exist_ok=True)
            with archive.extractfile(member) as source, dest.open("xb") as output:
                shutil.copyfileobj(source, output)


def _from_npm(request: dict, target: Path) -> None:
    """레지스트리의 tarball을 받아 신청에 고정된 무결성 해시와 같을 때만 푼다."""
    name, version = str(request.get("name", "")), str(request.get("version", ""))
    integrity = str(request.get("integrity", ""))
    if not (_NPM_NAME.fullmatch(name) and _NPM_VERSION.fullmatch(version)
            and _INTEGRITY.fullmatch(integrity)):
        raise ScanError("SOURCE_UNSUPPORTED")
    url = f"https://registry.npmjs.org/{name}/-/{name.rsplit('/', 1)[-1]}-{version}.tgz"
    with urllib.request.urlopen(url, timeout=60) as response:  # noqa: S310 (고정 호스트)
        data = response.read(MAX_SOURCE + 1)
    if len(data) > MAX_SOURCE:
        raise ScanError("SOURCE_TOO_LARGE")
    if "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode() != integrity:
        raise ScanError("INTEGRITY_MISMATCH")
    _unpack(data, target)


def _from_wheel(request: dict, target: Path) -> None:
    digest, name = str(request.get("pack_sha256", "")), str(request.get("wheel", ""))
    if not re.fullmatch(r"[0-9a-f]{64}", digest) or "/" in name or not name.endswith(".whl"):
        raise ScanError("SOURCE_UNSUPPORTED")
    wheel = PACKS / digest / name
    if not wheel.is_file():
        raise ScanError("SOURCE_UNAVAILABLE")
    total = 0
    with zipfile.ZipFile(wheel) as archive:
        entries = archive.infolist()
        if len(entries) > MAX_FILES:
            raise ScanError("SOURCE_TOO_LARGE")
        for info in entries:
            path = _safe(info.filename)
            if path is None or info.is_dir() or (info.external_attr >> 16) & 0o170000 == 0o120000:
                continue
            total += info.file_size
            if total > MAX_SOURCE:
                raise ScanError("SOURCE_TOO_LARGE")
            dest = target.joinpath(*path.parts)
            dest.parent.mkdir(parents=True, exist_ok=True)
            with archive.open(info) as source, dest.open("xb") as output:
                shutil.copyfileobj(source, output)


def _run(command: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(command, capture_output=True, text=True, timeout=TIMEOUT, check=False)


def _relative(path: str, root: Path) -> str:
    prefix = str(root).rstrip("/") + "/"
    return path[len(prefix):] if path.startswith(prefix) else path


def tree_sha256(root: Path) -> str:
    """소스 트리 지문: 파일 경로·내용 해시를 경로순으로 이어 붙인 SHA-256."""
    digest = hashlib.sha256()
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        with path.open("rb") as handle:
            content = hashlib.file_digest(handle, "sha256").hexdigest()
        digest.update(f"{path.relative_to(root).as_posix()}\0{content}\n".encode())
    return digest.hexdigest()


def _level(item: dict) -> str:
    level = str(item.get("Severity", "")).lower()
    return level if level in LEVELS else "unknown"


def trivy_summary(doc: dict, root: Path) -> dict:
    """Trivy 보고서에서 ID·패키지·판본·심각도·파일·라이선스 이름만 뽑는다(설명·코드 줄은 버린다)."""
    if not isinstance(doc, dict) or not doc.get("SchemaVersion"):
        raise ScanError("DEPENDENCY_SCAN_FAILED")
    vulns, config = dict.fromkeys(LEVELS, 0), dict.fromkeys(LEVELS, 0)
    vuln_found, config_found, license_found, licenses = [], [], [], set()
    for result in doc.get("Results") or []:
        target = _relative(str(result.get("Target", "")), root)[:200]
        for item in result.get("Vulnerabilities") or []:
            vulns[_level(item)] += 1
            vuln_found.append({"id": str(item.get("VulnerabilityID", ""))[:80],
                               "package": str(item.get("PkgName", ""))[:100],
                               "version": str(item.get("InstalledVersion", ""))[:64],
                               "severity": _level(item), "file": target})
        for item in result.get("Misconfigurations") or []:
            config[_level(item)] += 1
            config_found.append({"id": str(item.get("ID", ""))[:80], "severity": _level(item),
                                "file": target})
        for item in result.get("Licenses") or []:
            name = str(item.get("Name", ""))[:100]
            if not item.get("PkgName") and "/" not in target:  # 저장소 맨 위의 라이선스 파일
                licenses.add(name)
            elif item.get("PkgName") and _level(item) in ("critical", "high"):
                license_found.append({"package": str(item["PkgName"])[:100], "license": name,
                                      "severity": _level(item), "file": target})
    rank = {level: n for n, level in enumerate(LEVELS)}
    for found in (vuln_found, config_found, license_found):
        found.sort(key=lambda f: rank[f["severity"]])
    return {"vulns": {**vulns, "findings": vuln_found[:FINDINGS]},
            "misconfig": {**config, "findings": config_found[:FINDINGS]},
            "licenses": {"findings": license_found[:FINDINGS], "repository": sorted(licenses)}}


def trivy(root: Path, work: Path) -> dict:
    report = work / "trivy.json"
    _run(["trivy", "fs", "--scanners", "vuln,misconfig,license", "--license-full",
          "--format", "json", "--output", str(report), "--exit-code", "0", "--quiet",
          "--skip-version-check", str(root)])
    if not report.exists():
        raise ScanError("DEPENDENCY_SCAN_FAILED")
    return trivy_summary(json.loads(report.read_text(encoding="utf-8") or "{}"), root)


def semgrep(root: Path, work: Path) -> dict:
    report = work / "semgrep.json"
    done = _run(["semgrep", "scan", "--config", str(RULES / "semgrep-mcp.yml"), "--json",
                 "--output", str(report), "--metrics", "off", "--quiet", str(root)])
    if not report.exists():
        raise ScanError("CODE_SCAN_FAILED")
    doc = json.loads(report.read_text(encoding="utf-8") or "{}")
    if not isinstance(doc.get("results"), list) or done.returncode not in (0, 1):
        raise ScanError("CODE_SCAN_FAILED")
    counts = {"high": 0, "medium": 0, "low": 0}
    findings = []
    for item in doc["results"]:
        extra = item.get("extra") or {}
        level = SEVERITY.get(str(extra.get("severity", "INFO")).upper(), "low")
        counts[level] += 1
        rule = str(item.get("check_id", "")).rsplit(".", 1)[-1][:80]
        findings.append({"severity": level, "rule": rule,
                         "file": _relative(str(item.get("path", "")), root)[:200],
                         "line": (item.get("start") or {}).get("line")})
    return {**counts, "findings": findings[:FINDINGS]}


def gitleaks(root: Path, work: Path) -> dict:
    report = work / "gitleaks.json"
    _run(["gitleaks", "dir", str(root), "--no-banner", "--redact=100", "--exit-code=0",
          "--report-format=json", f"--report-path={report}", "--ignore-gitleaks-allow",
          f"--config={RULES / 'gitleaks.toml'}", "--gitleaks-ignore-path=/dev/null"])
    if not report.exists():
        raise ScanError("SECRET_SCAN_FAILED")
    doc = json.loads(report.read_text(encoding="utf-8") or "[]")
    if not isinstance(doc, list):
        raise ScanError("SECRET_SCAN_FAILED")
    # 비밀 값·코드 줄(Match·Secret)은 옮기지 않는다
    findings = [{"rule": str(i.get("RuleID", ""))[:80],
                 "file": _relative(str(i.get("File", "")), root)[:200],
                 "line": i.get("StartLine")} for i in doc if isinstance(i, dict)]
    return {"count": len(findings), "findings": findings[:FINDINGS]}


def _dependencies(root: Path, work: Path) -> dict:
    """취약점 DB를 못 받는 등 Trivy만 실패해도 나머지 검사 결과는 살린다."""
    try:
        return trivy(root, work)
    except (ScanError, OSError, ValueError, subprocess.TimeoutExpired):
        return {"trivy_failed": True}


GUARDDOG = "/opt/guarddog/bin/guarddog"
GUARDDOG_TIMEOUT = 120
# GuardDog는 인기 패키지 목록(타이포스쿼팅 판정)을 새로 받으면 이 폴더에 쓴다. 읽기 전용 이미지라
# 시작 때 기본 목록을 쓰기 가능한 곳으로 복사해 둔다(받기에 실패해도 기본 목록으로 판정한다).
GUARDDOG_CACHE = Path(os.environ.get("GUARDDOG_TOP_PACKAGES_CACHE_LOCATION", "/tmp/guarddog-cache"))
_WHEEL_NAME = re.compile(r"(?P<name>[A-Za-z0-9_.]+)-(?P<version>[A-Za-z0-9_.!+]+)-.+\.whl")
_TEST_FILE = re.compile(r"(^|/)(__tests__|tests?|spec|__mocks__)/|\.(test|spec)\.[cm]?[jt]sx?:|"
                        r"(^|/)test_[^/]*\.py:|_test\.py:")


def guarddog_summary(doc: dict) -> dict:
    """GuardDog 결과에서 규칙 이름·파일 위치만 남긴다(코드 줄은 버린다).

    ``capability-*``는 패키지가 가진 기능(파일 삭제·외부 통신 등)이고, 나머지(``threat-*``와
    메타데이터 규칙)는 악성 의심 신호다.
    """
    results = doc.get("results") if isinstance(doc, dict) else None
    if not isinstance(results, dict):
        raise ScanError("MALWARE_SCAN_FAILED")
    findings, capabilities = [], []
    for rule, hit in sorted(results.items()):
        if not hit:
            continue
        if rule.startswith("capability-"):
            capabilities.append(rule.removeprefix("capability-")[:60])
            continue
        places = [str(x.get("location", ""))[:200] for x in hit
                  if isinstance(x, dict)] if isinstance(hit, list) else []
        found = {"rule": str(rule)[:80], "files": places[:5]}
        if places and all(_TEST_FILE.search(p) for p in places):
            found["test_only"] = True  # 시험 코드에서만 걸렸다(실행 경로가 아니라 참고로만 보인다)
        if rule == "typosquatting" and isinstance(hit, str):
            found["similar"] = [n.strip()[:100] for n in hit.rsplit(":", 1)[-1].split(",")][:5]
        findings.append(found)
    return {"status": "ok", "rules": len(results), "findings": findings[:FINDINGS],
            "capabilities": capabilities}


def malware(root: Path, request: dict) -> dict:
    """GuardDog 악성 패키지 검사. npm·PyPI는 이름·판본으로(메타데이터 규칙 포함), 저장소는 소스로.

    GuardDog가 없거나 실패해도 다른 검사 결과는 그대로 둔다.
    """
    kind = request.get("kind")
    if kind == "npm":
        target = ["npm", "scan", str(request["name"]), "--version", str(request["version"])]
    elif kind == "wheel" and (match := _WHEEL_NAME.fullmatch(str(request.get("wheel", "")))):
        target = ["pypi", "scan", match["name"], "--version", match["version"]]
    else:
        target = ["npm" if (root / "package.json").is_file() else "pypi", "scan", str(root)]
    done = None
    try:
        done = subprocess.run([GUARDDOG, *target, "--output-format", "json"],
                              capture_output=True, text=True, timeout=GUARDDOG_TIMEOUT,
                              check=False)
        out = done.stdout or ""
        return guarddog_summary(json.loads(out[out.find("{"):] if "{" in out else "{}"))
    except (ScanError, OSError, ValueError, subprocess.TimeoutExpired):
        tail = ((done.stderr or "").strip().splitlines() or [""])[-1] if done else ""
        return {"status": "error", "reason": "MALWARE_SCAN_FAILED", "detail": tail[:200]}


def prepare_guarddog() -> None:
    """GuardDog 기본 인기 패키지 목록을 쓰기 가능한 캐시 폴더로 복사한다(이미 있으면 그대로)."""
    bundled = next(Path("/opt/guarddog/lib").glob(
        "python3*/site-packages/guarddog/analyzer/metadata/resources"), None)
    if bundled is None:
        return
    try:
        GUARDDOG_CACHE.mkdir(parents=True, exist_ok=True)
        for item in bundled.glob("*.json"):
            if not (GUARDDOG_CACHE / item.name).exists():
                shutil.copyfile(item, GUARDDOG_CACHE / item.name)
    except OSError:
        pass


_TOOL_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,127}")
_TOOL_HINTS = {"readOnlyHint", "destructiveHint", "openWorldHint"}
_SKIP = {
    ".git",
    "venv",
    ".venv",
    "node_modules",
    "test",
    "tests",
    "__tests__",
    "examples",
    "example",
    "fixtures",
    "docs",
    "spec",
    "specs",
}
_JS_TOKENS = re.compile(
    r"""//[^\n]*|/\*[\s\S]*?(?:\*/|$)|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|"""
    r"""`(?:\\.|[^`\\])*`|[A-Za-z_$][\w$]*|[^\s]"""
)


def _python_declarations(text: str):
    """소스 트리에서 상수, 데코레이터, 명시적인 Tool 생성자만 읽는다."""
    tree = ast.parse(text)
    constants = {}
    for block in [tree, *(item for item in tree.body if isinstance(item, ast.ClassDef))]:
        prefix = "" if block is tree else block.name + "."
        for item in block.body:
            if isinstance(item, (ast.Assign, ast.AnnAssign)) and isinstance(
                item.value, ast.Constant
            ):
                targets = item.targets if isinstance(item, ast.Assign) else [item.target]
                for target in targets:
                    if isinstance(target, ast.Name) and isinstance(item.value.value, str):
                        constants[prefix + target.id] = item.value.value

    def literal(node):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        if isinstance(node, ast.Name):
            return constants.get(node.id)
        if isinstance(node, ast.Attribute):
            if node.attr == "value" and isinstance(node.value, ast.Attribute):
                node = node.value
            if isinstance(node.value, ast.Name):
                return constants.get(node.value.id + "." + node.attr)
        return None

    def fields(node):
        if isinstance(node, ast.Call):
            return {k.arg: k.value for k in node.keywords}
        if isinstance(node, ast.Dict):
            return {literal(k): v for k, v in zip(node.keys, node.values, strict=True)}
        return {}

    def tag(node):
        return getattr(node, "attr", None) or getattr(node, "id", None)

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            dec = next(
                (
                    d
                    for d in node.decorator_list
                    if tag(d.func if isinstance(d, ast.Call) else d) == "tool"
                ),
                None,
            )
            if dec is None:
                continue
            opts = fields(dec)
            explicit = opts.get("name")
            if explicit is None and isinstance(dec, ast.Call) and dec.args:
                explicit = dec.args[0]
            name = literal(explicit) if explicit is not None else node.name
            line = dec.lineno
            description = literal(opts.get("description")) or ast.get_docstring(node) or ""
            args = [
                arg.arg
                for arg in (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs)
                if arg.arg not in {"self", "cls", "ctx", "context"}
                and tag(arg.annotation) != "Context"
            ]
        elif isinstance(node, ast.Call) and tag(node.func) == "Tool":
            opts = fields(node)
            name, line = literal(opts.get("name")), node.lineno
            description = literal(opts.get("description")) or ""
            args = list(fields(fields(opts.get("inputSchema")).get("properties")))
        else:
            continue
        hints = [
            k
            for k, v in fields(opts.get("annotations")).items()
            if k in _TOOL_HINTS and isinstance(v, ast.Constant) and v.value is True
        ]
        yield name, line, description, args, hints


def _js_declarations(text: str):
    """리터럴과 상수 이름만 읽는다. 문자열·주석 속 코드와 동적 이름은 제외한다."""
    tokens, lines = [], []
    line = 1
    previous = 0
    for match in _JS_TOKENS.finditer(text):
        value = match.group()
        line += text.count("\n", previous, match.start())
        previous = match.start()
        if not value.startswith(("//", "/*")):
            tokens.append(value)
            lines.append(line)

    def quoted(value):
        if value and value[0] in "'\"`" and len(value) > 1 and "${" not in value:
            return value[1:-1].replace("\\n", "\n")
        return None

    constants = {
        tokens[i + 1]: quoted(tokens[i + 3])
        for i in range(len(tokens) - 3)
        if tokens[i] == "const" and tokens[i + 2] == "="
    }

    def literal(value):
        return quoted(value) or constants.get(value)

    def inside(start):
        depth = 0
        for i in range(start, min(start + 800, len(tokens))):
            value = tokens[i]
            if value in (")", "}", "]"):
                if not depth:
                    break
                depth -= 1
            if not depth:
                yield i
            if value in ("(", "{", "["):
                depth += 1

    def fields(start):
        if tokens[start : start + 1] != ["{"]:
            return {}
        return {
            quoted(tokens[i]) or tokens[i]: i + 2
            for i in inside(start + 1)
            if i + 2 < len(tokens) and tokens[i + 1] == ":"
        }

    for index, token in enumerate(tokens):
        if token in ("tool", "registerTool", "addTool") and index and tokens[index - 1] == ".":
            if (tokens[index + 1 : index + 2] != ["("]
                    or tokens[index + 3 : index + 4] != [","]):
                continue
            name = literal(tokens[index + 2])
            at = index + 4
            description = literal(tokens[at]) if at < len(tokens) else None
            if description is not None:
                at += 2
            options = fields(at)
            schema = options.get("inputSchema", at if token == "tool" else -1)
        elif (
            token == "{"
            and tokens[index + 1 : index + 2]
            and tokens[index + 1].strip("'\"") == "name"
        ):
            options = fields(index)
            if "name" not in options or "inputSchema" not in options:
                continue
            name = literal(tokens[options["name"]])
            description, schema = None, options["inputSchema"]
        else:
            continue
        if not description and "description" in options:
            description = literal(tokens[options["description"]])
        if tokens[schema : schema + 4] == ["z", ".", "object", "("]:
            schema += 4
        props = fields(schema)
        if "properties" in props:
            props = fields(props["properties"])
        hints = [
            key
            for key, i in fields(options.get("annotations", -1)).items()
            if key in _TOOL_HINTS and tokens[i] == "true"
        ]
        yield name, lines[index], description or "", list(props), hints


def static_tools(root: Path, request: dict) -> dict:
    """도구별로 위치, 입력 이름과 설명 검사 결과를 남긴다. 설명 원문은 전달하지 않는다."""

    def clean(text):
        return " ".join(unicodedata.normalize("NFKC", text).casefold().split())

    markers = [clean(m) for m in (request.get("tool_markers") or []) if isinstance(m, str) and m]
    tools = []
    skipped = count = total = 0
    for path in sorted(root.rglob("*")):
        if path.suffix not in (".py", ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts"):
            continue
        rel = path.relative_to(root)
        if (
            path.name.endswith(".d.ts")
            or _SKIP.intersection(rel.parts[:-1])
            or re.search(r"(^|[._-])(test|spec)s?([._-]|$)", path.stem)
        ):
            continue
        try:
            if not path.is_file() or path.is_symlink():
                continue
            size = path.stat().st_size
            if size > 400_000:
                skipped += 1
                continue
            count += 1
            total += size
            if count > 400 or total > 12_000_000:
                skipped += 1
                break
            read = _python_declarations if path.suffix == ".py" else _js_declarations
            for name, line, desc, args, hints in read(path.read_text("utf-8-sig")):
                if not name or not _TOOL_NAME.fullmatch(name):
                    continue
                keys = [k for k in args if isinstance(k, str) and _TOOL_NAME.fullmatch(k)][:32]
                text = clean(" ".join((name, desc[:4096], *keys)))
                marker = any(m in text for m in markers)
                prefix = request.get("subdirectory", "")
                tools.append(
                    {
                        "name": name,
                        "line": line,
                        "path": (PurePosixPath(prefix) / rel.as_posix()).as_posix()[:512],
                        "arguments": keys,
                        "hints": hints,
                        "marker": marker,
                        "description_sha256": hashlib.sha256(desc.strip().encode()).hexdigest(),
                    }
                )
                if len(tools) >= 200:
                    return {"static_tools": tools, "static_incomplete": True}
        except (SyntaxError, ValueError, RecursionError, OSError, UnicodeError):
            skipped += 1
    return {"static_tools": tools, "static_incomplete": bool(skipped)}


def handle(request: dict) -> dict:
    with tempfile.TemporaryDirectory(prefix="scan-") as temp:
        work = Path(temp)
        root = work / "src"
        root.mkdir()
        declarations = {}
        try:
            if request.get("kind") == "git":
                _from_git(request, root)
                if "subdirectory" in request:
                    folder = _safe(str(request["subdirectory"]))
                    if not folder or not folder.parts or not (root / folder).is_dir():
                        raise ScanError("SOURCE_UNAVAILABLE")
                    root = root / folder
            elif request.get("kind") == "npm":
                _from_npm(request, target=root)
            elif request.get("kind") == "wheel":
                _from_wheel(request, root)
            else:
                raise ScanError("SOURCE_UNSUPPORTED")
            try:
                declarations = static_tools(root, request)
            except Exception:
                declarations = {"static_incomplete": True}
            files = sum(1 for p in root.rglob("*") if p.is_file())
            # GuardDog(npm은 패키지를 다시 받아 10초 안팎)는 다른 검사와 동시에 돌린다.
            # 실패는 malware()가 결과로 돌려주고, 끝날 때까지 기다린 뒤에 임시 폴더를 지운다.
            box: dict = {}
            side = threading.Thread(target=lambda: box.update(malware=malware(root, request)))
            side.start()
            try:
                found = {"code": semgrep(root, work), "secrets": gitleaks(root, work),
                         **_dependencies(root, work)}
            finally:
                side.join()
            return {"status": "ok", "files": files, "tree_sha256": tree_sha256(root),
                    **found, **declarations, "malware": box["malware"]}
        except ScanError as error:
            return {"status": "error", "reason": str(error), **declarations}
        except (OSError, ValueError, tarfile.TarError, zipfile.BadZipFile,
                subprocess.TimeoutExpired):
            return {"status": "error", "reason": "SOURCE_UNAVAILABLE", **declarations}


def beat() -> None:
    """살아 있다는 표시를 5초마다 갱신한다(검사 중에도). 서버는 이 파일이 낡으면 바로 포기한다."""
    while True:
        try:
            ALIVE.write_text(str(int(time.time())), encoding="utf-8")
        except OSError:
            pass
        time.sleep(5)


def main() -> None:
    prepare_guarddog()
    threading.Thread(target=beat, daemon=True).start()
    while True:
        for folder in sorted(REQUESTS.glob("*")):
            request_file, result_file = folder / "request.json", folder / "result.json"
            if not request_file.is_file() or result_file.exists():
                continue
            try:
                request = json.loads(request_file.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                request = {}
            result = {**handle(request), "request": request}
            temporary = folder / "result.tmp"
            temporary.write_text(json.dumps(result, ensure_ascii=False), encoding="utf-8")
            temporary.replace(result_file)
        time.sleep(1)


if __name__ == "__main__":
    main()

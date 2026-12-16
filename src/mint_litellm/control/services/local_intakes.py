"""저장소 주소(또는 패키지 하나)로 로컬 MCP를 신청한다. 패키지 형태는 ``package_refs``.

주소에서 기본 브랜치의 최신 커밋(40자)을 찾아 고정하고, 그 커밋의 ``pyproject.toml``·
``package.json``으로 실행 명령을 만든다. 신청은 단말에서 ``mint add``로 올리는 로컬 신청과 같은
출처(endpoint)로 생겨, 검사·묶음·승인·PC 반영이 그대로 이어진다. 네트워크는 ``fetch``로 바꾼다.
"""

import hashlib
import json
import re
import shlex
import tomllib
import urllib.error
import urllib.request
from urllib.parse import quote, urlsplit
from uuid import UUID

import psycopg

from mint_litellm.control.db.connection import fetchone
from mint_litellm.control.errors import ControlError, conflict
from mint_litellm.control.services import package_refs, staff, staff_intakes
from mint_litellm.types.canonical import canonical_text
from mint_litellm.types.events import EventKind
from mint_litellm.types.ids import new_uuid7
from mint_litellm.types.repository import Repository

COMMIT = re.compile(r"[0-9a-f]{40}")
NPM_PREFIX = {"github.com": "github", "gitlab.com": "gitlab", "bitbucket.org": "bitbucket"}
API_HOSTS = ("api.github.com", "raw.githubusercontent.com", "pypi.org", "registry.npmjs.org")
PENDING = "접수 후 실행 정보를 자동으로 다시 확인합니다."


def _fetch(url: str) -> bytes | None:
    """공개 주소를 읽는다. 없으면(404) None. 허용한 두 호스트 밖은 읽지 않는다."""
    if urlsplit(url).hostname not in API_HOSTS:
        raise ValueError("host")
    request = urllib.request.Request(
        url, headers={"User-Agent": "mint-litellm", "Accept": "application/vnd.github+json"})
    try:
        with urllib.request.urlopen(request, timeout=6) as response:  # noqa: S310
            return response.read(1_000_000)
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return None
        raise


def is_local(text: str) -> bool:
    """저장소 주소이거나 패키지 형태면 로컬 MCP 신청이다."""
    return bool(staff_intakes.repo_parts(text.strip()) or package_refs.package_ref(text))


def repository(url: str) -> Repository:
    try:
        return Repository.parse(url)
    except ValueError:
        raise ControlError("소스 저장소 주소와 하위 경로를 확인하십시오.") from None


def _commands(owner: str, repo: str, sha: str, files: dict, folder: str = "") -> tuple[str, str]:
    """(실행 명령, 안내). 명령을 못 만들면 빈 문자열."""
    base = f"https://github.com/{owner}/{repo}"
    if files.get("pyproject.toml") is not None:
        try:
            doc = tomllib.loads(files["pyproject.toml"].decode("utf-8"))
        except (tomllib.TOMLDecodeError, UnicodeError):
            doc = {}
        scripts = doc.get("project", {}).get("scripts") or doc.get("tool", {}).get(
            "poetry", {}).get("scripts") or {}
        if isinstance(scripts, dict) and scripts:
            entry = next(iter(scripts))
            if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", entry):
                suffix = f"#subdirectory={folder}" if folder else ""
                return f"uvx --from git+{base}@{sha}{suffix} {entry}", ""
    if files.get("package.json") is not None:
        try:
            bins = json.loads(files["package.json"]).get("bin")
        except (ValueError, UnicodeError, AttributeError):
            bins = None
        if bins and not folder:
            return (f"npx -y github:{owner}/{repo}#{sha}",
                    "Node.js 패키지입니다. 묶음 없이 접수되며 관리자가 확인합니다.")
    return "", "실행 명령을 찾지 못했습니다. " + PENDING


def published_package(owner: str, repo: str, sha: str, fetch) -> tuple[str, str] | None:
    """저장소(루트 또는 두 단계 아래 폴더)의 실행 파일이 있는 npm 패키지 중 레지스트리에 이 저장소로
    올라간 것: (이름, 경로). 루트에 실행 정의가 없는 저장소(예: bridge/ 아래 서버)를 위한 것이다."""
    tree = fetch(f"https://api.github.com/repos/{owner}/{repo}/git/trees/{sha}?recursive=1")
    paths = [e["path"] for e in json.loads(tree or b"{}").get("tree", [])
             if e.get("type") == "blob" and e["path"].rsplit("/", 1)[-1] == "package.json"
             and e["path"].count("/") <= 2 and "node_modules/" not in e["path"]]
    raw = f"https://raw.githubusercontent.com/{owner}/{repo}/{sha}/"
    found = []
    for path in sorted(paths, key=lambda p: p.count("/"))[:10]:
        try:
            doc = json.loads(fetch(raw + path) or b"{}")
        except ValueError:
            continue
        name = doc.get("name")
        if doc.get("bin") and not doc.get("private") and isinstance(name, str):
            found.append((name, path))
    # 여러 패키지면 MCP 서버(이름·경로에 mcp)를 먼저, 그다음 얕은 폴더를 고른다
    found.sort(key=lambda f: ("mcp" not in (f[0] + f[1]).lower(), f[1].count("/")))
    for name, path in found:
        meta = fetch(f"https://registry.npmjs.org/{quote(name, safe='@/')}")
        source = (json.loads(meta or b"{}").get("repository") or {})
        url = source.get("url", "") if isinstance(source, dict) else str(source)
        if f"github.com/{owner}/{repo}/".lower() in url.lower().removesuffix(".git") + "/":
            return name, path
    return None


def _folder_npm(source: Repository, sha: str, raw: bytes, fetch) -> dict | None:
    """지정한 폴더의 커밋과 일치하는 공개 패키지만 사용한다."""
    doc = json.loads(raw)
    name, version = doc.get("name"), doc.get("version")
    if not name or not version or not doc.get("bin") or doc.get("private"):
        return None
    ref = package_refs.package_ref(f"npx {name}@{version}")
    if not ref or ref[1:] != (name, version, []):
        return None
    url = f"https://registry.npmjs.org/{quote(name, safe='@/')}/{quote(version)}"
    body = fetch(url)
    release = json.loads(body or b"{}")
    origin = release.get("repository") or {}
    if not isinstance(origin, dict):
        return None
    repo = origin.get("url", "").removeprefix("git+").removesuffix(".git")
    if (repo.lower() != source.git.lower() or release.get("gitHead") != sha
            or release.get("version") != version
            or origin.get("directory", "").strip("/") != source.subdirectory):
        return None
    return package_refs.npm_pin(name, version, [], lambda _: body)


def resolve(url: str, fetch=None, *, pinned: str = "") -> dict:
    """주소의 저장소·커밋·실행 명령을 알아낸다. 실패는 ``note``에 사유를 담는다."""
    fetch = fetch or _fetch
    ref = package_refs.package_ref(url)
    if ref:
        found = package_refs.resolve(ref, fetch)
        if found is None:
            raise ControlError("패키지를 찾지 못했습니다. 이름과 판본을 확인하십시오.")
        return found
    source = repository(url)
    owner, repo = source.owner, source.repo
    out = {"repo": url, "name": source.server_id(), "commit": pinned, "command": "", "note": ""}
    if urlsplit(source.git).hostname != "github.com":
        out["note"] = "저장소 자동 확인은 GitHub만 지원합니다."
        return out
    try:
        sha = pinned
        if not sha:
            branch = source.branch
            if not branch:
                meta = fetch(f"https://api.github.com/repos/{owner}/{repo}")
                if meta is None:
                    out["note"] = "공개 저장소를 찾지 못했습니다. " + PENDING
                    return out
                branch = json.loads(meta)["default_branch"]
            head = fetch(f"https://api.github.com/repos/{owner}/{repo}/commits/"
                         f"{quote(branch, safe='')}")
            sha = json.loads(head)["sha"] if head else ""
        if not COMMIT.fullmatch(sha):
            out["note"] = "커밋을 찾지 못했습니다. " + PENDING
            return out
        out["commit"] = sha
        raw = f"https://raw.githubusercontent.com/{owner}/{repo}/{sha}/"
        if source.subdirectory:
            raw += source.subdirectory + "/"
        files = {n: fetch(raw + n) for n in ("pyproject.toml", "package.json")}
        out["command"], out["note"] = _commands(owner, repo, sha, files, source.subdirectory)
        if not out["command"] or out["command"].startswith("npx"):
            if files["package.json"]:
                npm = _folder_npm(source, sha, files["package.json"], fetch)
                if npm:
                    out["npm"] = npm | {"git": source.git, "commit": sha}
                    out["command"] = ""
                    return out
            if source.branch:
                return out
        if not out["command"] and (pkg := published_package(owner, repo, sha, fetch)):
            found = package_refs.resolve(("npm", pkg[0], None, []), fetch)
            if found and found.get("command"):
                return found | {"note": f"저장소의 {pkg[1]} 패키지를 npm 판본과 무결성 해시로 "
                                        "고정합니다."}
    except urllib.error.HTTPError as error:
        limited = error.code in (403, 429)
        why = "GitHub 호출 한도에 걸렸습니다" if limited else "GitHub가 응답하지 않습니다"
        out["note"] = f"{why}. " + PENDING
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        out["note"] = "저장소 정보를 가져오지 못했습니다. " + PENDING
    return out


def resolve_pending(spec: dict, fetch=None) -> dict:
    """입력과 선언 권한은 유지하고, 처음 확인한 커밋만 검사·실행 대상으로 삼는다."""
    url = spec["source_url"]
    source = repository(url)
    found = resolve(url, fetch=fetch, pinned=spec.get("version", ""))
    updated = {**spec, **source.fields(), "git": source.git, "name": source.repo}
    if found.get("npm"):
        return {**updated, **found["npm"]}
    if found.get("kind") == "npm":
        npm = package_refs.npm_spec(found["command"], found["commit"], fetch or _fetch)
        return {**spec, **npm} if npm else spec
    if found["commit"]:
        updated["version"] = found["commit"]
    if found["command"]:
        updated.update(_spec(url, found["commit"], found["command"]))
    return updated


def _spec(url: str, commit: str, command: str) -> dict:
    """실행 명령을 신청 명세로 바꾼다. 이 저장소의 이 커밋을 가리키는 두 형태만 받는다."""
    source = repository(url)
    base, owner, repo = source.git, source.owner, source.repo
    suffix = f"#subdirectory={source.subdirectory}" if source.subdirectory else ""
    host = urlsplit(base).hostname
    try:
        tokens = shlex.split(command)
    except ValueError:
        tokens = []
    spec = {"git": base, "name": repo, "version": commit, "extras": [], **source.fields()}
    if tokens[:1] == ["uvx"] and len(tokens) >= 4 and tokens[1] == "--from" and tokens[2] in (
            f"git+{base}@{commit}{suffix}", f"git+{base}.git@{commit}{suffix}"):
        return {**spec, "index": "git", "command": tokens[3], "argv": tokens[4:]}
    prefix = NPM_PREFIX.get(host)
    if tokens[:1] == ["npx"] and prefix and not source.subdirectory:
        rest = tokens[2:] if tokens[1:2] == ["-y"] else tokens[1:]
        if rest[:1] == [f"{prefix}:{owner}/{repo}#{commit}"]:
            # 레지스트리 출처가 아니라 커밋 출처이다(npm 출처는 이름@판본과 무결성 해시로 받는다).
            return {**spec, "index": "git", "command": repo, "argv": rest[1:]}
    example = f"uvx --from git+{base}@{commit}{suffix} 실행이름"
    raise ControlError(f"실행 명령은 이 커밋을 가리키는 `{example}` 형태여야 합니다.")


def build_payload(form: dict, fetch=None) -> dict:
    url, purpose = str(form.get("url", "")).strip(), str(form.get("purpose", "")).strip()
    commit, command = str(form.get("commit", "")).strip().lower(), str(
        form.get("command", "")).strip()
    name = (str(form.get("name", "")).strip() or staff_intakes.server_name(url)).replace("-", "_")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_]{0,127}", name):
        raise ControlError("이름은 영문·숫자·밑줄만 사용하며 영문·숫자로 시작해야 합니다.")
    spec = None
    if not command and staff_intakes.repo_parts(url) and (not commit or form.get("pending")):
        source = repository(url)
        spec = {"index": "repository", "source_url": source.source_url}
        if COMMIT.fullmatch(commit):
            spec["version"] = commit
    elif not command:
        raise ControlError("실행 명령을 입력하십시오.")
    elif command.startswith("uvx") and "git+" not in command and not staff_intakes.repo_parts(url):
        spec = package_refs.pypi_spec(command, str(form.get("commit", "")).strip())
        if spec is None:
            raise ControlError("실행 명령은 `uvx 패키지==판본` 형태이고 판본이 같아야 합니다.")
    elif command.startswith("npx") and not staff_intakes.repo_parts(url):
        try:
            spec = package_refs.npm_spec(command, str(form.get("commit", "")).strip(),
                                         fetch or _fetch)
        except (OSError, ValueError):
            raise ControlError("패키지 저장소에 연결하지 못했습니다. 다시 시도하십시오.") from None
        if spec is None:
            raise ControlError("실행 명령은 `npx -y 패키지@판본` 형태이고 판본이 같아야 합니다.")
    elif not COMMIT.fullmatch(commit):
        raise ControlError("커밋은 40자리 소문자 16진수여야 합니다.")
    if not 1 <= len(purpose) <= 256:
        raise ControlError("도입 목적을 256자 이하로 입력하십시오.")
    return {"server_id": name, "spec": spec or _spec(url, commit, command), "purpose": purpose,
            "data_grade": staff_intakes.DEFAULTS["data_grade"], "resources": [],
            "file_access": [], "allowed_hosts": [], "env_names": []}


def submit_staff(sctx: staff.StaffContext, session_id_hash: str, request_id: str,
                 form: dict) -> str:
    try:
        identifier = UUID(request_id)
    except (ValueError, TypeError):
        raise ControlError("신청 화면을 다시 열어 제출하십시오.") from None
    payload = build_payload(form)
    staff._active_session(sctx, session_id_hash)
    try:
        with staff._staff_transaction(sctx, session_id_hash) as conn:
            row = conn.execute("SELECT mint.staff_submit_local_intake(%s,%s::jsonb)",
                               (identifier, json.dumps(payload))).fetchone()
            return str(row[0])
    except psycopg.errors.UniqueViolation:
        raise conflict("같은 서버의 신청이 이미 진행 중이거나 등록되어 있습니다. "
                       "내 신청이면 취소한 뒤 다시 신청하십시오.") from None
    except psycopg.errors.CheckViolation as error:
        if "MINT-QUOTA" in str(error):
            raise ControlError("진행 중인 신청이 3건입니다. 검사가 끝난 뒤 신청하십시오.") from None
        raise ControlError("신청 내용을 확인하십시오.") from None


def submit_operator(ctx, user: str, form: dict, owner: str | None = None) -> tuple[str, bool]:
    """관리자 화면의 신청. 같은 서버가 진행 중이면 그 신청을 돌려준다(두 번째 값 True).

    ``owner``(담당 사용자)가 있으면 신청자로 그 사람을 적는다. 확인은 부르는 쪽이 한다.
    """
    user = owner or user
    from mint_litellm.control.services import intake_withdrawals, intakes
    from mint_litellm.control.services.base import transact

    payload = build_payload(form)
    sid, spec = payload["server_id"], payload["spec"]
    pack = {**spec, "file_access": [], "network": None, "allowed_hosts": [], "env_names": [],
            "env": {}, "observed_tools": []}
    text = canonical_text(pack)
    with transact(ctx):
        conn = ctx.conn
        conn.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))",
                     (f"{ctx.instance_id}:endpoint-server:{sid}",))
        server = fetchone(conn, "SELECT id, status, identity_kind FROM mint.servers"
                          " WHERE instance_id = %s AND server_id = %s FOR UPDATE",
                          (ctx.instance_id, sid))
        if server and server["identity_kind"] == "stdio" and server["status"] == "approved":
            from mint_litellm.control.services import revisions

            base = revisions.current(conn, ctx.instance_id, sid)
            same = base and all((base["pack_spec"] or {}).get(k) == spec.get(k)
                                for k in ("index", "name", "branch", "subdirectory",
                                          *(("git",) if spec["index"] == "git" else ())))
            if same:  # 같은 출처의 다른 판본: 판 갱신 신청(같은 판본이면 아래에서 거절)
                made = revisions.create(ctx, sid, spec["version"], requested_by=user)
                if made:
                    return made, False
        if server:
            prior = fetchone(conn, "SELECT i.id, i.status, i.state_version, i.requested_by,"
                             " d.sha256 FROM mint.intakes i LEFT JOIN mint.deployment_contracts d"
                             " ON d.instance_id = i.instance_id AND d.id = i.id"
                             " WHERE i.instance_id = %s AND i.server_id = %s"
                             " AND i.status <> 'decided' LIMIT 1", (ctx.instance_id, sid))
            if prior and prior["sha256"] != hashlib.sha256(text.encode()).hexdigest():
                if prior["status"] != "failed" or prior["requested_by"] != ctx.operator.user_id:
                    raise conflict("같은 서버의 다른 판본 신청이 진행 중입니다. "
                                   "그 신청을 결정하거나 철회한 뒤 다시 신청하십시오.")
                # 검사에 실패한 내 신청은 새 판본 신청으로 대체한다
                intake_withdrawals.withdraw(ctx, str(prior["id"]), prior["state_version"],
                                            "새 판본으로 다시 신청")
                server = fetchone(conn, "SELECT id, status, identity_kind FROM mint.servers"
                                  " WHERE instance_id = %s AND server_id = %s",
                                  (ctx.instance_id, sid))
            elif prior:
                return str(prior["id"]), True
            if server["identity_kind"] != "stdio" or server["status"] not in (
                    "pending", "awaiting_approval", "rejected"):
                raise conflict("같은 이름의 서버가 이미 등록되어 있습니다.")
        org = intakes._derive_org(ctx, None, user)
        if org is None:
            raise ControlError("기본 조직을 설정하도록 담당자에게 요청하세요.")
        if not server:
            conn.execute(
                "INSERT INTO mint.servers (id, instance_id, server_id, status, transport,"
                " auth_type, identity_kind, registered_by)"
                " VALUES (%s, %s, %s, 'pending', 'stdio', 'none', 'stdio', %s)",
                (new_uuid7(), ctx.instance_id, sid, ctx.operator.name))
        identifier = new_uuid7()
        row = fetchone(
            conn,
            "INSERT INTO mint.intakes (id, instance_id, org_id, server_id, source, purpose,"
            " data_grade, allowed_resources, provider, owner_user_id, readiness,"
            " data_return_terms, requested_by) VALUES (%s, %s, %s, %s, 'endpoint', %s, %s,"
            " '[]'::jsonb, %s, %s, %s::jsonb, %s, %s) RETURNING *",
            (identifier, ctx.instance_id, org, sid, payload["purpose"], payload["data_grade"],
             spec["index"], user,
             json.dumps({"credential_notice": staff_intakes.DEFAULTS["credential_notice"],
                         "revocation_record": staff_intakes.DEFAULTS["revocation_record"],
                         "audit_access_days": 90}),
             "사용을 끝내면 단말에서 서버를 제거합니다", user))
        conn.execute(
            "INSERT INTO mint.deployment_contracts (id, instance_id, server_id, canonical_text,"
            " sha256, transport, auth_type, proposed_by, identity_kind, pack_spec)"
            " VALUES (%s, %s, %s, %s, encode(sha256(convert_to(%s, 'UTF8')), 'hex'), 'stdio',"
            " 'none', %s, 'stdio', %s::jsonb)",
            (identifier, ctx.instance_id, sid, text, text, ctx.operator.name, json.dumps(pack)))
        ctx.emit(EventKind.INTAKE_RECEIVED, identifier, row["state_version"],
                 {"intake_id": str(identifier), "server_id": sid, "source": "endpoint",
                  "requested_by": user})
        intakes._enqueue_run(ctx, row)
        return str(identifier), False

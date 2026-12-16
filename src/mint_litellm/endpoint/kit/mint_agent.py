#!/usr/bin/env python3
"""MINT 단말 에이전트(표준 라이브러리만, Python 3.9 이상). 파일 하나로 배포한다.

하위 명령:
  pre   호출 전 훅. 도구 호출마다 MINT 결정 경로에 판정을 묻고, 허용이 아니면 종료 코드 2로
        호출을 막는다. 오류는 모두 차단이다. 허용은 아무것도 출력하지 않고 종료 코드 0으로
        끝낸다(하네스의 권한 흐름을 그대로 두며 이 훅이 권한을 대신 주지 않는다).
  cursor-pre·grok-pre  Cursor(beforeMCPExecution)·Grok Build CLI(PreToolUse)용 호출 전 훅. 입력을
        ``pre``의 모양으로 바꿔 같은 판정을 묻는다. 막을 때는 종료 코드 2, Cursor는 허용도
        ``{"permission": "allow"}``로 답한다. 호출 뒤 보고는 하지 않는다(호출 식별자가 없다).
  post  호출 뒤 훅(성공)과 post-failure(실패). 판정 때 받은 참조를 MINT에 돌려 결과를 보고한다.
        보고하지 못해도 호출에는 영향이 없고, MINT는 보고 없는 호출을 결과 미확인으로 남긴다.
  notify 호출이 승인 대기로 막힌 뒤 승인·거부 결과를 알리는 작은 조회 루프(내부용, 막힌 훅이
        띄운다). 데스크톱 알림에는 서버·도구 이름과 거부 사유만 담고 인자 값은 담지 않는다.
        환경 변수 ``MINT_NOTIFY=0`` 이나 상태 폴더의 ``notify.off`` 파일이 있으면 띄우지 않으며,
        알림을 못 보내는 환경에서는 조용히 끝난다.
  serve 연결 중계(내부용). 훅은 호출마다 새 프로세스라 연결을 이어 쓸 수 없으므로, 사용자
        전용 소켓을 가진 작은 프로세스가 결정 서버와의 연결을 유지하고 훅이 이를 거쳐 보낸다.
        중계에 닿지 못하면 훅이 직접 보내며(느릴 뿐 판정은 같다), 요청이 한동안 없으면 끝난다.
  run   MCP 서버 실행기(Linux는 승인된 계약에서 만든 bubblewrap, Windows는 AppContainer 격리 안에서
        시작한다).
        승인된 실행 계약과 디스크의 실행 파일·스크립트 해시가 모두 같을 때만
        서버를 시작하고, 아니면 시작하지 않고 종료 코드 126으로 끝난다. 마지막 설치 보고 응답이
        폐기·미승인으로 알린 서버(사용자 캐시나 설치 폴더의 ``retired.json``)도
        시작하지 않는다. 캐시는
        오래되어도 그대로 쓰며(목록에 든 서버만 막는다), 시작한 프로세스는 보고기가 끌 수 있게
        PID와 시작 시각을 사용자 캐시에 기록한다.

Claude Code와 Codex가 같은 훅 입력(도구 이름 ``mcp__서버__도구``, 호출 식별자)을 준다. Codex는
서버 이름을 따로 주지 않아 승인 목록의 서버 이름과 도구 이름의 접두로 서버를 찾는다. Windows에서
서버 실행기는 exec 대신 자식 프로세스로 서버를 띄우고 같은 종료 코드로 끝난다.

시간 상한은 HTTP 대기 < 훅 내부 상한 < 하네스 ``timeout`` 순서여야 한다. 하네스는 시간 초과나
시작 실패를 기본적으로 통과시키므로 관리형 설정에 ``"onFailure": "block"``을 함께 둔다.
출력이 JSON처럼 보여도 해석되지 않으면 일반 글로 취급되어 통과하므로 허용 때는 출력하지 않는다.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import hashlib
import http.client
import ipaddress
import json
import ntpath
import os
import posixpath
import re
import shutil
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime, timezone
from typing import Any, NamedTuple

DECIDE_PATH = "/mint/v1/decide"
RESULT_PATH = "/mint/v1/result"
OUTCOMES_PATH = "/mint/v1/endpoint/outcomes"
NOTIFY_LOCK = "notify.lock"
NOTIFY_CURSOR = "notify.cursor"
NOTIFY_OFF = "notify.off"
NOTIFY_INTERVAL = 5.0
NOTIFY_MAX_SECONDS = 900.0
NOTIFY_FAILURES = 5
MAX_RESPONSE = 64 * 1024
HTTP_TIMEOUT = 2.0
HOOK_DEADLINE = 2.5
# 판정 참조는 호출 뒤 훅이 읽을 때까지만 둔다. 이 시간이 지난 파일은 다음 호출 때 지운다.
PENDING_MAX_AGE = 86400
SAFE_ID = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
SERVER_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
# 승인된 계약이 값을 정하지 않은 한, 시작 직전에 물려받지 않는 환경 변수.
ENV_DENIED = re.compile(r"^(LD_|DYLD_|NODE_OPTIONS$|NODE_PATH$|PYTHON|BASH_ENV$|ENV$)")
REFUSED = 126
STATE_DIR = "~/.cache/mint"
KIT_DIR = os.path.dirname(os.path.abspath(__file__))  # Windows SYSTEM 보고기는 목록을 여기 둔다
RETIRED_FILE = "retired.json"
POLICY_FILE = "offline_policy.json"  # 마지막 보고 응답의 오프라인 정책(장애 중에도 지킨다)
VERSIONS_FILE = "versions.json"  # 보고기가 받아 둔 서버별 결정 버전(설치 폴더)
LAUNCHED = "launched"
# 연결 중계는 요청이 이 시간(초) 없으면 끝난다. 소켓 경로는 운영체제 상한 안이어야 한다.
BROKER_SOCKET = "conn.sock"
BROKER_IDLE = 300.0
BROKER_SOCKET_MAX = 100

Post = Callable[[str, "dict[str, str]", bytes, float], "tuple[int, bytes]"]


class Refuse(Exception):
    """호출이나 서버 시작을 막아야 하는 사유. 메시지는 사용자에게 보인다."""


class Retired(Refuse):
    """관리자가 이용을 끝낸 서버(정상 종료라 시작 실패로 남기지 않는다)."""


class NoPermit(Refuse):
    """시작 허가가 없거나 만료됐다. 보고를 당겨 받으면 풀릴 수 있다."""


class Paused(NoPermit):
    """관리자가 이 PC의 관리 AI 연결을 중지했다(표지). 재개 직후면 보고를 당겨 받아 풀린다."""


class Unreachable(Refuse):
    """결정 서버에 닿지 못했거나(연결·시간 초과) 서버가 5xx로 실패했다. 거절과 다르다."""


# 공통 장애 계약: 결정 서버에 닿지 못하면 알려진 승인 호출은 통과시키고 뒤에 보고한다. 명시
# 차단(관리 연결 중지)은 단말에 남은 표지로 계속 지킨다. 처음 보는 서버는 막는다.
PAUSED_FILE = "paused"  # 보고기가 쓴다: 관리자가 이 PC의 관리 AI 연결을 중지했다
OFFLINE_FILE = "offline.jsonl"  # 장애 중 단말 판단으로 통과한 호출(보고기가 보내고 비운다)
OFFLINE_MAX = 256 * 1024
CLIENTS_DIR = "clients"  # 실행기를 띄운 AI 도구별 마지막 시작 시각(재시작 필요 표시용)
PAUSED_TEXT = "관리자가 이 PC의 관리 AI 연결을 중지했습니다. 재개되면 바로 다시 호출하십시오."
OUTAGE_TEXT = ("MINT 결정 서버에 닿지 못했고 승인 목록에서 확인되지 않은 서버라 막았습니다. "
               "잠시 뒤 다시 호출하십시오.")
# 결정 서버에 닿지 못해도 장애 전에 걸려 있던 통제는 그대로 지킨다.
HALT_TEXT = ("관리자가 MINT 전역 정지를 걸어 둔 상태라 호출을 막았습니다. "
             "결정 서버에 닿지 못해도 정지는 유지됩니다. 해제되면 다시 호출하십시오.")
DENIED_TEXT = ("관리자가 이 도구를 막아 둔 상태입니다. 결정 서버에 닿지 못해도 "
               "이미 걸린 차단은 유지됩니다.")
BUILTIN_DENIED_TEXT = ("관리자가 이 AI 도구의 기본 기능을 막아 둔 상태입니다. 결정 서버에 닿지 "
                       "못해도 이미 걸린 차단은 유지됩니다.")
RECORD_TEXT = ("MINT 결정 서버에 닿지 못했고 통과 기록을 남기지 못해 막았습니다. "
               "모든 호출은 기록되어야 합니다. 잠시 뒤 다시 호출하십시오.")
REVIEW_TEXT = ("이 도구는 호출마다 승인을 받아야 하는데 결정 서버에 닿지 못해 승인을 받을 수 "
               "없어 막았습니다. 연결이 돌아오면 다시 호출하십시오.")


def paused(state_dir: str) -> bool:
    """사용자 캐시나 설치 폴더에 관리 연결 중지 표지가 있는가."""
    return any(
        os.path.exists(os.path.join(folder, PAUSED_FILE))
        for folder in (os.path.expanduser(state_dir), KIT_DIR)
    )


def sealed_install() -> bool:
    """관리형 설치인가(읽지 못하면 관리형으로 본다). 관리형은 설치 폴더만 믿는다."""
    try:
        with open(os.path.join(KIT_DIR, "state.json"), encoding="utf-8") as handle:
            return json.load(handle).get("mode") != "user"
    except (OSError, ValueError, AttributeError):
        return True


def load_offline_policy(state_dir: str) -> dict[str, Any] | None:
    """마지막 보고 응답의 오프라인 정책. 관리형은 설치 폴더의 것만 읽는다(사용자 캐시는 직원이
    쓸 수 있다). 사용자 설치는 사용자 캐시에서 읽는다(직원이 지울 수 있다는 한계가 있다).
    없거나 읽을 수 없으면 None이며 그때는 공통 장애 계약만 따른다."""
    folder = KIT_DIR if sealed_install() else os.path.expanduser(state_dir)
    try:
        with open(os.path.join(folder, POLICY_FILE), encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _listed(table: object, server: str, tool: str) -> bool:
    if not isinstance(table, dict):
        return False
    for key in (server, "*"):
        tools = table.get(key)
        if isinstance(tools, list) and ("*" in tools or tool in tools):
            return True
    return False


def policy_refusal(server: str, tool: str, local: bool, policy: Mapping[str, Any]) -> str | None:
    """장애 전에 이미 걸려 있던 통제에 걸리면 사용자에게 보일 글, 아니면 None."""
    halt = policy.get("halt")
    if halt == "all" or (halt == "local" and local):
        return HALT_TEXT
    if _listed(policy.get("blocked"), server, tool):
        return BUILTIN_DENIED_TEXT if server.startswith("builtin:") else DENIED_TEXT
    if _listed(policy.get("review"), server, tool):
        return REVIEW_TEXT
    return None


def record_offline(state_dir: str, server: str, tool: str, harness: str) -> bool:
    """장애 중 통과한 호출을 남긴다(인자 값은 남기지 않는다). 남겼으면 참. 못 남기면 거짓이며
    호출자는 통과시키지 않는다(모든 호출은 기록된다)."""
    path = os.path.join(os.path.expanduser(state_dir), OFFLINE_FILE)
    try:
        if os.path.exists(path) and os.path.getsize(path) > OFFLINE_MAX:
            return False  # ponytail: 상한을 넘으면 더 쌓지 않고 막는다(보고되면 비워진다)
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        line = json.dumps({
            "server": server[:128], "tool": tool[:128], "harness": harness[:32],
            "at": datetime.now(timezone.utc).isoformat(timespec="seconds"),  # noqa: UP017
        }, ensure_ascii=False)  # fmt: skip
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(line + "\n")
    except OSError:
        return False
    return True


def sha256_fd(fd: int) -> str:
    digest = hashlib.sha256()
    os.lseek(fd, 0, os.SEEK_SET)
    while True:
        block = os.read(fd, 1 << 20)
        if not block:
            return digest.hexdigest()
        digest.update(block)


def sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def script_path(contract: Mapping[str, Any]) -> str | None:
    """계약 인자 중 처음으로 나오는, 존재하는 절대 경로 파일(서버가 읽는 스크립트)."""
    for item in contract.get("argv") or []:
        if isinstance(item, str) and os.path.isabs(item) and os.path.isfile(item):
            return item
    return None


def observed_contract(approved: Mapping[str, Any], fd: int | None = None) -> dict[str, Any]:
    """승인 계약에 있는 파일 해시를 디스크에서 다시 읽는다.

    ``fd``가 있으면 실행 파일은 그 기술자에서 읽는다(시작 직전 검증이 실행할 파일 그대로를 본다).
    """
    try:
        contract = {k: v for k, v in approved.items() if k != "identity_kind"}
        # 2판 묶음은 시작 검증에서 확인하는 pack 해시로 식별한다.
        # npm 계약(3판)은 레지스트리 무결성 해시로 식별한다(시작 검증이 tarball을 확인한다).
        if approved.get("npm") is None and (
                approved.get("pack") is None or approved.get("executable_sha256") is not None):
            contract["executable_sha256"] = (
                sha256_file(approved["executable"]) if fd is None else sha256_fd(fd)
            )
        if approved.get("script_sha256") is not None:
            script = script_path(approved)
            if script is None:
                raise Refuse("server script was not found")
            contract["script_sha256"] = sha256_file(script)
    except OSError as exc:
        raise Refuse(f"server files cannot be read ({type(exc).__name__})") from exc
    return contract


def load_contract(path: str, server: str) -> dict[str, Any]:
    try:
        with open(os.path.expanduser(path), encoding="utf-8") as handle:
            entry = (json.load(handle).get("servers") or {}).get(server)
    except (OSError, ValueError) as exc:
        raise Refuse("승인된 서버 목록을 읽지 못했습니다") from exc
    if not isinstance(entry, dict) or not isinstance(entry.get("executable"), str):
        raise Refuse(f"{server}: 이 PC에 승인된 로컬 서버가 아닙니다")
    return entry


def load_retired(state_dir: str) -> set[str]:
    """마지막 보고 응답의 폐기 서버 이름(사용자 캐시와 이 파일이 있는 설치 폴더의 목록을 합친다).
    목록이 없거나 읽을 수 없으면 그 몫은 비어 있다(알 수 없다)."""
    names: set[str] = set()
    for folder in (os.path.expanduser(state_dir), KIT_DIR):
        try:
            with open(os.path.join(folder, RETIRED_FILE), encoding="utf-8") as handle:
                listed = json.load(handle).get("servers")
        except (OSError, ValueError, AttributeError):
            continue
        if isinstance(listed, list):
            names |= {name for name in listed if isinstance(name, str)}
    return names


def proc_start(pid: int) -> str | None:
    """프로세스의 시작 시각 표지(보고기가 재사용된 PID를 가려내는 데 쓴다). 모르면 None."""
    if os.name == "nt":
        return _win_proc_start(pid)
    try:
        with open(f"/proc/{int(pid)}/stat", encoding="utf-8", errors="replace") as handle:
            stat = handle.read()
    except OSError:
        return None
    return stat.rsplit(")", 1)[-1].split()[19] if ")" in stat else None


def record_launch(
    state_dir: str, server: str, sandbox: str | None = None, extra: Mapping[str, Any] | None = None
) -> str | None:
    """시작할 서버 프로세스(exec 뒤에도 같은 PID)를 기록한다. 기록하지 못해도 시작은 막지 않는다.

    기록 파일 경로를 돌려준다(``extra``는 기록에 더하는 값, 쓰지 못하면 None).
    """
    try:
        folder = os.path.join(os.path.expanduser(state_dir), LAUNCHED)
        os.makedirs(folder, mode=0o700, exist_ok=True)
        pid = os.getpid()
        name = re.sub(r"[^A-Za-z0-9_.-]", "_", server)[:100]
        record = {"server": server, "pid": pid, "start": proc_start(pid)}
        if sandbox:
            record["sandbox"] = sandbox
        record.update(extra or {})
        path = os.path.join(folder, f"{name}-{pid}.json")
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(record, handle)
        return path
    except OSError:
        return None


def update_launch(path: str | None, **fields: Any) -> None:
    """실행 기록의 값을 바꿔 쓴다(원자적으로). 실패해도 서버에는 영향이 없다."""
    if not path:
        return
    try:
        with open(path, encoding="utf-8") as handle:
            record = json.load(handle)
        record.update(fields)
        with open(f"{path}.tmp", "w", encoding="utf-8") as handle:
            json.dump(record, handle)
        os.replace(f"{path}.tmp", path)
    except (OSError, ValueError):
        pass


def server_prefix(server: str) -> str:
    """도구 이름 접두. Codex는 서버 이름의 하이픈을 밑줄로 바꾸므로 둘을 같게 본다."""
    return "mcp__" + re.sub(r"[^a-zA-Z0-9_]", "_", server).lower() + "__"


def has_prefix(tool: str, server: str) -> bool:
    return tool.replace("-", "_").lower().startswith(server_prefix(server))


def same_server(a: str, b: str) -> bool:
    return server_prefix(a) == server_prefix(b)


def known_servers(path: str) -> list[str]:
    """승인 목록의 서버 이름. 목록을 읽지 못하면 비어 있다(그러면 호출은 막힌다)."""
    try:
        with open(os.path.expanduser(path), encoding="utf-8") as handle:
            return [str(name) for name in (json.load(handle).get("servers") or {})]
    except (OSError, ValueError, AttributeError):
        return []


def gateway_servers(path: str) -> list[str]:
    """설치가 하네스 설정에 넣은 LiteLLM 게이트웨이 서버 이름. 읽지 못하면 비어 있다."""
    try:
        with open(os.path.expanduser(path), encoding="utf-8") as handle:
            names = json.load(handle).get("gateways") or []
    except (OSError, ValueError, AttributeError):
        return []
    return [name for name in names if isinstance(name, str)] if isinstance(names, list) else []


def is_gateway_call(
    event: Mapping[str, Any], known: Sequence[str], gateways: Sequence[str]
) -> bool:
    """게이트웨이 서버로 가는 호출인가. 이런 호출의 판정은 LiteLLM 안의 가드레일이 하므로
    이 훅은 통과시킨다. 승인된 로컬 서버와 이름이 겹치면 로컬 서버를 앞세운다."""
    name = event.get("tool_name")
    if not isinstance(name, str) or not gateways:
        return False
    server = (event.get("mcp_server") or {}).get("name")
    if isinstance(server, str):
        return any(same_server(server, g) for g in gateways) and not any(
            same_server(server, k) for k in known
        )
    if any(has_prefix(name, s) for s in known):
        return False
    return any(has_prefix(name, g) for g in gateways)


def server_and_tool(event: Mapping[str, Any], known: Sequence[str] = ()) -> tuple[str, str]:
    name = event.get("tool_name")
    server = (event.get("mcp_server") or {}).get("name")
    if server is None and isinstance(name, str):
        # Codex는 서버 이름을 따로 주지 않는다. 승인된 서버 중 도구 이름의 접두와 맞는 것을 쓴다.
        server = next((s for s in known if has_prefix(name, s)), None)
        if server is None and name.startswith("mcp__") and "__" in name[5:]:
            # 승인 목록에 없는 서버: 이름에서 서버를 읽어 「승인되지 않은 서버」로 안내한다.
            server = name[5:].split("__", 1)[0]
    if not isinstance(server, str) or not isinstance(name, str):
        raise Refuse("hook input has no MCP server or tool name")
    prefix = server_prefix(server)
    if not has_prefix(name, server) or len(name) == len(prefix):
        raise Refuse("tool name does not match the MCP server")
    return server, name[len(prefix) :]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


def http_post(
    url: str, headers: dict[str, str], body: bytes, timeout: float, ca_file: str | None = None
) -> tuple[int, bytes]:
    import ssl

    # 환경 프록시를 쓰지 않는다: 직원이 띄운 프록시가 판정을 가로챌 수 없게 한다.
    handlers: list[Any] = [urllib.request.ProxyHandler({}), _NoRedirect()]
    if url.startswith("https:"):
        context = ssl.create_default_context(cafile=ca_file)
        handlers.append(urllib.request.HTTPSHandler(context=context))
    opener = urllib.request.build_opener(*handlers)
    request = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with opener.open(request, timeout=timeout) as response:
            return response.status, response.read(MAX_RESPONSE + 1)
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(MAX_RESPONSE + 1)


class BrokerDown(Exception):
    """중계 프로세스에 닿지 못했다. 요청은 보내지 않았으므로 직접 보내도 된다."""


def broker_post(
    sock_path: str, url: str, headers: dict[str, str], body: bytes, timeout: float
) -> tuple[int, bytes]:
    request = json.dumps(
        {"url": url, "headers": headers, "body": body.decode(), "timeout": timeout}
    ).encode()
    try:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    except (AttributeError, OSError) as exc:
        raise BrokerDown from exc
    with sock:
        sock.settimeout(timeout)
        try:
            sock.connect(sock_path)
        except OSError as exc:
            raise BrokerDown from exc
        sock.sendall(request)
        sock.shutdown(socket.SHUT_WR)
        chunks, size = [], 0
        while block := sock.recv(65536):
            chunks.append(block)
            size += len(block)
            if size > 8 * MAX_RESPONSE:
                raise OSError("broker answer is too large")
    reply = json.loads(b"".join(chunks))
    if "error" in reply:
        raise OSError(f"broker request failed ({reply['error']})")
    return reply["status"], reply["body"].encode()


# 유닉스 소켓이 없는 운영체제에서도 이 파일을 읽을 수 있게 한다(중계는 쓰이지 않는다).
_UnixServer = getattr(socketserver, "UnixStreamServer", socketserver.TCPServer)


class _Broker(socketserver.ThreadingMixIn, _UnixServer):
    daemon_threads = True

    def __init__(self, path: str, ca_file: str | None) -> None:
        super().__init__(path, _BrokerHandler)
        self.ca_file = ca_file
        self.idle = False
        self.lock = threading.Lock()
        # ponytail: 주소마다 쉬는 연결 하나. 동시에 여러 훅이 오면 나머지는 새로 연결하고 닫는다.
        self.pool: dict[tuple[str, str], http.client.HTTPConnection] = {}

    def handle_timeout(self) -> None:
        self.idle = True

    def _connect(self, parts: urllib.parse.SplitResult, timeout: float):
        if parts.scheme == "https":
            context = ssl.create_default_context(cafile=self.ca_file)
            return http.client.HTTPSConnection(
                parts.hostname, parts.port, timeout=timeout, context=context
            )
        if parts.scheme == "http":
            return http.client.HTTPConnection(parts.hostname, parts.port, timeout=timeout)
        raise ValueError("unsupported scheme")

    def forward(self, url: str, headers: dict, body: bytes, timeout: float) -> tuple[int, bytes]:
        parts = urllib.parse.urlsplit(url)
        origin = (parts.scheme, parts.netloc)
        target = parts.path + (f"?{parts.query}" if parts.query else "")
        for attempt in (0, 1):
            with self.lock:
                conn = self.pool.pop(origin, None)
            reused = conn is not None
            if conn is None:
                conn = self._connect(parts, timeout)
            try:
                if conn.sock is not None:
                    conn.sock.settimeout(timeout)
                conn.request("POST", target, body=body, headers=headers)
                response = conn.getresponse()
                data = response.read(MAX_RESPONSE + 1)
            except (ConnectionError, http.client.BadStatusLine):
                conn.close()
                if reused and attempt == 0:
                    continue  # 서버가 쉬던 연결을 닫았다: 새 연결로 한 번 더
                raise
            except BaseException:
                conn.close()
                raise
            with self.lock:
                if len(data) > MAX_RESPONSE or response.will_close or origin in self.pool:
                    conn.close()
                else:
                    self.pool[origin] = conn
            return response.status, data
        raise OSError("unreachable")


class _BrokerHandler(socketserver.StreamRequestHandler):
    timeout = 10

    def handle(self) -> None:
        try:
            request = json.loads(self.rfile.read(4 * MAX_RESPONSE))
            status, raw = self.server.forward(  # type: ignore[attr-defined]
                request["url"], request["headers"], request["body"].encode(),
                float(request["timeout"]),
            )  # fmt: skip
            reply: dict[str, Any] = {"status": status, "body": raw.decode("utf-8", "replace")}
        except Exception as exc:
            reply = {"error": type(exc).__name__}
        self.wfile.write(json.dumps(reply).encode())


def serve_broker(sock_path: str, ca_file: str | None, idle: float = BROKER_IDLE) -> None:
    os.makedirs(os.path.dirname(sock_path), mode=0o700, exist_ok=True)
    if os.path.exists(sock_path):
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
                probe.connect(sock_path)
            return  # 이미 중계가 떠 있다.
        except OSError:
            os.unlink(sock_path)  # 죽은 중계가 남긴 소켓
    previous = os.umask(0o177)
    try:
        server = _Broker(sock_path, ca_file)
    finally:
        os.umask(previous)
    server.timeout = idle
    try:
        while not server.idle:
            server.handle_request()
    finally:
        server.server_close()
        try:
            os.unlink(sock_path)
        except OSError:
            pass


def start_broker(state_dir: str, contracts: str, ca_file: str | None) -> None:
    """중계를 뒤에서 띄운다(이번 호출은 직접 보낸다). 띄우지 못해도 판정은 그대로다."""
    if os.name != "posix" or len(os.path.join(state_dir, BROKER_SOCKET)) >= BROKER_SOCKET_MAX:
        return
    command = [sys.executable, os.path.abspath(__file__), "serve", "--contracts", contracts,
               "--state-dir", state_dir]  # fmt: skip
    if ca_file:
        command += ["--ca-file", ca_file]
    try:
        subprocess.Popen(
            command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, start_new_session=True, close_fds=True,
        )  # fmt: skip
    except OSError:
        pass


def _refusal_code(raw: bytes) -> str:
    """거절 응답에 MINT 오류 코드가 있으면 ``, 코드`` 꼴로 돌려준다."""
    try:
        code = json.loads(json.loads(raw)["detail"])["error"]["code"]
    except (ValueError, KeyError, TypeError):
        return ""
    ok = isinstance(code, str) and re.fullmatch(r"MINT-[A-Z0-9-]{1,64}", code)
    return f", {code}" if ok else ""


def _cert_failure(exc: BaseException) -> bool:
    """인증서 검증 실패인가(요청 라이브러리가 감싼 것과 중계가 이름만 돌려준 것 포함)."""
    reason = getattr(exc, "reason", None)
    return any(
        isinstance(item, ssl.SSLCertVerificationError) for item in (exc, reason)
    ) or "SSLCertVerificationError" in str(exc)


def _call(post: Post, base: str, path: str, key: str, payload: dict, timeout: float) -> dict:
    headers = {"Authorization": f"Bearer {key}", "Content-Type": "application/json"}
    try:
        status, raw = post(base.rstrip("/") + path, headers, json.dumps(payload).encode(), timeout)
    except (OSError, ValueError) as exc:
        if _cert_failure(exc):  # 인증서 검증 실패는 장애가 아니다(잘못된 CA로 장애를 만들 수 없게)
            raise Refuse("decision service certificate could not be verified") from exc
        raise Unreachable(f"decision service is unreachable ({type(exc).__name__})") from exc
    if status >= 500:
        raise Unreachable(f"decision service failed (HTTP {status}{_refusal_code(raw)})")
    if status != 200:
        hint = (
            " MINT 키가 거절되었습니다. 한 줄 설치 명령을 다시 붙여 넣으십시오."
            if status == 401 else ""
        )
        raise Refuse(
            f"decision service refused the request (HTTP {status}{_refusal_code(raw)}).{hint}"
        )
    try:
        answer = json.loads(raw) if len(raw) <= MAX_RESPONSE else None
    except ValueError:
        answer = None
    if not isinstance(answer, dict):
        raise Refuse("decision service sent an unreadable answer")
    return answer


def clean_pending(directory: str, now: float | None = None) -> None:
    cutoff = (time.time() if now is None else now) - PENDING_MAX_AGE
    try:
        names = os.listdir(directory)
    except OSError:
        return
    for name in names:
        path = os.path.join(directory, name)
        try:
            if os.path.getmtime(path) < cutoff:
                os.unlink(path)
        except OSError:
            pass


# 판정 대상인 하네스 내장 도구 이름(Claude Code·Codex). 목록 밖의 이름은 이 훅의 대상이 아니다.
BUILTIN_TOOLS = frozenset({
    "Bash", "PowerShell", "Edit", "Write", "MultiEdit", "NotebookEdit", "WebFetch", "WebSearch",
    "apply_patch",
})
# 서버의 인자 검사는 문자열 4KiB·전체 64KiB를 넘으면 모두 걸린 것으로 본다. 파일 쓰기·패치는 이를
# 쉽게 넘으므로 앞부분만 보낸다(뒷부분은 검사되지 않는다).
BUILTIN_STRING_BYTES = 4000
BUILTIN_TOTAL_BYTES = 48000


def shrink_arguments(value: Any, limit: int = BUILTIN_STRING_BYTES) -> Any:
    if isinstance(value, str):
        raw = value.encode("utf-8")
        return value if len(raw) <= limit else raw[:limit].decode("utf-8", "ignore")
    if isinstance(value, list):
        return [shrink_arguments(item, limit) for item in value]
    if isinstance(value, dict):
        return {k: shrink_arguments(v, limit) for k, v in value.items()}
    return value


def builtin_arguments(arguments: dict[str, Any]) -> dict[str, Any]:
    for limit in (BUILTIN_STRING_BYTES, 1000, 200):
        small = shrink_arguments(arguments, limit)
        if len(json.dumps(small, ensure_ascii=False).encode("utf-8")) <= BUILTIN_TOTAL_BYTES:
            return small
    raise Refuse("built-in tool arguments are too large to judge")


def ask_decision(
    payload: dict[str, Any],
    *,
    url: str,
    key: str,
    post: Post,
    http_timeout: float = HTTP_TIMEOUT,
    on_pending: Callable[[], None] | None = None,
) -> dict[str, Any]:
    """판정을 묻고 허용 응답을 돌려준다. 거부면 안내를 첫 줄에 둔 ``Refuse``, 결정 서버에 닿지
    못하면 ``Unreachable``이다."""
    answer = _call(post, url, DECIDE_PATH, key, payload, http_timeout)
    if answer.get("decision") not in {"allow", "deny"}:
        raise Refuse("decision service sent an unreadable answer")
    if answer["decision"] == "deny":
        error = answer.get("error") if isinstance(answer.get("error"), dict) else {}
        code = error.get("code", "denied")
        message = f"MINT 참조: {code} · {answer.get('reference')}"
        if error.get("approval_requested") is True:
            message += " approval_requested=true"
            if on_pending is not None:
                on_pending()
        if isinstance(error.get("guidance"), str):  # 하네스가 앞부분만 보여 주므로 안내를 첫 줄에
            message = " ".join(error["guidance"].split())[:300] + "\n" + message
        raise Refuse(message)
    return answer


def ask_or_hold(payload: dict[str, Any], *, state_dir: str, **options: Any) -> dict[str, Any]:
    """``ask_decision``과 같다. 장애 표식으로 대기를 줄이지 않는다(표식은 직원이 쓸 수 있고, 짧은
    대기는 정상 지연과 겹쳐 정상 호출을 장애 경로로 보낸다). 항상 평소 시간 제한으로 묻는다."""
    return ask_decision(payload, **options)


def outage_target(event: Mapping[str, Any], contracts: str, harness: str) -> dict[str, str]:
    """훅 입력에서 장애 계약에 쓸 서버·도구 이름. 판정 대상이 아니거나 읽지 못하면 비어 있다."""
    name = event.get("tool_name")
    if not isinstance(name, str):
        return {}
    if name in BUILTIN_TOOLS:
        builtin = harness in ("claude", "codex")
        return {"server": f"builtin:{harness}", "tool": name} if builtin else {}
    if not name.startswith("mcp__"):
        return {}
    try:
        server, tool = server_and_tool(event, known_servers(contracts))
    except Refuse:
        return {}
    return {"server": server, "tool": tool}


def offline_refusal(
    server: str, tool: str, contracts: str, state_dir: str, cause: str = ""
) -> Refuse | None:
    """결정 서버에 닿지 못할 때 단말이 스스로 통과시켜도 되는 호출이면 None, 아니면 막는 사유(공통
    장애 계약).

    관리 연결이 중지됐거나, 장애 전에 받아 둔 정책(전역 정지·도구 차단·기본 기능 차단·호출별
    승인)에 걸리면 막는다. 그 밖에는 내장 도구와 승인 목록에 있고 폐기되지 않은 서버만 통과다.
    """
    if paused(state_dir):
        return Refuse(PAUSED_TEXT)
    local = not server.startswith("builtin:") and server in known_servers(contracts)
    policy = load_offline_policy(state_dir)
    text = policy_refusal(server, tool, local, policy) if policy else None
    if text:
        return Refuse(text)
    if server.startswith("builtin:"):
        return None
    if local and server not in load_retired(state_dir):
        return None
    return Unreachable(f"{OUTAGE_TEXT}\n{cause}")  # 하네스는 앞부분만 보여 준다


def offline_allowed(server: str, tool: str, contracts: str, state_dir: str) -> bool:
    return offline_refusal(server, tool, contracts, state_dir) is None


def decide(
    event: Mapping[str, Any],
    *,
    url: str,
    key: str,
    contracts: str,
    state_dir: str,
    post: Post,
    http_timeout: float = HTTP_TIMEOUT,
    on_pending: Callable[[], None] | None = None,
    harness: str = "claude",
) -> None:
    """허용이면 조용히 돌아오고, 그 밖에는 ``Refuse``를 던진다. 승인 요청이 열려 막히면
    ``on_pending``을 먼저 부른다."""
    name = event.get("tool_name")
    if not isinstance(name, str):
        return
    tool_use_id = event.get("tool_use_id")
    arguments = event.get("tool_input")
    if name in BUILTIN_TOOLS and harness not in ("claude", "codex"):
        return  # Cursor·Grok는 MCP 호출만 판정한다(내장 도구 가상 서버는 claude·codex뿐)
    if name in BUILTIN_TOOLS:
        # 내장 도구: 가상 서버 builtin:<하네스> 아래 도구 이름 그대로 판정한다(실행 계약 없음).
        if not isinstance(arguments, dict):
            raise Refuse("tool arguments are not an object")
        payload = {
            "server": f"builtin:{harness}",
            "tool": name,
            "arguments": builtin_arguments(arguments),
            "tool_use_id": tool_use_id,
        }
    elif name.startswith("mcp__"):
        known = known_servers(contracts)
        if is_gateway_call(event, known, gateway_servers(contracts)):
            return
        server, tool = server_and_tool(event, known)
        if not isinstance(arguments, dict):
            raise Refuse("tool arguments are not an object")
        payload = {
            "server": server,
            "tool": tool,
            "arguments": arguments,
            "contract": observed_contract(load_contract(contracts, server)),
            "tool_use_id": tool_use_id,
        }
    else:
        return  # 판정 대상이 아닌 도구
    try:
        answer = ask_or_hold(
            payload, state_dir=state_dir, url=url, key=key, post=post,
            http_timeout=http_timeout, on_pending=on_pending,
        )
    except Unreachable as exc:
        refusal = offline_refusal(
            payload["server"], payload["tool"], contracts, state_dir, str(exc)
        )
        if refusal is not None:
            raise refusal from None
        if not record_offline(state_dir, payload["server"], payload["tool"], harness):
            raise Refuse(RECORD_TEXT) from None
        return
    # 호출 뒤 훅이 결과를 보고할 수 있게 판정 참조를 호출 식별자로 남긴다.
    if isinstance(tool_use_id, str) and SAFE_ID.match(tool_use_id) and answer.get("reference"):
        pending = os.path.join(state_dir, "pending")
        os.makedirs(pending, mode=0o700, exist_ok=True)
        clean_pending(pending)
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
        with os.fdopen(os.open(os.path.join(pending, tool_use_id), flags, 0o600), "w") as handle:
            handle.write(str(answer["reference"]))
            if name.startswith("mcp__") and SERVER_ID.match(payload["server"]):
                handle.write("\n" + payload["server"])  # 첫 호출 성공 표지용


def adapt_event(command: str, event: Mapping[str, Any]) -> dict[str, Any]:
    """Cursor(beforeMCPExecution)·Grok(PreToolUse)의 훅 입력을 ``pre``가 읽는 모양으로 바꾼다.

    Cursor는 서버·도구 이름을 따로, 인자를 JSON 글자로 준다. Grok는 ``toolName``·``toolInput``을
    주고 MCP가 아닌 도구도 모두 부른다(그런 호출은 이 훅의 대상이 아니라 통과).
    """
    if command == "grok-pre":
        return {"tool_name": event.get("toolName"), "tool_input": event.get("toolInput")}
    server, tool = event.get("mcp_server_name"), event.get("tool_name")
    raw = event.get("tool_input")
    if not isinstance(server, str) or not isinstance(tool, str) or not server or not tool:
        raise Refuse("Cursor hook input has no MCP server or tool name")
    try:
        arguments = json.loads(raw) if isinstance(raw, str) else raw
    except ValueError:
        raise Refuse("Cursor tool arguments are not JSON") from None
    arguments = {} if arguments is None else arguments
    name = tool if tool.startswith("mcp__") else server_prefix(server) + tool
    return {"tool_name": name, "tool_input": arguments, "mcp_server": {"name": server}}


def report_result(
    event: Mapping[str, Any],
    *,
    failed: bool,
    url: str,
    key: str,
    state_dir: str,
    post: Post,
    http_timeout: float = HTTP_TIMEOUT,
) -> bool:
    """판정 참조가 남은 호출의 결과를 보고한다. 보고했으면 참, 보고할 것이 없거나 실패면 거짓."""
    tool_use_id = event.get("tool_use_id")
    if not isinstance(tool_use_id, str) or not SAFE_ID.match(tool_use_id):
        return False
    path = os.path.join(state_dir, "pending", tool_use_id)
    try:
        with open(path, encoding="utf-8") as handle:
            reference, _, called_server = handle.read(512).strip().partition("\n")
    except OSError:
        return False
    if failed:
        # 사용자가 중단한 호출은 도구가 실행됐는지 알 수 없다.
        outcome, size, items = ("unknown" if event.get("is_interrupt") else "error"), None, None
    else:
        outcome = "success"
        size = len(json.dumps(event.get("tool_response", "")).encode("utf-8"))
        items = result_items(event.get("tool_response"))
    sent = send_result(
        reference, called_server.strip(), outcome, size, items,
        url=url, key=key, state_dir=state_dir, post=post, http_timeout=http_timeout,
    )  # fmt: skip
    if sent:
        try:
            os.unlink(path)
        except OSError:
            pass
    return sent


def result_items(response: object) -> int | None:
    """결과의 내용 블록 수. 서버 쪽 원격 경로가 세는 ``len(content)``와 같은 정의이다.

    모양을 모르면(문자열 등) 비운다.
    """
    if isinstance(response, dict):
        response = response.get("content")
    return len(response) if isinstance(response, list) else None


def send_result(
    reference: str,
    server: str,
    outcome: str,
    size: int | None,
    items: int | None = None,
    *,
    url: str,
    key: str,
    state_dir: str,
    post: Post,
    http_timeout: float = HTTP_TIMEOUT,
) -> bool:
    """판정 참조 하나의 결과(success·error·unknown)를 보고한다. 성공이면 첫 호출 성공 표지."""
    payload: dict[str, Any] = {"reference": reference, "outcome": outcome}
    if size is not None:
        payload["size_bytes"] = size
    if items is not None:
        payload["items"] = items  # 옛 서버는 모르는 필드를 거부하지 않도록 값이 있을 때만 보낸다.
    try:
        with open(os.path.join(KIT_DIR, VERSIONS_FILE), encoding="utf-8") as handle:
            version = json.load(handle)["versions"].get(server)
        if isinstance(version, int) and version > 0:
            payload["decision_version"] = version
    except (OSError, ValueError, KeyError, AttributeError):
        pass  # 옛 설치: 버전을 모르면 보내지 않는다(최신 버전으로 본다).
    try:
        _call(post, url, RESULT_PATH, key, payload, http_timeout)
    except Refuse:
        return False
    if outcome == "success" and SERVER_ID.match(server):
        try:
            called = os.path.join(state_dir, "called")
            os.makedirs(called, mode=0o700, exist_ok=True)
            with open(os.path.join(called, server), "w", encoding="utf-8"):
                pass
        except OSError:
            pass
    return True


def _plain(value: object, limit: int) -> str:
    """알림 글에 넣을 값: 제어 문자를 빼고 한 줄로, 길이를 자른다."""
    text = "".join(c for c in " ".join(str(value).split()) if c.isprintable())
    return text if len(text) <= limit else text[:limit] + "…"


def notify_text(item: Mapping[str, Any]) -> str | None:
    """승인 결과 한 건의 알림 글. 알 수 없는 결과는 None. 인자 값은 받지도 싣지도 않는다."""
    name = f"{_plain(item.get('server', ''), 64)}.{_plain(item.get('tool', ''), 64)}"
    if item.get("outcome") == "approved":
        return f"승인됨: {name} — 같은 작업을 다시 요청하세요"
    if item.get("outcome") == "rejected":
        reason = _plain(item.get("reason") or "", 120)
        return f"거부됨: {name}" + (f" — 사유: {reason}" if reason else "")
    return None


_TOAST = (
    "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications,"
    " ContentType = WindowsRuntime] | Out-Null;"
    "$x = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent("
    "[Windows.UI.Notifications.ToastTemplateType]::ToastText02);"
    "$n = $x.GetElementsByTagName('text');"
    "$n.Item(0).AppendChild($x.CreateTextNode($env:MINT_TITLE)) | Out-Null;"
    "$n.Item(1).AppendChild($x.CreateTextNode($env:MINT_TEXT)) | Out-Null;"
    "[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('MINT')"
    ".Show([Windows.UI.Notifications.ToastNotification]::new($x))"
)


def notify_command(
    system: str, text: str, which: Callable[[str], str | None] = shutil.which
) -> tuple[list[str], dict[str, str]] | None:
    """운영체제별 알림 명령과 추가 환경. 글은 명령줄이 아니라 환경 변수로 넘겨 인용 문제를 피한다.

    쓸 수 있는 방법이 없으면 None(조용히 건너뛴다).
    """
    env = {"MINT_TITLE": "MINT", "MINT_TEXT": text}
    if system == "Windows":
        shell = which("powershell") or which("powershell.exe")
        if shell:
            return [shell, "-NoProfile", "-NonInteractive", "-Command", _TOAST], env
    elif system == "Darwin":
        tool = which("osascript")
        if tool:
            script = (
                'display notification (system attribute "MINT_TEXT")'
                ' with title (system attribute "MINT_TITLE")'
            )
            return [tool, "-e", script], env
    else:
        tool = which("notify-send")
        if tool:
            return [tool, "MINT", text], env
    return None


def show_notification(text: str) -> bool:
    import platform

    command = notify_command(platform.system(), text)
    if command is None:
        return False
    argv, extra = command
    try:
        subprocess.run(
            argv, env={**os.environ, **extra}, timeout=20, check=False,
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )  # fmt: skip
    except (OSError, subprocess.SubprocessError):
        return False
    return True


def notify_enabled(state_dir: str, env: Mapping[str, str] = os.environ) -> bool:
    return env.get("MINT_NOTIFY", "1") != "0" and not os.path.exists(
        os.path.join(state_dir, NOTIFY_OFF)
    )


def poll_outcomes(
    *, url: str, key: str, state_dir: str, post: Post, show: Callable[[str], bool],
    http_timeout: float = HTTP_TIMEOUT,
) -> int:
    """승인 결과를 한 번 묻고 새 결과마다 알린다. 알린 건수. 닿지 못하면 ``Refuse``."""
    path = os.path.join(state_dir, NOTIFY_CURSOR)
    try:
        with open(path, encoding="utf-8") as handle:
            since = handle.read(64).strip() or None
    except OSError:
        since = None
    answer = _call(post, url, OUTCOMES_PATH, key, {"since": since}, http_timeout)
    items = answer.get("items") if isinstance(answer.get("items"), list) else []
    shown = 0
    for item in items[:20]:
        text = notify_text(item) if isinstance(item, dict) else None
        if text is not None:
            shown += 1 if show(text) else 0
    cursor = answer.get("cursor")
    if isinstance(cursor, str) and len(cursor) <= 64:
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(cursor)
    return shown


def notify_loop(
    *, url: str, key: str, state_dir: str, post: Post, show: Callable[[str], bool],
    sleep: Callable[[float], None] = time.sleep, now: Callable[[], float] = time.time,
    interval: float = NOTIFY_INTERVAL, max_seconds: float = NOTIFY_MAX_SECONDS,
) -> None:
    """한 번 알리거나 시간이 다 될 때까지 조회한다. 이미 도는 루프가 있으면 바로 끝난다."""
    lock = os.path.join(state_dir, NOTIFY_LOCK)
    os.makedirs(state_dir, mode=0o700, exist_ok=True)
    try:
        if now() - os.path.getmtime(lock) < 3 * interval + 30:
            return
    except OSError:
        pass
    end, failures = now() + max_seconds, 0
    while now() < end and failures < NOTIFY_FAILURES:
        try:
            with open(lock, "w", encoding="utf-8") as handle:
                handle.write(str(os.getpid()))  # 쓸 때마다 수정 시각이 갱신되어 살아 있음을 알린다.
            if poll_outcomes(url=url, key=key, state_dir=state_dir, post=post, show=show):
                break
            failures = 0
        except (Refuse, OSError):
            failures += 1
        sleep(interval)
    try:
        os.unlink(lock)
    except OSError:
        pass


def kick_notify(args: Sequence[str]) -> None:
    """승인 대기로 막힌 호출 뒤에 알림 루프를 백그라운드로 띄운다(실패해도 훅에는 영향 없음)."""
    null = subprocess.DEVNULL
    detach = {"creationflags": 0x08000008} if os.name == "nt" else {"start_new_session": True}
    try:
        subprocess.Popen(
            [sys.executable, "-I", "-B", os.path.abspath(__file__), "notify", *args],
            stdin=null, stdout=null, stderr=null, **detach,
        )
    except OSError:
        pass


SERVER_TZ = "Etc/UTC"


def launch_env(approved: Mapping[str, Any], inherited: Mapping[str, str]) -> dict[str, str]:
    """상속한 환경에서 위험한 변수를 빼고 승인된 환경 값을 얹는다.

    ``mint app run``이 스크립트에 넣어 준 앱 키(``MINT_APP_KEY``와 같은 값의 변수)는 그 스크립트가
    띄운 서버에 넘기지 않는다. 앱 키는 스크립트의 모델·게이트웨이 호출용이다.
    """
    app_key = inherited.get("MINT_APP_KEY")
    env = {k: v for k, v in inherited.items()
           if not ENV_DENIED.match(k) and not (app_key and v == app_key)}
    # 서버가 보는 시간대를 PC와 무관하게 고정한다. 시간대를 도구 정의에 넣는 서버(시간 서버 등)가
    # PC·운영체제마다 다른 정의를 내놓아 승인 계약과 어긋나지 않게. 승인 때 도구 정의를 받는 검사
    # 컨테이너의 시간대(Etc/UTC)와 같은 이름이어야 한다(「UTC」와 글자가 달라도 변경으로 잡힌다).
    env["TZ"] = SERVER_TZ
    env.update({str(k): str(v) for k, v in (approved.get("env") or {}).items()})
    return env


def verify_launch(approved: Mapping[str, Any], fd: int) -> None:
    """열어 둔 실행 파일과 스크립트가 승인된 계약과 같지 않으면 ``Refuse``."""
    seen = observed_contract(approved, fd)
    if seen["executable_sha256"] != approved.get("executable_sha256"):
        raise Refuse("서버 실행 파일이 승인된 계약과 다릅니다")
    if seen.get("script_sha256") != approved.get("script_sha256"):
        raise Refuse("서버 스크립트가 승인된 계약과 다릅니다")


# --- 실행 묶음(pack) 서버 -------------------------------------------------------------------
# 묶음 서버는 MINT가 준 wheel을 단말이 풀어 둔 준비 폴더에서, 조직 런타임(계약의 executable)으로
# 시작한다. 시작 때마다 런타임 경로·준비 폴더 내용 해시·시작 허가를 다시 확인한다.
_DOTTED = r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*"
PACK_ENTRY = re.compile(rf"^({_DOTTED}):([A-Za-z_][A-Za-z0-9_]*)$")
PACKS_DIR = os.path.join(KIT_DIR, "packs")
WINDOWS = os.name == "nt"  # Windows는 계약의 Windows 묶음과 이 실행기의 Python을 쓴다
WINDOWS_PACK_NONE = (
    "이 서버는 아직 Windows용 묶음이 없어 시작하지 않았습니다. 관리자에게 이 서버의 재검사를 "
    "요청하십시오(재검사가 Windows용 묶음을 만듭니다)"
)
WINDOWS_PACK_MISSING = (
    "이 서버는 의존 라이브러리에 Windows용 빌드가 없어 이 PC(Windows)에서 쓸 수 없습니다"
)
PERMITS_FILE = "permits.json"
READY_FILE = ".ready.json"
SHA256_TEXT = re.compile(r"^[0-9a-f]{64}$")
TIME_FRACTION = re.compile(r"\.(\d+)")


def parse_time(text: Any) -> float | None:
    """ISO 8601 시각(끝의 Z·소수 자리 길이 무관) -> 초. 읽지 못하면 None."""
    if not isinstance(text, str):
        return None
    fixed = TIME_FRACTION.sub(lambda m: "." + (m.group(1) + "000000")[:6], text.strip())
    try:
        moment = datetime.fromisoformat(fixed.replace("Z", "+00:00"))
    except ValueError:
        return None
    return (moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)).timestamp()  # noqa: UP017


def content_digest(files: Mapping[str, str]) -> str:
    text = json.dumps(dict(files), sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(text.encode()).hexdigest()


def _trusted(info: os.stat_result) -> bool:
    return info.st_uid == 0 and not info.st_mode & 0o022


def check_runtime(executable: str, python: str, managed: bool) -> str:
    """조직 런타임: 관리형이면 경로 전체가 root 소유·그룹/기타 쓰기 불가이고 판본이 같아야 한다."""
    real = os.path.realpath(executable)
    if managed and os.name == "posix":
        path = real
        while True:
            if not _trusted(os.stat(path)):
                raise Refuse(f"runtime path is not root-owned and closed to writes: {path}")
            parent = os.path.dirname(path)
            if parent == path:
                break
            path = parent
    probe = "import sys;print('%d.%d' % sys.version_info[:2])"
    try:
        done = subprocess.run(
            [real, "-I", "-c", probe], capture_output=True, text=True, timeout=10,
            env={k: v for k, v in os.environ.items() if k == "SystemRoot"},
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise Refuse(
            f"승인된 Python 실행 경로({executable})를 실행하지 못해 시작하지 않았습니다"
            f"({type(exc).__name__}). 해결: Python {python}을 설치해 {executable}이(가) 그 판본을 "
            "가리키게 하거나 관리자에게 이 PC의 런타임을 문의하십시오"
        ) from exc
    found = done.stdout.strip() or "?"
    if found != python:
        # 조직 런타임은 한 판본으로 고정되어 있다(묶음의 바이너리 휠이 그 판본용이다).
        # 설치할 것은 판본이고, 경로는 그 판본을 가리켜야 할 실행 경로다(실제 파일 이름이 아니다).
        raise Refuse(
            f"이 PC의 {executable}은(는) Python {found}이고 승인된 판본은 {python}이라 시작하지 "
            f"않았습니다. 해결: Python {python}을 설치해 {executable}이(가) 그 판본을 가리키게 "
            "하거나 관리자에게 이 PC의 런타임을 문의하십시오"
        )
    return real


def ready_state(folder: str, managed: bool) -> dict[str, str]:
    """준비 폴더의 파일 해시 목록. 링크·특수 파일은 거절, 관리형이면 소유·쓰기 권한도 본다."""
    found: dict[str, str] = {}
    for base, dirs, names in os.walk(folder, followlinks=False):
        for name in [*dirs, *names]:
            path = os.path.join(base, name)
            info = os.lstat(path)
            if managed and os.name == "posix" and not _trusted(info):
                raise Refuse(f"ready folder entry is not root-owned and closed to writes: {name}")
            if os.path.islink(path) or not (os.path.isdir(path) or os.path.isfile(path)):
                raise Refuse(f"ready folder holds a link or special file: {name}")
            if name in names:
                rel = os.path.relpath(path, folder).replace(os.sep, "/")
                if rel != READY_FILE:
                    found[rel] = sha256_file(path)
    return found


def pack_path_code(folder: str) -> str:
    """묶음 폴더를 맨 앞 경로로 두고 그 안의 ``.pth``도 처리하는 시작 코드(pywin32 등)."""
    return (f"import sys, site; site.addsitedir({folder!r}); sys.path.remove({folder!r}); "
            f"sys.path.insert(0, {folder!r}); ")


def verify_pack(
    server: str,
    approved: Mapping[str, Any],
    *,
    packs_dir: str,
    permits_path: str,
    managed: bool,
    now: float | None = None,
) -> dict[str, Any]:
    """묶음 계약을 시작 직전에 검증해 실제로 띄울 계약(argv·준비 폴더 반영)을 돌려준다."""
    pack = approved["pack"]
    if not isinstance(pack, Mapping):
        raise Refuse("pack contract is malformed")
    identity, entry, python = pack.get("sha256"), pack.get("entry"), pack.get("python")
    match = PACK_ENTRY.match(entry) if isinstance(entry, str) else None
    if not (isinstance(identity, str) and SHA256_TEXT.match(identity) and match and python):
        raise Refuse("pack contract is malformed")
    digest = identity  # 시작 허가는 서버의 정체성(Linux 묶음 해시)에 묶인다. 준비 폴더는 이 PC 것.
    executable = approved["executable"]
    if WINDOWS:
        # 계약의 실행 경로는 Linux 것이다. Windows는 이 실행기를 돌리는 관리형 Python을 쓴다.
        built = pack.get("windows")
        digest = built.get("sha256") if isinstance(built, Mapping) else None
        if not (isinstance(digest, str) and SHA256_TEXT.match(digest)):
            raise Refuse(WINDOWS_PACK_MISSING if isinstance(built, Mapping) else WINDOWS_PACK_NONE)
        executable = sys.executable
    runtime = check_runtime(executable, str(python), managed)
    folder = os.path.join(packs_dir, digest[:16])
    try:
        with open(os.path.join(folder, READY_FILE), encoding="utf-8") as handle:
            ready = json.load(handle)
        seen = ready_state(folder, managed)
    except (OSError, ValueError) as exc:
        raise Refuse("이 PC에 실행 묶음이 준비되지 않았습니다(mint get으로 받습니다)") from exc
    if (
        not isinstance(ready, dict) or ready.get("pack_sha256") != digest
        or ready.get("files") != seen or ready.get("content_sha256") != content_digest(seen)
    ):
        raise Refuse("준비된 실행 묶음이 승인된 묶음과 다릅니다")
    try:
        with open(permits_path, encoding="utf-8") as handle:
            permit = (json.load(handle).get("permits") or {}).get(server) or {}
    except (OSError, ValueError, AttributeError):
        permit = {}
    until = parse_time(permit.get("permit_until"))
    if permit.get("pack_sha256") != identity or until is None or until <= (now or time.time()):
        raise NoPermit("start permit is missing or expired; wait for the next report")
    module, function = match.groups()
    if function == "__main__":
        code = (
            f"{pack_path_code(folder)}import runpy; "
            f"runpy.run_module({module!r}, run_name='__main__', alter_sys=True)"
        )
    else:
        code = (
            f"{pack_path_code(folder)}from {module} import {function}; "
            f"sys.exit({function}())"
        )
    return {
        **approved, "executable": runtime,
        "argv": ["-I", "-B", "-c", code, *(approved.get("argv") or [])], "_pack_dir": folder,
        "_pack_exec": True,  # 격리가 묶음 폴더의 확장 모듈(.pyd)을 읽고 실행할 수 있어야 한다
    }


# --- npm 레지스트리 서버(3판 계약) ----------------------------------------------------------
# 승인된 ``이름@판본``의 tarball을 레지스트리에서 받아 dist.integrity(sha512)와 같을 때만 쓴다.
# 시작 때마다 받아 둔 파일을 다시 해시해 확인하고 ``npx -y --package=<tarball> <bin>``으로 시작한다.
# 한계: 의존 패키지는 npm이 잠금 파일 없이 풀므로 무결성 해시로 고정되지 않는다.
NPM_REGISTRY = "https://registry.npmjs.org"
NPM_DIR = "npm"
NPM_CACHE_SUFFIX = "-cache"  # 패키지 폴더 옆의 이 패키지 전용 npm 캐시(격리에 수정 권한)
NPM_NAME = re.compile(r"^(@[a-z0-9][a-z0-9._-]{0,100}/)?[a-z0-9][a-z0-9._-]{0,100}$")
NPM_VERSION = re.compile(
    r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$")
NPM_INTEGRITY = re.compile(r"^sha512-[A-Za-z0-9+/]{86}==$")
NPM_BIN = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$")
NPM_MAX_BYTES = 100 * 1024 * 1024


def npm_integrity(data: bytes) -> str:
    return "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode()


def npm_download(name: str, version: str) -> bytes:
    url = f"{NPM_REGISTRY}/{name}/-/{name.rsplit('/', 1)[-1]}-{version}.tgz"
    try:
        with urllib.request.urlopen(url, timeout=60) as response:  # noqa: S310 (고정 호스트)
            data = response.read(NPM_MAX_BYTES + 1)
    except (OSError, ValueError) as exc:
        raise Refuse(f"npm package cannot be downloaded ({type(exc).__name__})") from exc
    if len(data) > NPM_MAX_BYTES:
        raise Refuse("npm package is too large")
    return data


NODE_FLOOR = re.compile(r"^\s*(?:>=|\^|~)?\s*v?(\d+)(?:\.(\d+))?(?:\.(\d+))?")


def npm_node_floor(tarball: bytes) -> int | None:
    """패키지가 적은 ``engines.node``의 최소 주 판본(``||`` 갈래 중 가장 낮은 하한). 없으면 None.

    ``engines``는 권고라 주 판본만 본다(``>=20.18.1``이면 20).
    """
    import io
    import tarfile

    try:
        with tarfile.open(fileobj=io.BytesIO(tarball), mode="r:gz") as archive:
            member = archive.extractfile("package/package.json")
            spec = json.loads(member.read(1024 * 1024)).get("engines", {}).get("node")
        floors = [NODE_FLOOR.match(part) for part in str(spec).split("||")] if spec else []
        majors = [int(found[1][:4]) for found in floors if found]
        return min(majors) if majors and len(majors) == len(floors) else None
    except Exception:  # 못 읽으면 확인하지 않는다(무결성은 이미 확인했다)
        return None


def installed_node_version() -> int | None:
    """이 PC Node의 주 판본. 못 알면 None."""
    node = shutil.which("node")
    try:
        out = subprocess.run([node, "--version"], capture_output=True, text=True, timeout=3,
                             check=False).stdout if node else ""
    except (OSError, subprocess.SubprocessError):
        return None
    found = NODE_FLOOR.match(out)
    return int(found[1][:4]) if found else None


def verify_npm(
    approved: Mapping[str, Any],
    *,
    folder: str,
    download: Callable[[str, str], bytes] = npm_download,
    which: Callable[[str], str | None] = shutil.which,
    node_version: Callable[[], int | None] = installed_node_version,
) -> dict[str, Any]:
    """npm 계약을 시작 직전에 검증해 실제로 띄울 계약(받아 둔 tarball로 ``npx -y``)을 돌려준다."""
    ref = approved["npm"]
    name, version, integrity, bin_name = (
        ref.get(k) if isinstance(ref, Mapping) else None
        for k in ("name", "version", "integrity", "bin"))
    if not (isinstance(name, str) and NPM_NAME.match(name) and isinstance(version, str)
            and NPM_VERSION.match(version) and isinstance(integrity, str)
            and NPM_INTEGRITY.match(integrity) and isinstance(bin_name, str)
            and NPM_BIN.match(bin_name)):
        raise Refuse("npm contract is malformed")
    argv = [str(a) for a in approved.get("argv") or []]
    if argv[:2] != ["-y", f"{name}@{version}"]:
        raise Refuse("npm contract does not run the approved package")
    runtime = which("npx")
    if not runtime:
        raise Refuse("이 PC에 Node.js(npx)가 설치되어 있지 않습니다")
    directory = os.path.join(folder, hashlib.sha256(integrity.encode()).hexdigest()[:16])
    path = os.path.join(directory, "package.tgz")
    try:
        with open(path, "rb") as handle:
            data = handle.read(NPM_MAX_BYTES + 1)
    except OSError:
        data = b""
    if npm_integrity(data) != integrity:  # 받아 둔 것이 없거나 바뀌었으면 다시 받는다
        data = download(name, version)
        if npm_integrity(data) != integrity:
            raise Refuse("npm package differs from the approved integrity")
        try:
            os.makedirs(directory, exist_ok=True)
            temporary = path + ".tmp"
            with open(temporary, "wb") as handle:
                handle.write(data)
            os.replace(temporary, path)
            os.chmod(path, 0o444)
        except OSError as exc:
            raise Refuse(f"npm package cannot be stored ({type(exc).__name__})") from exc
    need, have = npm_node_floor(data), node_version()
    if need and have and have < need:
        raise Refuse(f"Node.js {need} 이상이 필요합니다(이 PC {have})")
    launch = ["-y", f"--package={path}", bin_name, *argv[2:]]
    # Windows의 npx는 배치 파일(npx.cmd)이고 AppContainer 안의 cmd.exe는 「Access is denied.」로
    # 끝난다(pj3 실측). 옆의 node.exe로 npm의 npx-cli.js를 바로 돌린다.
    cli = os.path.join(os.path.dirname(runtime), "node_modules", "npm", "bin", "npx-cli.js")
    node = os.path.join(os.path.dirname(runtime), "node.exe")
    env = dict(approved.get("env") or {})
    extra: dict[str, Any] = {}
    if runtime.lower().endswith((".cmd", ".bat")) and os.path.isfile(cli) and os.path.isfile(node):
        runtime, launch = node, [cli, *launch]
        # 격리 안의 LOCALAPPDATA는 시작마다 새로 생기는 격리 폴더라 의존성을 매번 다시 받는다
        # (15초쯤, AI 도구의 첫 도구 목록보다 늦다). 이 패키지 전용 npm 캐시를 두고 격리에 준다.
        # 사용자의 전체 npm 캐시(수만 파일)는 권한을 더하고 지울 때마다 하위 전체에 전파되어
        # 시작마다 20초 넘게 걸리고(pj3 실측) 다른 서버와 캐시도 나뉜다.
        cache = directory + NPM_CACHE_SUFFIX
        if "npm_config_cache" not in env:
            env["npm_config_cache"] = cache
            extra["_npm_cache"] = cache
            try:
                os.makedirs(cache, exist_ok=True)
            except OSError:
                pass
    return {**approved, **extra, "executable": runtime, "argv": launch, "_pack_dir": directory,
            "env": env}


# --- 서버 격리(Linux bubblewrap) ------------------------------------------------------------
# 승인된 실행 계약에서 격리 명령을 만든다. 네트워크는 전부 허용(any)·전부 차단(none)·선언한
# 호스트만(hosts) 중 하나이다. hosts는 격리 안에 네트워크를 두지 않고 실행기가 띄운 거름 중계로만
# 나가게 한다. Windows는 아래 AppContainer 격리를 쓰며 호스트별 거름은 하지 않는다.
SANDBOX_SYSTEM = ("/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32")
SANDBOX_ETC = (
    "/etc/ld.so.cache", "/etc/ld.so.conf", "/etc/ld.so.conf.d", "/etc/alternatives",
    "/etc/localtime",
)  # fmt: skip
SANDBOX_ETC_NET = (
    "/etc/resolv.conf", "/etc/hosts", "/etc/nsswitch.conf", "/etc/ssl", "/etc/ca-certificates",
    "/etc/pki",
)  # fmt: skip
# 패키지 실행기는 내려받은 패키지를 캐시에 두므로 실행기별 캐시 폴더(홈 기준)만 읽기·쓰기로 붙인다.
RUNNER_CACHES = {
    "npx": (".npm",), "npm": (".npm",), "yarn": (".cache/yarn", ".yarn"),
    "pnpm": (".local/share/pnpm", ".cache/pnpm", ".npm"), "bunx": (".bun", ".cache/bun"),
    "bun": (".bun", ".cache/bun"), "uvx": (".cache/uv", ".local/share/uv"),
    "uv": (".cache/uv", ".local/share/uv"), "pipx": (".local/share/pipx", ".cache/pipx"),
}  # fmt: skip
RUNNER_ARGS = {"npm": ("exec", "x"), "pnpm": ("dlx", "exec"), "yarn": ("dlx",), "bun": ("x",),
               "pipx": ("run",), "uv": ("tool",)}  # fmt: skip


class Sandbox(NamedTuple):
    """격리 정책. ``managed``이면 격리할 수 없을 때 시작하지 않는다(허용하지 않는 한)."""

    managed: bool
    allow_unsandboxed: bool = False


def sandbox_policy(folder: str = KIT_DIR) -> Sandbox:
    """설치 폴더의 상태·설정에서 격리 정책을 읽는다. 읽지 못하면 관리형(엄격)으로 본다."""

    def read(name: str) -> dict:
        try:
            with open(os.path.join(folder, name), encoding="utf-8") as handle:
                data = json.load(handle)
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    return Sandbox(
        managed=read("state.json").get("mode") != "user",
        allow_unsandboxed=read("kit.json").get("allow_unsandboxed") is True,
    )


def declares_network(contract: Mapping[str, Any]) -> bool:
    """계약이 ``network: none``을 선언하지 않았으면 네트워크를 연다(선언이 없는 이전 계약 포함)."""
    return contract.get("network") != "none"


def network_mode(contract: Mapping[str, Any]) -> str:
    """``none``(차단), ``hosts``(선언한 호스트만, 중계 경유), ``open``(제한 없음·선언 없음)."""
    declared = contract.get("network")
    return declared if declared in ("none", "hosts") else "open"


# --- 호스트 허용 목록 중계(network: hosts) ----------------------------------------------------
# 격리 안에는 네트워크가 없다(빈 이름공간). 실행기가 유닉스 소켓에 HTTP 프록시를 열고, 그 소켓을
# 격리 안에 붙인 뒤 격리 안의 작은 전달기가 루프백의 포트로 이어 준다. 프록시 환경 변수를
# 무시하는 클라이언트는 어디에도 닿지 못한다(닫힌 채로 실패한다).
EGRESS_PORT = 3128
LOOPBACK = ".".join(("127", "0", "0", "1"))
EGRESS_MOUNT = "/run/mint-egress"
EGRESS_SOCKET = "proxy.sock"
EGRESS_HEAD_MAX = 64 * 1024
EGRESS_FORWARDER = r"""
import os, socket, sys, threading
path, port = sys.argv[1], int(sys.argv[2])
srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind((sys.argv[3], port))
srv.listen(128)
if os.fork():
    srv.close()
    os.execv(sys.argv[4], sys.argv[4:])
null = os.open(os.devnull, os.O_RDWR)
for fd in (0, 1, 2):
    os.dup2(null, fd)
def pump(a, b):
    try:
        while True:
            data = a.recv(65536)
            if not data:
                break
            b.sendall(data)
    except OSError:
        pass
    try:
        b.shutdown(socket.SHUT_WR)
    except OSError:
        pass
def serve(c):
    u = socket.socket(socket.AF_UNIX)
    try:
        u.connect(path)
    except OSError:
        c.close()
        return
    back = threading.Thread(target=pump, args=(u, c), daemon=True)
    back.start()
    pump(c, u)
    back.join()
    c.close()
    u.close()
while True:
    conn, _ = srv.accept()
    threading.Thread(target=serve, args=(conn,), daemon=True).start()
"""


def _literal(host: str) -> Any:
    """주소 글자면 ``ip_address``, 이름이면 None. 대괄호와 IPv4 매핑 표기를 풀어 비교한다."""
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return None
    return ip.ipv4_mapped or ip if ip.version == 6 else ip


def _norm_host(host: str) -> str:
    ip = _literal(host)
    return str(ip) if ip else host.strip("[]").lower().rstrip(".")


def split_entry(entry: str) -> tuple[str, int | None]:
    """``호스트[:포트]`` 항목을 (정규화한 호스트, 포트 또는 None)으로 나눈다."""
    if entry.startswith("["):
        host, _, rest = entry.partition("]")
        host, port = host + "]", rest[1:]
    else:
        host, _, port = entry.partition(":")
    host = host.lower() if host.startswith("*.") else _norm_host(host)
    return host, int(port) if port else None


def host_matches(entries: Sequence[str], host: str, port: int) -> bool:
    """선언한 항목 중 하나가 (이름, 포트)와 맞는가. ``*.도메인``은 하위 이름만 맞는다."""
    name = _norm_host(host)
    literal = _literal(name) is not None
    for entry in entries:
        want, want_port = split_entry(entry)
        if want_port is not None and want_port != port:
            continue
        if want.startswith("*."):
            if not literal and name.endswith(want[1:]):
                return True
        elif want == name:
            return True
    return False


def default_resolve(host: str, port: int) -> list[str]:
    return [item[4][0] for item in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)]


def egress_verdict(
    entries: Sequence[str],
    host: str,
    port: int,
    resolve: Callable[[str, int], list[str]] = default_resolve,
) -> tuple[str | None, str]:
    """(접속할 주소 또는 None, 사유). 선언하지 않은 이름은 이름 해석도 하지 않는다.

    선언한 호스트가 사설·루프백·링크 로컬 주소로만 풀리면 거절한다. 선언한 호스트 자체가 그런
    주소 글자이면 그 주소만 허용한다.
    """
    if not host_matches(entries, host, port):
        return None, "host not declared"
    name = _norm_host(host)
    literal = _literal(name)
    try:
        found = [str(literal)] if literal else resolve(name, port)
    except OSError:
        return None, "name did not resolve"
    for text in found:
        ip = _literal(text.split("%")[0])
        if ip is not None and (ip.is_global or ip == literal):
            return str(ip), "ok"
    return None, "address is not public" if found else "name did not resolve"


def proxy_env() -> dict[str, str]:
    """서버가 프록시를 쓰게 하는 환경 변수(계약·상속값을 덮는다; 우회 목록은 비운다)."""
    url = f"http://{LOOPBACK}:{EGRESS_PORT}"
    env = {"NO_PROXY": "", "no_proxy": ""}
    for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
        env[key] = env[key.lower()] = url
    return env


def sandbox_python() -> str:
    """격리 안에서 전달기를 돌릴 파이썬(시스템 폴더에 있는 것). 없으면 시작하지 않는다."""
    for path in ("/usr/bin/python3", sys.executable):
        if path and os.path.exists(path) and any(_under(path, base) for base in SANDBOX_SYSTEM):
            return path
    raise Refuse("격리 안에서 쓸 시스템 파이썬을 찾지 못해 호스트 허용 서버를 시작하지 않았습니다.")


def _denied(host: str) -> bytes:
    body = f"반출 허용 목록에 없는 주소입니다: {host}".encode()
    head = (
        "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain; charset=utf-8\r\n"
        f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
    )
    return head.encode() + body
_BAD = b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
_BAD_GATEWAY = b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
_TIMEOUT = asyncio.TimeoutError  # noqa: UP041 (3.9·3.10에서는 내장 TimeoutError와 다르다)
_HOP = (b"proxy-connection", b"proxy-authorization", b"connection")


class EgressProxy:
    """선언한 호스트로만 CONNECT·``http://`` 요청을 잇는 프록시(유닉스 소켓, 표준 라이브러리만).

    이름 해석은 프록시가 하고 확인한 주소로만 접속한다. 판정마다 한 줄 기록하고 거절을 센다.
    """

    def __init__(
        self,
        entries: Sequence[str],
        path: str,
        resolve: Callable[[str, int], list[str]] = default_resolve,
        log: Callable[[str], None] | None = None,
        on_refuse: Callable[[int], None] | None = None,
    ) -> None:
        self.entries, self.path, self.resolve = list(entries), path, resolve
        self.log = log or (lambda line: sys.stderr.write(line + "\n"))
        self.on_refuse = on_refuse
        self.allowed = self.refused = 0
        self.loop: asyncio.AbstractEventLoop | None = None

    def start(self) -> None:
        ready: threading.Event = threading.Event()
        failed: list[Exception] = []

        def run() -> None:
            self.loop = asyncio.new_event_loop()
            asyncio.set_event_loop(self.loop)
            try:
                self.loop.run_until_complete(
                    asyncio.start_unix_server(self.handle, self.path, limit=EGRESS_HEAD_MAX)
                )
                os.chmod(self.path, 0o600)
            except Exception as exc:  # 열지 못하면 서버를 시작하지 않는다
                failed.append(exc)
                ready.set()
                return
            ready.set()
            self.loop.run_forever()

        threading.Thread(target=run, daemon=True).start()
        if not ready.wait(10) or failed:
            raise Refuse("호스트 허용 목록 중계를 열지 못해 서버를 시작하지 않았습니다.")

    def stop(self) -> None:
        if self.loop is not None:
            self.loop.call_soon_threadsafe(self.loop.stop)

    def _decide(self, host: str, port: int, ok: bool, reason: str) -> None:
        if not ok:
            self.log(f"반출 허용 목록에 없는 주소입니다: {host}")
        self.log(f"mint-egress {'allow' if ok else 'refuse'} {host}:{port} ({reason})")
        if ok:
            self.allowed += 1
        else:
            self.refused += 1
            if self.on_refuse:
                self.on_refuse(self.refused)

    @staticmethod
    def parse(head: bytes) -> tuple[str, int, str | None, list[bytes]]:
        """(호스트, 포트, 서버에 보낼 첫 줄 또는 None(CONNECT), 나머지 머리글 줄)."""
        first, _, rest = head.partition(b"\r\n")
        method, target, version = first.decode("latin-1").split(" ")
        lines = [x for x in rest.split(b"\r\n") if x]
        if method.upper() == "CONNECT":
            host, _, port = target.rpartition(":")
            return host.strip("[]"), int(port), None, lines
        url = urllib.parse.urlsplit(target)
        if url.scheme != "http" or not url.hostname:
            raise ValueError("only http:// absolute URLs")
        path = (url.path or "/") + (f"?{url.query}" if url.query else "")
        return url.hostname, url.port or 80, f"{method} {path} {version}", lines

    @staticmethod
    async def _pipe(source: asyncio.StreamReader, sink: asyncio.StreamWriter) -> None:
        try:
            while True:
                data = await source.read(65536)
                if not data:
                    break
                sink.write(data)
                await sink.drain()
            if sink.can_write_eof():
                sink.write_eof()
        except OSError:
            pass

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        upstream = None
        try:
            try:
                head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 30)
                host, port, first, lines = self.parse(head[:-4])
            except (ValueError, OSError, asyncio.IncompleteReadError, asyncio.LimitOverrunError,
                    _TIMEOUT):  # fmt: skip
                writer.write(_BAD)
                return
            loop = asyncio.get_running_loop()
            addr, reason = await loop.run_in_executor(
                None, egress_verdict, self.entries, host, port, self.resolve
            )
            self._decide(host, port, addr is not None, reason)
            if addr is None:
                writer.write(_denied(host))
                return
            try:
                upstream = await asyncio.wait_for(asyncio.open_connection(addr, port), 15)
            except (_TIMEOUT, OSError):
                writer.write(_BAD_GATEWAY)
                return
            up_reader, up_writer = upstream
            if first is None:
                writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            else:
                keep = [x for x in lines if x.split(b":")[0].strip().lower() not in _HOP]
                out = [first.encode("latin-1"), *keep, b"Connection: close"]
                up_writer.write(b"\r\n".join(out) + b"\r\n\r\n")
            await writer.drain()
            await asyncio.gather(self._pipe(reader, up_writer), self._pipe(up_reader, writer))
        except OSError:
            pass
        finally:
            writer.close()
            if upstream is not None:
                upstream[1].close()


def runner_caches(contract: Mapping[str, Any], home: str) -> list[str]:
    """패키지 실행기(npx·uvx·pipx run 등)면 그 실행기의 캐시 폴더(홈의 다른 것은 붙이지 않는다)."""
    name = re.sub(r"\.(exe|cmd|bat)$", "", posixpath.basename(str(contract["executable"])).lower())
    first = (contract.get("argv") or [""])[:1]
    needs = RUNNER_ARGS.get(name)
    if name not in RUNNER_CACHES or (needs and (not first or first[0] not in needs)):
        return []
    return [posixpath.join(home, rel) for rel in RUNNER_CACHES[name]] if home else []


def _under(path: str, base: str) -> bool:
    return path == base or path.startswith(base.rstrip("/") + "/")


def _runtime_dir(path: str, home: str) -> str:
    """실행 파일이 쓰는 묶음 폴더(``<접두>/bin/x``의 접두). 너무 넓으면 파일 하나만."""
    prefix = posixpath.dirname(posixpath.dirname(path))
    broad = prefix.count("/") < 2 or _under(home, prefix) or prefix in ("/opt", "/srv", "/mnt")
    return path if broad else prefix


def link_chain(path: str) -> list[str]:
    """실행 파일에서 심볼릭 링크를 따라간 경로들(처음 경로, 각 단계의 대상, 최종 실제 경로)."""
    if os.name != "posix":
        return [path]
    chain = [path]
    for _ in range(8):
        if not os.path.islink(chain[-1]):
            break
        target = os.readlink(chain[-1])
        chain.append(posixpath.normpath(posixpath.join(posixpath.dirname(chain[-1]), target)))
    return [*chain, os.path.realpath(path)]


def sandbox_mounts(approved: Mapping[str, Any], home: str) -> list[tuple[str, str]]:
    """격리 안에 붙일 (경로, ro|rw). 상위 경로가 먼저 오도록 정렬한다."""
    executable = approved["executable"]
    found: dict[str, str] = {}

    def add(path: str, mode: str) -> None:
        if posixpath.isabs(path) and not any(_under(path, s) for s in SANDBOX_SYSTEM):
            if found.get(path) != "rw":
                found[path] = mode

    for path in dict.fromkeys(link_chain(executable)):
        add(_runtime_dir(path, home), "ro")
    if approved.get("_pack_dir"):
        add(approved["_pack_dir"], "ro")
    script = script_path(approved)
    if script:
        folder = posixpath.dirname(script)
        add(script if folder.count("/") < 2 or _under(home, folder) else folder, "ro")
    if approved.get("cwd"):
        add(approved["cwd"], "ro")
    for cache in runner_caches(approved, home):
        add(cache, "rw")
    for entry in approved.get("file_access") or ():
        add(entry["path"], "rw" if entry.get("mode") == "rw" else "ro")
    ordered = sorted(found.items(), key=lambda item: (item[0].count("/"), item[0]))
    kept: list[tuple[str, str]] = []
    for path, mode in ordered:  # 상위 경로가 같은 권한으로 이미 붙었으면 건너뛴다.
        if not any(_under(path, base) and m == mode for base, m in kept if base != path):
            kept.append((path, mode))
    return kept


def bwrap_args(
    approved: Mapping[str, Any],
    argv: Sequence[str],
    home: str,
    bwrap: str = "bwrap",
    egress_dir: str | None = None,
    python: str | None = None,
) -> list[str]:
    """계약에서 만든 bubblewrap 명령. 시스템 폴더·계약 경로만 붙고, 선언하지 않은 경로는 없다.

    ``network: hosts``이면 네트워크를 공유하지 않고 중계 소켓이 든 ``egress_dir``을 붙여 격리 안의
    전달기로 서버를 감싼다(``egress_dir``이 없으면 만들 수 없으므로 ``Refuse``).
    """
    net = network_mode(approved)
    network = declares_network(approved)
    if net == "hosts" and not egress_dir:
        raise Refuse("호스트 허용 목록 중계가 없어 서버를 시작하지 않았습니다.")
    args = [bwrap, "--unshare-all", "--die-with-parent", "--new-session"]
    if net == "open":
        args.append("--share-net")
    args += ["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp"]
    for path in (*SANDBOX_SYSTEM, *SANDBOX_ETC, *(SANDBOX_ETC_NET if network else ())):
        args += ["--ro-bind-try", path, path]
    if home and home != "/" and not any(_under(home, s) for s in SANDBOX_SYSTEM):
        args += ["--tmpfs", home]  # 홈은 비어 있는 임시 폴더. 선언한 경로만 그 위에 붙는다.
    for path, mode in sandbox_mounts(approved, home):
        args += ["--bind-try" if mode == "rw" else "--ro-bind-try", path, path]
    command = [approved["executable"], *argv[1:]]
    if net == "hosts" and egress_dir:
        args += ["--ro-bind", egress_dir, EGRESS_MOUNT]
        command = [
            python or sandbox_python(), "-I", "-c", EGRESS_FORWARDER,
            f"{EGRESS_MOUNT}/{EGRESS_SOCKET}", str(EGRESS_PORT), LOOPBACK, *command,
        ]  # fmt: skip
    args += ["--chdir", approved.get("cwd") or "/", "--", *command]
    return args


def bwrap_ready(bwrap: str) -> bool:
    """이 단말에서 bubblewrap이 실제로 격리를 만들 수 있는가(사용자 이름공간이 막혀 있으면 거짓)."""
    probe = [bwrap, "--unshare-all", "--ro-bind", "/", "/", "--dev", "/dev", "--", "/bin/true"]
    try:
        return subprocess.run(probe, capture_output=True, timeout=10).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


# --- 서버 격리(Windows AppContainer) --------------------------------------------------------
# 서버를 시작할 때마다 AppContainer 프로필을 만들고(이름에 실행기 PID가 든다), 그 SID에 선언한
# 경로와 실행 파일 폴더·패키지 실행기 캐시의 접근 권한(ACE)을 더한 뒤 서버를 시작한다. 서버가
# 끝나면 ACE와 프로필을 지우고, 실행기가 죽어 남은 것은 다음 시작 때 정리한다. 서버는 작업 개체에
# 들어가므로 실행기가 끝나면 함께 끝난다. 네트워크는 ``none``이면 기능이 없고, ``hosts``이면
# ``internetClient``에 방화벽 규칙을 더해(아래 「호스트 허용 목록 집행」) 선언한 호스트로만 나가게
# 하며(규칙을 못 걸면 시작하지 않고 기록과 출력에 ``egress_unfiltered``), 그 밖에는
# ``internetClient``·``privateNetworkClientServer``를 준다. 한계: AppContainer의 루프백(localhost)
# 차단은 기본값이고 이 실행기는 시스템 설정을 바꾸지 않으므로, 선언이 ``any``여도 같은 단말의 로컬
# 수신기에는 닿지 못한다.
WIN_SYSTEM_ENV = ("SystemRoot", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432")
WIN_CAPS = {"internetClient": "S-1-15-3-1", "privateNetworkClientServer": "S-1-15-3-3"}
WIN_RUNNER_CACHES = {
    "npx": ("AppData/Roaming/npm", "AppData/Local/npm-cache"),
    "npm": ("AppData/Roaming/npm", "AppData/Local/npm-cache"),
    "yarn": ("AppData/Local/Yarn", ".yarn"),
    "pnpm": ("AppData/Local/pnpm", "AppData/Local/pnpm-cache"),
    "bunx": (".bun",), "bun": (".bun",),
    "uvx": ("AppData/Local/uv", "AppData/Roaming/uv"),
    "uv": ("AppData/Local/uv", "AppData/Roaming/uv"),
    "pipx": (".local/pipx", "AppData/Local/pipx"),
}  # fmt: skip
ACL_TRACK = "appcontainer"
APPCONTAINER_MAPPINGS = (
    r"Software\Classes\Local Settings\Software\Microsoft\Windows"
    r"\CurrentVersion\AppContainer\Mappings"
)
EGRESS_UNFILTERED_LINE = (
    "mint-egress unfiltered: 허용 호스트 목록을 집행하지 못해 시작하지 않음"
)
EGRESS_FILTERED_LINE = "mint-egress firewall: 선언한 호스트 밖 주소는 방화벽이 막음"
ALREADY_EXISTS = 0x800700B7
WIN_RANK = {"R": 0, "RX": 1, "M": 2}


class SandboxUnavailable(Exception):
    """AppContainer를 만들거나 그 안에서 시작하지 못했다(서버는 아직 시작되지 않았다)."""


def win_capabilities(contract: Mapping[str, Any]) -> list[str]:
    """계약의 네트워크 선언에서 AppContainer 기능 SID. ``none``이면 없다.

    ``hosts``는 AppContainer가 실행기의 루프백 중계에 닿지 못하므로 사설망 기능 없이
    ``internetClient``만 주고, 선언한 호스트 밖은 방화벽 규칙이 막는다(못 걸면 시작하지 않음).
    """
    mode = network_mode(contract)
    if mode == "none":
        return []
    if mode == "hosts":
        return [WIN_CAPS["internetClient"]]
    return list(WIN_CAPS.values())


def _wunder(path: str, base: str) -> bool:
    path, base = ntpath.normcase(ntpath.normpath(path)), ntpath.normcase(ntpath.normpath(base))
    return path == base or path.startswith(base.rstrip("\\") + "\\")


def win_runner_caches(contract: Mapping[str, Any], home: str) -> list[str]:
    name = re.sub(r"\.(exe|cmd|bat)$", "", ntpath.basename(str(contract["executable"])).lower())
    if contract.get("npm") is not None:  # node.exe로 바로 돌려도 npx 캐시를 쓴다
        name = "npx"
    first = (contract.get("argv") or [""])[:1]
    needs = RUNNER_ARGS.get(name)
    if name not in WIN_RUNNER_CACHES or (needs and (not first or first[0] not in needs)):
        return []
    join = ntpath.join
    return [ntpath.normpath(join(home, rel)) for rel in WIN_RUNNER_CACHES[name]] if home else []


# AppContainer 안의 Node는 ``fs.promises.realpath``·``realpathSync.native``
# (GetFinalPathNameByHandle, 드라이브 이름 조회)가 접근 거부(EPERM)로 끝난다.
# 폴더 권한과 무관해 허용 폴더 안의 파일도 같다.
# 서버를 시작할 때 이 호출만 EPERM이면 접근 거부 없이 도는 JS 구현(``realpathSync``)으로 되돌리는
# 파일 하나를 미리 불러온다. 격리 권한은 그대로이고 경로 해석 방법만 바뀐다.
WIN_NODE_REALPATH = (
    "import fs from'node:fs';const p=fs.promises,r=p.realpath,s=fs.realpathSync;"
    "const b=e=>e&&e.code==='EPERM'&&e.syscall==='realpath';"
    "p.realpath=async(a,o)=>{try{return await r.call(p,a,o)}"
    "catch(e){if(b(e))return s(a,o);throw e}};"
    "const n=s.native;s.native=(a,o)=>{try{return n(a,o)}catch(e){if(b(e))return s(a,o);throw e}};"
    "const m=fs.realpath.native;fs.realpath.native=(a,...x)=>{const c=x.pop();"
    "m(a,...x,(e,v)=>{if(b(e)){try{return c(null,s(a,x[0]))}catch(f){return c(f)}}c(e,v)})}"
)
# NODE_OPTIONS의 --import는 20.6부터다. 주 판본만 알아 20.0~20.5에서 서버가 시작되지 않을 수
# 있으므로 21부터 넣는다(20에서는 전처럼 EPERM이 남는다).
WIN_NODE_IMPORT_FLOOR = 21


def win_node_options(
    approved: Mapping[str, Any], node_major: int | None, current: str = ""
) -> str | None:
    """npm 서버(Node)의 NODE_OPTIONS에 realpath 되돌리기를 더한 값. 해당이 없으면 None."""
    if approved.get("npm") is None or not node_major or node_major < WIN_NODE_IMPORT_FLOOR:
        return None
    flag = "--import=data:text/javascript," + urllib.parse.quote(WIN_NODE_REALPATH, safe="")
    return f"{current} {flag}".strip()


def win_grants(
    approved: Mapping[str, Any],
    home: str,
    environ: Mapping[str, str],
    *,
    exists: Callable[[str], bool] = os.path.exists,
    real: Callable[[str], str] = os.path.realpath,
    read_text: Callable[[str], str] | None = None,
    make: Callable[[str], None] = lambda path: os.makedirs(path, exist_ok=True),
) -> list[tuple[str, str, bool]]:
    """AppContainer에 줄 (경로, 권한, 선언한 경로인가). 권한은 ``R``읽기·``RX``읽고 실행·``M``수정.

    상위 폴더가 같거나 더 센 권한으로 이미 있으면 건너뛴다. 시스템 폴더(Windows·Program Files)는
    이미 읽을 수 있고 쓸 수 없으므로 선언하지 않은 경로에서는 뺀다. 없는 경로는 붙이지 않는다.
    """
    found: dict[str, tuple[str, str, bool]] = {}
    system = [environ[k] for k in WIN_SYSTEM_ENV if environ.get(k)]

    def add(path: str, mode: str, declared: bool = False) -> None:
        if not path or not ntpath.isabs(path) or not exists(path):
            return
        if not declared and any(_wunder(path, base) for base in system):
            return
        key = ntpath.normcase(ntpath.normpath(path))
        old = found.get(key)
        if old is None or WIN_RANK[mode] > WIN_RANK[old[1]]:
            found[key] = (ntpath.normpath(path), mode, declared or bool(old and old[2]))
        elif declared:
            found[key] = (*old[:2], True)

    folder = ntpath.dirname(real(approved["executable"]))
    add(folder, "RX")
    try:  # 가상 환경이면 그 바탕 인터프리터 폴더도 읽어야 한다.
        cfg = ntpath.join(ntpath.dirname(folder), "pyvenv.cfg")
        text = read_text(cfg) if read_text else open(cfg, encoding="utf-8").read()
        add(ntpath.dirname(folder), "RX")  # 환경 안의 패키지(.pyd 등)도 읽고 실행해야 한다.
        for line in text.splitlines():
            if line.lower().startswith("home") and "=" in line:
                add(line.split("=", 1)[1].strip(), "RX")
    except OSError:
        pass
    script = script_path(approved)
    if script:
        add(ntpath.dirname(script), "R")
    if approved.get("cwd"):
        add(approved["cwd"], "R")
    if approved.get("_pack_dir"):  # 받아 둔 묶음: tarball은 읽기, wheel은 .pyd 때문에 실행도
        add(approved["_pack_dir"], "RX" if approved.get("_pack_exec") else "R")
    own = approved.get("_npm_cache")  # 전용 캐시가 있으면 사용자의 공용 npm 캐시는 주지 않는다
    shared = [c for c in win_runner_caches(approved, home)
              if not (own and ntpath.basename(c).lower() == "npm-cache")]
    for cache in [*([own] if own else []), *shared]:
        if not exists(cache):  # 처음 쓰는 PC에는 실행기 캐시가 아직 없다(없으면 권한을 못 준다)
            try:
                make(cache)
            except OSError:
                pass
        add(cache, "M")
    for entry in approved.get("file_access") or ():
        add(str(entry["path"]), "M" if entry.get("mode") == "rw" else "R", True)
    kept = []
    for key, item in sorted(found.items(), key=lambda kv: kv[0].count("\\")):
        covered = any(
            _wunder(key, base) and WIN_RANK[other[1]] >= WIN_RANK[item[1]]
            for base, other in found.items()
            if base != key
        )
        if not covered:
            kept.append(item)
    return kept


def icacls_args(path: str, sid: str, mode: str | None, directory: bool) -> list[str]:
    """``mode``가 있으면 그 SID에 권한을 더하고, 없으면 그 SID의 항목을 지우는 icacls 명령."""
    if mode is None:
        return ["icacls", path, "/remove", "*" + sid, "/Q"]
    flags = "(OI)(CI)" if directory else ""
    return ["icacls", path, "/grant", f"*{sid}:{flags}({mode})", "/Q"]


ACL_MUTEX = "Global\\MintAppContainerAcl"


class _acl_lock:  # noqa: N801 (with 문에 쓰는 이름 있는 뮤텍스)
    """접근 권한(ACE) 변경을 단말 전체에서 한 번에 하나씩 하게 한다.

    같은 폴더의 권한을 두 실행기가 동시에 고치면 한쪽의 변경이 덮어써져 서버가 파일을 못 읽는다
    (하니스가 서버 여러 개를 한꺼번에 시작할 때 생긴다). 뮤텍스를 못 만들면 잠그지 않는다.
    """

    def __enter__(self) -> None:
        self.handle = None
        if os.name != "nt":
            return
        import ctypes

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateMutexW.restype = ctypes.c_void_p
        k32.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_wchar_p]
        k32.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
        handle = k32.CreateMutexW(None, 0, ACL_MUTEX)
        if handle:
            k32.WaitForSingleObject(handle, 120_000)  # 버려진 뮤텍스(0x80)도 얻은 것으로 본다
            self.handle = handle

    def __exit__(self, *exc: object) -> None:
        if self.handle:
            import ctypes

            k32 = ctypes.WinDLL("kernel32")
            k32.ReleaseMutex.argtypes = [ctypes.c_void_p]
            k32.CloseHandle.argtypes = [ctypes.c_void_p]
            k32.ReleaseMutex(self.handle)
            k32.CloseHandle(self.handle)


def _icacls(args: Sequence[str]) -> bool:
    try:
        with _acl_lock():
            return subprocess.run(args, capture_output=True, timeout=300).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _win_api():
    """ctypes 함수 묶음. Windows 8 이상이 아니면 ``SandboxUnavailable``."""
    if os.name != "nt":
        raise SandboxUnavailable("not Windows")
    import ctypes
    from ctypes import wintypes as w

    class SidAttr(ctypes.Structure):
        _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", w.DWORD)]

    class SecCaps(ctypes.Structure):
        _fields_ = [("AppContainerSid", ctypes.c_void_p), ("Capabilities", ctypes.c_void_p),
                    ("CapabilityCount", w.DWORD), ("Reserved", w.DWORD)]  # fmt: skip

    class StartupInfo(ctypes.Structure):
        _fields_ = [
            ("cb", w.DWORD), ("lpReserved", w.LPWSTR), ("lpDesktop", w.LPWSTR),
            ("lpTitle", w.LPWSTR), ("dwX", w.DWORD), ("dwY", w.DWORD), ("dwXSize", w.DWORD),
            ("dwYSize", w.DWORD), ("dwXCountChars", w.DWORD), ("dwYCountChars", w.DWORD),
            ("dwFillAttribute", w.DWORD), ("dwFlags", w.DWORD), ("wShowWindow", w.WORD),
            ("cbReserved2", w.WORD), ("lpReserved2", ctypes.c_void_p),
            ("hStdInput", ctypes.c_void_p), ("hStdOutput", ctypes.c_void_p),
            ("hStdError", ctypes.c_void_p), ("lpAttributeList", ctypes.c_void_p),
        ]  # fmt: skip

    class ProcInfo(ctypes.Structure):
        _fields_ = [("hProcess", ctypes.c_void_p), ("hThread", ctypes.c_void_p),
                    ("dwProcessId", w.DWORD), ("dwThreadId", w.DWORD)]  # fmt: skip

    class JobLimits(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64), ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", w.DWORD), ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", w.DWORD),
            ("Affinity", ctypes.c_size_t), ("PriorityClass", w.DWORD),
            ("SchedulingClass", w.DWORD), ("IoCounters", ctypes.c_uint64 * 6),
            ("ProcessMemoryLimit", ctypes.c_size_t), ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t), ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]  # fmt: skip

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    adv = ctypes.WinDLL("advapi32", use_last_error=True)
    userenv = ctypes.WinDLL("userenv")
    if not hasattr(userenv, "CreateAppContainerProfile"):
        raise SandboxUnavailable("AppContainer API missing")
    vp, ws, size = ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_size_t
    k32.OpenProcess.restype = vp
    k32.OpenProcess.argtypes = [w.DWORD, w.BOOL, w.DWORD]
    k32.CloseHandle.argtypes = [vp]
    k32.GetProcessTimes.argtypes = [vp, vp, vp, vp, vp]
    k32.GetExitCodeProcess.argtypes = [vp, vp]
    k32.CreateJobObjectW.restype = vp
    k32.CreateJobObjectW.argtypes = [vp, ws]
    k32.SetInformationJobObject.argtypes = [vp, ctypes.c_int, vp, w.DWORD]
    k32.AssignProcessToJobObject.argtypes = [vp, vp]
    k32.InitializeProcThreadAttributeList.argtypes = [vp, w.DWORD, w.DWORD, vp]
    k32.UpdateProcThreadAttribute.argtypes = [vp, w.DWORD, size, vp, size, vp, vp]
    k32.DeleteProcThreadAttributeList.argtypes = [vp]
    k32.CreateProcessW.argtypes = [ws, ws, vp, vp, w.BOOL, w.DWORD, vp, ws, vp, vp]
    k32.ResumeThread.argtypes = [vp]
    k32.TerminateProcess.argtypes = [vp, w.UINT]
    k32.WaitForSingleObject.argtypes = [vp, w.DWORD]
    k32.LocalFree.argtypes = [vp]
    adv.ConvertStringSidToSidW.argtypes = [ws, vp]
    adv.ConvertSidToStringSidW.argtypes = [vp, vp]
    userenv.CreateAppContainerProfile.argtypes = [ws, ws, ws, vp, w.DWORD, vp]
    userenv.DeriveAppContainerSidFromAppContainerName.argtypes = [ws, vp]
    userenv.DeleteAppContainerProfile.argtypes = [ws]
    userenv.GetAppContainerFolderPath.argtypes = [ws, vp]
    return ctypes, k32, adv, userenv, (SidAttr, SecCaps, StartupInfo, ProcInfo, JobLimits)


def _win_proc_start(pid: int) -> str | None:
    """Windows 프로세스 생성 시각(FILETIME). 보고기의 ``StartTime.ToFileTimeUtc()``와 같은 값."""
    try:
        ctypes, k32, *_ = _win_api()
    except SandboxUnavailable:
        return None
    handle = k32.OpenProcess(0x1000, False, int(pid))  # PROCESS_QUERY_LIMITED_INFORMATION
    if not handle:
        return None
    try:
        code = ctypes.c_uint32()
        if not k32.GetExitCodeProcess(handle, ctypes.byref(code)) or code.value != 259:
            return None  # 끝난 프로세스(남은 핸들 때문에 개체만 남은 경우 포함)
        times = (ctypes.c_uint64 * 4)()
        found = k32.GetProcessTimes(
            ctypes.c_void_p(handle), *[ctypes.byref(times, 8 * i) for i in range(4)]
        )
        return str(times[0]) if found else None
    finally:
        k32.CloseHandle(handle)


def private_desktop(sid: str) -> tuple[str, list[Any]] | None:
    """세션 0(원격 셸·서비스)에서 AppContainer가 쓸 전용 창 스테이션·데스크톱(이름, 닫을 핸들).

    세션 0에서 시작한 AppContainer는 부모의 창 스테이션에 닿지 못해 user32를 쓰는 라이브러리
    (OpenSSL·ctypes·ssl)의 초기화가 실패한다. 이 SID와 실행 계정만 쓰는 스테이션을 만들어
    서버가 그 데스크톱에서 시작하게 한다. 대화형 세션(1 이상)은 기본 데스크톱을 쓰므로 None.
    만들지 못해도 None(기본 동작)이다.
    """
    if os.name != "nt":
        return None
    import ctypes
    from ctypes import wintypes as w

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    sessions = w.DWORD()
    if not k32.ProcessIdToSessionId(os.getpid(), ctypes.byref(sessions)) or sessions.value:
        return None
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    adv = ctypes.WinDLL("advapi32", use_last_error=True)
    vp = ctypes.c_void_p

    class Attrs(ctypes.Structure):
        _fields_ = [("n", w.DWORD), ("sd", vp), ("inherit", w.BOOL)]

    user32.CreateWindowStationW.restype = vp
    user32.CreateWindowStationW.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, vp]
    user32.CreateDesktopW.restype = vp
    user32.CreateDesktopW.argtypes = [w.LPCWSTR, w.LPCWSTR, vp, w.DWORD, w.DWORD, vp]
    user32.GetProcessWindowStation.restype = vp
    user32.SetProcessWindowStation.argtypes = [vp]
    user32.CloseWindowStation.argtypes = [vp]
    user32.CloseDesktop.argtypes = [vp]
    adv.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [w.LPCWSTR, w.DWORD, vp, vp]
    descriptor = vp()
    # 소유자(만든 실행기)·SYSTEM·이 AppContainer만 모든 권한을 가진다.
    sddl = f"D:(A;;GA;;;OW)(A;;GA;;;SY)(A;;GA;;;{sid})"
    if not adv.ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl, 1, ctypes.byref(descriptor), None
    ):
        return None
    attrs = Attrs(ctypes.sizeof(Attrs), descriptor, False)
    name = f"mint-ws-{os.getpid()}"
    station = desktop = None
    previous = user32.GetProcessWindowStation()
    try:
        station = user32.CreateWindowStationW(name, 0, 0x10000000, ctypes.byref(attrs))
        if station and user32.SetProcessWindowStation(station):
            desktop = user32.CreateDesktopW("mint", None, None, 0, 0x10000000, ctypes.byref(attrs))
    finally:
        if previous:
            user32.SetProcessWindowStation(previous)
        k32.LocalFree.argtypes = [vp]
        k32.LocalFree(descriptor)
    if desktop:
        return name + "\\mint", [desktop, station]
    if station:
        user32.CloseWindowStation(station)
    return None


def _close_private_desktop(handles: Sequence[Any]) -> None:
    if os.name != "nt" or not handles:
        return
    import ctypes

    user32 = ctypes.WinDLL("user32")
    user32.CloseDesktop.argtypes = [ctypes.c_void_p]
    user32.CloseWindowStation.argtypes = [ctypes.c_void_p]
    desktop, station = handles
    user32.CloseDesktop(desktop)
    user32.CloseWindowStation(station)


def appcontainer_ready() -> bool:
    """이 단말에서 AppContainer API를 쓸 수 있는가(Windows 8 이상)."""
    try:
        _win_api()
    except SandboxUnavailable:
        return False
    return True


def _track_dir(state_dir: str | None) -> str | None:
    return os.path.join(os.path.expanduser(state_dir), ACL_TRACK) if state_dir else None


def _revoke(record: Mapping[str, Any]) -> None:
    if record.get("net") and PROFILE_NAME.match(str(record.get("profile"))):
        net_ask(KIT_DIR, {"op": "drop", "profile": record["profile"]})
    for path in record.get("paths") or ():
        _icacls(icacls_args(path, record["sid"], None, False))
    if record.get("profile") and os.name == "nt":
        try:
            _win_api()[3].DeleteAppContainerProfile(record["profile"])
        except SandboxUnavailable:
            pass


def stale_profiles() -> list[str]:
    """이 계정에 남은 ``mint.`` AppContainer 프로필 중 이름 끝의 PID(실행기)가 이미 끝난 것."""
    if os.name != "nt":
        return []
    import winreg

    names: list[str] = []
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, APPCONTAINER_MAPPINGS) as root:
            index = 0
            while True:
                try:
                    sid = winreg.EnumKey(root, index)
                except OSError:
                    break
                index += 1
                try:
                    with winreg.OpenKey(root, sid) as key:
                        moniker = str(winreg.QueryValueEx(key, "Moniker")[0])
                except OSError:
                    continue
                if PROFILE_NAME.match(moniker):
                    pid = int(moniker.rsplit(".", 1)[1])
                    if _win_proc_start(pid) is None:
                        names.append(moniker)
    except OSError:
        pass
    return names


def reconcile_appcontainers(state_dir: str | None) -> None:
    """실행기가 죽어 남은 AppContainer 항목(ACE·프로필)을 지운다. 살아 있는 실행기의 것은 둔다.

    기록이 남지 않은 프로필(기록 폴더가 지워진 경우)도 실행기가 끝났으면 지운다.
    """
    folder = _track_dir(state_dir)
    for name in os.listdir(folder) if folder and os.path.isdir(folder) else []:
        path = os.path.join(folder, name)
        try:
            with open(path, encoding="utf-8") as handle:
                record = json.load(handle)
            if proc_start(int(record["pid"])) == record["start"]:
                continue
            _revoke(record)
            os.unlink(path)
        except (OSError, ValueError, KeyError, TypeError):
            continue
    for profile in stale_profiles():
        _revoke({"profile": profile})


# --- 호스트 허용 목록 집행(Windows 방화벽) -----------------------------------------------------
# AppContainer는 호스트별로 거를 수 없으므로 서버의 패키지 SID에만 걸리는 나가는 차단 규칙을 둔다:
# 선언한 호스트가 시작 때 풀린 주소(와 포트)를 뺀 모든 주소로의 접속을 막는다(방화벽은 차단 규칙이
# 허용 규칙보다 앞선다). 이름 해석은 DNS 클라이언트 서비스가 하므로 서버는 이름을 풀 수 있다.
# 규칙은 관리자만 만들 수 있어, 관리형 설치가 등록한 SYSTEM 예약 작업(``netpolicy``)이 요청 폴더의
# 요청 파일을 읽어 만든다. 요청은 AppContainer 프로필 이름과 허용 주소뿐이고 SID는 작업이 이름에서
# 직접 구한다(``mint.`` 프로필만). 한계: 주소는 시작 때 풀리므로 그 뒤 바뀐 주소(회전하는 CDN)로는
# 접속이 거절될 수 있고, ``*.도메인`` 항목은 풀 수 없어 거르지 않는다(경보로 알린다). 방화벽이 꺼진
# 단말·작업이 없는 설치(사용자 수준)도 거르지 못한다.
NET_TASK = "MINT Endpoint Net"
NET_DIR = "net"
NET_GROUP = "MINT sandbox "
NET_WAIT = 30.0
NET_ADDRESSES_MAX = 256
HOSTS_POLL = 1.0  # 서버가 도는 동안 허용 호스트 이름을 다시 푸는 간격(초)
PROFILE_NAME = re.compile(r"^mint\.[A-Za-z0-9_-]{1,32}\.[0-9]{1,10}$")
SERVER_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")


def egress_allow_list(
    entries: Sequence[str], resolve: Callable[[str, int], list[str]] = default_resolve
) -> list[dict] | None:
    """선언한 호스트를 허용할 ``{"ip", "ports"}`` 목록으로 푼다(포트 None은 모든 포트).

    ``*.도메인`` 항목이 있으면 풀 수 없어 None이다. 풀리지 않는 이름과 공인 주소가 아닌 주소는
    허용하지 않는다(Linux 중계와 같다).
    """
    found: dict[str, set[int] | None] = {}
    for entry in entries:
        host, port = split_entry(str(entry))
        if host.startswith("*."):
            return None
        literal = _literal(host)
        try:
            addresses = [str(literal)] if literal else resolve(host, port or 443)
        except OSError:
            continue
        for text in addresses:
            ip = _literal(text.split("%")[0])
            if ip is None or not (ip.is_global or ip == literal):
                continue
            key = str(ip)
            if port is None:
                found[key] = None
            elif found.get(key, set()) is not None:
                found.setdefault(key, set()).add(port)
    return [{"ip": ip, "ports": sorted(p) if p else None} for ip, p in sorted(found.items())]


def merge_allow(old: list[dict], new: list[dict]) -> list[dict]:
    """허용 주소 목록의 합집합(포트 None은 모든 포트). 주소가 한쪽에만 있어도 남는다."""
    merged: dict[str, set[int] | None] = {}
    for item in [*old, *new]:
        ports = item["ports"]
        if item["ip"] not in merged:
            merged[item["ip"]] = None if ports is None else set(ports)
        elif merged[item["ip"]] is not None:
            merged[item["ip"]] = None if ports is None else merged[item["ip"]] | set(ports)
    return [{"ip": ip, "ports": sorted(p) if p is not None else None}
            for ip, p in sorted(merged.items())]  # fmt: skip


def address_gaps(addresses: Sequence[str]) -> list[str]:
    """주소 묶음(IPv4·IPv6 섞임)을 뺀 나머지 전체를 ``시작-끝`` 범위 목록으로."""
    out = []

    def span(cls, low: int, high: int) -> str:
        return str(cls(low)) if low == high else f"{cls(low)}-{cls(high)}"

    for top, cls in ((2**32 - 1, ipaddress.IPv4Address), (2**128 - 1, ipaddress.IPv6Address)):
        points = sorted({
            int(ip) for ip in map(ipaddress.ip_address, addresses)
            if isinstance(ip, ipaddress.IPv4Address) == (cls is ipaddress.IPv4Address)
        })
        low = 0
        for point in points:
            if point > low:
                out.append(span(cls, low, point - 1))
            low = point + 1
        if low <= top:
            out.append(span(cls, low, top))
    return out


def port_gaps(ports: Sequence[int]) -> str:
    """1~65535 중 ``ports``를 뺀 나머지를 ``시작-끝,…`` 글자로."""
    out, low = [], 1
    for port in sorted(set(ports)):
        if port > low:
            out.append(f"{low}-{port - 1}")
        low = port + 1
    if low <= 65535:
        out.append(f"{low}-65535")
    return ",".join(out)


def net_rules(name: str, allow: Sequence[Mapping[str, Any]]) -> list[tuple[str, str, int, str]]:
    """프로필의 차단 규칙 목록 ``(이름, 원격 주소, 프로토콜, 원격 포트)``(프로토콜 0은 모두)."""
    group = NET_GROUP + name
    rules = [(f"{group} a", ",".join(address_gaps([i["ip"] for i in allow])), 0, "")]
    bound: dict[tuple, list[str]] = {}
    for item in allow:
        if item["ports"] is not None:
            bound.setdefault(tuple(item["ports"]), []).append(item["ip"])
    for number, (ports, ips) in enumerate(sorted(bound.items())):
        for proto in (6, 17):  # 허용 주소라도 선언한 포트 밖으로는 나가지 못한다(TCP·UDP)
            rules.append((f"{group} {number}/{proto}", ",".join(ips), proto, port_gaps(ports)))
    return rules


def net_script(sid: str, name: str, allow: Sequence[Mapping[str, Any]]) -> str:
    """차단 규칙을 만들거나(이미 있으면 주소를 바꾸는) PowerShell(방화벽 COM 개체: 빨리 돈다).

    방화벽이 꺼져 있으면 3, 새로 만들다 실패하면 이번에 만든 규칙만 지우고 4로 끝난다.
    입력은 ``net_request``가 검증한 값(주소·숫자)이라 글자 그대로 넣어도 안전하다.
    """
    rules = net_rules(name, allow)
    adds = "\n".join(f"  Block '{n}' '{addr}' {proto} '{ports}'" for n, addr, proto, ports in rules)
    return (
        "$ErrorActionPreference = 'Stop'\n"
        "$p = New-Object -ComObject HNetCfg.FwPolicy2\n"
        "if (-not ($p.FirewallEnabled(1) -and $p.FirewallEnabled(2) -and $p.FirewallEnabled(4)))"
        " { exit 3 }\n"
        "$added = @()\n"
        "function Block($rule, $addr, $proto, $ports) {\n"
        "  $r = $null\n"
        "  try { $r = $p.Rules.Item($rule) } catch { }\n"
        "  if ($r) {\n"
        "    $r.RemoteAddresses = $addr\n"
        "    if ($proto -ne 0) { $r.RemotePorts = $ports }\n"
        "    return\n"
        "  }\n"
        "  $r = New-Object -ComObject HNetCfg.FWRule\n"
        f"  $r.Name = $rule; $r.Grouping = '{NET_GROUP + name}'; $r.Direction = 2; $r.Action = 0\n"
        f"  $r.LocalAppPackageId = '{sid}'; $r.RemoteAddresses = $addr\n"
        "  if ($proto -ne 0) { $r.Protocol = $proto; $r.RemotePorts = $ports }\n"
        "  $r.Enabled = $true\n"
        "  $p.Rules.Add($r)\n"
        "  $script:added += $rule\n"
        "}\n"
        f"try {{\n{adds}\n}} catch {{\n"
        "  $ErrorActionPreference = 'SilentlyContinue'\n"
        "  foreach ($n in $added) { $p.Rules.Remove($n) }\n"
        "  exit 4\n}\n"
    )


def net_request(raw: Any) -> dict[str, Any] | None:
    """요청 파일의 내용을 검증해 돌려준다(틀리면 None). 사용자가 쓴 파일이므로 모두 의심한다."""
    if not isinstance(raw, dict) or not PROFILE_NAME.match(str(raw.get("profile"))):
        return None
    try:
        if raw.get("op") == "drop":
            return {"op": "drop", "profile": raw["profile"]}
        allow = []
        for item in raw["allow"][:NET_ADDRESSES_MAX]:
            ip = str(ipaddress.ip_address(item["ip"]))
            ports = item.get("ports")
            if ports is not None:
                ports = sorted({int(p) for p in ports})[:64]
                if not ports or ports[0] < 1 or ports[-1] > 65535:
                    return None
            allow.append({"ip": ip, "ports": ports})
        server, start = str(raw["server"]), str(raw["start"])
        if raw.get("op") != "allow" or not SERVER_NAME.match(server) or not start.isdigit():
            return None
        return {"op": "allow", "profile": raw["profile"], "allow": allow, "server": server,
                "pid": int(raw["pid"]), "start": start}  # fmt: skip
    except (KeyError, TypeError, ValueError, AttributeError):
        return None


def _powershell(script: str, timeout: float = 120) -> int:
    root = os.environ.get("SystemRoot", r"C:\Windows")
    exe = os.path.join(root, r"System32\WindowsPowerShell\v1.0\powershell.exe")
    try:
        return subprocess.run(
            [exe, "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True, stdin=subprocess.DEVNULL, timeout=timeout,
        ).returncode  # fmt: skip
    except (OSError, subprocess.SubprocessError):
        return 1


def container_sid(profile: str) -> str | None:
    """프로필 이름에서 AppContainer SID 글자를 구한다(프로필이 없어도 이름에서 정해진다)."""
    try:
        ctypes, k32, adv, userenv, _types = _win_api()
    except SandboxUnavailable:
        return None
    sid, text = ctypes.c_void_p(), ctypes.c_void_p()
    if userenv.DeriveAppContainerSidFromAppContainerName(profile, ctypes.byref(sid)) != 0:
        return None
    try:
        converted = adv.ConvertSidToStringSidW(sid, ctypes.byref(text))
        return ctypes.wstring_at(text) if converted else None
    finally:
        if text:
            k32.LocalFree(text)


def net_drop(folder: str, profile: str) -> None:
    """프로필의 규칙과 기록을 지운다(없어도 된다)."""
    group = NET_GROUP + profile
    _powershell(
        "$p = New-Object -ComObject HNetCfg.FwPolicy2\n"
        f"$names = @(foreach ($r in $p.Rules) {{ if ($r.Grouping -eq '{group}') {{ $r.Name }} }})\n"
        "foreach ($n in $names) { $p.Rules.Remove($n) }\n"
    )
    try:
        os.unlink(os.path.join(folder, NET_DIR, "rules", profile + ".json"))
    except OSError:
        pass


def net_apply(folder: str, request: Mapping[str, Any]) -> str | None:
    """요청대로 규칙을 만들고 기록한다. 돌려주는 값은 실패 사유(성공이면 None)."""
    sid = container_sid(request["profile"])
    if not sid:
        return "profile sid"
    rules = os.path.join(folder, NET_DIR, "rules")
    record_path = os.path.join(rules, request["profile"] + ".json")
    code = _powershell(net_script(sid, request["profile"], request["allow"]))
    if code:
        return "firewall disabled" if code == 3 else "rule failed"
    os.makedirs(rules, exist_ok=True)
    record = {k: request[k] for k in ("profile", "server", "pid", "start")}
    with open(record_path, "w", encoding="utf-8") as handle:
        json.dump(record, handle)
    return None


def net_sweep(folder: str) -> None:
    """실행기가 끝난(또는 죽은) 서버의 규칙을 지운다."""
    rules = os.path.join(folder, NET_DIR, "rules")
    for name in os.listdir(rules) if os.path.isdir(rules) else []:
        try:
            with open(os.path.join(rules, name), encoding="utf-8") as handle:
                record = json.load(handle)
            if proc_start(int(record["pid"])) != record["start"]:
                net_drop(folder, str(record["profile"]))
        except (OSError, ValueError, KeyError, TypeError):
            continue


def net_serve(folder: str) -> None:
    """SYSTEM 예약 작업의 일: 요청 폴더의 요청을 처리하고 결과를 남긴 뒤 낡은 규칙을 지운다."""
    requests = os.path.join(folder, NET_DIR, "req")
    done = os.path.join(folder, NET_DIR, "done")
    os.makedirs(done, exist_ok=True)
    for name in sorted(os.listdir(requests)) if os.path.isdir(requests) else []:
        path = os.path.join(requests, name)
        if not name.endswith(".json"):
            continue
        try:
            with open(path, encoding="utf-8") as handle:
                request = net_request(json.load(handle))
            os.unlink(path)
        except ValueError:  # 쓰는 중이거나 깨진 파일: 오래된 것만 지운다
            try:
                if time.time() - os.path.getmtime(path) > 60:
                    os.unlink(path)
            except OSError:
                pass
            continue
        except OSError:
            continue
        if request is None:
            continue
        failed = None
        if request["op"] == "drop":
            net_drop(folder, request["profile"])
        else:
            failed = net_apply(folder, request)
        with open(os.path.join(done, request["profile"] + ".json"), "w", encoding="utf-8") as out:
            json.dump({"ok": failed is None, "reason": failed}, out)
    net_sweep(folder)
    for name in os.listdir(done):  # 결과 파일은 한 시간만 둔다
        try:
            if time.time() - os.path.getmtime(os.path.join(done, name)) > 3600:
                os.unlink(os.path.join(done, name))
        except OSError:
            pass


def _elevated() -> bool:
    try:
        return bool(__import__("ctypes").windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


def net_ask(folder: str, request: dict[str, Any], wait: float = NET_WAIT) -> str | None:
    """규칙 요청을 보내고 결과를 기다린다(관리자 권한이면 직접 한다). 돌려주는 값은 실패 사유."""
    if _elevated():
        parsed = net_request(request)
        if parsed is None:
            return "bad request"
        if parsed["op"] == "drop":
            net_drop(folder, parsed["profile"])
            return None
        return net_apply(folder, parsed)
    requests = os.path.join(folder, NET_DIR, "req")
    if not os.path.isdir(requests):
        return "no helper"
    name = request["profile"]
    path = os.path.join(requests, name + ".json")
    result = os.path.join(folder, NET_DIR, "done", name + ".json")
    try:
        os.unlink(result)
    except OSError:
        pass
    try:
        with open(path, "w", encoding="utf-8") as handle:  # 요청 폴더는 만들기만 할 수 있다
            json.dump(request, handle)
        started = subprocess.run(
            ["schtasks", "/Run", "/TN", NET_TASK], capture_output=True, timeout=15
        ).returncode
    except (OSError, subprocess.SubprocessError):
        return "no helper"
    if started:
        return "no helper"
    if request["op"] == "drop":
        return None
    deadline = time.monotonic() + wait
    while time.monotonic() < deadline:
        try:
            with open(result, encoding="utf-8") as handle:
                answer = json.load(handle)
            return None if answer.get("ok") is True else str(answer.get("reason") or "failed")
        except (OSError, ValueError):
            time.sleep(0.25)
    return "timeout"


class AppContainerRun:
    """AppContainer 안의 서버. ``prepare``가 멈춘 채로 만들고 ``run``이 끝까지 돌린다."""

    def __init__(self) -> None:
        self.record: dict[str, Any] = {"paths": []}
        self.track: str | None = None
        self.job = self.process = self.thread = None
        self.api: Any = None
        self.tap: ToolListTap | None = None
        self.parent_fds: tuple[int, int] | None = None  # (서버 입력에 쓰는 쪽, 서버 출력을 읽는 쪽)
        self.child_fds: list[int] = []  # 서버에 넘길 파이프 끝(시작한 뒤 이쪽에서 닫는다)
        self.desktop: list[Any] = []  # 세션 0에서 만든 전용 데스크톱·창 스테이션 핸들
        self.hosts_request: dict[str, Any] = {}
        self.watch_stop = threading.Event()  # 호스트 주소 갱신을 멈추는 신호

    @classmethod
    def prepare(
        cls, server: str, approved: Mapping[str, Any], argv: Sequence[str],
        env: Mapping[str, str], home: str, state_dir: str | None,
        tap: ToolListTap | None = None,
    ) -> AppContainerRun:  # fmt: skip
        self = cls()
        self.tap = tap
        self.api = _win_api()
        options = win_node_options(approved, installed_node_version(), env.get("NODE_OPTIONS", ""))
        if options:
            env = {**env, "NODE_OPTIONS": options}
        ctypes, k32, adv, userenv, _types = self.api
        reconcile_appcontainers(state_dir)
        profile = "mint." + re.sub(r"[^A-Za-z0-9_-]", "_", server)[:32] + f".{os.getpid()}"
        sid = ctypes.c_void_p()
        hr = userenv.CreateAppContainerProfile(
            profile, profile, "MINT server sandbox", None, 0, ctypes.byref(sid)
        )
        if hr & 0xFFFFFFFF == ALREADY_EXISTS:
            hr = userenv.DeriveAppContainerSidFromAppContainerName(profile, ctypes.byref(sid))
        if hr != 0:
            raise SandboxUnavailable(f"AppContainer profile failed ({hr & 0xFFFFFFFF:#x})")
        text = ctypes.c_void_p()
        if not adv.ConvertSidToStringSidW(sid, ctypes.byref(text)):
            raise SandboxUnavailable("SID conversion failed")
        self.record.update(pid=os.getpid(), start=proc_start(os.getpid()), profile=profile,
                           sid=ctypes.wstring_at(text))  # fmt: skip
        k32.LocalFree(text)
        track = _track_dir(state_dir)
        try:
            if track:
                os.makedirs(track, exist_ok=True)
                self.track = os.path.join(track, profile + ".json")
            self._save()
            for path, mode, declared in win_grants(approved, home, os.environ):
                self.record["paths"].append(path)
                self._save()
                granted = _icacls(icacls_args(path, self.record["sid"], mode, os.path.isdir(path)))
                if declared and not granted:
                    raise SandboxUnavailable(f"cannot grant access to {path}")
                if not granted:  # 소유자만 권한을 줄 수 있어, 서버가 이 폴더를 못 읽을 수 있다
                    sys.stderr.write(f"mint-sandbox: no access grant for {path}" + chr(10))
            self._start(approved, argv, env, sid)
        except BaseException:
            self.close()
            raise
        return self

    def limit_hosts(self, server: str, entries: Sequence[str]) -> str | None:
        """``network: hosts``: 선언한 호스트 밖으로 못 나가게 방화벽 규칙을 건다(서버를 풀기 전).

        돌려주는 값은 걸지 못한 사유(성공이면 None). 못 걸면 서버는 인터넷 전체에 열려 실행된다.
        걸었으면 서버가 도는 동안 이름을 다시 풀어, 새로 나온 주소(회전하는 CDN)를 규칙에 더한다.
        """
        allow = egress_allow_list(entries)
        if allow is None:
            return "wildcard host"
        self.record["net"] = True  # 규칙을 건 뒤 실행기가 죽어도 다음 정리가 지운다
        self._save()
        self.hosts_request = {"op": "allow", "profile": self.record["profile"], "server": server,
                              "pid": os.getpid(), "start": self.record["start"]}  # fmt: skip
        failed = net_ask(KIT_DIR, {**self.hosts_request, "allow": allow})
        if failed is None:
            threading.Thread(target=self._watch_hosts, args=(entries, allow), daemon=True).start()
        return failed

    def _watch_hosts(self, entries: Sequence[str], allow: list[dict]) -> None:
        while not self.watch_stop.wait(HOSTS_POLL):
            found = egress_allow_list(entries)
            merged = merge_allow(allow, found or [])[:NET_ADDRESSES_MAX]
            if merged != allow:
                allow = merged
                net_ask(KIT_DIR, {**self.hosts_request, "allow": allow})

    def _save(self) -> None:
        if self.track:
            with open(self.track, "w", encoding="utf-8") as handle:
                json.dump(self.record, handle)

    def _start(self, approved, argv, env, sid) -> None:
        ctypes, k32, adv, userenv, types = self.api
        SidAttr, SecCaps, StartupInfo, ProcInfo, JobLimits = types
        wanted = win_capabilities(approved)
        caps = []
        for text in wanted:
            caps.append(ctypes.c_void_p())
            adv.ConvertStringSidToSidW(text, ctypes.byref(caps[-1]))
        cap_array = (SidAttr * max(len(caps), 1))(*[SidAttr(c, 4) for c in caps])  # 4 = 사용 중
        listed = ctypes.cast(cap_array, ctypes.c_void_p) if caps else None
        security = SecCaps(sid, listed, len(caps), 0)
        handles = []
        for fd in (0, 1, 2):
            try:
                handle = __import__("msvcrt").get_osfhandle(fd)
                os.set_handle_inheritable(handle, True)
            except (OSError, ValueError):
                handle = None
            handles.append(handle)
        if self.tap is not None:
            # 입출력을 실행기가 가진 파이프로 잇는다. 서버 쪽 끝만 상속한다.
            msvcrt = __import__("msvcrt")
            in_r, in_w = os.pipe()
            out_r, out_w = os.pipe()
            self.child_fds = [in_r, out_w]
            self.parent_fds = (in_w, out_r)
            handles[0], handles[1] = msvcrt.get_osfhandle(in_r), msvcrt.get_osfhandle(out_w)
            os.set_handle_inheritable(handles[0], True)
            os.set_handle_inheritable(handles[1], True)
        unique = list(dict.fromkeys(h for h in handles if h))
        handle_array = (ctypes.c_void_p * max(len(unique), 1))(*unique)
        length = ctypes.c_size_t(0)
        k32.InitializeProcThreadAttributeList(None, 2, 0, ctypes.byref(length))
        buffer = ctypes.create_string_buffer(length.value)
        if not k32.InitializeProcThreadAttributeList(buffer, 2, 0, ctypes.byref(length)):
            raise SandboxUnavailable("attribute list failed")
        try:
            # 20009 = SECURITY_CAPABILITIES, 20002 = HANDLE_LIST
            if not k32.UpdateProcThreadAttribute(
                buffer, 0, 0x20009, ctypes.byref(security), ctypes.sizeof(security), None, None
            ) or not k32.UpdateProcThreadAttribute(
                buffer, 0, 0x20002, handle_array, ctypes.sizeof(handle_array), None, None
            ):
                raise SandboxUnavailable("attribute update failed")
            info = StartupInfo()
            info.cb = ctypes.sizeof(StartupInfo)
            info.dwFlags = 0x100  # STARTF_USESTDHANDLES
            info.hStdInput, info.hStdOutput, info.hStdError = handles
            made = private_desktop(self.record["sid"])
            if made:
                info.lpDesktop, self.desktop = made[0], made[1]
            info.lpAttributeList = ctypes.cast(buffer, ctypes.c_void_p)
            block = {str(k): str(v) for k, v in env.items()}
            temp = self._temp_dir()
            if temp:
                block["TEMP"] = block["TMP"] = temp
            pairs = sorted(block.items(), key=lambda i: i[0].lower())
            joined = "".join(f"{k}={v}\0" for k, v in pairs)
            env_buffer = ctypes.create_unicode_buffer(joined + "\0", len(joined) + 2)
            command = ctypes.create_unicode_buffer(
                subprocess.list2cmdline([approved["executable"], *argv[1:]])
            )
            proc = ProcInfo()
            flags = 0x80000 | 0x4 | 0x400  # 확장 시작 정보, 멈춘 채로 생성, 유니코드 환경
            if not k32.CreateProcessW(
                approved["executable"], command, None, None, True, flags, env_buffer,
                # 작업 폴더를 정하지 않았으면 격리가 열 수 있는 폴더(격리 임시 폴더, 없으면 받아 둔
                # 묶음 폴더)에서 시작한다. AI 도구의 작업 폴더(예: Codex의 TEMP)는 격리가 못 열어
                # npm이 cmd.exe를 띄우다 ENOENT로 끝났다(pj3 실측).
                approved.get("cwd") or temp or approved.get("_pack_dir") or None,
                ctypes.byref(info), ctypes.byref(proc),
            ):  # fmt: skip
                raise SandboxUnavailable(f"CreateProcess failed ({ctypes.get_last_error()})")
        finally:
            k32.DeleteProcThreadAttributeList(buffer)
            self._close_fds(self.child_fds)  # 서버만 이 끝을 가져야 서버가 끝날 때 파이프가 닫힌다.
            self.child_fds = []
        self.process, self.thread = proc.hProcess, proc.hThread
        self.job = k32.CreateJobObjectW(None, None)
        limits = JobLimits()
        limits.LimitFlags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if not (
            self.job
            and k32.SetInformationJobObject(
                self.job, 9, ctypes.byref(limits), ctypes.sizeof(limits)
            )
            and k32.AssignProcessToJobObject(self.job, self.process)
        ):
            k32.TerminateProcess(self.process, 1)
            raise SandboxUnavailable("job object failed")

    @staticmethod
    def _close_fds(fds: Sequence[int]) -> None:
        for fd in fds:
            try:
                os.close(fd)
            except OSError:
                pass

    def _temp_dir(self) -> str | None:
        ctypes, _k32, _adv, userenv, _types = self.api
        out = ctypes.c_void_p()
        if userenv.GetAppContainerFolderPath(self.record["sid"], ctypes.byref(out)) != 0:
            return None
        try:
            folder = os.path.join(ctypes.wstring_at(out), "AC", "Temp")
        finally:
            ctypes.WinDLL("ole32").CoTaskMemFree(out)
        return folder if os.path.isdir(folder) else None

    def run(self) -> int:
        """서버를 풀어 끝날 때까지 기다리고 종료 코드를 돌려준다. 끝나면 권한·프로필을 정리한다."""
        ctypes, k32, *_ = self.api
        try:
            drain = self._start_relay() if self.parent_fds else None
            k32.ResumeThread(self.thread)
            while k32.WaitForSingleObject(self.process, 500) == 0x102:  # 시간 초과면 다시 기다린다.
                pass
            if drain is not None:
                drain.join(2)  # 남은 출력을 마저 전달한다(손자가 파이프를 쥐어도 2초만 기다린다).
            code = ctypes.c_uint32()
            k32.GetExitCodeProcess(self.process, ctypes.byref(code))
            return int(code.value)
        finally:
            self.close()

    def _start_relay(self) -> threading.Thread:
        """하네스 입력 -> 서버 입력, 서버 출력 -> 하네스 출력. 뒤쪽 스레드를 돌려준다."""
        in_w, out_r = self.parent_fds
        stdin = os.fdopen(in_w, "wb")
        stdout = os.fdopen(out_r, "rb")
        self.parent_fds = None
        tap = self.tap
        forward, back = relays(tap)

        def feed() -> None:
            try:
                forward(sys.stdin.buffer, stdin, tap.client_line)
            except (OSError, ValueError):
                pass
            try:
                stdin.close()
            except OSError:
                pass

        def drain() -> None:
            try:
                back(stdout, sys.stdout.buffer, tap.server_line)
            except (OSError, ValueError):
                pass
            finally:
                stdout.close()

        threading.Thread(target=feed, daemon=True).start()
        thread = threading.Thread(target=drain, daemon=True)
        thread.start()
        return thread

    def close(self) -> None:
        self.watch_stop.set()
        self._close_fds(self.child_fds)
        if self.parent_fds:
            self._close_fds(self.parent_fds)
            self.parent_fds = None
        if self.api:
            # 작업 개체를 닫으면 남은 자식도 끝난다.
            for handle in (self.thread, self.process, self.job):
                if handle:
                    self.api[1].CloseHandle(handle)
            self.thread = self.process = self.job = None
        _close_private_desktop(self.desktop)
        self.desktop = []
        _revoke(self.record)
        if self.track:
            try:
                os.unlink(self.track)
            except OSError:
                pass


def plan_sandbox(
    approved: Mapping[str, Any],
    argv: Sequence[str],
    policy: Sandbox,
    *,
    home: str,
    which: Callable[[str], str | None] = shutil.which,
    ready: Callable[[str], bool] = bwrap_ready,
    windows: bool | None = None,
    win_ready: Callable[[], bool] = appcontainer_ready,
    egress_dir: str | None = None,
) -> tuple[list[str] | None, str]:
    """(격리 명령 또는 None, 상태). 상태는 ``bwrap``·``appcontainer``·``none``(격리 못 함).

    Windows(``appcontainer``)는 명령이 아니라 실행기가 직접 AppContainer를 만들어 시작하므로 명령은
    None이다. 관리형 설치는 격리할 수 없으면 시작을 거부한다(``allow_unsandboxed``가 아니면).
    """
    if os.name == "nt" if windows is None else windows:
        if win_ready():
            return None, "appcontainer"
        return unsandboxed(
            policy,
            "AppContainer를 쓸 수 없어 서버를 시작하지 않았습니다. 관리자에게 알려 "
            "Windows 버전을 확인하게 하세요.",
        )
    bwrap = which("bwrap")
    if bwrap and ready(bwrap):
        return bwrap_args(approved, argv, home, bwrap, egress_dir), "bwrap"
    return unsandboxed(
        policy,
        "격리 도구(bubblewrap)를 쓸 수 없어 서버를 시작하지 않았습니다. 관리자에게 알려 "
        "bubblewrap을 설치하거나 사용자 이름공간을 허용하게 하세요.",
    )


def unsandboxed(policy: Sandbox, message: str) -> tuple[None, str]:
    """격리할 수 없을 때: 관리형은 시작하지 않고(허용하지 않는 한), 그 밖에는 격리 없이 시작한다."""
    if policy.managed and not policy.allow_unsandboxed:
        raise Refuse(message)
    return None, "none"


# 서버가 ``tools/list``에 답한 도구 목록(이름·설명·입력 정의)만 사용자 캐시에 남긴다. 호출 인자와
# 결과는 읽지도 남기지도 않는다. 보고기가 바뀐 목록만 MINT에 보낸다.
TOOLS_DIR = "tools"
FAILED_DIR = "start-failed"  # 도구 목록을 내기 전에 죽은 서버의 짧은 사유
STDERR_TAIL = 4096
TOOLS_MAX = 100
TOOL_NAME_MAX = 128
TOOL_DESC_MAX = 500
TOOL_SCHEMA_MAX = 4096
TOOL_SCHEMA_DEPTH = 12
TOOL_PROPS_MAX = 64
LINE_MAX = 2 * 1024 * 1024
LIST_BYTES_MAX = 40 * 1024


def _schema_ok(schema: Any, level: int = 0) -> bool:
    if level > TOOL_SCHEMA_DEPTH:
        return False
    if isinstance(schema, dict):
        return all(_schema_ok(v, level + 1) for v in schema.values())
    if isinstance(schema, list):
        return all(_schema_ok(v, level + 1) for v in schema)
    return True


def _skeleton(schema: Mapping[str, Any]) -> dict[str, Any]:
    """너무 큰 입력 정의는 항목 이름과 형식만 남긴다."""
    props = schema.get("properties")
    kept: dict[str, Any] = {}
    if isinstance(props, dict):
        for key in list(props)[:TOOL_PROPS_MAX]:
            kind = props[key].get("type") if isinstance(props[key], dict) else None
            kept[str(key)[:TOOL_NAME_MAX]] = {"type": kind} if isinstance(kind, str) else {}
    required = schema.get("required")
    result: dict[str, Any] = {"type": "object", "properties": kept}
    if isinstance(required, list):
        result["required"] = [r for r in required if isinstance(r, str) and r in kept]
    return result


def clean_tools(raw: Any) -> tuple[list[dict[str, Any]], bool]:
    """``tools/list`` 결과에서 보고할 도구만 한도 안으로 추린다. (도구 목록, 잘렸는가)."""
    cut = False
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for tool in raw if isinstance(raw, list) else []:
        name = tool.get("name") if isinstance(tool, dict) else None
        if not isinstance(name, str) or not name or name in seen:
            continue
        if len(name) > TOOL_NAME_MAX or len(out) >= TOOLS_MAX:
            cut = True
            continue
        seen.add(name)
        desc = tool.get("description")
        desc = desc if isinstance(desc, str) else ""
        schema = tool.get("inputSchema", tool.get("input_schema"))
        schema = schema if isinstance(schema, dict) else {}
        if not _schema_ok(schema) or len(json.dumps(schema)) > TOOL_SCHEMA_MAX:
            schema, cut = _skeleton(schema), True
        cut = cut or len(desc) > TOOL_DESC_MAX
        out.append({"name": name, "description": desc[:TOOL_DESC_MAX], "input_schema": schema})
    while out and len(json.dumps(out)) > LIST_BYTES_MAX:
        out.pop()
        cut = True
    return out, cut


def tools_digest(tools: Sequence[Mapping[str, Any]]) -> str:
    text = json.dumps(list(tools), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode()).hexdigest()


class ToolListTap:
    """하네스와 서버 사이의 줄 단위 JSON-RPC에서 ``tools/list`` 요청과 그 응답만 본다."""

    def __init__(self, state_dir: str, server: str) -> None:
        self.folder = os.path.join(os.path.expanduser(state_dir), TOOLS_DIR)
        self.server = server
        self.pending: dict[Any, bool] = {}  # 요청 식별자 -> 첫 쪽(커서 없음)인가
        self.pages: list[Any] = []
        self.state_dir = state_dir
        self.listed = False  # 도구 목록을 한 번이라도 받았는가
        self.mediator: Mediator | None = None  # 훅 없는 AI 도구: 보내기 전에 판정한다

    def fail(self, reason: str) -> None:
        """서버가 도구 목록을 내기 전에 죽었다. 짧은 사유만 남긴다(보고기가 MINT에 알린다)."""
        record_start_failure(self.state_dir, self.server, reason)

    def client_line(self, line: bytes) -> None:
        if b"tools/list" not in line:
            return
        try:
            msg = json.loads(line)
        except ValueError:
            return
        if isinstance(msg, dict) and msg.get("method") == "tools/list" and "id" in msg:
            params = msg.get("params")
            first = not (isinstance(params, dict) and params.get("cursor"))
            if isinstance(msg["id"], (str, int)) and len(self.pending) < 16:
                self.pending[msg["id"]] = first

    def server_line(self, line: bytes) -> bytes | None:
        if not self.pending or b'"result"' not in line:
            return
        try:
            msg = json.loads(line)
        except ValueError:
            return
        key = msg.get("id") if isinstance(msg, dict) else None
        if not isinstance(key, (str, int)) or key not in self.pending:
            return
        first = self.pending.pop(key)
        result = msg.get("result")
        if not isinstance(result, dict) or not isinstance(result.get("tools"), list):
            return
        if first:
            self.pages = []
        self.pages.extend(result["tools"][: TOOLS_MAX + 1])
        if len(self.pages) > 10 * TOOLS_MAX:
            self.pages = []
        elif not result.get("nextCursor"):
            self.save()
        # 원본을 보고한 뒤 사용자에게 전달하는 목록에서만 차단 도구를 뺀다.
        policy = load_offline_policy(self.state_dir) or {}
        blocked = policy.get("hidden", policy.get("blocked"))
        visible = [
            t for t in result["tools"]
            if not isinstance(t, dict) or not _listed(blocked, self.server, t.get("name"))
        ]
        if len(visible) != len(result["tools"]):
            result["tools"] = visible
            return json.dumps(msg, separators=(",", ":")).encode() + b"\n"
        return None

    def save(self) -> bool:
        """바뀐 목록만 쓴다(같으면 쓰지 않는다). 쓰지 못해도 서버에는 영향이 없다."""
        tools, cut = clean_tools(self.pages)
        self.pages = []
        self.listed = True
        clear_start_failure(self.state_dir, self.server)
        digest = tools_digest(tools)
        name = re.sub(r"[^A-Za-z0-9_.-]", "_", self.server)[:100]
        path = os.path.join(self.folder, f"{name}.json")
        try:
            with open(path, encoding="utf-8") as handle:
                if json.load(handle).get("sha256") == digest:
                    return False
        except (OSError, ValueError, AttributeError):
            pass
        try:
            os.makedirs(self.folder, mode=0o700, exist_ok=True)
            with open(f"{path}.tmp", "w", encoding="utf-8") as handle:
                json.dump(
                    {"server": self.server, "sha256": digest, "truncated": cut, "tools": tools},
                    handle,
                )
            os.replace(f"{path}.tmp", path)
        except OSError:
            return False
        return True


_LIBRARY_ERROR = re.compile(rb"ImportError|ModuleNotFoundError|cannot import name")


def start_failure_reason(tail: bytes, code: int) -> str:
    """서버 오류 출력 끝에서 사람이 읽을 짧은 사유(원문은 남기지 않는다)."""
    if _LIBRARY_ERROR.search(tail):
        return "의존 라이브러리 판본 불일치"
    return f"종료 코드 {code}"


def _failure_path(state_dir: str, server: str) -> str:
    name = re.sub(r"[^A-Za-z0-9_.-]", "_", server)[:100]
    return os.path.join(os.path.expanduser(state_dir), FAILED_DIR, f"{name}.json")


def plain_reason(text: str) -> str:
    """화면에 실을 사유에서 PC의 경로를 지운다."""
    return re.sub(r"[A-Za-z]:[\\/]\S*|(?<![\w])/[\w.~-][^\s,)]*", "…", text)


def record_start_failure(state_dir: str, server: str, reason: str) -> None:
    path = _failure_path(state_dir, server)
    try:
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        with open(f"{path}.tmp", "w", encoding="utf-8") as handle:
            json.dump({"server": server, "reason": reason[:80]}, handle, ensure_ascii=False)
        os.replace(f"{path}.tmp", path)
    except OSError:
        pass


def clear_start_failure(state_dir: str, server: str) -> None:
    try:
        os.unlink(_failure_path(state_dir, server))
    except OSError:
        pass


def _forwarded(line: bytes, watch: Callable | None) -> bytes:
    if watch is not None:
        try:
            filtered = watch(line)
            if isinstance(filtered, bytes):
                return filtered
        except Exception:  # 관측 오류는 전달을 막지 않는다.
            pass
    return line


def relay(source: Any, sink: Any, watch: Callable | None) -> None:
    """관측할 줄만 상한까지 모은다. 긴 줄은 이어지는 조각까지 원본으로 보낸다."""
    over = False
    while chunk := source.readline(LINE_MAX + 1 if watch and not over else 65536):
        complete = chunk.endswith(b"\n")
        sink.write(_forwarded(chunk, watch) if complete and not over and len(chunk) <= LINE_MAX
                   else chunk)
        sink.flush()
        over = not complete


Judge = Callable[[str, "dict[str, Any]"], "str | None"]  # (도구, 인자) -> 판정 참조, 거부면 Refuse
Outcome = Callable[[str, str, "int | None", "int | None"], None]  # (판정 참조, 결과, 크기, 항목 수)


class Mediator:
    """훅이 없는 AI 도구용 전송 전 중재. 하네스가 보낸 ``tools/call``을 서버에 보내기 전에 판정한다.

    허용이면 그대로 보내고 응답을 보아 결과를 보고한다. 거부면 서버에 보내지 않고 같은 식별자로
    도구 오류 결과(``isError``)를 돌려준다(세션은 그대로다). 다른 메시지는 그대로 보낸다.
    출력은 한 줄 단위로 잠가 거부 응답이 서버 응답 줄 중간에 끼지 않게 한다.
    """

    def __init__(self, judge: Judge, outcome: Outcome) -> None:
        self.judge, self.outcome = judge, outcome
        self.out = threading.Lock()  # 하네스 쪽 출력(서버 응답과 거부 응답이 함께 쓴다)
        self.sink: Any = None
        self.allowed: dict[Any, str] = {}  # 허용해 보낸 요청 식별자 -> 판정 참조

    def _reply(self, request_id: Any, text: str) -> bytes:
        return json.dumps({
            "jsonrpc": "2.0", "id": request_id,
            "result": {"content": [{"type": "text", "text": text}], "isError": True},
        }, ensure_ascii=False).encode() + b"\n"  # fmt: skip

    def _write(self, data: bytes) -> None:
        sink = self.sink or sys.stdout.buffer  # 서버 응답보다 거부가 먼저 나가도 하네스 출력이다
        with self.out:
            sink.write(data)
            sink.flush()

    def _check(self, msg: Any) -> bytes | None:
        """``tools/call`` 하나를 판정한다. 막았으면 하네스에 돌려줄 줄(답할 수 없으면 빈 바이트),
        보내도 되면 None."""
        if not (isinstance(msg, dict) and msg.get("method") == "tools/call"):
            return None
        if "id" not in msg:
            return b""  # 알림 꼴 도구 호출: 답할 곳이 없으니 보내지 않기만 한다
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
        tool, arguments = params.get("name"), params.get("arguments")
        arguments = {} if arguments is None else arguments
        if not isinstance(tool, str) or not isinstance(arguments, dict):
            return self._reply(msg["id"], "MINT가 판정할 수 없는 도구 호출이라 막았습니다.")
        try:
            reference = self.judge(tool, arguments)
        except Refuse as exc:
            return self._reply(msg["id"], str(exc))
        except Exception as exc:  # 어떤 오류도 허용으로 새지 않는다.
            return self._reply(msg["id"], f"MINT 판정 중 오류로 막았습니다({type(exc).__name__}).")
        if reference and isinstance(msg["id"], (str, int)) and len(self.allowed) < 256:
            self.allowed[msg["id"]] = reference
        return None

    def feed(self, source: Any, sink: Any, watch: Callable[[bytes], None] | None) -> None:
        """하네스 -> 서버. 완성된 줄마다 판정하고, 막은 요청은 서버에 보내지 않는다.

        ponytail: 판정은 한 번에 하나씩이라 동시 호출은 줄을 선다(호출당 판정 상한은 HTTP 대기).
        """
        buffer, skipping = bytearray(), False
        while True:
            chunk = source.readline(65536)
            if not chunk:
                return
            if skipping:  # 상한을 넘은 줄의 나머지는 버린다
                skipping = not chunk.endswith(b"\n")
                continue
            buffer += chunk
            if len(buffer) > LINE_MAX:
                # 판정할 수 없는 큰 줄은 보내지 않는다. 도구 호출로 보이고 식별자가 보이면 답한다.
                head = bytes(buffer[:65536])
                found = re.search(rb'"id"\s*:\s*("[^"]{0,128}"|\d{1,18})', head)
                if found and b"tools/call" in head:
                    text = "호출 인자가 너무 커서 MINT가 판정하지 못해 막았습니다."
                    self._write(self._reply(json.loads(found.group(1)), text))
                skipping = not chunk.endswith(b"\n")
                buffer.clear()
                continue
            if not chunk.endswith(b"\n"):
                continue
            line = bytes(buffer)
            buffer.clear()
            try:
                msg = json.loads(line)
            except ValueError:
                if line.strip():
                    continue  # 해석하지 못한 줄은 판정할 수 없으니 보내지 않는다
                msg = None
            if isinstance(msg, list):  # 일괄 요청: 도구 호출만 판정하고 나머지는 그대로 보낸다
                kept, replies = [], []
                for item in msg:
                    reply = self._check(item) if isinstance(item, dict) else b""
                    if reply is None:
                        kept.append(item)
                    elif reply:
                        replies.append(reply.rstrip(b"\n"))
                if replies:
                    self._write(b"[" + b",".join(replies) + b"]\n")
                if len(kept) < len(msg):
                    line = json.dumps(kept).encode() + b"\n" if kept else b""
            else:
                reply = self._check(msg)
                if reply is not None:
                    if reply:
                        self._write(reply)
                    line = b""
            if line:
                sink.write(line)
                sink.flush()
                if watch is not None:
                    try:
                        watch(line)
                    except Exception:  # 관측은 전달을 막지 않는다.
                        pass

    def drain(self, source: Any, sink: Any, watch: Callable | None) -> None:
        """서버 -> 하네스. 줄이 끝날 때까지 출력을 잠그고, 허용한 호출의 응답이면 결과를 알린다."""
        self.sink = sink
        try:
            while chunk := source.readline(LINE_MAX + 1):
                complete = chunk.endswith(b"\n") and len(chunk) <= LINE_MAX
                if complete:
                    self._write(_forwarded(chunk, watch))
                    self._seen(chunk)
                    continue
                with self.out:
                    while chunk:
                        sink.write(chunk)
                        sink.flush()
                        if chunk.endswith(b"\n"):
                            break
                        chunk = source.readline(65536)
        finally:
            for reference in self.allowed.values():  # 응답 없이 끝난 호출: 실행 여부를 모른다
                self._report(reference, "unknown", None)
            self.allowed.clear()

    def _seen(self, line: bytes) -> None:
        if not self.allowed or b'"id"' not in line:
            return
        try:
            msg = json.loads(line)
        except ValueError:
            return
        key = msg.get("id") if isinstance(msg, dict) else None
        if not isinstance(key, (str, int)) or key not in self.allowed:
            return
        result = msg.get("result")
        failed = "error" in msg or (isinstance(result, dict) and result.get("isError") is True)
        items = None if failed else result_items(result)
        self._report(self.allowed.pop(key), "error" if failed else "success", len(line), items)

    def _report(
        self, reference: str, outcome: str, size: int | None, items: int | None = None
    ) -> None:
        threading.Thread(
            target=self.outcome, args=(reference, outcome, size, items), daemon=True
        ).start()


def relays(tap: Any) -> tuple[Callable[..., None], Callable[..., None]]:
    """(하네스 -> 서버, 서버 -> 하네스) 전달 함수. 중재가 켜졌으면 중재기의 것을 쓴다."""
    mediator = getattr(tap, "mediator", None)
    if mediator is not None:
        return mediator.feed, mediator.drain
    return relay, relay


def mediator_for(
    server: str,
    *,
    contracts: str,
    state_dir: str,
    url: str,
    key: str,
    post: Post,
    client: str,
    http_timeout: float = HTTP_TIMEOUT,
) -> Mediator:
    """실행기용 중재기. 판정은 훅과 같은 결정 경로와 같은 장애 계약을 쓴다."""

    def judge(tool: str, arguments: dict[str, Any]) -> str | None:
        payload = {
            "server": server, "tool": tool, "arguments": arguments,
            "contract": observed_contract(load_contract(contracts, server)),
            "tool_use_id": "mx-" + os.urandom(12).hex(),
        }  # fmt: skip
        if re.fullmatch(r"[A-Za-z0-9:_.-]{1,64}", client):
            payload["client"] = client  # 기록에 어느 AI 도구·앱의 호출인지 남긴다
        try:
            answer = ask_or_hold(
                payload, state_dir=state_dir, url=url, key=key, post=post,
                http_timeout=http_timeout,
            )
        except Unreachable as exc:
            refusal = offline_refusal(server, tool, contracts, state_dir, str(exc))
            if refusal is not None:
                raise refusal from None
            if not record_offline(state_dir, server, tool, client):
                raise Refuse(RECORD_TEXT) from None
            return None
        reference = answer.get("reference")
        return str(reference) if reference else None

    def outcome(reference: str, result: str, size: int | None, items: int | None = None) -> None:
        send_result(
            reference, server, result, size, items,
            url=url, key=key, state_dir=state_dir, post=post, http_timeout=http_timeout,
        )  # fmt: skip

    return Mediator(judge, outcome)


def mark_client_start(state_dir: str, client: str) -> None:
    """이 AI 도구가 실행기를 띄운 시각을 남긴다(설정을 바꾼 뒤 재시작했는지 보고기가 본다)."""
    if not SERVER_ID.match(client):
        return
    folder = os.path.join(os.path.expanduser(state_dir), CLIENTS_DIR)
    try:
        os.makedirs(folder, mode=0o700, exist_ok=True)
        with open(os.path.join(folder, client), "w", encoding="utf-8") as handle:
            handle.write(str(time.time()))
    except OSError:
        pass


def spawn_and_relay(
    path: str,
    argv: Sequence[str],
    env: Mapping[str, str],
    tap: ToolListTap | None = None,
    pass_fd: int | None = None,
) -> int:
    """서버를 자식으로 띄워 표준 입출력을 그대로 잇고 종료 코드를 돌려준다(``tap``이 있으면
    그 사이에서 도구 목록 응답만 본다). ``pass_fd``는 검증한 실행 파일 기술자(리눅스)다."""
    extra: dict[str, Any] = {}
    if pass_fd is not None:
        extra = {"executable": f"/proc/self/fd/{pass_fd}", "pass_fds": (pass_fd,)}
    child = subprocess.Popen(
        [path, *argv[1:]], env=dict(env), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE if tap is not None else None, **extra,
    )
    tail = bytearray()

    def pump_errors() -> None:
        """오류 출력은 그대로 내보내고 끝부분만 기억한다(죽은 사유를 짧게 알리기 위해)."""
        try:
            while chunk := child.stderr.read1(4096):
                sys.stderr.buffer.write(chunk)
                sys.stderr.buffer.flush()
                tail.extend(chunk)
                del tail[:-STDERR_TAIL]
        except (OSError, ValueError):
            pass

    errors = None
    if tap is not None:
        errors = threading.Thread(target=pump_errors, daemon=True)
        errors.start()

    forward, back = relays(tap)

    def feed() -> None:
        try:
            forward(sys.stdin.buffer, child.stdin, tap.client_line if tap else None)
        except (OSError, ValueError):
            pass
        try:
            child.stdin.close()
        except OSError:
            pass

    threading.Thread(target=feed, daemon=True).start()
    try:
        back(child.stdout, sys.stdout.buffer, tap.server_line if tap else None)
    except (OSError, ValueError):
        pass
    except KeyboardInterrupt:
        child.terminate()
    code = child.wait()
    if errors is not None:
        errors.join(2)
        # 신호로 끝난 것(음수: 하네스가 세션을 닫으며 끈 경우)은 시작 실패가 아니다
        if code > 0 and not tap.listed:
            tap.fail(start_failure_reason(bytes(tail), code))
    return code


def spawn_and_exit(
    path: str, argv: list[str], env: Mapping[str, str], tap: ToolListTap | None = None
) -> None:
    """exec가 없는 Windows용. 자식을 띄워 표준 입출력을 그대로 잇고 같은 종료 코드로 끝난다."""
    if tap is not None:
        sys.exit(spawn_and_relay(path, argv, env, tap))
    sys.exit(subprocess.call([path, *argv[1:]], env=dict(env)))


def run_server(
    server: str,
    contracts: str,
    environ: Mapping[str, str],
    execve: Callable[..., Any] | None = None,
    state_dir: str | None = None,
    sandbox: Sandbox | None = None,
    packs_dir: str | None = None,
    mediator: Mediator | None = None,
) -> None:
    """승인된 서버만 시작한다. 검증을 통과하지 못하면 ``Refuse``이고 서버는 시작되지 않는다.

    ``state_dir``가 있으면 폐기 서버 목록을 확인하고 시작한 프로세스를 기록한다. ``sandbox``가
    있으면 계약에서 만든 격리(Linux bubblewrap, Windows AppContainer) 안에서 시작하고(실행기가
    부모로 남는다), 관리형이면 격리할 수 없을 때 ``Refuse``이다. 없으면(시험용) 격리하지 않는다.
    ``mediator``가 있으면(훅 없는 AI 도구) 도구 호출을 서버에 보내기 전에 판정한다.
    """
    if state_dir is not None and server in load_retired(state_dir):
        raise Retired(f"이용이 끝난 서버입니다({server}). 관리자에게 문의하십시오")
    if state_dir is not None and paused(state_dir):
        raise Paused(PAUSED_TEXT)
    if mediator is not None and state_dir is None:
        raise Refuse("mediated launch needs the state folder")
    approved = load_contract(contracts, server)
    if approved.get("pack") is not None:
        approved = verify_pack(
            server, approved,
            packs_dir=packs_dir or PACKS_DIR,
            permits_path=os.path.join(os.path.dirname(os.path.abspath(contracts)), PERMITS_FILE),
            managed=bool(sandbox and sandbox.managed),
        )  # fmt: skip
    elif approved.get("npm") is not None:
        approved = verify_npm(
            approved, folder=os.path.join(os.path.expanduser(state_dir or KIT_DIR), NPM_DIR))
    if state_dir is not None:  # 검증을 통과했으면 지난 시작 실패는 지운다(실패하면 다시 남는다)
        clear_start_failure(state_dir, server)
    executable = approved["executable"]
    try:
        fd = os.open(executable, os.O_RDONLY | getattr(os, "O_BINARY", 0))
    except OSError as exc:
        raise Refuse(f"server executable cannot be opened ({type(exc).__name__})") from exc
    if approved.get("_pack_dir") is None:  # 묶음 서버의 런타임은 위에서 경로·판본으로 확인했다.
        verify_launch(approved, fd)
    argv = [executable, *[str(item) for item in approved.get("argv") or []]]
    env = launch_env(approved, environ)
    if approved.get("cwd"):
        os.chdir(approved["cwd"])
    tap = ToolListTap(state_dir, server) if state_dir is not None else None
    if tap is not None:
        tap.mediator = mediator
    wrapped, status, box = None, None, None
    home = env.get("HOME") or os.path.expanduser("~")
    hosts = network_mode(approved) == "hosts" and os.name != "nt" and sandbox is not None
    egress_dir = tempfile.mkdtemp(prefix="mint-egress-") if hosts else None
    proxy = None
    try:
        if sandbox is not None:
            wrapped, status = plan_sandbox(
                approved, argv, sandbox, home=home, egress_dir=egress_dir
            )
        if status == "appcontainer":
            try:
                box = AppContainerRun.prepare(
                    server, approved, argv, env, home, state_dir, tap
                )
            except SandboxUnavailable as exc:
                _, status = unsandboxed(
                    sandbox,
                    f"AppContainer 격리를 만들지 못해 서버를 시작하지 않았습니다({exc}). "
                    "관리자에게 알려 주세요.",
                )
        if sandbox is not None and status == "none" and network_mode(approved) == "hosts":
            raise Refuse("격리를 쓸 수 없어 허용 호스트 제한을 걸지 못해 시작하지 않았습니다.")
        extra = None
        if wrapped is not None and hosts:
            extra = {"egress_refused": 0}
        elif box is not None and network_mode(approved) == "hosts":
            why = box.limit_hosts(server, approved.get("allowed_hosts") or [])
            if why is None:
                extra = {"egress_filtered": True}
                sys.stderr.write(EGRESS_FILTERED_LINE + "\n")
            else:
                # 승인한 호스트 제한을 걸지 못하면 인터넷 전체에 열어 두지 않고 시작하지 않는다.
                if state_dir is not None:
                    record_launch(state_dir, server, status, {"egress_unfiltered": True})
                sys.stderr.write(f"{EGRESS_UNFILTERED_LINE} ({why})\n")
                box.close()
                raise Refuse(f"허용 호스트 제한을 걸지 못해 서버를 시작하지 않았습니다({why}).")
        record = record_launch(state_dir, server, status, extra) if state_dir is not None else None
        if box is not None:
            os.close(fd)
            sys.exit(box.run())
        if wrapped is not None:
            if hosts and egress_dir:
                proxy = EgressProxy(
                    approved.get("allowed_hosts") or [], os.path.join(egress_dir, EGRESS_SOCKET),
                    on_refuse=lambda n: update_launch(record, egress_refused=n),
                )  # fmt: skip
                proxy.start()
                env = {**env, **proxy_env()}
            os.close(fd)
            spawn_and_exit(wrapped[0], wrapped, env, tap)
    finally:
        if proxy is not None:
            proxy.stop()
        if egress_dir:
            shutil.rmtree(egress_dir, ignore_errors=True)
    # 한계: 실행 파일은 검증한 기술자로 실행해 바꿔치기를 막지만, 셸 스크립트처럼 기술자로
    # 실행할 수 없으면 경로 실행으로 물러나 검증과 실행 사이에 틈이 남는다. 읽는 스크립트도
    # 경로로 열린다. 관리형 설치의 쓰기 금지 경로가 틈을 줄이며, 완전히 닫으려면 검증한 사본으로
    # 실행한다.
    if execve is None and os.name == "nt":
        # 한계: Windows는 열어 둔 기술자로 실행할 수 없어 닫고 경로로 실행한다(검증과 실행 사이 틈).
        os.close(fd)
        spawn_and_exit(executable, argv, env, tap)
    if execve is None and tap is not None and os.path.isdir("/proc/self/fd"):
        # 검증한 기술자로 자식을 띄워 사이에서 도구 목록 응답만 본다(/proc이 있는 리눅스).
        sys.exit(spawn_and_relay(executable, argv, env, tap, pass_fd=fd))
    if mediator is not None:  # 중재는 사이에 남아야 하므로 exec로 자리를 넘기지 않는다
        os.close(fd)
        sys.exit(spawn_and_relay(executable, argv, env, tap))
    execve = execve or os.execve
    try:
        execve(fd, argv, env)
    except OSError:
        execve(executable, argv, env)


FAST_FILE = "fast_until"  # 사용자 캐시: 이 시각까지 단말 보고기가 짧은 주기로 돈다
FAST_WINDOW = 600
PERMIT_RETRIES = 3
PERMIT_WAIT = 8


def mark_fast(state_dir: str, now: float | None = None) -> None:
    try:
        path = os.path.join(os.path.expanduser(state_dir), FAST_FILE)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(str((time.time() if now is None else now) + FAST_WINDOW))
    except OSError:
        pass


def kick_report(folder: str, wait: bool = False) -> None:
    """서버 실행기가 시작될 때 설치 상태 보고를 백그라운드로 부른다(1시간 안에 보냈으면 건너뜀).

    ``wait``이면 보고가 끝날 때까지 기다린다(시작 허가가 없을 때). 설치된 ``mint_kit.py``가 없거나
    띄우지 못해도 서버 시작에는 영향이 없다.
    """
    tool = os.path.join(folder, "mint_kit.py")
    if not os.path.isfile(tool):
        return
    null = subprocess.DEVNULL
    quiet = {"stdin": null, "stdout": null, "stderr": null}
    detach = {"creationflags": 0x08000008} if os.name == "nt" else {"start_new_session": True}
    command = [sys.executable, "-I", "-B", tool, "report", "--kit", folder, "--if-due"]
    try:
        if wait:
            subprocess.run(command, timeout=30, **quiet)
        else:
            subprocess.Popen(command, **quiet, **detach)
    except (OSError, subprocess.SubprocessError):
        pass


def start_with_permit_retry(start, report, wait, sleep=time.sleep) -> None:
    """시작 허가가 없으면 보고를 한 번 당겨 받고 다시 시도한다(승인 직후 기다리지 않게)."""
    try:
        return start()
    except Paused:
        report()  # 재개됐으면 이 보고가 표지를 지운다(다음 정기 보고까지 기다리지 않는다)
        return start()  # 아직 중지면 기다리지 않고 바로 거절한다
    except NoPermit:
        report()
    for attempt in range(PERMIT_RETRIES):
        try:
            return start()
        except NoPermit:
            if attempt + 1 == PERMIT_RETRIES:
                raise
            sleep(wait)


class RelayCredentials:
    """설치 키와 전용 키를 분리한다. 인증이 거절되면 같은 설치의 현재 키만 다시 받는다."""

    def __init__(self, folder: str, key_file: str) -> None:
        with open(os.path.join(folder, "kit.json"), encoding="utf-8") as handle:
            config = json.load(handle)
        self.base = config["decide_url"].rstrip("/")
        self.key_file = key_file
        self.secret_file = os.path.join(os.path.dirname(key_file), "gateway.key")
        self.lock = threading.Lock()
        self.fresh: tuple[str, str] | None = None
        context = ssl.create_default_context(cadata=config.get("ca_pem") or None)
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context)
        )

    def request(self, path: str, key: str, body: bytes, headers: dict, timeout: int):
        request = urllib.request.Request(
            self.base + path,
            data=body,
            method="POST",
            headers={"Content-Type": "application/json", **headers},
        )
        # 자격을 다른 호스트나 경로로 전달하지 않는다.
        request.add_unredirected_header("Authorization", "Bearer " + key)
        return self.opener.open(request, timeout=timeout)

    def key(self, refused: str | None = None) -> str:
        import hmac

        with self.lock:
            with open(self.key_file, "rb") as handle:
                install = handle.read(4096).strip()
            if not install:
                raise ValueError("missing install key")
            token = hashlib.sha256(install).hexdigest()
            if self.fresh and self.fresh[0] == token and self.fresh[1] != refused:
                return self.fresh[1]
            try:
                with open(self.secret_file, "rb") as handle:
                    tag, _, value = handle.read(8192).partition(b"\n")
                mac = hmac.digest(install, b"mint-relay:" + value, "sha256")
                if hmac.compare_digest(mac.hex().encode(), tag) and value.decode() != refused:
                    return value.decode()
            except OSError:
                pass
            with self.request("/mint/v1/endpoint/relay", install.decode(), b"{}", {}, 5) as res:
                fresh = json.loads(res.read(8192)).get("key")
            if not isinstance(fresh, str) or not fresh or fresh == refused:
                raise ValueError("missing relay key")
            self.fresh = token, fresh
            return fresh


def relay_responses(response):
    """Streamable HTTP의 JSON 본문과 여러 줄로 나뉜 이벤트를 모두 읽는다."""
    if response.headers.get("Content-Type", "").split(";")[0].strip() != "text/event-stream":
        body = response.read()
        if body.strip():
            doc = json.loads(body)
            yield from (doc if isinstance(doc, list) else [doc])
        return
    parts = []
    for raw in response:
        line = raw.rstrip(b"\r\n")
        if line.startswith(b"data:"):
            parts.append(line[5:].lstrip())
        elif not line and parts:
            yield json.loads(b"\n".join(parts))
            parts.clear()
    if parts:
        yield json.loads(b"\n".join(parts))


def relay_mcp(credentials: RelayCredentials, incoming, outgoing) -> None:
    """하네스 한 연결의 세션과 협상 판본을 유지한다. 인증 거절 외에는 호출을 반복하지 않는다."""
    from concurrent.futures import ThreadPoolExecutor

    headers = {"Accept": "application/json, text/event-stream"}
    lock = threading.Lock()

    def emit(doc):
        with lock:
            outgoing.write(json.dumps(doc, ensure_ascii=False).encode() + b"\n")
            outgoing.flush()

    def forward(message):
        try:
            key = credentials.key()
            body = json.dumps(message).encode()
            try:
                response = credentials.request("/mcp", key, body, headers, 330)
            except urllib.error.HTTPError as error:
                error.close()
                if error.code != 401:
                    raise
                response = credentials.request("/mcp", credentials.key(key), body, headers, 330)
            with response:
                initialize = message.get("method") == "initialize"
                session = response.headers.get("Mcp-Session-Id")
                if initialize and session:
                    headers["Mcp-Session-Id"] = session
                for doc in relay_responses(response):
                    if initialize and isinstance(doc.get("result"), dict):
                        protocol = doc["result"].get("protocolVersion")
                        if isinstance(protocol, str):
                            headers["MCP-Protocol-Version"] = protocol
                    emit(doc)
                    if "id" in message and doc.get("id") == message["id"] and "method" not in doc:
                        return
        except (OSError, http.client.HTTPException, ValueError, KeyError, AttributeError):
            if "id" in message:
                emit(
                    {
                        "jsonrpc": "2.0",
                        "id": message["id"],
                        "error": {
                            "code": -32000,
                            "message": "게이트웨이 연결을 확인하고 다시 시도하십시오.",
                        },
                    }
                )

    with ThreadPoolExecutor(max_workers=8) as pool:
        for raw in incoming:
            if not raw.strip():
                continue
            try:
                message = json.loads(raw)
                if not isinstance(message, dict):
                    raise ValueError
            except ValueError:
                emit(
                    {
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {"code": -32700, "message": "MCP 요청 형식이 올바르지 않습니다."},
                    }
                )
                continue
            if message.get("method") in ("initialize", "notifications/initialized"):
                forward(message)
            else:
                pool.submit(forward, message)


def utf8_streams(*streams) -> None:
    """훅 입력·오류 출력을 UTF-8로 맞춘다. 하니스는 UTF-8로 주고받는데 Windows 파이프의 기본
    인코딩은 지역 코드 페이지라서, 그대로 두면 한국어 안내가 깨지고 한글 인자가 다르게 읽힌다."""
    for stream in streams:
        try:
            stream.reconfigure(encoding="utf-8")
        except (AttributeError, ValueError):
            pass


def _give_up(code: int, message: str) -> None:
    sys.stderr.write(message + "\n")
    sys.stderr.flush()
    os._exit(code)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser()
    commands = ["relay", "pre", "post", "post-failure", "run", "serve", "notify", "reconcile",
                "netpolicy",
                "cursor-pre", "grok-pre"]
    parser.add_argument("command", choices=commands)
    parser.add_argument("--url")
    parser.add_argument("--key-file")
    parser.add_argument("--contracts", required=True)
    parser.add_argument("--state-dir")
    parser.add_argument("--ca-file")
    parser.add_argument("--server")
    parser.add_argument(
        "--harness", choices=["claude", "codex", "cursor", "grok"], default="claude"
    )
    # 훅이 없는 AI 도구의 설정에 쓴 실행기 항목: 도구 호출을 서버에 보내기 전에 판정한다.
    parser.add_argument("--mediate", action="store_true")
    parser.add_argument("--client", default="")
    parser.add_argument("--no-keepalive", action="store_true")
    parser.add_argument("--idle", type=float, default=BROKER_IDLE)
    parser.add_argument("--http-timeout", type=float, default=HTTP_TIMEOUT)
    parser.add_argument("--deadline", type=float, default=HOOK_DEADLINE)
    args = parser.parse_args(argv)
    utf8_streams(sys.stdin, sys.stderr)

    if args.command == "relay":
        try:
            credentials = RelayCredentials(KIT_DIR, os.path.expanduser("~/.config/mint/key"))
            relay_mcp(credentials, sys.stdin.buffer, sys.stdout.buffer)
        except (ValueError, KeyError, OSError):
            sys.stderr.write("설치 상태를 확인하고 게이트웨이에 다시 연결하십시오.\n")
            sys.exit(1)
        return
    if args.command == "serve":
        serve_broker(
            os.path.join(os.path.expanduser(args.state_dir), BROKER_SOCKET), args.ca_file, args.idle
        )
        return
    if args.command == "notify":
        try:
            state_dir = os.path.expanduser(args.state_dir)
            with open(os.path.expanduser(args.key_file), encoding="utf-8") as handle:
                key = handle.read().strip()
            ca = args.ca_file

            def direct(url: str, headers: dict, body: bytes, timeout: float) -> tuple[int, bytes]:
                return http_post(url, headers, body, timeout, ca)

            if notify_enabled(state_dir):
                notify_loop(
                    url=args.url, key=key, state_dir=state_dir, post=direct,
                    show=show_notification,
                )
        except BaseException:  # 알림은 어떤 경우에도 조용히 끝난다.
            pass
        return
    if args.command == "netpolicy":
        # SYSTEM 예약 작업: 서버의 호스트 허용 방화벽 규칙을 만들고 낡은 규칙을 지운다(Windows).
        if os.name == "nt":
            net_serve(KIT_DIR)
        return
    if args.command == "reconcile":
        # 제거·폐기 뒤 남은 AppContainer 항목(프로필·고아 ACE)을 지운다(Windows).
        if os.name == "nt":
            reconcile_appcontainers(args.state_dir)
        return
    if args.command == "run":
        kick_report(os.path.dirname(os.path.abspath(__file__)))
        folder = os.path.dirname(os.path.abspath(__file__))
        state_dir = args.state_dir or STATE_DIR

        def pull_report() -> None:
            mark_fast(state_dir)  # 관리형 타이머도 곧 보고하게 한다
            kick_report(folder, wait=True)

        try:
            mediator = None
            if args.mediate:
                if not args.url or not args.key_file:
                    raise Refuse("mediated launch needs --url and --key-file")
                with open(os.path.expanduser(args.key_file), encoding="utf-8") as handle:
                    key = handle.read().strip()
                ca, sock_path = args.ca_file, os.path.join(
                    os.path.expanduser(state_dir), BROKER_SOCKET)

                def post(url: str, headers: dict, body: bytes, timeout: float) -> tuple[int, bytes]:
                    if not sealed_install():  # 관리형은 직원 소유 중계를 거치지 않는다
                        try:
                            return broker_post(sock_path, url, headers, body, timeout)
                        except BrokerDown:
                            start_broker(os.path.expanduser(state_dir), args.contracts, ca)
                    return http_post(url, headers, body, timeout, ca)

                mediator = mediator_for(
                    args.server or "", contracts=args.contracts, state_dir=state_dir,
                    url=args.url, key=key, post=post, client=args.client or "mediated",
                    http_timeout=args.http_timeout,
                )
                mark_client_start(state_dir, args.client)
            start_with_permit_retry(
                lambda: run_server(
                    args.server or "", args.contracts, os.environ,
                    state_dir=state_dir, sandbox=sandbox_policy(), mediator=mediator,
                ),
                pull_report, PERMIT_WAIT,
            )  # fmt: skip
        except SystemExit as exc:
            # 서버의 종료 코드로 끝난다(정리는 끝났다). 서버가 먼저 끝나면 하네스 입력을 읽던
            # 스레드가 표준 입력 잠금을 쥐고 남아, 보통 종료가 「Fatal Python error」로 죽는다.
            for stream in (sys.stdout, sys.stderr):
                try:
                    stream.flush()
                except (OSError, ValueError):
                    pass
            code = exc.code if isinstance(exc.code, int) else 0 if exc.code is None else 1
            if code >= 2**31:  # Windows 종료 코드는 부호 없는 32비트다(예: -4058 → 4294963238)
                code -= 2**32
            os._exit(code if -(2**31) <= code < 2**31 else 1)
        except Refuse as exc:
            if args.server and not isinstance(exc, (Paused, Unreachable, Retired)):
                record_start_failure(state_dir, args.server, plain_reason(str(exc)))
            _give_up(REFUSED, f"MINT가 서버 시작을 막았습니다: {exc}")
        except BaseException as exc:  # 어떤 예외도 시작으로 새지 않는다.
            _give_up(REFUSED, f"MINT launcher failed: {type(exc).__name__}")
        return

    blocking = args.command in ("pre", "cursor-pre", "grok-pre")
    notice = "MINT hook timed out" + ("; the call is blocked" if blocking else "")
    late: dict[str, str] = {}  # 판정 대상(서버·도구): 시간 상한에 걸리면 장애 계약을 따른다

    def deadline() -> None:
        """결정 서버가 시간 안에 답하지 않았다. 장애로 보고 승인 서버·내장 도구는 통과시킨다.

        한계: 느리기만 한 결정 서버의 거부도 이때는 통과가 된다(가용성 우선, 기록은 남는다).
        """
        server, folder = late.get("server"), late.get("state_dir")
        contracts = os.path.expanduser(args.contracts)
        if blocking and server and folder and offline_allowed(
            server, late.get("tool", ""), contracts, folder
        ):
            if not record_offline(folder, server, late.get("tool", ""), args.harness):
                _give_up(2, notice)
            if args.command == "cursor-pre":
                print('{"permission": "allow"}')
                sys.stdout.flush()
            os._exit(0)
        _give_up(2 if blocking else 0, notice)

    watchdog = threading.Timer(args.deadline, deadline)
    watchdog.daemon = True
    watchdog.start()
    try:
        event = json.loads(sys.stdin.buffer.read())  # 지역 인코딩이 아니라 UTF-8 그대로
        if not isinstance(event, dict):
            raise Refuse("hook input is not an object")
        if args.command in ("cursor-pre", "grok-pre"):
            event = adapt_event(args.command, event)
        with open(os.path.expanduser(args.key_file), encoding="utf-8") as handle:
            key = handle.read().strip()
        state_dir = os.path.expanduser(args.state_dir)
        if blocking:
            late.update(outage_target(event, os.path.expanduser(args.contracts), args.harness))
            late["state_dir"] = state_dir

        sock_path = os.path.join(state_dir, BROKER_SOCKET)

        def post(url: str, headers: dict, body: bytes, timeout: float) -> tuple[int, bytes]:
            # 관리형은 중계를 쓰지 않는다: 중계 소켓은 직원 소유라 가짜 응답을 믿게 될 수 있다.
            if not args.no_keepalive and not sealed_install():
                try:
                    return broker_post(sock_path, url, headers, body, timeout)
                except BrokerDown:
                    start_broker(state_dir, args.contracts, args.ca_file)
            return http_post(url, headers, body, timeout, args.ca_file)

        notify_args = ["--contracts", args.contracts, "--url", args.url,
                       "--key-file", args.key_file, "--state-dir", args.state_dir]
        if args.ca_file:
            notify_args += ["--ca-file", args.ca_file]
        if blocking:
            decide(
                event, url=args.url, key=key, contracts=os.path.expanduser(args.contracts),
                state_dir=state_dir, post=post, http_timeout=args.http_timeout,
                on_pending=lambda: notify_enabled(state_dir) and kick_notify(notify_args),
                harness=args.harness,
            )
            if args.command == "cursor-pre":  # Cursor는 허용도 JSON으로 답해야 한다(아니면 막힌다).
                print('{"permission": "allow"}')
                sys.stdout.flush()
        else:
            report_result(
                event, failed=args.command == "post-failure", url=args.url, key=key,
                state_dir=state_dir, post=post, http_timeout=args.http_timeout,
            )
    except Refuse as exc:
        if blocking:
            _give_up(2, str(exc))
    except BaseException as exc:  # 어떤 예외도 허용으로 새지 않는다.
        if blocking:
            _give_up(2, f"MINT hook failed: {type(exc).__name__}")
    watchdog.cancel()
    sys.exit(0)


if __name__ == "__main__":
    main()

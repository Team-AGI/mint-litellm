"""단말 설치 묶음(Linux는 tar.gz, Windows는 zip)을 만든다. 같은 입력이면 같은 바이트이다."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import tarfile
import zipfile
from collections.abc import Mapping, Sequence
from functools import lru_cache
from pathlib import Path
from typing import Any

from mint_litellm.types.exec_contract import ExecContract

KIT = Path(__file__).resolve().parent / "kit"
PROGRAMS = (
    ("mint_kit.py", KIT / "mint_kit.py", 0o644),
    ("mint_agent.py", KIT / "mint_agent.py", 0o644),
)
# 운영체제마다 설치기 진입 파일이 다르다. 판본은 모든 파일의 해시라 어느 쪽을 받아도 같다.
LAUNCHERS = {
    "linux": (("install.sh", KIT / "install.sh", 0o755),),
    "windows": (
        ("install.cmd", KIT / "install.cmd", 0o644),
        ("install.ps1", KIT / "install.ps1", 0o644),
    ),
}
FILES = tuple(item for launchers in LAUNCHERS.values() for item in launchers) + PROGRAMS
HARNESSES = ("claude", "codex", "cursor", "grok")
GATEWAY_NAME = "litellm_gateway"  # 하네스 설정의 게이트웨이 서버 이름(승인 로컬 서버는 쓸 수 없다)


def _text(path: Path) -> bytes:
    return path.read_bytes().replace(b"\r\n", b"\n")


def program_bytes(name: str) -> bytes:
    """묶음의 프로그램 파일 내용(단말에 설치되는 것)."""
    return next(_text(path) for n, path, _ in PROGRAMS if n == name)


@lru_cache(maxsize=1)
def kit_version() -> str:
    """묶음 프로그램 파일 내용의 해시. 사용자 키·서버 목록과 무관하다."""
    digest = hashlib.sha256()
    for name, path, _ in FILES:
        digest.update(name.encode() + b"\0" + _text(path))
    return digest.hexdigest()


def kit_serial() -> int:
    """단조 증가 판본 번호: 묶음 프로그램 파일의 가장 늦은 수정 시각(초).

    ponytail: 파일 시각 기반이라 배포가 시각을 보존하지 않으면 어긋난다. 필요하면 빌드 번호로.
    """
    return max(int(path.stat().st_mtime) for _, path, _ in FILES)


def approved_contracts(documents: Mapping[str, Mapping[str, Any]]) -> dict[str, dict[str, Any]]:
    """서버 이름 -> 승인된 실행 계약 필드. 비밀은 계약에 값이 없고 참조만 있다."""
    return {
        name: ExecContract.model_validate(
            {k: v for k, v in document.items() if k != "identity_kind"}
        ).model_dump(mode="json")
        for name, document in sorted(documents.items())
    }


def build_kit(
    documents: Mapping[str, Mapping[str, Any]],
    *,
    decide_url: str,
    key: str,
    ca_pem: str | None = None,
    platform: str = "linux",
    harnesses: Sequence[str] = ("claude",),
    allow_unsandboxed: bool = False,
    gateway_key: str | None = None,
) -> bytes:
    if platform not in LAUNCHERS or not harnesses or not set(harnesses) <= set(HARNESSES):
        raise ValueError("unknown platform or harness")
    config = {
        "kit_version": kit_version(),
        "kit_serial": kit_serial(),
        "harnesses": [h for h in HARNESSES if h in harnesses],
        "decide_url": decide_url,
        "key": key,
        "ca_pem": ca_pem,
        "servers": approved_contracts(documents),
    }
    from mint_litellm.endpoint import kit_sign

    update_key = kit_sign.public_key_hex()
    if update_key:
        config["update_keys"] = [update_key]
        config["update_key"] = update_key  # 단말이 갱신 묶음의 서명을 검증하는 고정 공개 키
    if allow_unsandboxed:
        config["allow_unsandboxed"] = True  # 관리형 단말이 격리 없이 서버를 시작해도 된다.
    if gateway_key:
        # 관리형 단말의 하네스가 LiteLLM 게이트웨이 MCP를 쓰게 하는 사용자 결속 MCP 전용 키.
        config["gateway"] = {"name": GATEWAY_NAME, "url": decide_url.rstrip("/") + "/mcp"}
        config["gateway_relay"] = True
    members = [(name, _text(path), mode) for name, path, mode in (*LAUNCHERS[platform], *PROGRAMS)]
    if gateway_key:
        members.append(("gateway.key", gateway_key.encode(), 0o600))
    members.append(("kit.json", json.dumps(config, indent=1).encode(), 0o600))
    raw = io.BytesIO()
    if platform == "windows":
        with zipfile.ZipFile(raw, "w", zipfile.ZIP_DEFLATED) as archive:
            for name, data, _ in members:
                info = zipfile.ZipInfo(f"mint-kit/{name}", date_time=(1980, 1, 1, 0, 0, 0))
                info.compress_type = zipfile.ZIP_DEFLATED
                archive.writestr(info, data)
        return raw.getvalue()
    with gzip.GzipFile(fileobj=raw, mode="wb", mtime=0) as packed:
        with tarfile.open(fileobj=packed, mode="w", format=tarfile.PAX_FORMAT) as archive:
            for name, data, mode in members:
                info = tarfile.TarInfo(f"mint-kit/{name}")
                info.size, info.mode, info.mtime = len(data), mode, 0
                archive.addfile(info, io.BytesIO(data))
    return raw.getvalue()

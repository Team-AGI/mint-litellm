"""로컬 실행(stdio) 서버의 실행 계약. URL 해시와 따로 서버 식별에 쓴다.

비밀 값은 담지 않고 참조 ID만 담는다. 문자열은 정규화하지 않고 바이트 그대로 비교한다
(유니코드 정규화·심볼릭 링크 해석·환경 확장은 하지 않는다). 일치 판정은 MINT 서버가 계약 해시를
계산해 승인본과 비교하며, 클라이언트가 보낸 참/거짓은 입력으로 받지 않는다.
"""

import hashlib
import ntpath
import posixpath
import re
from typing import Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationInfo,
    field_validator,
    model_serializer,
    model_validator,
)

from mint_litellm.types.canonical import canonical_text
from mint_litellm.types.decision import ResolvedServer

SCHEMA_VERSION = 1
_SHA256 = r"^[0-9a-f]{64}$"
_SEMVER = (r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
           r"(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$")
NPX = "npx"  # 3판 실행 파일: 단말이 PATH에서 찾는다
_DRIVE = re.compile(r"^[A-Za-z]:\\")  # Windows 절대 경로(드라이브 글자로 시작)


def _check_path(value: str) -> str:
    posix = posixpath.isabs(value) and posixpath.normpath(value) == value
    windows = _DRIVE.match(value) and ntpath.normpath(value) == value
    if "\0" in value or not (posix or windows):
        raise ValueError("path must be absolute and normalized")
    return value


class FileAccess(BaseModel):
    """서버가 접근한다고 선언한 경로(마운트 포함)와 권한. ``ro``는 읽기, ``rw``는 읽기·쓰기."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    path: str = Field(min_length=1, max_length=1024)
    mode: Literal["ro", "rw"] = "ro"

    @field_validator("path")
    @classmethod
    def _absolute_normal_path(cls, value: str) -> str:
        return _check_path(value)


# 허용 호스트: 정확한 이름·IPv4 리터럴·``[IPv6]`` 또는 ``*.도메인`` 접미, 뒤에 선택적 ``:포트``.
# 포트가 없으면 모든 포트이다. 소문자만 받고 정규화하지 않는다.
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_HOST_ENTRY = re.compile(
    rf"^(?:(?:\*\.)?{_LABEL}(?:\.{_LABEL})*|\[[0-9a-f:.]+\])(?::([0-9]{{1,5}}))?$"
)
_ADDRESS = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://")
_RUNNERS = {"npx", "bunx", "uvx", "pipx", "npm", "pnpm", "yarn", "bun", "uv"}


def network_hints(contract: "ExecContract") -> list[str]:
    """등록할 때 보이는 안내. 집행은 네트워크 선언이 하고, 주소·패키지 실행기는 단서일 뿐이다."""
    if contract.network in ("none", "hosts"):
        return []
    exe = posixpath.basename(contract.executable.replace("\\", "/")).lower()
    exe = re.sub(r"\.(exe|cmd|bat)$", "", exe)
    values = [*contract.argv, *contract.env.values()]
    hints = []
    if contract.network is None:
        hints.append("네트워크 미제한: 선언이 없어 격리가 막지 않습니다(--network none).")
    if exe in _RUNNERS or any(_ADDRESS.search(v) for v in values):
        hints.append("이 계약은 네트워크를 쓸 것으로 보입니다.")
    return hints


class WinPackRef(BaseModel):
    """Windows PC용 묶음. 해시이거나, 의존 라이브러리에 Windows용 빌드가 없다는 표시이다."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    sha256: str | None = Field(default=None, pattern=_SHA256)
    unavailable: bool = False

    @model_validator(mode="after")
    def _one_of(self) -> "WinPackRef":
        if (self.sha256 is None) != self.unavailable:
            raise ValueError("a windows pack is either a hash or unavailable")
        return self

    @model_serializer(mode="wrap")
    def _omit_unset(self, handler):
        data = handler(self)
        if data.get("sha256") is None:
            data.pop("sha256", None)
        if not data.get("unavailable"):
            data.pop("unavailable", None)
        return data


class PackRef(BaseModel):
    """서버 쪽에서 만든 실행 묶음(wheel 모음)을 가리킨다. 묶음 해시가 정체성이다.

    ``sha256``은 Linux 묶음이고 정체성이다. ``windows``는 같은 요구 사항으로 만든 Windows 묶음이다
    (없으면 계약 문서에 나타나지 않아 이전 해시가 그대로다).
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    sha256: str = Field(pattern=_SHA256)
    runtime: Literal["python3"]
    python: str = Field(pattern=r"^[0-9]{1,2}\.[0-9]{1,3}$")  # major.minor
    entry: str = Field(pattern=r"^[A-Za-z_][A-Za-z0-9_.]*:[A-Za-z_][A-Za-z0-9_]*$", max_length=256)
    windows: WinPackRef | None = None

    @model_serializer(mode="wrap")
    def _omit_no_windows(self, handler):
        data = handler(self)
        if data.get("windows") is None:
            data.pop("windows", None)
        return data


class NpmRef(BaseModel):
    """npm 레지스트리 패키지의 정확한 판본·dist.integrity(sha512)·bin 이름. 이 값이 정체성이다."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    name: str = Field(pattern=r"^(@[a-z0-9][a-z0-9._-]{0,100}/)?[a-z0-9][a-z0-9._-]{0,100}$")
    version: str = Field(pattern=_SEMVER, max_length=64)
    integrity: str = Field(pattern=r"^sha512-[A-Za-z0-9+/]{86}==$")
    bin: str = Field(pattern=r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$")  # 실행할 bin 이름


class ExecContract(BaseModel):
    """승인 대상 로컬 서버의 실행 계약. 판본이 바뀌면 필드를 더하고 ``schema_version``을 올린다."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    # 1판: 실행 파일 해시로 식별. 2판: ``pack``의 묶음 해시로 식별(``executable``은 런타임 경로).
    # 3판: npm 레지스트리의 이름@판본과 무결성 해시로 식별(``executable``은 ``npx``, 경로가 아니다).
    schema_version: Literal[1, 2, 3] = SCHEMA_VERSION
    executable: str = Field(min_length=1, max_length=1024)
    argv: tuple[str, ...] = Field(default=(), max_length=64)
    # 비어 있으면 작업 디렉터리를 비교하지 않는다(하네스가 세션 디렉터리에서 서버를 띄운다).
    cwd: str | None = Field(default=None, min_length=1, max_length=1024)
    executable_sha256: str | None = Field(default=None, pattern=_SHA256)
    pack: PackRef | None = None
    npm: NpmRef | None = None
    script_sha256: str | None = Field(default=None, pattern=_SHA256)
    env: dict[str, str] = Field(default_factory=dict, max_length=64)
    secret_refs: dict[str, str] = Field(default_factory=dict, max_length=64)

    # 선언한 파일 접근. 비어 있으면(선언 없음) 계약 문서에 나타나지 않아 이전 해시가 그대로다.
    file_access: tuple[FileAccess, ...] = Field(default=(), max_length=64)
    # 네트워크 선언: ``none``이면 단말 격리가 네트워크를 막고, ``any``이거나 선언이 없으면 제한이
    # 없다. 선언이 없으면 계약 문서에 나타나지 않아 이전 해시가 그대로다.
    network: Literal["none", "any", "hosts"] | None = None
    # ``network``가 ``hosts``일 때 서버가 나갈 수 있는 ``호스트[:포트]`` 목록(정렬·중복 없음).
    allowed_hosts: tuple[str, ...] = Field(default=(), max_length=64)

    @field_validator("executable", "cwd")
    @classmethod
    def _absolute_normal_path(cls, value: str | None, info: ValidationInfo) -> str | None:
        if value == NPX and info.field_name == "executable" and info.data.get(
                "schema_version") == 3:
            return value
        return value if value is None else _check_path(value)

    @field_validator("file_access")
    @classmethod
    def _sorted_unique_paths(cls, value: tuple[FileAccess, ...]) -> tuple[FileAccess, ...]:
        paths = [item.path for item in value]
        if len(set(paths)) != len(paths):
            raise ValueError("file_access paths must be unique")
        return tuple(sorted(value, key=lambda item: item.path))

    @field_validator("allowed_hosts")
    @classmethod
    def _host_entries(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        for item in value:
            match = _HOST_ENTRY.match(item) if len(item) <= 255 else None
            if not match or (match.group(1) and not 0 < int(match.group(1)) < 65536):
                raise ValueError(f"allowed_hosts entry is not acceptable: {item!r}")
        if len(set(value)) != len(value):
            raise ValueError("allowed_hosts entries must be unique")
        return tuple(sorted(value))

    @model_validator(mode="after")
    def _pack_matches_version(self) -> "ExecContract":
        if (self.pack is not None) != (self.schema_version == 2):
            raise ValueError("pack is required with schema_version 2 and only then")
        if (self.npm is not None) != (self.schema_version == 3):
            raise ValueError("npm is required with schema_version 3 and only then")
        if self.npm is not None:
            pinned = ("-y", f"{self.npm.name}@{self.npm.version}")
            if self.executable != NPX or self.argv[:2] != pinned:
                raise ValueError("an npm contract runs `npx -y name@version` exactly")
        elif self.pack is None and self.executable_sha256 is None:
            raise ValueError("executable_sha256 is required without pack")
        return self

    @model_validator(mode="after")
    def _hosts_match_network(self) -> "ExecContract":
        if (self.network == "hosts") != bool(self.allowed_hosts):
            raise ValueError("allowed_hosts is required with network hosts and only then")
        return self

    @model_serializer(mode="wrap")
    def _omit_empty_file_access(self, handler):
        data = handler(self)
        if data.get("pack") is None:
            data.pop("pack", None)
        if data.get("npm") is None:
            data.pop("npm", None)
        if data.get("executable_sha256") is None:
            data.pop("executable_sha256", None)
        if not data.get("file_access"):
            data.pop("file_access", None)
        if data.get("network") is None:
            data.pop("network", None)
        if not data.get("allowed_hosts"):
            data.pop("allowed_hosts", None)
        return data

    @field_validator("argv")
    @classmethod
    def _argv_text(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        if any("\0" in item or len(item) > 4096 for item in value):
            raise ValueError("argv element is not acceptable")
        return value

    def document(self) -> dict:
        """정본 문자열과 사건 본문에 쓰는 JSON 값."""
        return {"identity_kind": "stdio", **self.model_dump(mode="json")}

    def canonical(self) -> str:
        return canonical_text(self.document())

    def sha256(self) -> str:
        return hashlib.sha256(self.canonical().encode("utf-8")).hexdigest()

    def resolved(self, server_id: str) -> ResolvedServer:
        """판정 단계가 서버 행과 비교할 값. 해시는 이 계약에서 계산한다."""
        return ResolvedServer(
            server_id=server_id,
            identity_kind="stdio",
            exec_contract_sha256=self.sha256(),
            exec_contract_version=self.schema_version,
            transport="stdio",
            auth_type="none",
            candidates_with_same_name=1,
            file_access=tuple(item.path for item in self.file_access),
        )

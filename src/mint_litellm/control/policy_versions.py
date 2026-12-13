"""정책 판본 활성화. 번들 준비·게시·정책 엔진 일치 확인·활성 전환은 정책 모듈이 수행한다."""

import asyncio
import subprocess
import time
from dataclasses import dataclass, replace
from pathlib import Path

import httpx
import psycopg

from mint_litellm.control.db.connection import fetchone
from mint_litellm.control.errors import ControlError
from mint_litellm.plugin.policy import bundle as policy_bundle


@dataclass(frozen=True)
class PolicySource:
    root: Path
    opa: str
    bundle_path: Path
    opa_url: str
    timeout_seconds: float
    organization_mode: str = "default"
    organization_dir: Path | None = None
    shadow_bundle_path: Path | None = None
    editor_catalog: bool = False


def _prepare(source: PolicySource, version_id: str) -> policy_bundle.PreparedBundle:
    try:
        return policy_bundle.prepare_bundle(
            source.root, version_id, opa=source.opa,
            organization_mode=source.organization_mode, organization_dir=source.organization_dir,
            editor_catalog=source.editor_catalog,
        )
    except subprocess.CalledProcessError as error:
        detail = (error.stderr or error.stdout or b"").decode("utf-8", "replace").strip()
        raise ControlError(f"정책 시험이 실패했습니다: {detail}") from None
    except FileNotFoundError as error:
        raise ControlError(f"정책 번들을 준비할 수 없습니다: {error}") from None
    except subprocess.TimeoutExpired:
        raise ControlError("정책 시험이 제한 시간을 초과했습니다.") from None
    except (ValueError, OSError, KeyError, IndexError, TypeError, AttributeError) as error:
        raise ControlError(f"정책 번들이 올바르지 않습니다: {error}") from None


def activate(
    conn: psycopg.Connection,
    database_url: str,
    instance_id: str,
    actor: str,
    version_id: str,
    source: PolicySource,
) -> None:
    """``version_id``로 번들을 준비해 등록하고 활성화한다.

    등록만 되고 전환에 실패한 ``validated`` 판본은 같은 명령으로 다시 게시·활성화한다.
    """
    row = fetchone(
        conn,
        "SELECT status, bundle_sha256, catalog_sha256 FROM mint.policy_versions"
        " WHERE instance_id = %s AND id = %s",
        (instance_id, version_id),
    )
    if row and row["status"] != "validated":
        raise ControlError(
            f"판본 {version_id}은(는) {row['status']} 상태입니다. "
            "새 판본 이름으로 다시 실행하십시오."
        )
    bundle = None
    if (row and source.shadow_bundle_path and source.organization_mode == "default"
            and source.organization_dir is None):
        shadow = fetchone(
            conn, "SELECT bundle_sha256 FROM mint.policy_shadow WHERE instance_id = %s"
            " AND version_id = %s", (instance_id, version_id),
        )
        if shadow and shadow["bundle_sha256"] == row["bundle_sha256"]:
            bundle = policy_bundle.read_prepared_bundle(
                source.shadow_bundle_path, version_id, row["bundle_sha256"], row["catalog_sha256"],
            )
            if bundle is None:
                raise ControlError(
                    "검증된 시험 판본 번들을 찾을 수 없습니다. 시험 판본을 다시 올리십시오."
                )
    if bundle is None:
        bundle = _prepare(source, version_id)

    async def publish(archive: bytes) -> None:
        policy_bundle.publish_bundle(source.bundle_path, archive)

    async def keep(active_version: str, active_sha: str) -> None:
        policy_bundle.keep_active_bundle(source.bundle_path, active_version, active_sha)

    async def restore(active_version: str, active_sha: str) -> bool:
        return policy_bundle.restore_bundle(source.bundle_path, active_version, active_sha)

    async def connect() -> psycopg.AsyncConnection:
        return await psycopg.AsyncConnection.connect(database_url)

    async def run() -> None:
        async with await connect() as aconn:
            if row is None:
                await policy_bundle.register_bundle(
                    aconn, instance_id=instance_id, bundle=bundle
                )
            activate_fn = (
                policy_bundle.retry_activation if row else policy_bundle.activate_bundle
            )
            await activate_fn(
                aconn,
                instance_id=instance_id,
                actor=actor,
                bundle=bundle,
                publish=publish,
                opa_url=source.opa_url,
                timeout_seconds=source.timeout_seconds,
                keep=keep,
                restore=restore,
                connect=connect,
            )

    try:
        asyncio.run(run(), loop_factory=asyncio.SelectorEventLoop)
    except TimeoutError as error:
        raise ActivationError(
            "정책 엔진이 시간 안에 새 번들을 적재하지 않았습니다. 판본은 활성화되지 않았으며 "
            "같은 명령으로 다시 시도할 수 있습니다.",
            restore_outcome(error),
        ) from None
    except (
        asyncio.CancelledError, ValueError, OSError, httpx.HTTPError, psycopg.Error
    ) as error:
        message = f"정책 활성화에 실패했습니다: {error}"
        raise ActivationError(message, restore_outcome(error)) from None


def prepare_shadow(
    conn: psycopg.Connection,
    database_url: str,
    instance_id: str,
    version_id: str,
    source: PolicySource,
) -> str:
    """시험 판본의 번들을 준비해 등록하고 시험용 정책 엔진에 게시한다. 번들 해시를 돌려준다.

    ``source``의 번들 경로와 엔진 주소는 시험용 값이다. 활성 판본은 시험 판본이 될 수 없고, 판본은
    등록만 되며 활성화되지 않는다.
    """
    active = fetchone(
        conn,
        "SELECT id FROM mint.policy_versions WHERE instance_id = %s AND status = 'active'",
        (instance_id,),
    )
    if active and active["id"] == version_id:
        raise ControlError(f"판본 {version_id}은(는) 이미 적용 중입니다.")
    row = fetchone(
        conn,
        "SELECT status, bundle_sha256, catalog_sha256 FROM mint.policy_versions"
        " WHERE instance_id = %s AND id = %s",
        (instance_id, version_id),
    )
    if row and row["status"] != "validated":
        raise ControlError(
            f"판본 {version_id}은(는) {row['status']} 상태입니다. "
            "새 판본 이름으로 다시 실행하십시오."
        )
    bundle = _prepare(source, version_id)
    if row and (bundle.bundle_sha256, bundle.catalog_sha256) != (
        row["bundle_sha256"], row["catalog_sha256"],
    ):
        raise ControlError("등록된 시험 판본과 정책 내용이 다릅니다. 새 판본 이름을 지정하십시오.")

    async def run() -> None:
        async with await psycopg.AsyncConnection.connect(database_url) as aconn:
            if row is None:
                await policy_bundle.register_bundle(
                    aconn, instance_id=instance_id, bundle=bundle
                )
        policy_bundle.publish_bundle(source.bundle_path, bundle.archive)
        deadline = time.monotonic() + source.timeout_seconds
        async with httpx.AsyncClient(follow_redirects=False, trust_env=False) as client:
            while True:
                try:
                    loaded = await policy_bundle.loaded_bundle_sha256(source.opa_url, client)
                    if loaded == bundle.bundle_sha256:
                        return
                except (httpx.HTTPError, policy_bundle.BundleContentMismatch):
                    pass
                if time.monotonic() >= deadline:
                    raise TimeoutError
                await asyncio.sleep(0.2)

    try:
        asyncio.run(run(), loop_factory=asyncio.SelectorEventLoop)
    except TimeoutError:
        raise ControlError(
            "시험용 정책 엔진이 시간 안에 번들을 적재하지 않았습니다. 시험용 정책 엔진이 "
            "실행 중인지 확인하고 같은 명령으로 다시 시도하십시오."
        ) from None
    except (ValueError, OSError, psycopg.Error) as error:
        raise ControlError(f"정책 시험 적용을 시작하지 못했습니다: {error}") from None
    return bundle.bundle_sha256


def shadow_source(source: PolicySource, bundle_path: Path, opa_url: str) -> PolicySource:
    return replace(source, bundle_path=bundle_path, opa_url=opa_url)


class ActivationError(ControlError):
    """활성화 실패. ``restore_outcome``은 직전 번들을 되돌린 결과(알 수 없으면 None)이다."""

    def __init__(self, message: str, outcome: str | None) -> None:
        suffix = f" 직전 번들: {outcome}." if outcome else ""
        super().__init__(message + suffix)
        self.restore_outcome = outcome


def restore_outcome(error: BaseException | None) -> str | None:
    """복원 결과. 취소는 ``CancelledError.restore_outcome``, 바깥 제한은 ``__cause__``에 있다."""
    seen: set[int] = set()
    while error is not None and id(error) not in seen:
        outcome = getattr(error, "restore_outcome", None)
        if outcome:
            return str(outcome)
        seen.add(id(error))
        error = error.__cause__ or error.__context__
    return None

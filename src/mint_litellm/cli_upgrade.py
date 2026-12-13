"""업그레이드 보조 명령(``./mint.sh upgrade``가 부른다). 1단계 명령 표는 건드리지 않는다."""

import os
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import psycopg

from mint_litellm.control import upgrade_report
from mint_litellm.control.db.connection import fetchone
from mint_litellm.control.errors import ControlError
from mint_litellm.endpoint import kit_build
from mint_litellm.plugin.policy import bundle as policy_bundle
from mint_litellm.types.cli_commands import ADMIN_ONLY, ALL_ROLES, CliCommand
from mint_litellm.types.events import EventKind

COMMANDS: tuple[CliCommand, ...] = (
    CliCommand(
        path=("upgrade", "policy"),
        summary="활성 조직 정책을 재검증한다. 기본 정책은 카탈로그가 바뀌면 갱신한다. "
        "`--check`는 활성화 없이 확인한다.",
        roles=ADMIN_ONLY,
        events=(EventKind.POLICY_ACTIVATED,),
    ),
    CliCommand(
        path=("upgrade", "report"),
        summary="업그레이드 뒤 사람이 정해야 하는 일을 데이터베이스에서 계산해 보인다(읽기 전용).",
        roles=ALL_ROLES,
    ),
)

ARGUMENTS: dict[str, list[Any]] = {
    "upgrade policy": [
        (("--check",), {"action": "store_true", "help": "호환성과 변경 여부만 확인한다"}),
        (("--policy-root",), {
            "default": os.environ.get("MINT_POLICY_ROOT", "/opt/mint"),
            "help": "policy/ 디렉터리를 담은 루트(기본: MINT_POLICY_ROOT 또는 /opt/mint)"}),
        (("--opa",), {"default": "opa", "help": "정책 시험에 쓸 opa 실행 파일"}),
        (("--bundle-path",), {
            "default": os.environ.get("MINT_OPA_BUNDLE_PATH", "/bundles/mint.tar.gz"),
            "help": "정책 엔진이 감시하는 번들 파일(공유 볼륨)"}),
        (("--opa-url",), {"help": "정책 엔진 주소(기본: MINT_OPA_URL)"}),
        (("--timeout",), {"type": float, "default": 30.0,
                          "help": "엔진 적재 확인 제한 시간(초)"}),
    ],
    "upgrade report": [],
}


def check_active_policy(
    conn, instance_id: str, path: Path, root: Path, opa: str,
) -> tuple[dict | None, bool | None]:
    """현재 게시 파일을 읽어 DB와 대조한다. 조직판이면 기반 규칙 변경 여부도 반환한다."""
    active = fetchone(
        conn,
        "SELECT id, catalog_sha256, bundle_sha256 FROM mint.policy_versions"
        " WHERE instance_id = %s AND status = 'active'",
        (instance_id,),
    )
    if not active:
        return None, None
    try:
        loaded = policy_bundle.read_prepared_bundle(
            path, active["id"], active["bundle_sha256"], active["catalog_sha256"],
        )
    except OSError as exc:
        raise ControlError("활성 정책 번들 파일과 읽기 권한을 확인하십시오.") from exc
    # 보관본(.previous)이 맞아도 현재 서비스가 읽는 파일과 같다는 보장은 없다.
    if loaded is None:
        raise ControlError(
            "DB의 활성 판본과 일치하는 정책 번들이 없습니다. "
            "같은 시점의 DB와 정책 번들을 복구한 뒤 다시 실행하십시오."
        )
    if not policy_bundle.is_organization_bundle(loaded):
        return active, None
    try:
        if policy_bundle.organization_catalog(loaded) is None:
            raise ValueError("invalid organization catalog")
        return active, policy_bundle.recheck_organization(loaded, root, opa)
    except (OSError, ValueError, TypeError, LookupError, AttributeError,
            subprocess.SubprocessError) as exc:
        raise ControlError(
            "활성 조직 정책이 새 판본과 호환되지 않습니다. "
            "조직 원본을 수정해 다시 검증하십시오."
        ) from exc


def preflight_policy() -> None:
    """새 제어 컨테이너에서 기존 정책과의 호환성을 검사한다. 운영자를 대리하지 않는다."""
    try:
        with psycopg.connect(os.environ["MINT_DATABASE_URL"]) as conn:
            conn.read_only = True
            check_active_policy(
                conn, os.environ.get("MINT_INSTANCE_ID") or "default",
                Path(os.environ["MINT_OPA_BUNDLE_PATH"]),
                Path(os.environ["MINT_POLICY_ROOT"]), "opa",
            )
    except ControlError as error:
        sys.exit(str(error))
    except psycopg.Error:
        sys.exit("활성 정책 조회에 실패했습니다. 데이터베이스 연결과 권한을 확인하십시오.")


def _policy(run) -> None:
    from mint_litellm import cli  # cli가 이 모듈을 불러오므로 늦게 가져온다

    a = run.args
    active, reapply = check_active_policy(
        run.conn, run.cfg.instance_id, Path(a.bundle_path), Path(a.policy_root), a.opa,
    )
    if active and reapply is not None:
        run.data.update(changed=reapply, version=active["id"], reapply=reapply)
        run.say(f"조직 정책 판본 {active['id']}을(를) 재검증해 유지합니다.")
        if reapply:
            run.say("기본 규칙이 바뀌었습니다. 새 기준을 반영하려면 조직 원본으로 "
                    "policy activate <새판본> --policy-mode overlay "
                    "--policy-dir <조직폴더> 를 실행하십시오.")
        return
    prepared = policy_bundle.prepare_bundle(Path(a.policy_root), "probe", opa=a.opa)
    version = f"catalog-{prepared.catalog_sha256[:12]}"
    changed = active is None or active["catalog_sha256"] != prepared.catalog_sha256
    run.data.update(changed=changed, version=version)
    if not changed:
        run.say(f"정책 카탈로그가 적용 중인 판본 {active['id']}과(와) 같습니다.")
        return
    if a.check:
        run.say(f"정책 카탈로그가 바뀌었습니다. 새 판본 {version}을(를) 활성화해야 합니다.")
        return
    a.version = version
    cli._policy_activate(run)
    if not run.failure:
        run.say(f"정책 판본 {version}을(를) 활성화했습니다.")


def _report(run) -> None:
    # 전체 설정(내보내기 폴더 등)을 요구하지 않도록 재확인 주기만 환경에서 읽는다.
    days = run.environ.get("MINT_RECERT_DAYS", "")
    items = upgrade_report.collect(
        run.conn, run.cfg.instance_id, now=datetime.now(UTC),
        recert_period=timedelta(days=int(days) if days.isdigit() and int(days) > 0 else 90),
        current_kit=kit_build.kit_version(),
    )
    run.data["decisions"] = items
    run.say(upgrade_report.render(items))


HANDLERS = {"upgrade policy": _policy, "upgrade report": _report}

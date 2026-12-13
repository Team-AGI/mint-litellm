"""Create a MINT for LiteLLM policy candidate without changing the active bundle."""

import argparse
from pathlib import Path

BASE = Path("policy")
REPLACE = Path("examples/policy/replace")
DATA = Path("bundle/mint/data/data.json")
CATALOG = Path("catalog.json")
REPLACE_FILES = (
    Path("bundle/mint/organization.rego"),
    Path("bundle/mint/context.rego"),
    DATA,
    CATALOG,
    Path("tests/organization_test.rego"),
)
MODES = ("default", "overlay", "replace")


def _read(repo: Path, path: Path) -> bytes:
    source = repo / path
    if source.is_symlink() or not source.resolve().is_relative_to(repo):
        raise ValueError(f"정책 소스는 저장소 내부의 일반 파일이어야 합니다: {path}")
    return source.read_bytes()


def scaffold(repo: Path, output: Path, mode: str, copies: list[Path]) -> Path:
    repo = repo.resolve(strict=True)
    if not (repo / BASE / DATA).is_file() or not (repo / BASE / CATALOG).is_file():
        raise ValueError("MINT for LiteLLM 저장소 루트를 지정하십시오.")
    if output.exists() or output.is_symlink():
        raise FileExistsError(f"이미 존재하는 경로입니다: {output}")
    output = output.resolve()
    if any(output.is_relative_to((repo / path).resolve()) for path in (BASE, REPLACE.parent)):
        raise ValueError("배포 정책과 예제 경로 밖의 새 디렉터리를 지정하십시오.")
    if mode not in MODES or (copies and mode != "overlay"):
        raise ValueError("--copy는 overlay에서만 사용할 수 있습니다.")

    files = {}
    if mode == "overlay":
        files[DATA] = b"{}\n"
        for path in copies:
            bundle_rule = (path.is_relative_to("bundle/mint") and path.suffix == ".rego"
                           and not path.name.endswith("_test.rego"))
            if ".." in path.parts or not (path in (DATA, CATALOG) or bundle_rule):
                raise ValueError(f"policy/ 아래의 번들 Rego, 데이터 또는 카탈로그를 지정하십시오: {path}")
            files[path] = _read(repo, BASE / path)
    elif mode == "replace":
        files = {path: _read(repo, REPLACE / path) for path in REPLACE_FILES}

    changed = "\n".join(f"- `{path.as_posix()}`" for path in sorted(files))
    guide = (
        f"# MINT for LiteLLM 조직 정책 후보\n\n모드 `{mode}`입니다.\n\n"
        + (f"## 수정 대상\n\n{changed}\n\n" if changed else
           "기본 번들과 카탈로그는 저장소의 `policy/`에 있습니다.\n\n")
        + "## 검증과 복구\n\n"
          "저장소의 `skills/mint-policy/SKILL.md`에 있는 로컬 검증 명령으로 후보 해시와 테스트 결과를 확인합니다. "
          "시험 적용이나 활성화가 필요한 경우 운영자가 명시적으로 선택한 후보와 직전 활성 판본을 기록합니다. "
          "활성화 실패 시 복구 결과(`restore_outcome`)를 읽고, "
          "`./mint.sh cli policy status`와 `./mint.sh cli check`로 판본과 적재 상태를 확인합니다. "
          "이전 조직 소스나 기본 정책을 복구할 때는 해당 정책을 새 판본 이름으로 다시 적용합니다. "
          "저장소의 `policy/ORGANIZATION.md`에 전체 절차가 있습니다.\n"
    )
    files[Path("README.md")] = guide.encode()
    output.mkdir(mode=0o700)
    for path, body in files.items():
        destination = output / path
        destination.parent.mkdir(parents=True, exist_ok=True)
        with destination.open("xb") as handle:
            handle.write(body)
    return output


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path.cwd())
    parser.add_argument("--output", type=Path, required=True, help="부모 폴더가 있는 새 후보 경로")
    parser.add_argument("--mode", choices=MODES, required=True)
    parser.add_argument("--copy", type=Path, action="append", default=[], help="overlay에 복사할 policy/ 내부 상대 경로")
    args = parser.parse_args()
    try:
        output = scaffold(args.repo, args.output, args.mode, args.copy)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    print(output)


if __name__ == "__main__":
    main()

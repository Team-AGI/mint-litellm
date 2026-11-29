"""공유 볼륨을 붙이는 우리 이미지는 그 폴더를 서비스 사용자(65532) 소유로 만든다.

빈 볼륨을 붙이면 Docker가 이미지 폴더의 소유자를 볼륨에 옮긴다. 한 이미지라도 root로 두면
설치 스크립트가 맞춘 소유자가 컨테이너를 띄울 때마다 되돌아간다(클린 설치에서 묶음 볼륨이
root가 되어 로컬 신청 검사가 멈춘 적이 있다).
"""

import re
from pathlib import Path

import yaml

import mint_litellm

DEPLOY = Path(mint_litellm.__file__).resolve().parents[2] / "deploy"
DOCKERFILES = {"mint-litellm": DEPLOY / "Dockerfile.litellm",
               "mint-scanner": DEPLOY / "scanner" / "Dockerfile"}


def _owned(dockerfile: Path) -> list[str]:
    text = dockerfile.read_text(encoding="utf-8").replace("\\n", " ")
    paths: list[str] = []
    for match in re.finditer(r"chown (?:-R )?65532:65532 ([^&\n]+)", text):
        paths += match.group(1).split()
    return paths


def test_images_own_every_named_volume_they_mount():
    compose = yaml.safe_load((DEPLOY / "compose.yaml").read_text(encoding="utf-8"))
    named = set(compose["volumes"])
    missing = []
    for name, service in compose["services"].items():
        image = str(service.get("image", "")).split(":")[0]
        if image not in DOCKERFILES:
            continue
        owned = _owned(DOCKERFILES[image])
        for mount in service.get("volumes", []):
            source, target = str(mount).split(":")[:2]
            if source in named and not any(target == p or target.startswith(p.rstrip("/") + "/")
                                           for p in owned):
                missing.append(f"{name}:{target}")
    assert not missing

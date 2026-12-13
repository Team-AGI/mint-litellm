---
name: mint-policy
description: Draft, review, scaffold, and locally validate organization policy bundles for MINT for LiteLLM. Use for mint-litellm OPA/Rego, default, overlay, replacement, or shadow policy candidates. MCP onboarding uses the mint-intake skill.
---

# MINT for LiteLLM 조직 정책

저장소에 `policy/bundle/mint/`와 `src/mint_litellm/plugin/policy/bundle.py`가 있는지 확인한다. [조직별 실행 정책](../../policy/ORGANIZATION.md)을 읽고 `data.mint.decision`, `data.mint.context`, `data.mint.meta`와 번들 데이터 경로를 유지한다. 새 판본과 해시는 제품 번들 빌더가 계산한다. 변경한 후보의 해시와 활성 OPA 해시는 각각 확인한다.

| 모드 | 선택 기준 |
| --- | --- |
| `default` | 배포판의 번들과 카탈로그를 사용하는 경우 |
| `overlay` | 일부 Rego 또는 데이터를 바꾸는 경우. 파일 경로로 Rego를 교체·추가하고, JSON 객체는 키를 합치며 배열은 교체한다. |
| `replace` | 사용자가 조직 자체 정책 전체를 설계하거나 교체하려는 경우. 조직의 번들과 `catalog.json`을 준비한다. |

부분 조정에는 `overlay`를 사용한다. 업무 시간, 위험 등급, 검사 표지를 함께 관리하는 데이터 파일은 `bundle/mint/data/data.json`이다. 새 판정 ID, 관측 가능 여부, 의무는 Rego와 카탈로그에 맞춘다. 승인·계약·판정 순서는 제품 경로를 기준으로 유지한다. 전체 교체 예제는 승인 여부를 검사하는 골격이므로 조직이 필요한 집행 조건과 테스트를 작성한 뒤 사용한다.

## 후보 생성과 로컬 검증

저장소 루트에서 실행한다. 스킬이 저장소 밖에 설치됐다면 스크립트 경로를 설치 경로로 바꾸고 `--repo`로 대상 체크아웃을 지정한다.

```sh
python skills/mint-policy/scripts/scaffold.py --mode overlay --output org-policy --copy bundle/mint/policy.rego
```

`--copy`는 배포판의 수정 대상 파일만 별도 후보 경로에 복사한다. 데이터 몇 키를 바꿀 때는 생성된 작은 데이터 파일을 편집한다. `replace`로 만든 후보는 조직 규칙과 `tests/`를 채운다. `default`는 배포판 경로를 안내하는 파일만 생성한다. 생성기는 기존 디렉터리나 활성 번들을 덮어쓰지 않는다.

프로젝트 의존성이 이미 설치된 Python과 로컬 OPA로 실제 번들 빌더를 실행해 후보를 검증한다. 기본 모드는 `overlay org-policy` 대신 `default`만 넘긴다. 출력은 검증된 후보 해시다.

```sh
python -c "import sys; from pathlib import Path; sys.path.insert(0, 'src'); from mint_litellm.plugin.policy.bundle import prepare_bundle; print(prepare_bundle(Path.cwd(), 'local-check', organization_mode=sys.argv[1], organization_dir=Path(sys.argv[2]) if len(sys.argv) > 2 else None).bundle_sha256)" overlay org-policy
```

OPA나 의존성이 준비되지 않았다면 확인한 파일·JSON 범위와 미실행 테스트를 기록한다. 시험 적용은 운영 OPA와 별개 엔진에 번들을 게시하고 시험 설정을 바꾸므로, 운영자가 시험 적용을 요청한 경우에 사용한다.

## 시험, 적용과 복구

작성·검증 요청만으로 `policy shadow`나 `policy activate`를 실행하지 않는다. 실행을 요청받으면 새 판본 이름, 후보 해시와 직전 활성 판본을 확인한다. 명령은 `deploy/`에서 실행한다. 조직 후보는 `deploy/policy-overrides/<폴더>` 안에 두고 컨테이너 경로 `/policy-overrides/<폴더>`를 `--policy-dir`에 지정한다. 기본 모드에는 후보 경로를 주지 않는다. 기존 시험 엔진으로 `./mint.sh cli policy shadow <판본>`에 모드별 옵션을 넘겨 시험하고, 같은 옵션의 `policy activate`로 적용할 수 있다. 검증된 시험 판본은 그 판본 이름으로 활성화할 수 있다.

검증 실패는 활성 번들을 유지한다. 게시 후 실패하면 `./mint.sh cli --json policy activate` 결과의 `restore_outcome`을 확인한다. `./mint.sh cli policy status`와 `./mint.sh cli check`로 적용 상태와 활성 OPA의 일치 여부를 대조한다. 적용 뒤에 되돌려야 하면 직전 조직 소스를 새 판본 이름으로 다시 적용한다. 직전 정책이 배포판 기본이면 새 판본 이름으로 `policy activate`를 실행한다. 실제 호출 성공은 대상 단말에서 승인된 도구의 응답까지 확인한 경우에 기록한다.

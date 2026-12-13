# 조직별 실행 정책

설치 시 기본 정책은 `policy/bundle/`과 `policy/catalog.json`에서 만듭니다. 운영자가 새 판본을 적용할 때 조직 경로와 적용 방식을 선택할 수 있습니다.

| 모드 | 적용 방식 |
| --- | --- |
| `default` | 배포판의 정책과 카탈로그 사용 |
| `overlay` | 같은 경로의 Rego는 교체하고 새 Rego는 추가. `bundle/mint/data/data.json`은 객체의 키를 재귀적으로 합치고 배열과 단일 값은 조직 값으로 교체. 카탈로그 사본은 선택 |
| `replace` | 조직의 `bundle/`과 `catalog.json`으로 전체 구성 |

조직 폴더 안의 `bundle/mint/` 아래에 Rego 규칙을 둡니다. 정책 진입점 `data.mint.decision`은 판정, 정책 ID, 의무, 관측 여부, 누락 입력, 번들 메타데이터를 [플러그인의 판정 계약](../src/mint_litellm/plugin/policy/opa_client.py)에 맞춰 반환합니다. `data.mint.context`는 번들 메타데이터와 비밀 표지를 제공합니다. `bundle/mint/data/data.json`에 업무 시간, 비밀·설명 표지, 위험 등급표를 둡니다. 판본과 해시는 번들 빌더가 생성하며 정책은 `data.mint.meta`에서 값을 가져옵니다. 원하는 판정 사례는 `tests/`에 Rego 테스트로 둡니다.

아래 예제는 각각 저장소 루트에서 실행합니다. 명령줄 컨테이너는 호스트의 `deploy/policy-overrides/`를 `/policy-overrides/`에 읽기 전용으로 마운트합니다.

### 업무 시간만 변경하기

`overlay` 예제를 새 폴더에 복사한 뒤 기본 정책과 합쳐 적용합니다.

```sh
mkdir -p deploy/policy-overrides
mkdir deploy/policy-overrides/organization &&
  cp -R examples/policy/overlay/. deploy/policy-overrides/organization/ &&
  ./deploy/mint.sh cli policy activate organization-v1 --policy-mode overlay --policy-dir /policy-overrides/organization
```

### 정책 전체 교체하기

[전체 교체 예제](../examples/policy/replace)의 규칙, 데이터, 카탈로그와 테스트를 새 폴더에 복사한 뒤 적용합니다. 이 예제는 승인 정보가 있는 호출만 허용합니다.

```sh
mkdir -p deploy/policy-overrides
mkdir deploy/policy-overrides/replacement &&
  cp -R examples/policy/replace/. deploy/policy-overrides/replacement/ &&
  ./deploy/mint.sh cli policy activate organization-v2 --policy-mode replace --policy-dir /policy-overrides/replacement
```

이미 조직 폴더가 있으면 복사를 생략하고 `./deploy/mint.sh`로 시작하는 명령에서 경로와 판본을 지정합니다.

### 기본 정책으로 돌아가기

배포판의 기본 정책을 다시 적용할 때만 다음 명령을 실행합니다.

```sh
./deploy/mint.sh cli policy activate mint-default-v3
```

### 검증 및 적용 결과 확인하기

기존 시험용 엔진을 사용한다면 `policy shadow`에 같은 모드와 경로를 지정합니다. 시험 판본은 콘솔의 기존 적용 기능이나 `policy activate <판본>`으로 적용할 수 있습니다.

적용 전에 합성된 후보를 대상으로 OPA 컴파일, 조직 테스트, 판정 및 데이터 계약을 확인합니다. 검증에 실패하면 활성 번들은 그대로 서빙됩니다. 게시 이후 적재 확인이 실패하면 기존 번들 복구 절차를 사용합니다. 검증된 조직 판본은 제품 업그레이드가 기본 정책으로 덮어쓰지 않습니다. 조직 규칙을 바꿀 때 새 판본 이름으로 다시 적용합니다.

검증 입력에는 빈 요청, 미승인 호출, 승인 호출, 고위험 지정 호출이 포함됩니다. 조직 정책은 실제 권한에 맞는 조건과 허용·차단 시험을 작성합니다. 신청 검사에 쓰는 `description_markers`와 `risk`도 정책 데이터와 같은 값을 반환해야 합니다. 조직의 규칙 목록은 검증한 번들과 함께 보관해 감사 보고서에 사용합니다.

업그레이드의 `upgrade policy`는 활성 조직 번들을 새 판정 계약으로 재검증합니다. 부분 수정의 기반 규칙이 바뀌면 기존 판본을 유지하고 재적용 방법을 알립니다. 원래 수정한 파일을 보관해 두었다가 새 판본 이름과 같은 조직 폴더로 `policy activate`를 실행하면 바뀐 기본 정책과 다시 합칩니다. 운영자 토큰 없이 정책 검사를 건너뛴 경우에는 운영자가 `./mint.sh cli upgrade policy --check`로 확인합니다. 시험 번들 경로를 따로 정했다면 활성화할 때 `--shadow-bundle-path`에 그 경로를 지정합니다.

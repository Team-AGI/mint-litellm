# 조직별 실행 정책

설치 시 기본 정책은 `policy/bundle/`과 `policy/catalog.json`에서 만듭니다. 운영자가 새 판본을 적용할 때 조직 경로와 적용 방식을 선택할 수 있습니다.

## 콘솔에서 작성하기

관리자 콘솔의 「정책 → 웹에서 정책 편집」에서 초안을 만듭니다. 「기본 규칙에서 선택」은 사용할 배포판 규칙을 선택하고, 「빈 조직 정책에서 시작」은 기본 규칙 없이 조직 규칙을 추가합니다. 조직·MCP 서버·도구 범위와 행위·위험도 조건을 모두 만족하면 지정한 동작을 적용합니다. 빈 칸은 모든 값에 해당합니다. 여러 규칙이 일치하면 차단, 호출별 승인, 경고, 허용 순으로 판정합니다.

초안은 저장되며 규칙을 수정하거나 삭제할 수 있습니다. 「검증」으로 번들을 미리 확인하고 「검증 후 적용」으로 새 활성 판본을 만듭니다. 적용도 자체 검증을 실행합니다. 「배포판 기본 정책 복원」은 기본 정책을 새 판본으로 적용하며 조직 초안은 보관합니다. 서버 신원과 승인·철회, 계약 확인, 단말 실행 통제는 제품의 집행 경로에 남습니다.

기존 설치에 편집기를 올릴 때는 `deploy/mint.sh upgrade`로 초안 테이블 마이그레이션과 새 콘솔 이미지를 함께 적용합니다.

## 파일로 작성하기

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

[전체 교체 골격](../examples/policy/replace)의 규칙, 데이터, 카탈로그와 테스트를 새 폴더에 복사합니다. 이 예제의 판정은 조직용 규칙 `ORG-001` 하나로 승인 정보가 있는 호출만 허용합니다. 조직의 허용·차단 조건과 카탈로그를 채운 뒤 적용합니다. 신원 확인, 도입 승인·철회, 계약 대조, 단말 실행 통제는 계속 제품이 처리합니다.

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

### 업그레이드와 복구

`./deploy/mint.sh upgrade`는 백업 뒤 서비스를 중지하기 전에 새 이미지에서 DB의 활성 판본·해시를 읽고, OPA의 현재 제공용 `mint.tar.gz` 파일과 대조합니다. 조직 번들은 새 판정 계약으로 다시 검증합니다. 운영자 토큰 없이도 이 검증은 실행됩니다. 마이그레이션 뒤에는 운영자 토큰이 있으면 `upgrade policy`가 한 번 더 검증하며, `./deploy/mint.sh cli upgrade policy --check`로도 재검증할 수 있습니다. 검증이 통과하면 별도 정책 명령 없이 업그레이드가 진행됩니다.

DB에 활성 판본이 있고 현재 파일이 없거나 판본·해시가 다르면 서비스 중지 전에 멈춥니다. `mint.tar.gz.previous`가 검증돼도 자동으로 그 파일이나 기본 정책으로 바꾸지 않습니다. 일치하는 DB와 번들을 담은 전체 백업으로 복구한 뒤 업그레이드를 다시 실행합니다. DB 전용 백업을 사용한다면 일치하는 정책 번들과 같은 시점의 LiteLLM 설정도 별도로 복구합니다. [백업 복구](../docs/업그레이드.md#백업-복구)

오버레이의 기반 규칙이 바뀌면 재검증을 통과한 기존 조직 판본을 유지합니다. 새 기본 규칙도 적용하려면 보관한 조직 원본을 `policy activate`로 새 판본에 합칩니다. 시험 번들 경로를 따로 정했다면 활성화할 때 `--shadow-bundle-path`에 지정합니다.

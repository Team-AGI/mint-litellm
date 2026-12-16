# MINT for LiteLLM 빠른 시작

[제품 소개](../README.md) · [설정](설정.md) · [운영](운영.md)

## 관리자 설치와 로그인

Docker Compose를 사용할 수 있는 Linux 서버에서 실행합니다. 배포 묶음은 LiteLLM, MINT 플러그인·콘솔·작업 실행기, PostgreSQL, Redis, OPA를 함께 올립니다.

`git clone`은 `v0.1.0` 태그가 공개된 뒤 사용할 수 있습니다. 해당 버전의 소스가 이미 있다면 저장소 루트에서 `cd deploy`로 이동해 `cp .env.example .env`부터 실행합니다.

```sh
git clone --branch v0.1.0 https://github.com/Team-AGI/mint-litellm.git
cd mint-litellm/deploy
cp .env.example .env
```

직원 PC가 접속할 HTTPS 주소를 준비합니다. `.env`의 `MINT_CONSOLE_URL`에는 콘솔 주소를, `MINT_ENDPOINT_PUBLIC_URL`에는 PC가 사용할 LiteLLM 기본 주소를 적습니다. LiteLLM 관리 화면으로 연결하려면 `MINT_LITELLM_UI_URL`도 설정합니다. 내부 서비스 기본 포트는 LiteLLM 4000과 콘솔 8080이며, 운영 환경의 TLS와 전달 헤더는 [배포 묶음 설정](설정.md#8-배포-묶음)을 따릅니다.

```sh
./mint.sh up
./mint.sh status
```

첫 기동이 끝나면 기본 관리자 `root`로 로그인합니다. 배포판에서 제공하는 초기 로그인 정보는 설치 출력과 [설정](설정.md#8-배포-묶음)에서 확인할 수 있습니다. 로그인한 뒤 기본 비밀번호를 변경합니다. 이후 관리자는 도입 신청에서 자동 검사 결과를 확인하고 한 번 승인하거나 거절합니다.

## 직원 연결, 신청, 첫 호출

1. 직원 화면의 내 단말에서 자신의 PC용 설치 명령을 만들고, 같은 PC에서 실행합니다. 설치 코드는 15분 안에 한 번 사용합니다.
2. 다음 명령처럼 대상 주소와 목적을 입력합니다. 원격 서버가 등록되고 키 권한 또는 관리형 PC 설정이 반영되는 상태를 신청 목록에서 확인합니다.
3. `mint server list`에서 서버를 확인합니다. 승인된 로컬 서버를 이 PC에서 준비하려면 `mint server get <서버>`를 사용합니다.
4. AI 클라이언트에서 연결된 MCP의 읽기 도구를 호출해 응답을 확인합니다. 목록이 갱신되지 않으면 새 AI 세션에서 확인합니다. 관리자는 콘솔에서 해당 호출의 판정 기록을 확인할 수 있습니다.

```sh
mint status
mint server add https://mcp.example.com/mcp --purpose "공개 문서 검색"
mint request list
mint server list
```

게이트웨이나 관리형 단말 훅이 집행하는 호출 범위는 [보장과 한계](보장과-한계.md)에 있습니다.

## 조직 정책

인수 없이 설치하면 기본 정책을 사용합니다. 조직 정책 디렉터리를 저장소의 `deploy/policy-overrides/` 아래에 두고, 설치 서버의 `deploy/`에서 실행합니다.

```sh
mkdir -p policy-overrides
cp -R ../examples/policy/overlay policy-overrides/organization
./mint.sh cli policy activate organization-v1 \
  --policy-mode overlay --policy-dir /policy-overrides/organization
```

조직의 전체 번들을 쓰려면 `--policy-mode replace`를 지정합니다. 새 판본 이름으로 `policy activate`를 실행하면 기본 정책으로 돌아갑니다. 기존 시험용 엔진을 쓰는 경우 같은 모드와 경로로 `policy shadow`에서 먼저 점검할 수 있습니다. [조직별 실행 정책](../policy/ORGANIZATION.md) · [AI 에이전트 스킬](../skills/README.md)

## 업데이트와 복구

업데이트할 릴리스 태그를 체크아웃한 뒤 `deploy/`에서 실행합니다.

```sh
./mint.sh upgrade --dry-run
./mint.sh upgrade
./mint.sh status
```

`./mint.sh backup`과 매일 자동 백업, 콘솔의 ‘지금 백업’은 두 데이터베이스, 활성 정책 번들, LiteLLM 설정, 조직 정책, 실행 묶음, 감사 내보내기와 미전송 기록을 한 폴더에 보관합니다. 서버에서 폴더 전체를 별도 저장소로 복사하십시오. 콘솔에서 내려받는 두 덤프에는 운영 파일이 없습니다. `.env`와 비밀 폴더(`MINT_SECRETS_DIR`)는 별도로 보관합니다.

`./mint.sh restore '백업 폴더'`는 파일 목록과 해시를 검증한 뒤 두 데이터베이스와 운영 파일을 복구하고 서비스를 다시 띄웁니다. 이전 DB 전용 백업은 현재 정책과 설정을 유지합니다. 재기동 후 `./mint.sh cli check`, `./mint.sh cli restore check`, `./mint.sh cli seal verify`로 정책, 철회 상태, 봉인 연쇄를 대조합니다.

[업그레이드 점검 목록](업그레이드.md) · [복구 점검과 해제 명령](CLI.md#봉인내보내기복원-명령)

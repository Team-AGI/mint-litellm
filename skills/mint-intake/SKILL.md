---
name: mint-intake
description: MINT for LiteLLM 직원 PC에서 주소와 사용 목적으로 MCP 도입을 신청하고 신청 번호와 진행 상태를 조회한다. 사용자가 도입을 신청하라고 하거나 접수·승인 상태를 물을 때 사용한다.
---

# MINT for LiteLLM 도입 신청

현재 직원 계정에 연결된 MFL PC CLI를 쓴다. 설치에 따라 `mint`나 `mint-litellm`이 이 명령일 수 있다. 스크립트는 둘의 하위 명령 도움말에서 직원용 신청·조회 기능을 확인한다. 이름이나 배치를 바꾼 설치에서는 `--cli`로 명령 이름이나 실행 파일 경로를 지정한다. 게이트웨이·계정·키 설정은 PC 키트를 따른다. 주소는 원격 MCP나 GitHub 저장소의 HTTPS 주소다. 목적은 실제 업무를 설명하는 1~256자 문장이다. 서버 이름은 CLI가 주소에서 구한다.

- 사용자가 신청을 명시했고 주소와 목적이 있으면 바로 제출한다. 요청 문맥에서 둘을 확인하고 빠진 값만 묻는다. 사용법이나 지원 여부만 물으면 안내한다.
- 사용자가 제공한 주소와 목적만 보낸다. 주소에서 계정 정보, 쿼리·조각, 토큰을 제외하고 목적에는 자격 증명이나 기밀 원문 대신 업무 설명을 넣는다. 실행 명령이나 환경 변수, 설치·실행, 관리자 승인과 권한 변경은 별도 작업이다.
- 이 스킬 폴더의 `scripts/intake.py`를 사용한다. 실제 인자는 현재 셸에 맞춰 인용한다.

```sh
python -B scripts/intake.py submit --address='https://docs.example.com/mcp' --purpose='사내 문서에서 정책 문장을 검색합니다'
python -B scripts/intake.py status
python -B scripts/intake.py status --address='https://docs.example.com/mcp'
python -B scripts/intake.py --cli=mint-litellm status --id='3f2a9c1b'
```

스크립트는 선택한 CLI의 `server add <주소> --purpose=<목적> --yes --json`을 한 번 호출한다. 원격 주소의 중복 여부는 게이트웨이가 신청자와 주소를 확인해 결정한다. 같은 호스트의 다른 경로에 같은 이름이 붙어 충돌하면 직원 콘솔에서 주소와 상태를 확인한다. `status --address`는 목록에서 서버 이름이 맞는 후보를 보여 준다. 번호가 있으면 `request show <번호> --json`으로 해당 건만 조회한다. 접수 응답이 불확실하면 상태를 조회하고 추가 제출은 사용자가 다시 요청할 때 진행한다.

신청 번호, 서버 이름과 현재 상태를 알려 준다. 「접수」 뒤에는 관리자 검토가 이어진다. 승인 뒤 직원의 사용 가능 목록은 선택한 CLI의 `server list`에서 확인한다.

직원 PC 명령이 원격 주소에 허용하는 포트는 현재 443과 8443이다. 조직에서 별도 포트를 사용하는 경우 조직의 포트 설정을 반영하는 직원 웹 신청 화면을 안내한다.

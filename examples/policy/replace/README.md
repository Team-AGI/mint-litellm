# 조직 실행 정책의 시작점

이 폴더를 `replace` 후보로 복사합니다. 예제에는 조직용 규칙 `ORG-001` 하나가 있으며, 승인 정보가 없는 호출을 차단합니다.

| 파일 | 조직에서 정할 내용 |
| --- | --- |
| `bundle/mint/organization.rego` | 허용·차단 조건, 정책 ID, 의무 |
| `bundle/mint/data/data.json` | 업무 시간, 비밀·설명 표지, 위험 등급값 |
| `catalog.json` | 조직 정책 ID와 사람이 읽을 규칙 설명 |
| `tests/organization_test.rego` | 조직에서 통과하거나 차단해야 할 대표 호출 |

`context.rego`는 번들 메타와 검사 데이터를 제품에 전달합니다. 데이터 키, 입력·출력 형식은 제품 연결에 필요한 계약입니다. 신원 확인, 도입 승인과 계약 확인, 단말 실행 통제는 제품에서 처리합니다. [조직별 실행 정책](../../../policy/ORGANIZATION.md)

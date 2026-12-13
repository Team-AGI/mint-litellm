# MINT for LiteLLM 에이전트 스킬

| 사용 대상 | 스킬 | 요청 예시 |
| --- | --- | --- |
| 직원 | [mint-intake](mint-intake/SKILL.md) | `$mint-intake https://docs.example.org/mcp 를 사내 제품 설명서 검색에 쓰려고 신청해 줘.` |
| 정책 담당자 | [mint-policy](mint-policy/SKILL.md) | `$mint-policy 기본 정책에서 업무에 필요한 항목만 바꿀 수 있게 초안을 만들고, 허용·차단 사례를 검사해 줘.` |

예시 주소는 실제 신청할 HTTPS 주소로 바꿉니다. 상태만 보려면 `$mint-intake 내 신청 상태를 알려 줘.`라고 요청합니다. 신청과 관리자 승인은 각각 제품에 로그인한 사람의 권한으로 진행됩니다. 스킬은 모델 API 키를 따로 받지 않습니다.

## 설치

1. 이 저장소를 내려받거나 릴리스에서 스킬 묶음을 풉니다. 직원은 회사에 연결한 MINT PC 키트와 Python 3.10 이상이 필요합니다. 정책 담당자는 해당 릴리스의 저장소와 [정책 검증 환경](../policy/ORGANIZATION.md)을 준비합니다.
2. 필요한 스킬 디렉터리를 통째로 복사합니다. Codex 프로젝트에서는 `.agents/skills/`, Claude Code 프로젝트에서는 `.claude/skills/` 아래에 둡니다. 개인용은 각각 `~/.codex/skills/`, `~/.claude/skills/`를 사용할 수 있습니다. MINT Standalone용 스킬과 이름이 같으므로 제품별 프로젝트로 나누어 둡니다. 기존에 개인화한 디렉터리는 보존합니다.
3. 새 세션에서 Codex는 `$mint-intake` 또는 `$mint-policy`, Claude Code는 `/mint-intake` 또는 `/mint-policy`로 작업을 지시합니다. 담당자용 스킬을 외부에 복사했다면 정책 생성기의 `--repo`로 제품 저장소 경로를 지정합니다.

## 직접 확인

저장소 루트에서 직원의 신청 상태만 조회하거나 정책 편집용 새 폴더를 만들 수 있습니다. Windows에서는 설정에 따라 `python` 대신 `py -3`를 씁니다.

```sh
python skills/mint-intake/scripts/intake.py status
python skills/mint-policy/scripts/scaffold.py --mode overlay --output org-policy --copy bundle/mint/policy.rego
```

조직 정책을 추가하지 않으면 배포판 규칙이 사용됩니다. `overlay`는 필요한 파일이나 값만 바꾸고, `replace`는 조직 규칙 전체를 작성하는 출발점입니다. 예제의 허용·차단 기준은 실제 업무 기준에 맞게 바꿉니다. 초안 생성만으로 운영 설정이 바뀌지 않습니다. [설치부터 첫 호출까지](../docs/QUICKSTART.md) · [정책 적용과 복구](../policy/ORGANIZATION.md)

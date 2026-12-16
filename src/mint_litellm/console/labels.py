"""화면에 보이는 한국어 표시명. 영어 열거값은 화면에 내지 않고 이 표를 거친다.

상태 표시는 ``(표시명, 심각도)``이고 심각도는 색·아이콘을 정한다: ok(정상), wait(대기), error(오류),
block(차단), off(비활성). 겹치면 차단 > 오류 > 대기 > 정상이다.
"""

import re
from typing import NamedTuple

from mint_litellm.types.reason_codes import policy_detect_name


class Status(NamedTuple):
    text: str
    level: str


SEVERITY_ORDER = ("block", "error", "wait", "ok", "off")

SERVER = {
    "pending": Status("접수", "wait"),
    "validating": Status("검사 중", "wait"),
    "awaiting_approval": Status("승인 대기", "wait"),
    "rejected": Status("거절됨", "block"),
    "approved": Status("승인됨", "ok"),
    "suspended": Status("중지됨", "block"),
    "terminating": Status("종료 중", "wait"),
    "terminated": Status("종료됨", "off"),
}
# 단말 설치 묶음의 설치 상태: 관리형만 정상이고, 사용자 수준은 관리되지 않는 단말이다.
SANDBOX = {
    "bwrap": "격리됨", "appcontainer": "격리됨", "none": "격리 없음", "unsupported": "격리 미지원",
}  # fmt: skip
# 결과 검사에서 찾은 항목의 종류
SENSITIVE_KIND = {
    "private_key": "개인 키", "cloud_access_key": "클라우드 접근 키", "access_token": "접근 토큰",
    "jwt": "JWT 토큰", "bearer_token": "Bearer 토큰",
    "resident_registration_number": "주민등록번호", "card_number": "카드 번호",
    "phone_number": "전화번호", "email": "이메일 주소",
    "high_entropy_token": "비밀로 보이는 긴 문자열",
}  # fmt: skip
PACKAGE_ECOSYSTEM = {"npm": "npm", "pypi": "PyPI", "container": "컨테이너 이미지"}
INSTALL = {
    "managed": Status("관리형 인증", "ok"),
    "reported": Status("관리형 보고 · 인증 전", "wait"),
    "user": Status("관리되지 않음", "error"),
    "pending": Status("보고 전", "wait"),
    "removed": Status("제거됨", "off"),
    "revoked": Status("연결 해제", "block"),
}
INSTALL_FAILURE = {
    "certificate": "인증서 확인 실패 · 서버 주소와 신뢰할 인증서를 확인하십시오.",
    "permission": "쓰기 권한 부족 · 설치 폴더 권한과 파일 잠금을 확인하십시오.",
    "policy": "정책 적용 실패 · 격리 도구와 관리 폴더 권한을 확인하십시오.",
    "connection": "연결 실패 · 네트워크와 게이트웨이 주소를 확인하십시오.",
    "credential": "설치 키 만료 또는 해제 · 내 단말에서 새 설치 명령을 받으십시오.",
    "report": "설치 보고 실패 · 게이트웨이 상태를 확인한 뒤 다시 보고하십시오.",
    "install": "설치 실패 · 설치 파일과 사용 가능한 디스크 공간을 확인하십시오.",
}
APP = {
    "active": Status("사용 중", "ok"),
    "expired": Status("만료", "off"),
    "revoked": Status("회수됨", "block"),
}
APPROVAL = {
    "pending": Status("대기", "wait"),
    "active": Status("유효", "ok"),
    "expired": Status("만료", "off"),
    "revoked": Status("철회됨", "block"),
}
# 활성 승인의 재확인 상태(승인 내역 표시용)
RECERT = {
    "ok": Status("기한 내", "ok"),
    "due": Status("재확인 필요", "wait"),
    "overdue": Status("재확인 기한 초과", "error"),
    "held": Status("보류됨", "block"),
}
CALL_APPROVAL = {
    "pending": Status("응답 대기", "wait"),
    "approved": Status("승인됨", "ok"),
    "rejected": Status("거부됨", "block"),
    "cancelled": Status("취소됨", "off"),
    "expired": Status("만료", "off"),
    "consumed": Status("사용됨", "off"),
}
KEY_BLOCK = {
    "proposed": Status("승인 대기", "wait"),
    "approved": Status("차단 중", "wait"),
    "applied": Status("차단됨", "block"),
    "failed": Status("차단 실패", "error"),
    "rejected": Status("거절됨", "off"),
    "expired": Status("만료", "off"),
    "unblocking": Status("해제 중", "wait"),
    "unblocked": Status("해제됨", "ok"),
}
KEY_BLOCK_SIGNAL = {
    "secret_exposure": "비밀·자격 노출",
    "repeated_denials": "정책 거부 반복",
    "bulk_extraction": "대량 추출",
    "endpoint_compromise": "단말 침해 징후",
}
KEY_BLOCK_ERROR = {
    "already_blocked": "다른 곳에서 이미 차단됨",
    "target_missing": "대상을 찾을 수 없음",
    "not_confirmed": "차단을 확인하지 못함",
    "route_forbidden": "제어 키에 차단 경로 권한 없음",
    "released_externally": "MINT 밖에서 차단이 풀림",
}
CALL_APPROVAL_RULE = {
    "active": Status("사용 중", "ok"),
    "expired": Status("만료", "off"),
    "disabled": Status("해제됨", "off"),
}
MY_CALL_APPROVAL = {
    "pending": Status("대기", "wait"),
    "approved": Status("승인", "ok"),
    "rejected": Status("거부", "block"),
    "cancelled": Status("취소", "off"),
    "expired": Status("만료", "off"),
    "consumed": Status("사용됨", "off"),
}
SELF_CONFIRMATION = {
    "pending": Status("확인 대기", "wait"),
    "confirmed": Status("확인됨", "ok"),
    "rejected": Status("거절됨", "block"),
    "cancelled": Status("취소됨", "off"),
    "expired": Status("만료", "off"),
    "consumed": Status("사용됨", "off"),
}
CONSENT = {
    "active": Status("유효", "ok"),
    "revoked": Status("철회됨", "block"),
    "expired": Status("만료", "off"),
}
ACCESS_REQUEST = {
    "open": Status("대기", "wait"),
    "resolved": Status("허용됨", "ok"),
    "rejected": Status("거절됨", "block"),
    "cancelled": Status("취소됨", "off"),
}
CONSENT_STATE = {
    "active": Status("동의함", "ok"),
    "none": Status("동의 필요", "wait"),
    "free": Status("동의 불필요", "off"),
}
RELATION = {
    "active": Status("이용 중", "ok"),
    "terminating": Status("종료 중", "wait"),
    "terminated": Status("종료됨", "off"),
    "server_gone": Status("서버 폐기", "off"),
}
ORG = {"active": Status("운영 중", "ok"), "closed": Status("닫힘", "off")}
ALLOWLIST = {
    "active": Status("유효", "ok"),
    "expired": Status("만료", "off"),
    "lifted": Status("해제됨", "off"),
}
POLICY_VERSION = {
    "validated": Status("검증됨", "wait"),
    "staged": Status("준비됨", "wait"),
    "active": Status("적용 중", "ok"),
    "superseded": Status("교체됨", "off"),
}
# 정책 판정 결과(시험 적용의 현재 결과와 시험 결과)와 판정이 달라지는 방향
POLICY_RESULT = {
    "Allow": "허용",
    "Alert": "경고",
    "RequireApproval": "승인 필요",
    "Block": "차단",
}
SHADOW_FLIP = {
    "allow_to_deny": "허용에서 차단",
    "deny_to_allow": "차단에서 허용",
    "other": "그 밖의 변경",
}
JOB = {
    "pending": Status("대기", "wait"),
    "running": Status("실행 중", "wait"),
    "done": Status("완료", "ok"),
    "failed": Status("실패", "error"),
}
SIEM_STATE = {
    "ok": Status("정상", "ok"),
    "wait": Status("전달 전", "wait"),
    "error": Status("전달 실패", "error"),
}
# 심각도는 상태 배지(✓◷▲⊘)와 겹치지 않게 색 점 + 글자로 보인다(수준 이름은 sev-로 시작).
ALERT_SEVERITY = {
    "low": Status("낮음", "sev-low"),
    "medium": Status("보통", "sev-medium"),
    "high": Status("높음", "sev-high"),
    "critical": Status("심각", "sev-critical"),
}
EVIDENCE = {
    "valid": Status("유효", "ok"),
    "not_applicable": Status("해당 없음", "off"),
    "expiring": Status("만료 임박", "wait"),
    "expired": Status("만료", "error"),
    "missing": Status("없음", "block"),
}
EVIDENCE_GATE = {
    "approve": "신청 승인",
    "reapprove": "배포 계약 변경 재승인",
    "finish": "이용 관계 종료 완료",
    "periodic": "주기 확인",
    "retire": "서버 종료",
    "unpinned": "버전 미고정 패키지 사용",
    "exception": "예외 승인",
}
ENFORCEMENT = {
    "enforcement_verified": Status("정상", "ok"),
    "enforcement_unverified": Status("확인 불가", "error"),
}

INTAKE = {
    "received": Status("접수", "wait"),
    "checking": Status("검사 중", "wait"),
    "passed": Status("검사 통과", "ok"),
    "failed": Status("검사 실패", "error"),
    "indeterminate": Status("판별 불가", "wait"),
    "decided": Status("결정됨", "off"),
}
DECISION = {
    "withdrawn": Status("철회됨", "off"),
    "approved": Status("승인됨", "ok"),
    "rejected": Status("거절됨", "block"),
    "exception": Status("예외 승인됨", "wait"),
}
CHECK_RESULT = {
    "pass": Status("통과", "ok"),
    "fail": Status("실패", "error"),
    "indeterminate": Status("판별 불가", "wait"),
    "n/a": Status("해당 없음", "off"),
    "review": Status("검토 필요", "wait"),
}
CHECK = {
    "url_guard": "주소 검사",
    "oauth_issuer_allowlist": "인증 서버 허용 목록",
    "connection": "연결",
    "definitions": "도구 정의",
    "description_scan": "설명 검사",
    "risk_grade": "위험 등급",
    "termination_readiness": "종료 준비",
    "supply_chain": "공급망",
    "exec_shape": "실행 명세 형식",
    "pack_build": "묶음 준비",
    "inspection": "도구 목록 검사",
    "sbom": "구성요소 목록(SBOM)",
    "code_scan": "코드·비밀 검사(SAST)",
    "dependency_vulns": "의존성 취약점(SCA)",
    "malware_scan": "악성 코드 탐지",
    "reputation": "출처 평판",
}
# 이전 판본이 거부 사유 대신 남긴 내부 표지(입력한 사유가 저장되지 않던 기록)
DECISION_REASON = {"operator_rejected": "관리자가 거부했습니다(사유가 기록되지 않은 이전 거부)"}
REPUTATION_SIGNAL = {
    "NEW_PACKAGE": "첫 발행 30일 이내",
    "DEPRECATED_VERSION": "폐기 표시된 판본",
    "NO_SOURCE_REPO": "출처 저장소 정보 없음",
    "LOW_SCORECARD": "OpenSSF Scorecard 4점 미만",
    "NO_RECORD": "공개 평판 기록 없음",
}
SCORECARD_CHECK = {
    "Maintained": "유지 관리", "Code-Review": "코드 검토", "Dangerous-Workflow": "위험한 워크플로",
    "Binary-Artifacts": "바이너리 포함", "Token-Permissions": "토큰 권한",
}
# GuardDog 규칙: 패키지가 가진 기능(capability-*)과 악성 의심 신호(threat-*·메타데이터)
CAPABILITY = {
    "filesystem-browser": "브라우저 자격·쿠키 접근", "filesystem-delete": "파일 삭제",
    "filesystem-read": "파일 읽기", "filesystem-write-executable": "실행 파일 쓰기",
    "network-download": "내려받기", "network-lolbas": "시스템 네트워크 도구 사용",
    "network-outbound": "외부 통신", "process-hooks": "설치 스크립트",
    "process-schedule": "예약 작업 등록", "process-spawn": "프로세스 실행",
    "runtime-clipboard": "클립보드 접근",
}
MALWARE_RULE = {
    "typosquatting": "유명 패키지와 닮은 이름(타이포스쿼팅)",
    "potentially_compromised_email_domain": "관리자 메일 도메인 탈취 가능성",
    "unclaimed_maintainer_email_domain": "관리자 메일 도메인이 비어 있음",
    "deceptive_author": "작성자 정보 위장",
    "repository_integrity_mismatch": "배포본과 저장소 내용 불일치",
    "metadata_mismatch": "메타데이터 불일치",
    "bundled_binary": "실행 파일 포함",
    "direct_url_dependency": "주소로 직접 받는 의존성",
    "provenance_regression": "발행 증명이 이전 판본보다 약해짐",
    "risky_new_dependency": "새로 생긴 위험 의존성",
    "threat-filesystem-autostart": "자동 실행 등록",
    "threat-filesystem-destruction": "파일 대량 삭제",
    "threat-filesystem-read": "자격·설정 파일 읽기",
    "threat-network-dns-exfil": "DNS로 정보 유출",
    "threat-network-exfil-messenger": "메신저로 정보 유출",
    "threat-network-exfil-sysinfo": "시스템 정보를 외부로 전송",
    "threat-network-exfiltration": "유출·C2 의심 도메인",
    "threat-network-outbound-shady-links": "단축 주소·파일 공유 주소",
    "threat-network-reverse-shell": "리버스 셸",
    "threat-npm-dependency-confusion": "의존성 혼동",
    "threat-npm-http-dependency": "HTTP 주소 의존성",
    "threat-npm-preinstall-script": "설치 전 스크립트",
    "threat-process-cryptomining": "암호화폐 채굴",
    "threat-process-download-exec": "내려받아 실행",
    "threat-process-hooks": "설치 스크립트에서 시스템 도구 실행",
    "threat-process-injection-dll": "프로세스 주입",
    "threat-process-memory": "프로세스 메모리 탈취",
    "threat-process-powershell-encoded": "인코딩된 PowerShell 명령",
    "threat-process-spawn-silent": "출력 없이 프로세스 실행",
    "threat-process-sysinfo": "시스템 도구로 정보 수집",
    "threat-runtime-dynamic-loader": "실행 중 코드 내려받아 적재",
    "threat-runtime-enumeration": "시스템·네트워크 탐색",
    "threat-runtime-environment-read": "환경 변수 읽기",
    "threat-runtime-keylogging": "키 입력 가로채기",
    "threat-runtime-screencapture": "화면 캡처",
    "threat-runtime-self-propagation": "스스로 재배포(웜)",
    "threat-runtime-system-info": "시스템 정보 수집",
    "threat-setup-import-aliasing": "설치 스크립트의 위험 함수 별칭",
    "threat-setup-network-in-install": "설치 중 네트워크 접속",
    "threat-setup-suspicious-imports": "설치 스크립트의 수상한 가져오기",
}
_OBFUSCATION = "threat-runtime-obfuscation"


def malware_rule(rule: str) -> str:
    if rule.startswith(_OBFUSCATION):
        return "코드 난독화"
    return MALWARE_RULE.get(rule, f"악성 의심 규칙({rule})")
INSPECTION_STATUS = {
    "issued": "단말 검사 대기", "consumed": "단말 검사 중", "submitted": "단말 검사 받음",
    "verified": "단말 검사 받음", "expired": "만료", "revoked": "철회", "invalid": "무효",
}
INSPECTION_STAGE = {"start": "서버 시작", "initialize": "초기화", "tools_list": "도구 목록 받기",
                    "sandbox": "격리 준비"}
SOURCE = {"submission": "제출", "operator": "운영자 등록", "staff": "직원 신청",
          "endpoint": "단말 신청"}
DATA_GRADE = {"public": "공개", "internal": "내부", "confidential": "기밀", "restricted": "제한"}
RISK = {"low": "낮음", "medium": "보통", "high": "높음", "critical": "심각"}
ACTION = {
    "read": "읽기",
    "write": "쓰기",
    "delete": "삭제",
    "external_send": "외부 전송",
    "exec": "실행",
    "credential_access": "자격 접근",
}
TOOL_FINDING = {
    "marker": "도구 정의에서 지시문 또는 숨김 문자 발견",
    "exec": "명령 또는 프로그램 실행",
    "external_send": "외부 전송 기능 또는 수신자 지정",
    "delete": "삭제 또는 되돌리기 어려운 변경",
    "write": "쓰기 범위 확인 필요",
    "credential_access": "인증 정보 접근 또는 입력",
    "path": "파일 경로 입력",
    "outside": "외부 주소 접근 가능",
    "personal": "개인정보 입력 가능",
}
CHECK_REASON = {
    "ARGV_INVALID": "실행 인자 형식 오류",
    "ARGV_TOO_MANY": "실행 인자가 너무 많음",
    "COMMAND_INVALID": "명령 이름 형식 오류",
    "EXEC_CONTRACT_INVALID": "실행 계약을 만들 수 없음",
    "ENDPOINT_INCOMPLETE": "단말이 목록을 끝까지 받지 못함",
    "ENDPOINT_INSPECTED": "단말 검사로 받음",
    "REAPPROVAL_PENDING": "재승인 계획이 진행 중",
    "SERVER_START_FAILED": "서버가 시작되지 않습니다",
    "SERVER_DEPS_MISMATCH": "서버가 시작되지 않습니다(의존 라이브러리 판본 불일치)",
    "SERVER_PROGRAM_MISSING": "서버가 시작되지 않습니다(필요한 프로그램이 검사 환경에 없음)",
    "INSPECTION_FAILED": "검사 중 서버가 실패함",
    "INSPECTION_INCOMPLETE": "도구 목록을 끝까지 받지 못함",
    "INSPECTION_UNAVAILABLE": "검사기가 응답하지 않음",
    "NAME_INVALID": "패키지 이름 형식 오류",
    "OAUTH2_FLOW_UNCONFIRMED": "인증 방식 확인 못 함",
    "PACK_DIGEST_MISMATCH": "내려받은 파일이 배포처 값과 다름",
    "PACK_DIRECT_URL": "직접 주소 패키지는 허용되지 않음",
    "PACK_ENTRY_NOT_FOUND": "실행 진입점을 찾지 못함",
    "PACK_INDEX_NOT_ALLOWED": "패키지 저장소가 허용되지 않음",
    "REPOSITORY_PENDING": "저장소의 실행 정보 확인 대기",
    "PACK_RESOLVE_FAILED": "패키지를 받지 못함",
    "PACK_SDIST_ONLY": "소스 배포본만 있어 묶을 수 없음",
    "PACK_TOO_LARGE": "묶음이 너무 큼",
    "PACK_UNAVAILABLE": "묶음이 없어 검사하지 못함",
    "CRITICAL_VULNERABILITY": "심각한 취약점 있음",
    "INSPECT_ON_FIRST_RUN": "PC에서 처음 띄울 때 도구를 확인합니다",
    "VULN_FEED_UNREACHABLE": "취약점 조회처에 닿지 못함",
    "SOURCE_UNAVAILABLE": "소스를 받지 못함",
    "SOURCE_UNSUPPORTED": "검사할 수 없는 소스 형식",
    "SOURCE_TOO_LARGE": "소스가 너무 큼",
    "CODE_SCAN_FAILED": "코드 검사 실패",
    "SECRET_SCAN_FAILED": "비밀 검사 실패",
    "SCANNER_UNAVAILABLE": "소스 검사기가 응답하지 않음",
    "SCAN_INCOMPLETE": "검사 미완료",
    "MALICIOUS_PACKAGE": "악성 패키지 DB(OpenSSF)에 등록됨",
    "MALWARE_SUSPECTED": "악성 의심 규칙에 걸림",
    "MALWARE_SCAN_FAILED": "악성 코드 검사를 하지 못함",
    "REPUTATION_LOW": "평판 확인 필요",
    "REPUTATION_UNREACHABLE": "평판 조회처에 닿지 못함",
    "REPUTATION_DISABLED": "평판 조회를 끈 설치",
    "SPEC_INVALID": "신청 명세 형식 오류",
    "TIMEOUT": "검사 시간 초과",
    "VERSION_INVALID": "판본 형식 오류",
    "REGISTRY_ID_CONFLICT": "서버 식별자가 다른 등록과 충돌하거나 비공개 상태를 확인하지 못함",
    "ALL_KEYS_NOT_CLOSED": "모든 키 허용을 끄지 못함",
    "APPROVE_REFUSED": "승인 거부됨",
    "COLLECTION_FAILED": "정의 수집 실패",
    "CONNECTION_FAILED": "연결 실패",
    "CREDENTIALS_REQUIRED": "자격 증명 필요",
    "EVIDENCE_NOT_ATTACHED": "증거 없음",
    "INPUT_MISSING": "필수 입력 없음",
    "IP_FORBIDDEN": "금지된 주소",
    "ISSUER_NOT_ALLOWED": "허용되지 않은 인증 서버",
    "ISSUER_UNDECLARED": "인증 서버 미선언",
    "LIMIT_EXCEEDED": "크기 상한 초과",
    "MARKER_HIT": "금지 표지 발견",
    "NOT_SECURED": "보호되지 않음",
    "NO_DEFINITIONS": "도구 정의 없음",
    "POLICY_DATA_UNAVAILABLE": "정책 데이터 없음",
    "PORT_NOT_ALLOWED": "허용되지 않은 포트",
    "PROVIDER_NOT_ALLOWED": "허용되지 않은 제공자",
    "SCHEME_NOT_HTTPS": "HTTPS가 아님",
    "SUBMISSION_GONE": "제출 항목 사라짐",
    "TEST_UNAVAILABLE": "시험 불가",
    "UNSUPPORTED": "지원하지 않음",
    "NOT_APPLICABLE": "해당 없음",
    "URL_INVALID": "주소 형식 오류",
    "URL_QUERY": "주소에 질의 문자열 포함",
    "URL_USERINFO": "주소에 사용자 정보 포함",
}
PLAN = {
    "pending": Status("반영 대기", "wait"),
    "completed": Status("반영 완료", "ok"),
    "cancelled": Status("취소됨", "off"),
}
CHANGE = {
    "added": Status("추가", "wait"),
    "removed": Status("삭제", "block"),
    "changed": Status("변경", "error"),
}

CONTRACT_STATE = {
    "changed": Status("변경됨", "error"),
    "pending": Status("재승인 대기", "wait"),
    "ok": Status("일치", "ok"),
    "provisional": Status("임시 계약", "off"),
}
INTAKE_STAGE = {
    "received": "접수", "passed": "검사 통과", "indeterminate": "판별 불가", "decided": "결정",
    "failed": "검사 실패",
}
VULN_SEVERITY = {
    "critical": "치명", "high": "높음", "medium": "중간", "low": "낮음", "unknown": "미확인",
}
PACKAGE_KIND = {
    "npm": "npm", "pypi": "PyPI", "container": "컨테이너 이미지", "executable": "실행 파일",
}
AXIS = {"file": "파일 접근", "exec": "실행", "network": "네트워크"}
AXIS_VERDICT = {"widened": "확대", "narrowed": "축소", "unchanged": "변화 없음"}

ROLE = {"admin": "관리자", "approver": "승인자", "viewer": "조회자", "staff": "직원"}
LITELLM_ROLE = {
    "proxy_admin": "관리자", "proxy_admin_viewer": "조회 관리자", "internal_user": "일반 사용자",
    "internal_user_viewer": "조회 사용자", "customer": "외부 사용자",
}
MODE = {"enforce": "집행", "observe": "관측"}
SCOPE = {"key": "키", "user": "사용자", "team": "팀", "org": "조직",
         "all": "전체 조직", "server": "MCP 서버"}
APPROVAL_CLASS = {"standard": "일반", "exception": "예외"}
PRINCIPAL = {"user": "사용자", "team_key": "팀 키", "service_account": "서비스 계정"}
KIT_PLATFORM = {"linux": "Linux", "windows": "Windows"}
# 단말 설정에서 발견한 MCP 항목의 전송 방식
# 단말이 보고한 키트 자동 갱신 실패 사유(코드 -> 화면 이름)
UPDATE_ERROR = {
    "bad_signature": "서명 확인 실패", "rollback": "낮은 판본 거절", "bad_bundle": "받은 묶음 이상",
    "too_large": "받은 묶음이 너무 큼", "bad_code": "받은 프로그램 오류", "no_key": "서명 키 없음",
    "not_writable": "설치 폴더에 쓸 수 없음", "no_config": "설정 파일 없음",
    "write_failed": "파일 쓰기 실패", "needed": "다시 설치 필요",
}
# 직원 신청 전 「주소 확인」 결과 문구
PROBE = {
    "ok": "응답했습니다. 도구 {tools}개를 확인했습니다.",
    "auth": "응답했지만 인증이 필요합니다. 제출은 할 수 있습니다.",
    "fail": "주소에 닿았지만 도구를 받지 못했습니다. 제출은 할 수 있습니다.",
    "unknown": "지금은 확인하지 못했습니다. 제출은 할 수 있습니다.",
    "blocked": "이 주소는 쓸 수 없습니다: {reason}",
}
LOCAL_TRANSPORT = {"stdio": "로컬 실행", "http": "원격(HTTP)", "sse": "원격(SSE)"}
KIT_HARNESS = {
    "claude": "Claude Code", "codex": "Codex", "cursor": "Cursor", "grok": "Grok Build CLI",
    "all": "모든 도구",
}
AI_CLIENT = {
    **{k: v for k, v in KIT_HARNESS.items() if k != "all"},
    "gemini": "Gemini CLI", "antigravity": "Antigravity", "windsurf": "Windsurf",
    "vscode": "VS Code", "claude_desktop": "Claude Desktop", "cline": "Cline",
    "lmstudio": "LM Studio",
}
AI_COVERAGE = {
    "pre_call": "호출 전 판정", "local_only": "로컬 서버만 판정", "unmanaged": "관리되지 않음",
    "unknown": "확인되지 않음", "scan_failed": "검사 실패",
}
KEY_KIND = {
    "openai": "OpenAI", "anthropic": "Anthropic", "google": "Google", "github": "GitHub",
    "aws": "AWS", "slack": "Slack", "huggingface": "Hugging Face", "generic": "일반 비밀 값",
}
KEY_WHERE = {"env": "환경 변수", "headers": "헤더", "args": "인자", "url": "주소"}
ORG_RULE = {
    "team_metadata": "팀 메타데이터",
    "team_alias": "팀 별칭",
    "email_domain": "이메일 도메인",
}
ALLOWLIST_KIND = {
    "provider": "제공자",
    "auth_server": "인증 서버",
    "egress_target": "외부 전송 대상",
    "registry_source": "레지스트리 출처",
}
ALLOWLIST_KIND_HELP = {
    "provider": "제공자 제한을 켰을 때만 쓰는 업체 호스트 주소",
    "auth_server": "OAuth 인증 서버의 발급자 주소",
    "egress_target": "공개 주소가 아니어도 연결을 허용할 내부 대상",
    "registry_source": "패키지를 받아 올 레지스트리",
}
TRANSPORT = {"http": "HTTP", "sse": "SSE", "streamable_http": "스트리밍 HTTP", "stdio": "로컬 실행"}
AUTH_TYPE = {
    "none": "없음",
    "api_key": "API 키",
    "bearer_token": "베어러 토큰",
    "basic": "기본 인증",
    "oauth2": "OAuth",
    "token": "토큰",
}
RESULT = {
    "allow": "허용",
    "deny": "차단",
    "stop": "차단",
    "transform": "변환",
    "observe": "관측",
}
OUTCOME = {
    "allowed": "허용",
    "observed": "관측 통과",
    "blocked": "정책 차단",
    "pending_approval": "승인 대기",
    "contract_drift": "계약 변경 차단",
    "dependency_failure": "검사 실패 차단",
    "success": "도구 성공",
    "tool_error": "도구 오류",
    "output_blocked": "결과 차단",
    "unknown": "결과 불명",
    "allowed_by_endpoint_offline": "장애 중 단말 판단으로 통과",
}
RESULT_FILTER = {"allow": "허용", "deny": "차단", "transform": "변환", "observe": "관측"}
OBSERVATION = {
    "spend_log_arguments_stored": "지출 기록에 인자 저장",
    "guardrail_optout_subjects": "가드레일 제외 대상",
    "auth_cache_shared": "인증 캐시 공유",
    "unbound_keys": "조직에 묶이지 않은 키",
}
REASON = {
    "SERVER_UNREGISTERED": "등록되지 않은 서버",
    "SERVER_NOT_APPROVED": "승인되지 않은 서버",
    "APPROVAL_ABSENT": "승인 없음",
    "TOOL_NOT_IN_APPROVAL": "승인 범위 밖 도구",
    "POLICY_DETECT": "정책 탐지",
    "CONTRACT_DRIFT": "계약 변경",
    "OUTPUT_SCAN": "결과 검사",
}

# 사람이 아닌 주체(작업 처리기·초기 설정)가 사건에 남기는 이름
SYSTEM_ACTOR = {
    "intake_run": "수용검증",
    "contract-observer": "계약 관측",
    "session_verify": "세션 재확인",
    "worker": "작업 실행기",
    "mint-worker": "작업 실행기",
    "key-block-scan": "키 차단 탐지",
    "init": "초기 설정",
    "bootstrap": "최초 등록",
}
TIME_ZONE = {
    "Asia/Seoul": "한국 표준시",
    "Asia/Tokyo": "일본 표준시",
    "UTC": "협정 세계시",
}

SIEM_KIND = {
    "syslog": "syslog", "cef": "CEF(syslog)", "hec": "Splunk HEC", "elastic": "Elastic 벌크",
    "otlp": "OTLP 로그",
    "ocsf": "OCSF 1.4 (HTTPS)",
}

# SIEM 전달 오류 코드
SIEM_ERROR = {
    "secret_missing": "토큰을 읽지 못함",
    "timeout": "응답 시간 초과",
    "connection_refused": "연결 거절",
    "connection_failed": "연결 실패",
    "dns_error": "주소 조회 실패",
    "tls_error": "TLS 인증 실패",
}


def siem_error(code: str | None) -> str:
    if not code:
        return "—"
    if code.startswith("http_"):
        return f"HTTP {code[5:]} 응답"
    if code.startswith("elastic_item_"):
        return f"일부 항목 거절({code[13:]})"
    return SIEM_ERROR.get(code, "기타 오류")


class Known(dict):
    """사전에 없는 값을 영문 그대로 내지 않고 「알 수 없는 종류(원래 값)」로 보이는 표."""

    def get(self, key, default=None):
        if key in self:
            return self[key]
        return f"알 수 없는 종류({key})" if default is None or default == key else default


# 경보 종류(경보 발생·해결 사건에 함께 보인다)
ALERT_KIND = Known({
    "operational_check": "운영 자기 점검",
    "contract_drift": "계약 변경",
    "call_spike": "호출량 급증",
    "bulk_extraction": "대량 추출 의심",
    "content_finding_unmanaged": "미관리 서버 내용 검사",
    "server_address_internal": "서버 주소 내부 대역",
    "result_unenforced": "결과를 막지 못함",
    "key_block_proposed": "키 차단 제안",
    "defense_verify_failed": "방어 검증 실패",
    "token_audience_mismatch": "토큰 대상 불일치",
    "token_scope_exceeded": "토큰 범위 초과",
    "config_plaintext_secret": "설정의 평문 비밀",
    "siem_forward_failing": "SIEM 전달 실패",
    "approval_dormant": "미사용 승인",
    "endpoint_stale_server": "폐기 서버 항목 잔존",
    "endpoint_unmanaged": "관리되지 않는 설치",
    "endpoint_stale_process": "폐기 서버 프로세스 잔존",
    "endpoint_stale_autostart": "폐기 서버 자동 시작 잔존",
    "endpoint_outside_retired": "실행기 밖에서 도는 폐기 서버 패키지",
    "endpoint_outside_unapproved": "실행기 밖에서 도는 미승인 MCP 패키지",
    "endpoint_outside_approved": "실행기 밖에서 도는 승인 서버의 패키지",
    "endpoint_unsandboxed": "격리 없이 실행 중인 서버",
    "endpoint_egress_unfiltered": "허용 호스트 제한 미집행",
    "endpoint_egress_refused": "허용 호스트 밖 접속 거절",
    "endpoint_silent": "단말 보고 끊김",
    "endpoint_key_expiring": "단말 키 만료 임박",
    "endpoint_kit_not_ready": "단말 설치 묶음 발급 준비 미흡",
    "endpoint_update_failed": "단말 자동 갱신 실패",
    "package_unpinned": "버전 미고정 패키지",
    "package_vulnerable": "패키지 취약점",
    "package_vuln_due": "취약점 조치 기한",
    "vuln_feed_unreachable": "취약점 조회 실패",
    "dep_graph_unreachable": "의존 패키지 조회 실패",
    "oauth_flow_unreadable": "인증 흐름 읽기 실패",
    "instance_mismatch": "인스턴스 간 불일치",
    "export_failed": "내보내기 실패",
    "sync_divergence": "LiteLLM 설정 불일치",
    "sync_foreign_change": "LiteLLM 설정 외부 변경",
    "sync_target_missing": "승인 대상(키·팀) 없음",
    "evidence_missing": "증빙 누락",
    "evidence_expiring": "증빙 만료 임박",
    "job_failed": "작업 실패",
    "tool_scan_incomplete": "도구 선언 검사 미완료",
    "restore_request_rejected": "복원 요청 거부",
    "restore_blocked": "복원 대기로 호출 차단",
    "approval_expiring": "승인 만료 임박",
    "approval_recert_due": "승인 재확인 필요",
    "approval_recert_held": "승인 보류",
    "litellm_unreachable": "LiteLLM 연결 실패",
    "termination_unconfirmed": "폐기 확인 불가",
    "server_credentials_remain": "서버 자격 잔존",
    "server_credentials_unverifiable": "서버 자격 확인 불가",
    "control_key_mismatch": "제어 키 불일치",
    "enforcement_unverified": "집행 확인 불가",
    "server_identity_conflict": "서버 신원 충돌",
    "intake_pending": "도입 신청 대기",
    "call_approval_requested": "호출 승인 요청",
})
ALERT_STATUS = {
    "open": Status("열림", "wait"),
    "acknowledged": Status("확인함", "wait"),
    "resolved": Status("해결", "ok"),
}
EVENT_KIND = Known({
    "decision_evaluated": "호출 판정",
    "discovery_evaluated": "도구 목록 판정",
    "call_response_received": "호출 응답",
    "call_outcome_unknown": "호출 결과 불명",
    "enforcement_unverified": "집행 확인 불가",
    "enforcement_verified": "집행 확인",
    "server_identity_mismatch_observed": "서버 신원 불일치 관측",
    "buffer_overflow": "버퍼 초과",
    "buffer_replayed": "버퍼 재전송",
    "server_registered": "MCP 서버 등록",
    "server_approved": "MCP 서버 승인",
    "server_suspended": "MCP 서버 중지",
    "server_resumed": "MCP 서버 재개",
    "server_terminating": "MCP 서버 폐기",
    "server_terminated": "MCP 서버 폐기 완료",
    "relation_created": "이용 관계 생성",
    "relation_terminating": "이용 관계 종료",
    "relation_terminated": "이용 관계 종료 완료",
    "evidence_attached": "증빙 첨부",
    "approval_granted": "승인",
    "approval_revoked": "승인 철회",
    "denial_created": "거부 등록",
    "denial_lifted": "거부 해제",
    "call_approval_requested": "호출별 승인 요청",
    "call_approval_approved": "호출별 승인",
    "call_approval_rejected": "호출별 거부",
    "call_approval_cancelled": "호출별 승인 취소",
    "call_approval_rule_created": "상시 승인 규칙 생성",
    "call_approval_rule_disabled": "상시 승인 규칙 해제",
    "access_request_opened": "권한 요청",
    "access_request_cancelled": "권한 요청 취소",
    "access_request_resolved": "권한 요청 허용",
    "access_request_rejected": "권한 요청 거절",
    "forced_action_recorded": "강제 조치",
    "global_halt_set": "전역 정지",
    "global_halt_lifted": "전역 정지 해제",
    "person_lockout": "사람 전체 차단",
    "person_unlocked": "사람 전체 차단 해제",
    "consent_granted": "동의 부여",
    "consent_revoked": "동의 철회",
    "allowlist_added": "허용 목록 추가",
    "allowlist_lifted": "허용 목록 해제",
    "org_created": "조직 생성",
    "org_renamed": "조직 이름 변경",
    "org_closed": "조직 닫기",
    "org_binding_created": "조직 연결",
    "org_binding_removed": "조직 연결 해제",
    "policy_activated": "정책 적용",
    "settings_changed": "설정 변경",
    "operator_added": "운영자 등록",
    "operator_removed": "운영자 삭제",
    "operator_role_changed": "운영자 역할 변경",
    "operator_chat_bound": "운영자 채팅 결속",
    "intake_received": "신청 접수",
    "intake_requester_assigned": "신청자 지정",
    "intake_checked": "수용검증",
    "intake_decided": "신청 결정",
    "revision_pilot": "판 선적용",
    "intake_exception_requested": "예외 승인 요청",
    "intake_exception_cancelled": "예외 승인 요청 취소",
    "contract_approved": "계약 승인",
    "contract_drift_detected": "계약 변경 탐지",
    "contract_superseded": "계약 교체",
    "reapproval_requested": "재승인 요청",
    "sync_applied": "동기화 적용",
    "sync_held": "동기화 보류",
    "export_written": "내보내기 완료",
    "export_failed": "내보내기 실패",
    "restore_blocked": "되돌림 차단",
    "restore_attested": "되돌림 확인",
    "restore_stale_accepted": "오래된 상태 수용",
    "alert_opened": "경보 발생",
    "alert_acknowledged": "경보 확인",
    "alert_resolved": "경보 해결",
    "console_session_started": "콘솔 로그인",
    "console_session_ended": "콘솔 로그아웃",
    "deployment_contract_approved": "배포 계약 승인",
    "deployment_drift_detected": "배포 변경 탐지",
    "deployment_contract_superseded": "배포 계약 교체",
    "approval_recert_requested": "승인 재확인 요청",
    "approval_held": "승인 보류",
    "approval_recert_confirmed": "승인 재확인",
    "policy_shadow_set": "정책 시험 적용 시작",
    "policy_shadow_cleared": "정책 시험 적용 취소",
    "endpoint_remediated": "단말 항목 자동 제거",
    "endpoint_offline_call": "장애 중 단말 판단으로 통과",
    "endpoint_paused": "관리 AI 연결 중지",
    "endpoint_resumed": "관리 AI 연결 재개",
    "endpoint_app_created": "앱 자격 발급",
    "endpoint_app_revoked": "앱 자격 회수",
    "endpoint_revoked": "단말 연결 해제",
    "backup_created": "백업 생성",
    "backup_restored": "백업 복원",
    "config_exported": "설정 내보내기",
    "config_imported": "설정 가져오기",
    "siem_target_added": "SIEM 대상 추가",
    "siem_target_removed": "SIEM 대상 제거",
    "key_block_proposed": "키 차단 제안",
    "key_block_approved": "키 차단 승인",
    "key_block_rejected": "키 차단 거절",
    "key_block_expired": "키 차단 제안 만료",
    "key_block_applied": "LiteLLM 차단 확인",
    "key_block_failed": "LiteLLM 차단 실패",
    "key_block_unblock_requested": "키 차단 해제 요청",
    "key_block_unblocked": "키 차단 해제",
    "defense_verify_run": "방어 검증 실행",
    "event_partition_exported": "원장 월 구간 내보냄",
    "event_partition_dropped": "원장 월 구간 삭제",
})

CONFIRMATION_EVENT = {
    "call_approval_approved": "본인 확인 확정",
    "call_approval_rejected": "본인 확인 거절",
    "call_approval_cancelled": "본인 확인 취소",
}
STAFF_SESSION_EVENT = {
    "console_session_started": "직원 화면 로그인",
    "console_session_ended": "직원 화면 로그아웃",
}

CONSENT_TEXT_VERSION = "v1"
CONSENT_TEXT = {
    "v1": "선택한 서버가 위 목적과 범위로 내 데이터를 처리하는 데 동의합니다. "
          "동의는 유효 기간이 끝나기 전에도 이 화면에서 철회할 수 있습니다.",
}

SESSION_END_REASON = {
    "logout": "로그아웃",
    "key_gone": "키 삭제",
    "key_blocked": "키 차단",
    "key_expired": "키 만료",
    "key_owner_changed": "키 소유자 변경",
    "user_not_human": "사람 사용자 아님",
    "operator_changed": "운영자 변경",
    "unverified": "재확인 실패",
}

NOTICES = {
    "access_lifted": "해제했습니다. 요청자는 바로 다시 호출할 수 있습니다.",
    "access_granted": "허용했습니다.",
    "access_temp": "30분 동안 허용했습니다.",
    "access_rejected": "거절했습니다.",
    "password_changed": "비밀번호를 바꿨습니다.",
    "webhook_tested": "시험 메시지를 보냈습니다.",
    "webhook_saved": "알림 주소를 저장했습니다. 「시험 전송」으로 도착을 확인하십시오.",
    "siem_test_requested": "시험 전송을 요청했습니다. 잠시 뒤 새로 고쳐 결과를 확인하십시오.",
    "suspended": "서버를 중지했습니다.",
    "resumed": "서버를 재개했습니다.",
    "revision_created": "새 판본의 판 갱신 신청을 만들고 검사를 시작했습니다.",
    "revision_none": "새 판본이 없습니다.",
    "revision_pilot": "선적용을 시작했습니다. 대상 PC는 다음 보고 때 새 판을 받습니다.",
    "revision_pilot_ended": "선적용을 끝냈습니다. 대상 PC는 다음 보고 때 운영 판으로 돌아갑니다.",
    "revision_adopted": "새 판을 채택했습니다. PC는 다음 보고 때 새 판을 받습니다.",
    "revision_pending": "새 판본은 이미 검토 중이거나 거부되었습니다.",
    "revision_unreachable": "상류를 확인하지 못했습니다. 잠시 뒤 다시 시도하십시오.",
    "revision_rolled_back": "앞 판으로 되돌렸습니다. PC는 다음 보고 때 앞 판을 받습니다.",
    "server_terminating": "서버 폐기를 시작했습니다. 남은 증빙을 이용 탭에서 확인하십시오.",
    "approved": "승인했습니다.",
    "revoked": "승인을 철회했습니다.",
    "recertified": "승인을 재확인했습니다.",
    "renewed": "만료가 가까운 승인을 갱신했습니다.",
    "dormant_done": "선택한 미사용 승인을 처리했습니다.",
    "revoked_denied": "승인을 철회하고 거부를 등록했습니다.",
    "denied": "거부를 등록했습니다.",
    "lifted": "해제했습니다.",
    "review_changed": "호출별 검토 지정을 바꿨습니다.",
    "key_block_approved": "키 차단을 승인했습니다. LiteLLM 반영 결과는 목록에서 확인하십시오.",
    "key_block_rejected": "키 차단 제안을 거절했습니다.",
    "key_block_unblock": "키 차단 해제를 요청했습니다.",
    "call_approved": "호출을 승인했습니다.",
    "call_rejected": "호출을 거부했습니다.",
    "call_cancelled": "승인 요청을 취소했습니다.",
    "rule_added": "상시 승인 규칙을 만들었습니다.",
    "rule_disabled": "상시 승인 규칙을 해제했습니다.",
    "call_extended": "승인 기간을 한 번 연장했습니다.",
    "org_added": "조직을 생성했습니다.",
    "org_renamed": "조직 이름을 변경했습니다.",
    "org_bound": "조직에 연결했습니다.",
    "org_moved": "조직을 이동했습니다.",
    "org_saved": "조직별 사용 범위를 저장했습니다.",
    "org_unbound": "조직 연결을 해제했습니다.",
    "org_closed": "조직을 닫았습니다.",
    "org_suggestion_applied": "조직 연결 제안을 적용했습니다.",
    "org_suggestion_ignored": "조직 연결 제안을 무시했습니다.",
    "org_suggestions_applied": "규칙의 열린 제안을 적용했습니다.",
    "allowlist_added": "허용 목록에 추가했습니다.",
    "mode_set": "모드를 변경했습니다.",
    "policy_applied": "정책 판본을 적용했습니다.",
    "policy_draft_saved": "정책 초안을 저장했습니다.",
    "policy_draft_validated": "정책 초안의 번들 검증을 마쳤습니다.",
    "policy_default_restored": "배포판의 기본 정책을 적용했습니다.",
    "shadow_cancelled": "정책 시험 적용을 취소했습니다.",
    "operator_role": "운영자의 역할을 변경했습니다.",
    "requester_assigned": "신청자를 지정했습니다.",
    "intake_created": "신청을 등록했습니다.",
    "intake_existing": "이미 신청한 서버입니다",
    "access_requested": "권한을 요청했습니다. 승인자가 처리하면 여기에 결과가 보입니다.",
    "access_existing": "같은 요청이 이미 대기 중입니다.",
    "access_cancelled": "권한 요청을 취소했습니다.",
    "kit_revoked_one": "이 PC의 연결을 해제했습니다. 다른 PC는 그대로입니다.",
    "intake_withdrawn": "신청을 철회했습니다. 기존 검사 이력은 보존됩니다.",
    "evidence_attached": "증빙을 첨부했습니다.",
    "rechecked": "재검사를 등록했습니다.",
    "inspection_issued": "검사용 승인을 주었습니다.",
    "inspection_revoked": "검사용 승인을 철회했습니다.",
    "intake_approved": "신청을 승인했습니다.",
    "intake_rejected": "신청을 거절했습니다.",
    "exception_requested": "두 번째 승인자의 확인을 요청했습니다.",
    "exception_confirmed": "예외 승인을 확인했습니다.",
    "exception_rejected": "예외 승인 요청을 거절했습니다.",
    "reapproval_planned": "재승인 계획을 등록했습니다.",
    "provisional_approved": "임시 계약을 승인된 도구 계약으로 바꿨습니다.",
    "drift_return_acked": "차단을 풀었습니다.",
    "operator_removed": "운영자를 삭제했습니다.",
    "root_set": "Root로 지정했습니다.",
    "root_unset": "Root 표지를 풀었습니다.",
    "signup_approved": "가입을 승인했습니다. 계정을 만드는 중입니다.",
    "signup_rejected": "가입 요청을 거절했습니다.",
    "operator_added": "MINT 권한을 주었습니다. 그 사람은 다음 로그인부터 관리 콘솔을 씁니다.",
    "person_blocked": "이 사람의 MCP 사용을 차단했습니다.",
    "person_unblocked": "이 사람의 MCP 차단을 해제했습니다.",
    "relation_terminating": "이용을 종료했습니다. 삭제·반환 증빙을 붙여 종료를 완료하십시오.",
    "relation_finished": "이용 종료를 완료했습니다.",
    "siem_added": "SIEM 대상을 추가했습니다. 시험 전송으로 연결을 확인하십시오.",
    "siem_removed": "SIEM 대상을 제거했습니다.",
    "backup_requested": "백업을 요청했습니다. 1분 안에 시작하며, 끝나면 목록에 나타납니다.",
    "operator_chat_bound": "채팅 결속을 저장했습니다.",
    "staff_confirmed": "확인했습니다.",
    "staff_rejected": "거절했습니다.",
    "staff_cancelled": "취소했습니다.",
    "consent_given": "동의를 등록했습니다.",
    "consent_withdrawn": "동의를 철회했습니다.",
    "kit_revoked": "단말 연결을 해제했습니다.",
    "endpoint_paused": "이 단말의 관리 AI 연결을 중지했습니다.",
    "endpoint_resumed": "이 단말의 관리 AI 연결을 재개했습니다.",
    "app_revoked": "앱 자격을 회수했습니다.",
    "endpoint_reconnect": "연결 복구를 요청했습니다. 단말이 다음에 보고할 때 적용됩니다.",
    "server_ignored": "알림에서 제외했습니다.",
    "server_requested": "도입 신청을 요청했습니다. 단말이 다음에 보고할 때 접수됩니다.",
    "server_stopped": "사용을 그만뒀습니다. 다시 쓰려면 「다시 사용하기」를 누르십시오.",
    "server_resumed": "이 MCP 서버를 다시 사용할 수 있습니다.",
    "endpoint_revoked": "단말 연결을 해제했습니다.",
    "alert_acknowledged": "경보를 확인 처리했습니다.",
}


def status(table: dict[str, Status], value: str | None) -> Status:
    if value is None:
        return Status("—", "off")
    return table.get(value, Status(value, "off"))


def litellm_badge(info: dict | None) -> Status:
    """복제본이 보고한 LiteLLM 판본. 필요한 기능이 다 있고(내부 등급 A) 검증된 판본만 정상이다."""
    if not info:
        return Status("보고 없음", "off")
    text = f"LiteLLM {info.get('version') or '미설치'}"
    if (info.get("grade") or "D") != "A":
        return Status(f"{text} · MINT에 필요한 기능 없음", "error")
    if not info.get("tested"):
        return Status(f"{text} · 검증되지 않은 판본", "wait")
    return Status(text, "ok")


LITELLM_CAPABILITY = {
    "call_guardrail_mode": "호출 전 가드레일 모드",
    "call_type_call": "도구 호출 유형",
    "pre_call_hook": "호출 전 훅",
    "server_resolution": "서버 해석",
    "result_logger_hook": "결과 로거 훅",
    "result_guardrail_mode": "결과 단계 가드레일 모드",
    "list_hook": "도구 목록 훅",
    "name_resolution": "이름 해석",
    "tool_prefix_registry": "도구 접두사 등록부",
}


def litellm_missing(info: dict | None) -> str:
    return ", ".join(pick(LITELLM_CAPABILITY, name) for name in (info or {}).get("missing") or ())


_LIBRARY_ERROR = re.compile(r"ImportError|ModuleNotFoundError|cannot import name")
_PROGRAM_MISSING = re.compile(
    r"Bad git executable|executable not found|No such file or directory: '")


def scan_summary(check: dict) -> str:
    """공급망 검사의 한 줄 요약(통과해도 발견 수를 보인다)."""
    i = check.get("inputs") if isinstance(check.get("inputs"), dict) else {}
    name = check.get("check")
    if name == "sbom" and "components" in i:
        return f"구성요소 {i['components']}개"
    if name == "dependency_vulns" and "packages" in i:
        return (f"패키지 {i['packages']}개 · 심각 {i.get('critical', 0)} · 높음 {i.get('high', 0)}"
                f" · 보통 {i.get('medium', 0)} · 낮음 {i.get('low', 0)}")
    if name == "code_scan" and "files" in i:
        text = (f"파일 {i['files']}개 · 코드 높음 {i.get('code_high', 0)}"
                f" · 보통 {i.get('code_medium', 0)} · 비밀 {i.get('secrets', 0)}")
        if i.get("static_tools"):
            text += f" · 소스에서 확인한 도구 {len(i['static_tools'])}개"
        if i.get("static_incomplete"):
            text += " · 일부 소스의 도구 선언을 확인하지 못했습니다"
        if i.get("trivy_failed"):
            return text + " · 취약점·설정·라이선스 검사 못 함"
        if "vuln_critical" in i:
            high = i.get("misconfig_critical", 0) + i.get("misconfig_high", 0)
            text += (f" · 취약점 심각 {i['vuln_critical']} 높음 {i.get('vuln_high', 0)}"
                     f" · 설정 오류 높음 {high}"
                     f" · 라이선스 주의 {len(i.get('license_findings') or [])}")
        return text
    if name == "malware_scan" and ("rules" in i or i.get("malicious")):
        caps = " · ".join(pick(CAPABILITY, c) for c in i.get("capabilities") or [])
        found = i.get("suspicious") or []
        tests = sum(1 for f in found if f.get("test_only"))
        return (f"악성 DB {len(i.get('malicious') or [])}건 · 의심 규칙 {len(found) - tests}건"
                + (f"(시험 파일에서만 {tests}건)" if tests else "")
                + (f" · 기능: {caps}" if caps else ""))
    if name == "reputation" and ("signals" in i):
        parts = [f"Scorecard {i['scorecard']}" if i.get("scorecard") is not None else "",
                 f"별 {i['stars']:,}" if isinstance(i.get("stars"), int) else "",
                 f"첫 발행 {i['first_release']}" if i.get("first_release") else "",
                 "발행 증명 확인" if i.get("provenance") else "",
                 *(pick(REPUTATION_SIGNAL, s) for s in i["signals"]),
                 ("약한 항목: " + ", ".join(pick(SCORECARD_CHECK, c) for c in i["weak_checks"]))
                 if i.get("weak_checks") else ""]
        return " · ".join(p for p in parts if p) or "평판 정보 없음"
    return ""


def check_reason(check: dict) -> str:
    """검사 결과의 사유 이름. 서버가 시작 단계에서 끝난 옛 기록은 오류 출력으로 사유를 가른다."""
    inputs = check.get("inputs")
    detail = inputs.get("detail") if isinstance(inputs, dict) else None
    started = isinstance(detail, dict) and detail.get("stage") == "start"
    if started and check.get("result") != "pass":
        tail = detail.get("stderr_tail") or ""
        code = ("SERVER_PROGRAM_MISSING" if _PROGRAM_MISSING.search(tail) else
                "SERVER_DEPS_MISMATCH" if _LIBRARY_ERROR.search(tail) else "SERVER_START_FAILED")
        return CHECK_REASON[code]
    summary, reason = scan_summary(check), pick(CHECK_REASON, check["reason_code"])
    if summary:
        return summary if check.get("result") == "pass" else f"{reason} · {summary}"
    return reason


def pick(mapping: dict[str, str] | dict[str, Status], value: str | None) -> str:
    """값의 화면 이름. 상태 표(Status)에서 골라도 글자만 낸다(객체 표기가 화면에 새지 않게)."""
    if value in (None, ""):
        return "—"
    label = mapping.get(value, value)
    return label.text if isinstance(label, Status) else label


def actor(value: str | None) -> str:
    """사건·기록의 주체 이름. 사람이 아닌 주체는 한국어 이름으로 바꾼다."""
    return pick(SYSTEM_ACTOR, value)


def actor_short(value: str | None) -> str:
    """주체 이름. 명부에 없는 긴 식별자는 앞 8자만 보인다(전체는 호출 쪽이 툴팁으로 단다)."""
    text = actor(value)
    return text[:8] + "…" if text == value and value and len(value) > 16 else text


def worst(levels: list[str]) -> str:
    for level in SEVERITY_ORDER:
        if level in levels:
            return level
    return "off"


def response_notes(payload: dict | None) -> list[str]:
    """호출 응답 사건의 결과 검사 내용을 줄 단위 한국어로 돌려준다(값은 담지 않는다)."""
    payload = payload or {}
    found = payload.get("sensitive_findings") or {}
    out = [f"{SENSITIVE_KIND.get(k, '기타')} {n}건" for k, n in sorted(found.items())]
    if payload.get("scan_truncated"):
        out.append("검사 상한을 넘어 끝까지 보지 못함")
    paths = payload.get("finding_paths") or []
    if paths:
        out.append("발견 위치: " + ", ".join(paths))
    return out

# 호출 판정을 묶는 네 갈래(허용·승인 필요·차단·관측)와 차단 사유의 한국어 이름
OUTCOME_BUCKET = {"allow": "허용", "approve": "승인 필요", "block": "차단", "observe": "관측"}
OUTCOME_REASON = {
    "SERVER_UNREGISTERED": "등록되지 않은 서버",
    "SERVER_NOT_APPROVED": "승인되지 않은 서버",
    "APPROVAL_ABSENT": "승인 없음",
    "TOOL_NOT_IN_APPROVAL": "승인 범위 밖 도구",
    "POLICY_DETECT": "정책 탐지",
    "CONTRACT_DRIFT": "계약 변경",
    "OUTPUT_SCAN": "결과 검사",
    "SERVER_REJECTED": "거절된 서버",
    "SERVER_SUSPENDED": "중지된 서버",
    "SERVER_TERMINATED": "폐기된 서버",
    "RELATION_TERMINATED": "종료된 사용 관계",
    "DENIED": "거부됨",
    "APPROVAL_REVOKED": "철회된 승인",
    "APPROVAL_EXPIRED": "만료된 승인",
    "APPROVAL_RECERT_REQUIRED": "재승인 필요",
    "CALL_APPROVAL_REQUIRED": "호출 승인 필요",
    "CALL_APPROVAL_STALE": "호출 승인 기한 지남",
    "CALL_APPROVAL_DENIED": "호출 승인 거절",
    "CONSENT_REQUIRED": "동의 필요",
    "CONSENT_EXPIRED": "동의 만료",
    "CONSENT_REVOKED": "동의 철회",
    "ALLOWLIST_EXPIRED": "허용 목록 만료",
    "SERVER_IDENTITY_MISMATCH": "서버 신원 불일치",
    "SERVER_IDENTITY_AMBIGUOUS": "서버 신원 모호",
    "SERVER_UNRESOLVED": "서버를 찾지 못함",
    "MASTER_KEY_FORBIDDEN": "마스터 키 사용 금지",
    "EXTERNAL_MCP_FORBIDDEN": "외부 MCP 금지",
    "REALTIME_FORBIDDEN": "실시간 연결 금지",
    "CODE_EXECUTION_FORBIDDEN": "코드 실행 금지",
    "TOKEN_FORWARD_FORBIDDEN": "토큰 전달 금지",
    "RESOLVED_ADDRESS_FORBIDDEN": "허용되지 않은 주소",
    "TOKEN_AUDIENCE_MISMATCH": "토큰 대상 불일치",
    "TOKEN_SCOPE_EXCEEDED": "토큰 범위 초과",
    "UNSUPPORTED": CHECK_REASON["UNSUPPORTED"],  # 검사 표·막대가 같은 이름을 쓴다
    "SCHEMA_ERROR": "형식 오류",
    "POLICY_VERSION_MISMATCH": "정책 판본 불일치",
    "DEPENDENCY_FAILURE": "검사 실패",
    "AUDIT_FAILURE": "기록 실패",
    "ORG_BOUNDARY": "조직 경계 위반",
    "ANONYMOUS": "신원 없음",
    "ENFORCEMENT_UNVERIFIED": "집행 미검증",
    "CANCELLED": "취소됨",
    "CONFIRMATION_REQUIRED": "본인 확인 필요",
    "CONFIRMATION_STALE": "본인 확인 기한 지남",
    "GLOBAL_HALT": "전역 정지",
}


# LiteLLM 지출 기록에 남은 MINT 가드레일 기록의 결과 구분
SPEND_OUTCOME = {
    "allowed": "허용",
    "observed": "관측",
    "policy_denied": "정책 차단",
    "approval_pending": "승인 대기",
    "dependency_error": "판정 오류",
    "output_blocked": "결과 차단",
    "masked": "결과 가림",
}


def outcome_reason(code: str | None) -> str:
    """판정 사유 코드의 한국어 이름. ``CONTRACT_DRIFT_<종류>``는 계약 변경으로 묶는다."""
    if not code:
        return "사유 없음"
    if code in OUTCOME_REASON:
        return OUTCOME_REASON[code]
    named = policy_detect_name(code)
    if named:
        return named
    if code.startswith("POLICY_DETECT_"):
        return OUTCOME_REASON["POLICY_DETECT"]
    head = re.split(r"_(?=[a-z])", code, maxsplit=1)[0]
    return OUTCOME_REASON.get(head) or CHECK_REASON.get(code) or "기타"

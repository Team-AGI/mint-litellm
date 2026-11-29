"""호출별 승인 화면에 보이는 인자 표시. 비밀·개인정보는 저장 전에 가리고 값은 잘라 둔다."""

import json
import re
from collections.abc import Mapping
from typing import Any

from mint_litellm.plugin.policy.sensitive_scan import mask_text

MAX_FIELDS = 20
# 승인·확인 화면에 저장되는 값의 길이. 문서 본문이 기록에 남지 않게 짧게 둔다(대상 식별용).
MAX_VALUE_CHARS = 80
CONFIRM_DISPLAY_CHARS = 120
# 시험용 예약 도메인(example.com 등)도 기록에서는 앞 두 글자만 남긴다
_ANY_EMAIL = re.compile(r"([A-Za-z0-9._%+-]{1,64})@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)")
_SECRET_NAME = re.compile(
    r"pass(word|wd)?|secret|token|api[_-]?key|auth|credential|cookie|private", re.IGNORECASE
)


def display_text(text: str, limit: int = MAX_VALUE_CHARS) -> str:
    """기록에 남길 값: 비밀·개인정보를 가리고(메일 주소는 앞 두 글자와 도메인만) 길면 자른다."""
    text = _ANY_EMAIL.sub(lambda m: m.group(1)[:2] + "***@" + m.group(2), mask_text(text))
    return text if len(text) <= limit else f"{text[:limit]}…({len(text)}자)"


def call_display(arguments: Mapping[str, Any]) -> dict[str, str]:
    """최상위 인자 이름별 표시 문자열. 이름이 비밀처럼 보이면 값은 통째로 가린다."""
    shown: dict[str, str] = {}
    for key, value in list(arguments.items())[:MAX_FIELDS]:
        name = mask_text(str(key))[:64]
        if _SECRET_NAME.search(str(key)):
            shown[name] = "[MASKED]"
            continue
        text = (
            value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, default=str)
        )
        shown[name] = display_text(text)
    if len(arguments) > MAX_FIELDS:
        shown["…"] = f"{len(arguments) - MAX_FIELDS}"
    return shown

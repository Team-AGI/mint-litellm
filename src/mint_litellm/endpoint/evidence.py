"""설치 키와 독립적인 장치 증명. 관리 상태는 권한 부여에 쓰지 않는다."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from datetime import timedelta
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

InstallFailure = Literal[
    "certificate", "permission", "policy", "connection", "credential", "report", "install"
]
# 사용자 권한 보고가 이어져도 관리자 권한의 증명을 연장하지 않는다.
PROOF_MAX_AGE = timedelta(hours=24)
HEX = r"^[0-9a-f]{64}$"


class Receipt(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    policy: str = Field(pattern=HEX)
    device: str | None = Field(default=None, pattern=HEX)
    signature: str | None = Field(default=None, pattern=HEX)


def policy_hash(desired: list[dict], offline: dict) -> str:
    """대상별 계약 및 차단·검토 정책을 대조한다. 매번 달라지는 전송 시각은 제외한다."""
    controls = {k: offline[k] for k in ("halt", "blocked", "review")}
    if "hidden" in offline:
        controls["hidden"] = offline["hidden"]
    controls["servers"] = {row["name"]: row["version"] for row in desired}
    raw = json.dumps(controls, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode()).hexdigest()


def verify(
    receipt: Receipt,
    challenge: str | None,
    key_token: str,
    kit_version: str,
    trusted: str | None = None,
) -> str | None:
    """기업이 키트와 별도로 공급한 장치 자격만 신뢰한다. 설치 키나 직원 암호로 대체하지 않는다."""
    if not challenge or not receipt.device or not receipt.signature:
        return None
    if trusted is None:
        trusted = os.getenv("MINT_ENDPOINT_DEVICE_KEYS", "")
    message = f"mint-device-v1:{challenge}:{key_token}:{kit_version}:{receipt.policy}"
    for entry in trusted.split(","):
        try:
            key = bytes.fromhex(entry.strip())
        except ValueError:
            continue
        if len(key) == 32 and hashlib.sha256(key).hexdigest() == receipt.device:
            mac = hmac.digest(key, message.encode(), "sha256").hex()
            if hmac.compare_digest(mac, receipt.signature):
                return receipt.device
    return None

"""설치 키로만 복원할 수 있는 해당 설치의 MCP 전용 자격."""

import hashlib
import secrets


def _box(install_key: str):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    return AESGCM(hashlib.sha256(b"mint-relay\0" + install_key.encode()).digest())


def seal(instance: str, install_key: str, credential: str) -> bytes:
    nonce = secrets.token_bytes(12)
    return nonce + _box(install_key).encrypt(nonce, credential.encode(), instance.encode())


def recover(instance: str, install_key: str, sealed: bytes, token: str) -> str | None:
    from cryptography.exceptions import InvalidTag

    try:
        value = _box(install_key).decrypt(sealed[:12], sealed[12:], instance.encode())
        if secrets.compare_digest(hashlib.sha256(value).hexdigest(), token):
            return value.decode()
    except (ValueError, InvalidTag):
        pass
    return None

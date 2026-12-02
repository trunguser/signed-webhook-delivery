import hashlib
import hmac
import re

SIGNATURE_PATTERN = re.compile(r"sha256=[0-9a-f]{64}\Z")


def sign_payload(secret: bytes, body: bytes) -> str:
    if not isinstance(secret, bytes) or not secret:
        raise ValueError("secret must be non-empty bytes")
    if not isinstance(body, bytes):
        raise TypeError("body must be bytes")
    return "sha256=" + hmac.new(secret, body, hashlib.sha256).hexdigest()


def verify_signature(secret: bytes, body: bytes, signature: str) -> bool:
    if not isinstance(signature, str) or not SIGNATURE_PATTERN.fullmatch(signature):
        return False
    expected = sign_payload(secret, body)
    return hmac.compare_digest(expected, signature)

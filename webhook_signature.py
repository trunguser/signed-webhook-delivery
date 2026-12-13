"""HMAC helpers for raw payloads and timestamp-bound webhook requests."""

import hashlib
import hmac
import re
import time

SIGNATURE_PATTERN = re.compile(r"sha256=[0-9a-f]{64}\Z")
TIMESTAMP_PATTERN = re.compile(r"[0-9]{1,12}\Z")
KEY_ID_PATTERN = re.compile(r"[A-Za-z0-9._-]{1,64}\Z")
PROTOCOL_VERSION = "v1"
MAX_TIMESTAMP_SECONDS = 10**12 - 1


def _validate_secret(secret: bytes) -> None:
    if not isinstance(secret, bytes) or not secret:
        raise ValueError("secret must be non-empty bytes")


def _validate_body(body: bytes) -> None:
    if not isinstance(body, bytes):
        raise TypeError("body must be bytes")


def _validate_secret_and_body(secret: bytes, body: bytes) -> None:
    _validate_secret(secret)
    _validate_body(body)


def sign_payload(secret: bytes, body: bytes) -> str:
    """Return a raw-body HMAC as a low-level cryptographic primitive."""
    _validate_secret_and_body(secret, body)
    return "sha256=" + hmac.new(secret, body, hashlib.sha256).hexdigest()


def _timestamp_text(timestamp) -> str:
    if isinstance(timestamp, bool):
        raise ValueError("timestamp must be Unix seconds")
    value = str(timestamp)
    if not TIMESTAMP_PATTERN.fullmatch(value):
        raise ValueError("timestamp must be decimal Unix seconds")
    return value


def sign_request(secret: bytes, body: bytes, timestamp) -> str:
    """Sign the timestamp and exact raw body as one authenticated message."""
    _validate_secret_and_body(secret, body)
    message = _timestamp_text(timestamp).encode("ascii") + b"." + body
    return "sha256=" + hmac.new(secret, message, hashlib.sha256).hexdigest()


def _key_id_text(key_id) -> str:
    if not isinstance(key_id, str) or not KEY_ID_PATTERN.fullmatch(key_id):
        raise ValueError("key id must contain 1-64 safe ASCII characters")
    return key_id


def validate_v1_key_id(key_id: str) -> None:
    _key_id_text(key_id)


def validate_v1_key(secret: bytes, key_id: str) -> None:
    _validate_secret(secret)
    validate_v1_key_id(key_id)


def sign_v1_request(secret: bytes, body: bytes, timestamp, key_id: str) -> str:
    """Sign the complete v1 protocol context and exact raw body."""
    validate_v1_key(secret, key_id)
    _validate_body(body)
    timestamp_text = _timestamp_text(timestamp)
    key_id_text = key_id
    message = (
        PROTOCOL_VERSION.encode("ascii")
        + b"."
        + key_id_text.encode("ascii")
        + b"."
        + timestamp_text.encode("ascii")
        + b"."
        + body
    )
    return "sha256=" + hmac.new(secret, message, hashlib.sha256).hexdigest()


def verify_request(
    secret: bytes,
    body: bytes,
    signature: str,
    timestamp,
    *,
    now=None,
    tolerance_seconds: int = 300,
) -> bool:
    """Verify a timestamp-bound signature and enforce a bounded clock-skew window."""
    if not isinstance(secret, bytes) or not secret or not isinstance(body, bytes):
        return False
    if not isinstance(signature, str) or not SIGNATURE_PATTERN.fullmatch(signature):
        return False
    if (
        isinstance(tolerance_seconds, bool)
        or not isinstance(tolerance_seconds, int)
        or tolerance_seconds < 0
    ):
        return False
    try:
        timestamp_text = _timestamp_text(timestamp)
        timestamp_value = int(timestamp_text)
        current_time = int(time.time()) if now is None else int(now)
    except (TypeError, ValueError, OverflowError):
        return False
    if abs(current_time - timestamp_value) > tolerance_seconds:
        return False
    expected = sign_request(secret, body, timestamp_text)
    return hmac.compare_digest(expected, signature)


def verify_v1_request(
    secret: bytes,
    body: bytes,
    signature: str,
    timestamp,
    key_id,
    version,
    *,
    now=None,
    tolerance_seconds: int = 300,
) -> bool:
    """Verify a v1 request with authenticated version and key identifier."""
    if version != PROTOCOL_VERSION:
        return False
    if not isinstance(secret, bytes) or not secret or not isinstance(body, bytes):
        return False
    if not isinstance(signature, str) or not SIGNATURE_PATTERN.fullmatch(signature):
        return False
    if (
        isinstance(tolerance_seconds, bool)
        or not isinstance(tolerance_seconds, int)
        or tolerance_seconds < 0
    ):
        return False
    try:
        timestamp_text = _timestamp_text(timestamp)
        key_id_text = _key_id_text(key_id)
        timestamp_value = int(timestamp_text)
        current_time = int(time.time()) if now is None else int(now)
    except (TypeError, ValueError, OverflowError):
        return False
    if abs(current_time - timestamp_value) > tolerance_seconds:
        return False
    expected = sign_v1_request(secret, body, timestamp_text, key_id_text)
    return hmac.compare_digest(expected, signature)


def verify_signature(secret: bytes, body: bytes, signature: str) -> bool:
    """Verify a raw-body HMAC; not sufficient for timestamped HTTP requests."""
    if not isinstance(signature, str) or not SIGNATURE_PATTERN.fullmatch(signature):
        return False
    try:
        expected = sign_payload(secret, body)
    except (TypeError, ValueError):
        return False
    return hmac.compare_digest(expected, signature)

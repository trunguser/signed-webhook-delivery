"""HMAC helpers for raw payloads and timestamp-bound webhook requests."""

import hashlib
import hmac
import re
import time

SIGNATURE_PATTERN = re.compile(r"sha256=[0-9a-f]{64}\Z")
TIMESTAMP_PATTERN = re.compile(r"[0-9]{1,12}\Z")


def _validate_secret_and_body(secret: bytes, body: bytes) -> None:
    if not isinstance(secret, bytes) or not secret:
        raise ValueError("secret must be non-empty bytes")
    if not isinstance(body, bytes):
        raise TypeError("body must be bytes")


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


def verify_signature(secret: bytes, body: bytes, signature: str) -> bool:
    """Verify a raw-body HMAC; not sufficient for timestamped HTTP requests."""
    if not isinstance(signature, str) or not SIGNATURE_PATTERN.fullmatch(signature):
        return False
    try:
        expected = sign_payload(secret, body)
    except (TypeError, ValueError):
        return False
    return hmac.compare_digest(expected, signature)

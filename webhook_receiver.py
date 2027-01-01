"""Minimal HTTP receiver for timestamped signed webhook deliveries."""
import argparse
import io
import json
import math
import os
import socket
import sqlite3
import threading
import time
from collections.abc import Mapping
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from event_identity import validate_event_id
from event_store import EventStore
from webhook_signature import verify_request, verify_v1_request

MAX_BODY_BYTES = 64 * 1024
MAX_JSON_NESTING = 64
DEFAULT_TIMESTAMP_TOLERANCE_SECONDS = 300
DEFAULT_BODY_READ_TIMEOUT_SECONDS = 10
DEFAULT_MAX_ACTIVE_REQUESTS = 32
DEFAULT_HEADER_READ_TIMEOUT_SECONDS = 10
MAX_READ_TIMEOUT_SECONDS = 60


def _valid_read_timeout(value):
    return (
        not isinstance(value, bool)
        and isinstance(value, (int, float))
        and math.isfinite(value)
        and 0 < value <= MAX_READ_TIMEOUT_SECONDS
    )


class _HeaderDeadlineReader(io.RawIOBase):
    """Recompute the header budget before every socket receive, including slow drips."""

    def __init__(self, connection, deadline):
        super().__init__()
        self._connection = connection
        self.deadline = deadline

    def readable(self):
        return True

    def readinto(self, buffer):
        if self.deadline is not None:
            remaining = self.deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("request header deadline exceeded")
            self._connection.settimeout(remaining)
        return self._connection.recv_into(buffer)


class BoundedThreadingHTTPServer(ThreadingHTTPServer):
    """Bound request threads, including clients waiting to finish their bodies."""

    def __init__(
        self, server_address, handler, *,
        max_active_requests=DEFAULT_MAX_ACTIVE_REQUESTS,
        header_read_timeout_seconds=DEFAULT_HEADER_READ_TIMEOUT_SECONDS,
    ):
        if max_active_requests < 1:
            raise ValueError("max_active_requests must be positive")
        if not _valid_read_timeout(header_read_timeout_seconds):
            raise ValueError("header_read_timeout_seconds must be between 0 and 60 seconds")
        self._request_slots = threading.BoundedSemaphore(max_active_requests)
        self._header_read_timeout_seconds = header_read_timeout_seconds
        super().__init__(server_address, handler)

    def process_request(self, request, client_address):
        if not self._request_slots.acquire(blocking=False):
            try:
                request.settimeout(0.1)
                request.sendall(
                    b"HTTP/1.1 503 Service Unavailable\r\n"
                    b"Connection: close\r\nContent-Length: 0\r\n\r\n"
                )
            except OSError:
                pass
            finally:
                self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._request_slots.release()
            self.shutdown_request(request)
            raise

    def process_request_thread(self, request, client_address):
        try:
            try:
                request.settimeout(self._header_read_timeout_seconds)
            except (OSError, OverflowError):
                self.shutdown_request(request)
                return
            super().process_request_thread(request, client_address)
        finally:
            self._request_slots.release()


class InvalidJsonValue(ValueError):
    pass


def _object_without_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise InvalidJsonValue("duplicate object key")
        result[key] = value
    return result


def _reject_nonstandard_constant(_value):
    raise InvalidJsonValue("non-standard JSON constant")


def _finite_json_float(value):
    number = float(value)
    if not math.isfinite(number):
        raise InvalidJsonValue("non-finite JSON number")
    return number


def _validate_json_nesting(value):
    if isinstance(value, str):
        quote, backslash, openers, closers = '"', "\\", "[{", "]}"
    elif isinstance(value, (bytes, bytearray)):
        quote, backslash = ord('"'), ord("\\")
        openers, closers = (ord("["), ord("{")), (ord("]"), ord("}"))
    else:
        return
    depth = 0
    in_string = False
    escaped = False
    for character in value:
        if in_string:
            if escaped:
                escaped = False
            elif character == backslash:
                escaped = True
            elif character == quote:
                in_string = False
        elif character == quote:
            in_string = True
        elif character in openers:
            depth += 1
            if depth > MAX_JSON_NESTING:
                raise InvalidJsonValue("JSON nesting limit exceeded")
        elif character in closers:
            depth -= 1


def _reject_unpaired_surrogates(value):
    pending = [value]
    while pending:
        item = pending.pop()
        if isinstance(item, str):
            if any(0xD800 <= ord(character) <= 0xDFFF for character in item):
                raise InvalidJsonValue("unpaired JSON surrogate")
        elif isinstance(item, dict):
            pending.extend(item.keys())
            pending.extend(item.values())
        elif isinstance(item, list):
            pending.extend(item)


def _strict_json_loads(value):
    if isinstance(value, (bytes, bytearray)):
        value = bytes(value).decode("utf-8")
    _validate_json_nesting(value)
    parsed = json.loads(
        value,
        object_pairs_hook=_object_without_duplicate_keys,
        parse_constant=_reject_nonstandard_constant,
        parse_float=_finite_json_float,
    )
    _reject_unpaired_surrogates(parsed)
    return parsed


def _is_json_content_type(value):
    if not isinstance(value, str):
        return False
    parts = [part.strip() for part in value.split(";")]
    if not parts or parts[0].lower() != "application/json":
        return False
    if len(parts) == 1:
        return True
    if len(parts) != 2:
        return False
    name, separator, parameter = parts[1].partition("=")
    if separator != "=" or name.strip().lower() != "charset":
        return False
    parameter = parameter.strip()
    if parameter.startswith('"') or parameter.endswith('"'):
        if (
            len(parameter) < 2
            or parameter[0] != '"'
            or parameter[-1] != '"'
            or '"' in parameter[1:-1]
        ):
            return False
        parameter = parameter[1:-1]
    return parameter.lower() == "utf-8"


def _is_identity_content_encoding(value):
    return value is None or (
        isinstance(value, str) and value.strip().lower() == "identity"
    )


def _content_length(value):
    if (
        not isinstance(value, str)
        or not value
        or not value.isascii()
        or not value.isdigit()
    ):
        raise ValueError("content length must contain only ASCII digits")
    return int(value)


def _clock_seconds(clock):
    value = clock()
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
        or value < 0
    ):
        raise ValueError("clock must return non-negative finite Unix seconds")
    return int(value)


def _monotonic_seconds(clock):
    value = clock()
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
        or value < 0
    ):
        raise ValueError("monotonic clock must return non-negative finite seconds")
    return value


def _validate_keys(keys):
    if isinstance(keys, bytes):
        if not keys:
            raise ValueError("secret must be non-empty bytes")
        return keys
    if not isinstance(keys, Mapping) or not keys:
        raise ValueError("keys must be a non-empty mapping")
    validated = {}
    for key_id, secret in keys.items():
        if (
            not isinstance(key_id, str)
            or not key_id
            or len(key_id) > 64
            or any(
                character
                not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-"
                for character in key_id
            )
        ):
            raise ValueError("invalid key id")
        if not isinstance(secret, bytes) or not secret:
            raise ValueError("secrets must be non-empty bytes")
        validated[key_id] = secret
    return validated


def make_handler(
    keys,
    database_path: str,
    *,
    clock=time.time,
    monotonic_clock=time.monotonic,
    timestamp_tolerance_seconds: int = DEFAULT_TIMESTAMP_TOLERANCE_SECONDS,
    body_read_timeout_seconds: float = DEFAULT_BODY_READ_TIMEOUT_SECONDS,
):
    keys = _validate_keys(keys)
    if not callable(clock):
        raise TypeError("clock must be callable")
    if not callable(monotonic_clock):
        raise TypeError("monotonic_clock must be callable")
    if (
        isinstance(timestamp_tolerance_seconds, bool)
        or not isinstance(timestamp_tolerance_seconds, int)
        or timestamp_tolerance_seconds < 0
    ):
        raise ValueError("timestamp tolerance must be a non-negative integer")
    if not _valid_read_timeout(body_read_timeout_seconds):
        raise ValueError("body read timeout must be between 0 and 60 seconds")
    store = EventStore(database_path)

    class WebhookHandler(BaseHTTPRequestHandler):
        def setup(self):
            super().setup()
            self._header_reader = None
            timeout = getattr(self.server, "_header_read_timeout_seconds", None)
            if timeout is not None:
                self.rfile.close()
                reader = _HeaderDeadlineReader(self.connection, time.monotonic() + timeout)
                self.rfile = io.BufferedReader(reader)
                self._header_reader = reader

        def parse_request(self):
            try:
                return super().parse_request()
            finally:
                if self._header_reader is not None:
                    self._header_reader.deadline = None
                self.connection.settimeout(None)

        def _read_body(self, size):
            try:
                deadline = (
                    _monotonic_seconds(monotonic_clock)
                    + body_read_timeout_seconds
                )
            except Exception:
                self._reply(503, b"service unavailable")
                return None
            body = bytearray()
            try:
                while len(body) < size:
                    remaining = deadline - _monotonic_seconds(monotonic_clock)
                    if remaining <= 0:
                        raise TimeoutError
                    self.connection.settimeout(remaining)
                    chunk = self.rfile.read1(min(8192, size - len(body)))
                    if not chunk:
                        break
                    body.extend(chunk)
            except (socket.timeout, TimeoutError):
                self._reply(408, b"request timeout")
                return None
            except OSError:
                self._reply(400, b"invalid request")
                return None
            except Exception:
                self._reply(503, b"service unavailable")
                return None
            finally:
                try:
                    self.connection.settimeout(None)
                except OSError:
                    pass
            return bytes(body)

        def _current_time(self):
            try:
                return _clock_seconds(clock)
            except Exception:
                self._reply(503, b"service unavailable")
                return None

        def _request_headers(self):
            names = (
                "Content-Encoding",
                "Content-Length",
                "Content-Type",
                "Host",
                "X-Hub-Signature-256",
                "X-Webhook-Timestamp",
                "X-Webhook-Key-Id",
                "X-Webhook-Version",
            )
            values = {}
            for name in names:
                entries = self.headers.get_all(name, [])
                if len(entries) > 1:
                    return None
                values[name] = entries[0] if entries else None
            if values["Host"] is None or not values["Host"].strip():
                return None
            if self.headers.get_all("Transfer-Encoding", []):
                return None
            return values

        def do_POST(self):
            if self.path != "/webhook":
                self.send_error(404)
                return
            headers = self._request_headers()
            if headers is None:
                self._reply(400, b"ambiguous request")
                return
            if not _is_identity_content_encoding(headers["Content-Encoding"]):
                self._reply(415, b"unsupported content encoding")
                return
            if not _is_json_content_type(headers["Content-Type"]):
                self._reply(415, b"unsupported media type")
                return
            length = headers["Content-Length"]
            try:
                size = _content_length(length)
            except ValueError:
                size = -1
            if size < 0:
                self._reply(400, b"invalid request")
                return
            if size > MAX_BODY_BYTES:
                self._reply(413, b"payload too large")
                return
            body = self._read_body(size)
            if body is None:
                return
            if len(body) != size:
                self._reply(400, b"invalid request")
                return
            timestamp = headers["X-Webhook-Timestamp"]
            signature = headers["X-Hub-Signature-256"]
            if isinstance(keys, bytes):
                current_time = self._current_time()
                if current_time is None:
                    return
                authenticated = verify_request(
                    keys,
                    body,
                    signature,
                    timestamp,
                    now=current_time,
                    tolerance_seconds=timestamp_tolerance_seconds,
                )
            else:
                key_id = headers["X-Webhook-Key-Id"]
                version = headers["X-Webhook-Version"]
                secret = keys.get(key_id) if isinstance(key_id, str) else None
                authenticated = False
                if secret is not None:
                    current_time = self._current_time()
                    if current_time is None:
                        return
                    authenticated = verify_v1_request(
                        secret,
                        body,
                        signature,
                        timestamp,
                        key_id,
                        version,
                        now=current_time,
                        tolerance_seconds=timestamp_tolerance_seconds,
                    )
            if not authenticated:
                self._reply(401, b"unauthorized")
                return
            try:
                event = _strict_json_loads(body)
            except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
                self._reply(400, b"invalid JSON")
                return
            if not isinstance(event, dict):
                self._reply(400, b"invalid JSON")
                return
            event_id = event.get("id")
            try:
                validate_event_id(event_id)
            except ValueError:
                self._reply(400, b"invalid event id")
                return
            try:
                result = store.record(event_id, body)
            except sqlite3.Error:
                self._reply(503, b"storage unavailable")
                return
            if result == "conflict":
                self._reply(409, b"event id conflict")
                return
            self._reply(200, b"accepted" if result == "new" else b"duplicate")

        def do_GET(self):
            if self.path == "/healthz":
                self._reply(200, b"ok")
                return
            if self.path == "/readyz":
                try:
                    store.check_ready()
                except sqlite3.Error:
                    self._reply(503, b"storage unavailable")
                    return
                self._reply(200, b"ready")
                return
            self._reply(405, b"method not allowed")

        def _reply(self, status: int, message: bytes):
            self.send_response(status)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(message)))
            self.end_headers()
            self.wfile.write(message)

    return WebhookHandler

def main():
    parser = argparse.ArgumentParser(description="Local timestamped webhook receiver")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--max-active-requests", type=int, default=DEFAULT_MAX_ACTIVE_REQUESTS)
    parser.add_argument("--header-read-timeout", type=float, default=DEFAULT_HEADER_READ_TIMEOUT_SECONDS)
    parser.add_argument("--database", default="webhook-events.sqlite3")
    parser.add_argument("--timestamp-tolerance", type=int, default=DEFAULT_TIMESTAMP_TOLERANCE_SECONDS)
    parser.add_argument(
        "--body-read-timeout",
        type=float,
        default=DEFAULT_BODY_READ_TIMEOUT_SECONDS,
    )
    args = parser.parse_args()
    serialized_keys = os.environ.get("WEBHOOK_KEYS")
    legacy_secret = os.environ.get("WEBHOOK_SECRET")
    if serialized_keys is not None:
        try:
            configured_keys = _strict_json_loads(serialized_keys)
            if not isinstance(configured_keys, dict):
                raise ValueError
            keys = {
                key_id: secret.encode()
                for key_id, secret in configured_keys.items()
                if isinstance(secret, str)
            }
            if len(keys) != len(configured_keys):
                raise ValueError
            keys = _validate_keys(keys)
        except (json.JSONDecodeError, InvalidJsonValue, TypeError, ValueError):
            parser.error("WEBHOOK_KEYS must be a JSON object of key IDs to non-empty secrets")
    elif legacy_secret:
        keys = legacy_secret.encode()
    else:
        parser.error("set WEBHOOK_KEYS or WEBHOOK_SECRET")
    if args.timestamp_tolerance < 0:
        parser.error("--timestamp-tolerance must be non-negative")
    if not _valid_read_timeout(args.body_read_timeout):
        parser.error("--body-read-timeout must be between 0 and 60 seconds")
    if args.max_active_requests < 1:
        parser.error("--max-active-requests must be positive")
    if not _valid_read_timeout(args.header_read_timeout):
        parser.error("--header-read-timeout must be between 0 and 60 seconds")
    server = BoundedThreadingHTTPServer(
        (args.host, args.port),
        make_handler(
            keys,
            args.database,
            timestamp_tolerance_seconds=args.timestamp_tolerance,
            body_read_timeout_seconds=args.body_read_timeout,
        ),
        max_active_requests=args.max_active_requests,
        header_read_timeout_seconds=args.header_read_timeout,
    )
    print(f"Listening on http://{args.host}:{args.port}/webhook", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()

if __name__ == "__main__":
    main()

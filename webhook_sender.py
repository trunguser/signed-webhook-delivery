"""Durable outbound delivery with signed requests and bounded retries."""

import http.client
import io
import ipaddress
import math
import socket
import sqlite3
import time
from contextlib import closing
from dataclasses import dataclass
from urllib.parse import urlsplit

from event_identity import validate_event_id
from sqlite_schema import (
    ReviewRequired,
    SQLITE_MAX_INTEGER,
    ensure_component_schema,
    sqlite_lease_deadline,
    sqlite_store_path,
    sqlite_retry_timestamp,
)
from webhook_signature import (
    MAX_TIMESTAMP_SECONDS,
    sign_v1_request,
    validate_v1_key,
    validate_v1_key_id,
)
from webhook_worker import (
    RetryPolicy,
    RetrySchedulingError,
    RunResult,
    retry_delay_seconds,
)


RETRYABLE_STATUS = {408, 425, 429}
MAX_DELIVERY_BODY_BYTES = 64 * 1024
MAX_EXCHANGE_TIMEOUT_SECONDS = 60


def _valid_exchange_timeout(value):
    return (
        not isinstance(value, bool)
        and isinstance(value, (int, float))
        and 0 < value <= MAX_EXCHANGE_TIMEOUT_SECONDS
        and math.isfinite(value)
    )


class DestinationPolicyError(ValueError):
    pass


class DestinationResolutionError(OSError):
    pass


class ExchangeClockError(OSError):
    pass


class InvalidAttemptHistoryError(RuntimeError):
    pass


class InvalidStoredDeliveryError(RuntimeError):
    pass


class ExchangeDeadline:
    def __init__(self, timeout, clock=time.monotonic):
        self.clock = clock
        self.deadline = None
        if timeout not in (None, socket._GLOBAL_DEFAULT_TIMEOUT):
            if not _valid_exchange_timeout(timeout):
                raise ValueError("exchange timeout must be between 0 and 60 seconds")
            self.deadline = self._clock_seconds() + timeout

    def _clock_seconds(self):
        try:
            value = self.clock()
        except Exception as error:
            raise ExchangeClockError(
                "outbound exchange clock unavailable"
            ) from error
        if (
            isinstance(value, bool)
            or not isinstance(value, (int, float))
            or not math.isfinite(value)
            or value < 0
        ):
            raise ExchangeClockError(
                "outbound exchange clock returned an invalid value"
            )
        return value

    def remaining(self, fallback=None):
        if self.deadline is None:
            return fallback
        remaining = self.deadline - self._clock_seconds()
        if remaining <= 0:
            raise TimeoutError("outbound HTTP exchange deadline exceeded")
        return remaining


class DeadlineSocketIO(io.RawIOBase):
    def __init__(self, sock, deadline):
        super().__init__()
        self.sock = sock
        self.deadline = deadline
        self.reader = sock.makefile("rb", buffering=0) if hasattr(sock, "makefile") else None

    def readable(self):
        return True

    def readinto(self, buffer):
        self.sock.settimeout(self.deadline.remaining())
        if self.reader is not None:
            return self.reader.readinto(buffer)
        return self.sock.recv_into(buffer)

    def close(self):
        try:
            if self.reader is not None:
                self.reader.close()
        finally:
            super().close()


class DeadlineSocket:
    def __init__(self, sock, deadline):
        self.sock = sock
        self.deadline = deadline

    def __getattr__(self, name):
        return getattr(self.sock, name)

    def sendall(self, data, flags=0):
        self.sock.settimeout(self.deadline.remaining())
        return self.sock.sendall(data, flags)

    def makefile(self, mode, *args, **kwargs):
        if mode != "rb":
            raise ValueError("deadline socket supports binary reads only")
        return io.BufferedReader(DeadlineSocketIO(self.sock, self.deadline))


@dataclass(frozen=True)
class Delivery:
    event_id: str
    url: str
    body: bytes
    key_id: str
    attempt_count: int


def _validate_delivery_record(event_id, url, body, key_id):
    validate_event_id(event_id)
    if not isinstance(url, str) or not url or url != url.strip():
        raise ValueError("delivery URL must be a non-empty trimmed string")
    try:
        urlsplit(url)
    except ValueError as error:
        raise ValueError("delivery URL is malformed") from error
    if not isinstance(body, bytes) or len(body) > MAX_DELIVERY_BODY_BYTES:
        raise ValueError("delivery body must be bytes no larger than 64 KiB")
    validate_v1_key_id(key_id)


@dataclass(frozen=True)
class DeliveryReview:
    event_id: str
    attempt_count: int


class DeliveryStore:
    def __init__(self, database_path: str, *, review_on_expiry=False):
        self.review_on_expiry = review_on_expiry
        self.database_path = sqlite_store_path(database_path)
        with closing(self._connect()) as connection, connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS outbound_deliveries (
                    event_id TEXT PRIMARY KEY,
                    url TEXT NOT NULL,
                    body BLOB NOT NULL,
                    key_id TEXT NOT NULL,
                    state TEXT NOT NULL DEFAULT 'queued'
                        CHECK (state IN ('queued','delivering','succeeded','failed')),
                    attempt_count INTEGER NOT NULL DEFAULT 0,
                    available_at INTEGER NOT NULL DEFAULT 0,
                    lease_until INTEGER,
                    last_status INTEGER,
                    last_error TEXT
                )
                """
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS delivery_attempts (
                    event_id TEXT NOT NULL,
                    attempt_number INTEGER NOT NULL,
                    attempted_at INTEGER NOT NULL,
                    http_status INTEGER,
                    error_code TEXT,
                    PRIMARY KEY (event_id, attempt_number)
                )
                """
            )

            ensure_component_schema(
                connection,
                "delivery_store",
                1,
                {
                    "outbound_deliveries": {
                        "event_id": "TEXT",
                        "url": "TEXT",
                        "body": "BLOB",
                        "key_id": "TEXT",
                        "state": "TEXT",
                        "attempt_count": "INTEGER",
                        "available_at": "INTEGER",
                        "lease_until": "INTEGER",
                        "last_status": "INTEGER",
                        "last_error": "TEXT",
                    },
                    "delivery_attempts": {
                        "event_id": "TEXT",
                        "attempt_number": "INTEGER",
                        "attempted_at": "INTEGER",
                        "http_status": "INTEGER",
                        "error_code": "TEXT",
                    },
                },
                {
                    "outbound_deliveries": {"event_id"},
                    "delivery_attempts": {"event_id", "attempt_number"},
                },
                not_null_columns={
                    "outbound_deliveries": {
                        "url",
                        "body",
                        "key_id",
                        "state",
                        "attempt_count",
                        "available_at",
                    },
                    "delivery_attempts": {
                        "event_id",
                        "attempt_number",
                        "attempted_at",
                    },
                },
            )
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS outbound_deliveries_ready
                ON outbound_deliveries (available_at) WHERE state = 'queued'
                """
            )
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS outbound_deliveries_expiry
                ON outbound_deliveries (lease_until) WHERE state = 'delivering'
                """
            )

    @property
    def review_on_expiry(self):
        return self._review_on_expiry

    @review_on_expiry.setter
    def review_on_expiry(self, value):
        if not isinstance(value, bool):
            raise ValueError("review_on_expiry must be a boolean")
        self._review_on_expiry = value

    def _connect(self):
        connection = sqlite3.connect(self.database_path, timeout=5)
        try:
            connection.execute("PRAGMA busy_timeout = 5000")
            return connection
        except Exception:
            connection.close()
            raise

    def enqueue(self, event_id: str, url: str, body: bytes, key_id: str) -> str:
        _validate_delivery_record(event_id, url, body, key_id)
        with closing(self._connect()) as connection, connection:
            cursor = connection.execute(
                """
                INSERT OR IGNORE INTO outbound_deliveries
                    (event_id, url, body, key_id) VALUES (?, ?, ?, ?)
                """,
                (event_id, url, body, key_id),
            )
            if cursor.rowcount == 1:
                return "new"
            row = connection.execute(
                "SELECT url, body, key_id FROM outbound_deliveries WHERE event_id = ?",
                (event_id,),
            ).fetchone()
            if row is None:
                raise sqlite3.DatabaseError(
                    "ignored delivery insert has no matching delivery"
                )
        return "duplicate" if row == (url, body, key_id) else "conflict"

    def claim_next(self, now: int, lease_seconds: int) -> Delivery | None:
        lease_until = sqlite_lease_deadline(now, lease_seconds)
        claim_error = None
        with closing(self._connect()) as connection, connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                """
                SELECT event_id, url, body, key_id, attempt_count, state, last_error
                FROM outbound_deliveries
                WHERE (state = 'queued' AND available_at <= ?)
                   OR (state = 'delivering' AND lease_until <= ?)
                ORDER BY
                    CASE WHEN state = 'queued' AND attempt_count = 0
                         THEN 1 ELSE 0 END,
                    CASE WHEN state = 'queued' THEN available_at ELSE lease_until END,
                    event_id
                LIMIT 1
                """,
                (now, now),
            ).fetchone()
            if row is None:
                return None
            hold = row[-2] == "delivering" and row[-1] == "ReviewOnExpiry"
            manual_retry = row[-2] == "queued" and row[-1] == "review:retry"
            marker = "ReviewOnExpiry" if self.review_on_expiry or manual_retry else None
            invalid_attempt_count = (
                isinstance(row[4], bool)
                or not isinstance(row[4], int)
                or row[4] < 0
                or row[4] >= SQLITE_MAX_INTEGER
            )
            if invalid_attempt_count:
                claim_error = "InvalidStoredDelivery"
            else:
                attempt_number = row[4] + 1
                history_collision = connection.execute(
                    """
                    SELECT 1 FROM delivery_attempts
                    WHERE event_id = ? AND attempt_number = ?
                    """,
                    (row[0], attempt_number),
                ).fetchone() is not None
                if history_collision:
                    claim_error = "InvalidAttemptHistory"
            if hold:
                updated = connection.execute(
                    """
                    UPDATE outbound_deliveries
                    SET lease_until = NULL, last_status = NULL, last_error = 'OutcomeUnknown'
                    WHERE event_id = ?
                    """,
                    (row[0],),
                )
            elif claim_error is not None:
                updated = connection.execute(
                    """
                    UPDATE outbound_deliveries
                    SET state = 'failed', available_at = 0,
                        lease_until = NULL, last_status = NULL,
                        last_error = ?
                    WHERE event_id = ?
                    """,
                    (claim_error, row[0]),
                )
            else:
                updated = connection.execute(
                    """
                    UPDATE outbound_deliveries
                    SET state = 'delivering',
                        attempt_count = attempt_count + 1,
                        lease_until = ?, last_error = ?
                    WHERE event_id = ?
                    """,
                    (lease_until, marker, row[0]),
                )
            if updated.rowcount != 1:
                raise sqlite3.DatabaseError("claim transition was not recorded")
        if hold:
            raise ReviewRequired
        if claim_error == "InvalidStoredDelivery":
            raise InvalidStoredDeliveryError(
                "delivery attempt count is invalid"
            )
        if claim_error == "InvalidAttemptHistory":
            raise InvalidAttemptHistoryError(
                "next delivery attempt already has history"
            )
        return Delivery(*row[:4], row[4] + 1)

    def pending_reviews(self, *, after=""):
        """Read up to 100 held attempts in event ID order."""
        with closing(self._connect()) as connection:
            rows = connection.execute(
                """
                SELECT event_id, attempt_count FROM outbound_deliveries
                WHERE state = 'delivering' AND lease_until IS NULL
                    AND last_error = 'OutcomeUnknown' AND event_id > ?
                ORDER BY event_id LIMIT 100
                """,
                (after,),
            ).fetchall()
        return [DeliveryReview(*row) for row in rows]

    def resolve_review(self, review: DeliveryReview, *, decision: str) -> bool:
        """Apply one operator decision only to the observed held attempt."""
        if not isinstance(review, DeliveryReview):
            raise TypeError("expected DeliveryReview")
        if decision not in ("confirm", "retry"):
            raise ValueError("decision must be confirm or retry")
        state = "succeeded" if decision == "confirm" else "queued"
        marker = "ConfirmedExternally" if decision == "confirm" else "review:retry"
        with closing(self._connect()) as connection, connection:
            changed = connection.execute(
                """
                UPDATE outbound_deliveries
                SET state = ?, available_at = 0, last_error = ?
                WHERE event_id = ? AND attempt_count = ?
                    AND state = 'delivering' AND lease_until IS NULL
                    AND last_error = 'OutcomeUnknown'
                """,
                (state, marker, review.event_id, review.attempt_count),
            )
        return changed.rowcount == 1

    def finish_attempt(
        self, delivery: Delivery, now: int, *, status=None, error_code=None,
        retry_at=None, succeeded=False
    ) -> None:
        if succeeded:
            state, available_at = "succeeded", 0
        elif retry_at is not None:
            state, available_at = "queued", retry_at
        else:
            state, available_at = "failed", 0
        with closing(self._connect()) as connection, connection:
            cursor = connection.execute(
                """
                UPDATE outbound_deliveries
                SET state = ?, available_at = ?, lease_until = NULL,
                    last_status = ?, last_error = ?
                WHERE event_id = ? AND state = 'delivering'
                    AND lease_until IS NOT NULL AND attempt_count = ?
                """,
                (
                    state,
                    available_at,
                    status,
                    error_code,
                    delivery.event_id,
                    delivery.attempt_count,
                ),
            )
            if cursor.rowcount != 1:
                raise RuntimeError("delivery lease was lost")
            history = connection.execute(
                """
                INSERT INTO delivery_attempts
                    (event_id, attempt_number, attempted_at, http_status, error_code)
                VALUES (?, ?, ?, ?, ?)
                """,
                (delivery.event_id, delivery.attempt_count, now, status, error_code),
            )
            if history.rowcount != 1:
                raise sqlite3.DatabaseError("delivery attempt was not inserted")


class DestinationPolicy:
    def __init__(self, allowed_origins=(), *, allow_http=False):
        self.allow_http = allow_http
        self.allowed_origins = frozenset(
            self._origin(origin, require_origin_only=True)
            for origin in allowed_origins
        )

    def _origin(self, url: str, *, require_origin_only=False):
        if not isinstance(url, str) or not url or url != url.strip():
            raise DestinationPolicyError(
                "delivery URL must be a non-empty trimmed string"
            )
        if any(ord(character) < 32 or ord(character) == 127 for character in url):
            raise DestinationPolicyError(
                "delivery URL must not contain control characters"
            )
        parsed = self._parse(url)
        schemes = {"https", "http"} if self.allow_http else {"https"}
        if parsed.scheme not in schemes or not parsed.hostname:
            raise DestinationPolicyError(
                "delivery URL must use an allowed HTTP scheme"
            )
        if "@" in parsed.netloc or "#" in url:
            raise DestinationPolicyError(
                "delivery URL must not contain credentials or a fragment"
            )
        try:
            parsed.hostname.encode("ascii")
            port = parsed.port
        except (UnicodeEncodeError, ValueError) as error:
            raise DestinationPolicyError(
                "delivery URL contains an invalid host or port"
            ) from error
        if port == 0:
            raise DestinationPolicyError(
                "delivery URL contains an invalid host or port"
            )
        if require_origin_only and (
            parsed.path not in ("", "/") or parsed.query
        ):
            raise DestinationPolicyError("allowed destination must be an origin")
        default_port = 443 if parsed.scheme == "https" else 80
        return parsed.scheme, parsed.hostname.lower(), (
            default_port if port is None else port
        )

    @staticmethod
    def _parse(url: str):
        try:
            return urlsplit(url)
        except ValueError as error:
            raise DestinationPolicyError(
                "delivery URL is malformed"
            ) from error

    def validate(self, url: str):
        origin = self._origin(url)
        parsed = self._parse(url)
        if origin not in self.allowed_origins:
            raise DestinationPolicyError(
                "delivery destination is not allowlisted"
            )
        return parsed


class PinnedConnectionMixin:
    def __init__(self, host, port, addresses, *,
                 connector=socket.create_connection,
                 monotonic_clock=time.monotonic, deadline=None, **kwargs):
        self.pinned_addresses = tuple(addresses)
        self.connector = connector
        self.monotonic_clock = monotonic_clock
        super().__init__(host, port, **kwargs)
        self.exchange_deadline = deadline or ExchangeDeadline(
            self.timeout,
            self.monotonic_clock,
        )

    def _connect_pinned(self):
        last_error = None
        for address in self.pinned_addresses:
            attempt_timeout = self.exchange_deadline.remaining(self.timeout)
            try:
                self.sock = self.connector(
                    (address, self.port),
                    attempt_timeout,
                    self.source_address,
                )
                return
            except OSError as error:
                last_error = error
        if last_error is None:
            raise OSError("no validated delivery addresses")
        raise last_error


class PinnedHTTPConnection(PinnedConnectionMixin, http.client.HTTPConnection):
    def connect(self):
        self._connect_pinned()
        self.sock = DeadlineSocket(self.sock, self.exchange_deadline)
        if self._tunnel_host:
            self._tunnel()


class PinnedHTTPSConnection(PinnedConnectionMixin, http.client.HTTPSConnection):
    def _connect_tls_pinned(self):
        last_error = None
        for address in self.pinned_addresses:
            raw_socket = None
            try:
                attempt_timeout = self.exchange_deadline.remaining(self.timeout)
                raw_socket = self.connector(
                    (address, self.port),
                    attempt_timeout,
                    self.source_address,
                )
                raw_socket.settimeout(
                    self.exchange_deadline.remaining(self.timeout)
                )
                tls_socket = self._context.wrap_socket(
                    raw_socket,
                    server_hostname=self.host,
                )
                self.sock = DeadlineSocket(
                    tls_socket, self.exchange_deadline
                )
                return
            except Exception as error:
                if raw_socket is not None:
                    try:
                        raw_socket.close()
                    except OSError:
                        pass
                if not isinstance(error, OSError):
                    raise
                last_error = error
        if last_error is None:
            raise OSError("no validated delivery addresses")
        raise last_error

    def connect(self):
        if not self._tunnel_host:
            self._connect_tls_pinned()
            return
        self._connect_pinned()
        self.sock.settimeout(self.exchange_deadline.remaining(self.timeout))
        self.sock = DeadlineSocket(self.sock, self.exchange_deadline)
        self._tunnel()
        server_hostname = self._tunnel_host
        self.sock = self.sock.sock
        self.sock = self._context.wrap_socket(
            self.sock,
            server_hostname=server_hostname,
        )
        self.sock = DeadlineSocket(self.sock, self.exchange_deadline)


class HttpTransport:
    def __init__(self, allowed_origins=(), *, allow_http=False,
                 allow_non_global_addresses=False,
                 resolver=socket.getaddrinfo,
                 monotonic_clock=time.monotonic):
        self.policy = DestinationPolicy(
            allowed_origins, allow_http=allow_http
        )
        self.allow_non_global_addresses = allow_non_global_addresses
        self.resolver = resolver
        self.monotonic_clock = monotonic_clock

    def resolve(self, url: str):
        parsed = self.policy.validate(url)
        return parsed, self._resolve_addresses(parsed)

    def _resolve_addresses(self, parsed):
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        try:
            records = self.resolver(
                parsed.hostname,
                port,
                type=socket.SOCK_STREAM,
            )
        except OSError as error:
            raise DestinationResolutionError(
                "delivery destination resolution failed"
            ) from error
        if not isinstance(records, (list, tuple)):
            raise DestinationPolicyError(
                "delivery destination resolution was invalid"
            )
        addresses = []
        for record in records:
            try:
                if not isinstance(record, (list, tuple)) or len(record) != 5:
                    raise ValueError("invalid resolver record")
                sockaddr = record[4]
                if (
                    not isinstance(sockaddr, (list, tuple))
                    or len(sockaddr) not in (2, 4)
                    or not isinstance(sockaddr[0], str)
                    or sockaddr[1] != port
                    or record[1] != socket.SOCK_STREAM
                ):
                    raise ValueError("invalid resolver address")
                address = ipaddress.ip_address(sockaddr[0])
                expected_family = socket.AF_INET if address.version == 4 else socket.AF_INET6
                if record[0] != expected_family:
                    raise ValueError("resolver address family mismatch")
            except (TypeError, ValueError) as error:
                raise DestinationPolicyError(
                    "delivery destination resolution was invalid"
                ) from error
            if address not in addresses:
                addresses.append(address)
        if not addresses:
            raise DestinationPolicyError(
                "delivery destination resolved to no addresses"
            )
        if not self.allow_non_global_addresses and any(
            not address.is_global for address in addresses
        ):
            raise DestinationPolicyError(
                "delivery destination resolved to a non-global address"
            )
        return tuple(str(address) for address in addresses)

    def post(self, url: str, body: bytes, headers: dict, timeout: float) -> int:
        if not _valid_exchange_timeout(timeout):
            raise ValueError("exchange timeout must be between 0 and 60 seconds")
        if not isinstance(body, bytes):
            raise TypeError("delivery body must be bytes")
        parsed = self.policy.validate(url)
        for name in headers:
            if not isinstance(name, (str, bytes)):
                continue
            normalized_name = name.lower()
            if normalized_name in ("host", b"host"):
                raise DestinationPolicyError(
                    "caller must not override the delivery Host header"
                )
            if normalized_name in (
                "content-length", b"content-length",
                "transfer-encoding", b"transfer-encoding",
            ):
                raise DestinationPolicyError(
                    "caller must not set a delivery framing header"
                )
        deadline = ExchangeDeadline(timeout, self.monotonic_clock)
        addresses = self._resolve_addresses(parsed)
        deadline.remaining(timeout)
        connection_class = (
            PinnedHTTPSConnection if parsed.scheme == "https"
            else PinnedHTTPConnection
        )
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        connection = connection_class(
            parsed.hostname,
            port,
            addresses,
            timeout=timeout,
            deadline=deadline,
        )
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        try:
            connection.request("POST", path, body=body, headers=headers)
            response = connection.getresponse()
            try:
                response.read(4096)
                return response.status
            finally:
                response.close()
        finally:
            connection.close()


class DeliveryWorker:
    def __init__(self, store, keyring, transport, *, retry_policy=None,
                 timeout_seconds=10, lease_seconds=30, clock=time.time,
                 random_source=__import__("random").random):
        if not _valid_exchange_timeout(timeout_seconds):
            raise ValueError("timeout_seconds must be between 0 and 60 seconds")
        if (
            isinstance(lease_seconds, bool)
            or not isinstance(lease_seconds, int)
            or lease_seconds < 1
        ):
            raise ValueError("lease_seconds must be a positive integer")
        if lease_seconds <= timeout_seconds:
            raise ValueError("lease_seconds must exceed timeout_seconds")
        self.store = store
        self.keyring = dict(keyring)
        if not self.keyring:
            raise ValueError("keyring must contain at least one signing key")
        for key_id, secret in self.keyring.items():
            validate_v1_key(secret, key_id)
        self.transport = transport
        self.retry_policy = retry_policy or RetryPolicy()
        self.timeout_seconds = timeout_seconds
        self.lease_seconds = lease_seconds
        self.clock = clock
        self.random_source = random_source

    def run_once(self) -> RunResult:
        now = self._clock_seconds()
        try:
            delivery = self.store.claim_next(now, self.lease_seconds)
        except ReviewRequired:
            return RunResult.REVIEW_REQUIRED
        except (InvalidAttemptHistoryError, InvalidStoredDeliveryError):
            return RunResult.FAILED
        if delivery is None:
            return RunResult.IDLE
        try:
            _validate_delivery_record(
                delivery.event_id,
                delivery.url,
                delivery.body,
                delivery.key_id,
            )
        except ValueError:
            self.store.finish_attempt(
                delivery, now, error_code="InvalidStoredDelivery"
            )
            return RunResult.FAILED
        secret = self.keyring.get(delivery.key_id)
        if not secret:
            self.store.finish_attempt(
                delivery, now, error_code="UnknownKeyId"
            )
            return RunResult.FAILED
        signature = sign_v1_request(secret, delivery.body, now, delivery.key_id)
        headers = {
            "Content-Type": "application/json",
            "Idempotency-Key": delivery.event_id,
            "X-Webhook-Version": "v1",
            "X-Webhook-Key-Id": delivery.key_id,
            "X-Webhook-Timestamp": str(now),
            "X-Hub-Signature-256": signature,
        }
        try:
            status = self.transport.post(
                delivery.url, delivery.body, headers, self.timeout_seconds
            )
        except DestinationPolicyError as error:
            completed_at = self._completion_time(delivery, now)
            if completed_at is None:
                return RunResult.FAILED
            self.store.finish_attempt(
                delivery, completed_at, error_code=type(error).__name__
            )
            return RunResult.FAILED
        except (OSError, TimeoutError, http.client.HTTPException) as error:
            completed_at = self._completion_time(delivery, now)
            if completed_at is None:
                return RunResult.FAILED
            return self._retry_or_fail(
                delivery, completed_at, error_code=type(error).__name__
            )
        except Exception:
            completed_at = self._completion_time(delivery, now)
            if completed_at is None:
                return RunResult.FAILED
            return self._retry_or_fail(
                delivery, completed_at, error_code="UnexpectedTransportError"
            )
        completed_at = self._completion_time(delivery, now)
        if completed_at is None:
            return RunResult.FAILED
        if (
            isinstance(status, bool)
            or not isinstance(status, int)
            or not 100 <= status <= 599
        ):
            self.store.finish_attempt(
                delivery, completed_at, error_code="InvalidTransportStatus"
            )
            return RunResult.FAILED
        if 200 <= status < 300:
            self.store.finish_attempt(
                delivery, completed_at, status=status, succeeded=True
            )
            return RunResult.SUCCEEDED
        if status in RETRYABLE_STATUS or 500 <= status < 600:
            return self._retry_or_fail(delivery, completed_at, status=status)
        self.store.finish_attempt(delivery, completed_at, status=status)
        return RunResult.FAILED

    def _clock_seconds(self):
        value = self.clock()
        if (
            isinstance(value, bool)
            or not isinstance(value, (int, float))
            or not math.isfinite(value)
            or value < 0
            or value > MAX_TIMESTAMP_SECONDS
        ):
            raise ValueError(
                "clock must return signable non-negative finite Unix seconds"
            )
        return int(value)

    def _completion_time(self, delivery, started_at):
        try:
            return max(started_at, self._clock_seconds())
        except Exception:
            self.store.finish_attempt(
                delivery, started_at, error_code="InvalidClockValue"
            )
            return None

    def _retry_or_fail(self, delivery, now, *, status=None, error_code=None):
        if delivery.attempt_count >= self.retry_policy.max_attempts:
            self.store.finish_attempt(
                delivery, now, status=status, error_code=error_code
            )
            return RunResult.FAILED
        try:
            delay = retry_delay_seconds(
                self.retry_policy, delivery.attempt_count, self.random_source
            )
            retry_at = sqlite_retry_timestamp(now, delay)
        except (RetrySchedulingError, ValueError):
            self.store.finish_attempt(
                delivery, now, status=status,
                error_code="RetrySchedulingError"
            )
            return RunResult.FAILED
        self.store.finish_attempt(
            delivery, now, status=status, error_code=error_code,
            retry_at=retry_at
        )
        return RunResult.RETRY_SCHEDULED

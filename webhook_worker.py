"""Lease-based worker orchestration for durable webhook processing jobs."""

import inspect
import math
import random
import time
from dataclasses import dataclass
from enum import Enum

from event_identity import validate_event_id
from event_store import InvalidStoredProcessingJobError
from sqlite_schema import ReviewRequired, sqlite_retry_timestamp


class RunResult(Enum):
    IDLE = "idle"
    REVIEW_REQUIRED = "review_required"
    SUCCEEDED = "succeeded"
    RETRY_SCHEDULED = "retry_scheduled"
    FAILED = "failed"


class RetrySchedulingError(Exception):
    pass


def _validate_processing_job(job) -> None:
    validate_event_id(job.event_id)
    if not isinstance(job.body, bytes):
        raise ValueError("processing job body must be bytes")
    if (
        isinstance(job.attempt_count, bool)
        or not isinstance(job.attempt_count, int)
        or job.attempt_count < 1
    ):
        raise ValueError("processing job attempt count must be positive")


def retry_delay_seconds(retry_policy, attempt_count, random_source) -> int:
    try:
        random_value = random_source()
        return retry_policy.delay_seconds(attempt_count, random_value)
    except Exception as error:
        raise RetrySchedulingError from error


@dataclass(frozen=True)
class RetryPolicy:
    max_attempts: int = 5
    base_delay_seconds: int = 1
    max_delay_seconds: int = 300
    jitter_ratio: float = 0.2

    def __post_init__(self):
        if (
            isinstance(self.max_attempts, bool)
            or not isinstance(self.max_attempts, int)
            or self.max_attempts < 1
        ):
            raise ValueError("max_attempts must be a positive integer")
        if (
            isinstance(self.base_delay_seconds, bool)
            or not isinstance(self.base_delay_seconds, int)
            or self.base_delay_seconds < 1
        ):
            raise ValueError("base_delay_seconds must be a positive integer")
        if (
            isinstance(self.max_delay_seconds, bool)
            or not isinstance(self.max_delay_seconds, int)
            or self.max_delay_seconds < 1
        ):
            raise ValueError("max_delay_seconds must be a positive integer")
        if self.max_delay_seconds < self.base_delay_seconds:
            raise ValueError("max_delay_seconds must not be less than base delay")
        if (
            isinstance(self.jitter_ratio, bool)
            or not isinstance(self.jitter_ratio, (int, float))
            or not 0 <= self.jitter_ratio <= 1
        ):
            raise ValueError("jitter_ratio must be between zero and one")

    def delay_seconds(self, attempt_count: int, random_value: float) -> int:
        if (
            isinstance(attempt_count, bool)
            or not isinstance(attempt_count, int)
            or attempt_count < 1
        ):
            raise ValueError("attempt_count must be a positive integer")
        if (
            isinstance(random_value, bool)
            or not isinstance(random_value, (int, float))
            or not 0 <= random_value < 1
        ):
            raise ValueError("random_value must be in [0, 1)")
        cap_generation = (
            self.max_delay_seconds // self.base_delay_seconds
        ).bit_length()
        if attempt_count > cap_generation:
            exponential = self.max_delay_seconds
        else:
            exponential = min(
                self.max_delay_seconds,
                self.base_delay_seconds * (2 ** (attempt_count - 1)),
            )
        multiplier = 1 - self.jitter_ratio + (2 * self.jitter_ratio * random_value)
        return min(
            self.max_delay_seconds,
            max(1, round(exponential * multiplier)),
        )


class WebhookWorker:
    """Claim one job, invoke a handler, and persist the resulting transition."""

    def __init__(
        self,
        store,
        handler,
        *,
        retry_policy=None,
        lease_seconds: int = 30,
        clock=time.time,
        random_source=random.random,
    ):
        if not callable(handler):
            raise TypeError("handler must be callable")
        if inspect.iscoroutinefunction(handler):
            raise TypeError("handler must be synchronous")
        if not callable(clock):
            raise TypeError("clock must be callable")
        if (
            isinstance(lease_seconds, bool)
            or not isinstance(lease_seconds, int)
            or lease_seconds < 1
        ):
            raise ValueError("lease_seconds must be a positive integer")
        self.store = store
        self.handler = handler
        self.retry_policy = retry_policy or RetryPolicy()
        self.lease_seconds = lease_seconds
        self.clock = clock
        self.random_source = random_source

    def run_once(self) -> RunResult:
        now = self._clock_seconds()
        try:
            job = self.store.claim_next(
                now=now, lease_seconds=self.lease_seconds
            )
        except ReviewRequired:
            return RunResult.REVIEW_REQUIRED
        except InvalidStoredProcessingJobError:
            return RunResult.FAILED
        if job is None:
            return RunResult.IDLE
        try:
            _validate_processing_job(job)
        except (AttributeError, TypeError, ValueError):
            if not self.store.fail(job, "InvalidStoredJob"):
                raise RuntimeError(
                    "job lease was lost while rejecting invalid stored data"
                )
            return RunResult.FAILED
        try:
            result = self.handler(job)
            if inspect.isawaitable(result):
                if inspect.iscoroutine(result):
                    result.close()
                raise TypeError("handler must complete synchronously")
        except Exception as error:  # The job boundary converts handler failure to state.
            error_code = type(error).__name__
            completed_at = self._completion_time(job, now)
            if completed_at is None:
                return RunResult.FAILED
            if job.attempt_count >= self.retry_policy.max_attempts:
                if not self.store.fail(job, error_code):
                    raise RuntimeError("job lease was lost while recording failure")
                return RunResult.FAILED
            try:
                delay = retry_delay_seconds(
                    self.retry_policy, job.attempt_count, self.random_source
                )
                retry_at = sqlite_retry_timestamp(completed_at, delay)
            except (RetrySchedulingError, ValueError):
                if not self.store.fail(job, "RetrySchedulingError"):
                    raise RuntimeError(
                        "job lease was lost while recording retry scheduling failure"
                    )
                return RunResult.FAILED
            if not self.store.fail(
                job, error_code, retry_at=retry_at
            ):
                raise RuntimeError("job lease was lost while scheduling retry")
            return RunResult.RETRY_SCHEDULED
        if not self.store.complete(job):
            raise RuntimeError("job lease was lost before completion")
        return RunResult.SUCCEEDED

    def _clock_seconds(self):
        value = self.clock()
        if (
            isinstance(value, bool)
            or not isinstance(value, (int, float))
            or not math.isfinite(value)
            or value < 0
        ):
            raise ValueError("clock must return non-negative finite Unix seconds")
        return int(value)

    def _completion_time(self, job, started_at):
        try:
            return max(started_at, self._clock_seconds())
        except Exception:
            if not self.store.fail(job, "InvalidClockValue"):
                raise RuntimeError(
                    "job lease was lost while recording clock failure"
                )
            return None

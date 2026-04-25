"""
Injectable clock abstraction for SLA measurement.

Use `SystemClock` in production and `MockClock` in tests so that timing
assertions never require real-time waits.
"""

from __future__ import annotations

import abc
from datetime import datetime, timezone


class AbstractClock(abc.ABC):
    """Abstract base class for clock implementations."""

    @abc.abstractmethod
    def utcnow(self) -> datetime:
        """Return the current UTC time as a timezone-aware datetime."""

    def utcnow_iso(self) -> str:
        """Return the current UTC time as an ISO 8601 string."""
        return self.utcnow().isoformat()

    def elapsed_seconds(self, since: datetime) -> float:
        """Return the number of seconds elapsed since *since*."""
        return (self.utcnow() - since).total_seconds()


class SystemClock(AbstractClock):
    """Real UTC clock backed by the system clock."""

    def utcnow(self) -> datetime:
        return datetime.now(tz=timezone.utc)


class MockClock(AbstractClock):
    """
    Deterministic clock for use in tests.

    The clock starts at *initial* (defaults to the Unix epoch) and advances
    only when `advance()` is called explicitly.
    """

    def __init__(self, initial: datetime | None = None) -> None:
        if initial is None:
            initial = datetime(1970, 1, 1, tzinfo=timezone.utc)
        if initial.tzinfo is None:
            raise ValueError("MockClock requires a timezone-aware datetime")
        self._now = initial

    def utcnow(self) -> datetime:
        return self._now

    def advance(self, seconds: float) -> None:
        """Advance the mock clock by *seconds*."""
        from datetime import timedelta

        self._now += timedelta(seconds=seconds)

    def set(self, dt: datetime) -> None:
        """Set the mock clock to an absolute datetime."""
        if dt.tzinfo is None:
            raise ValueError("MockClock.set() requires a timezone-aware datetime")
        self._now = dt

"""
Normalization pipeline for the Log_Ingestion_Agent.

Converts raw bytes from each source type into a ``NormalizedLog``.
Any parse failure produces a ``ParseError`` — exceptions are never raised
to the caller.

Requirements: 1.3, 1.6
"""

from __future__ import annotations

import json
import re
import uuid
from dataclasses import dataclass, field
from typing import Literal

from shared.clock import AbstractClock, SystemClock
from shared.models import NormalizedLog


# ---------------------------------------------------------------------------
# Input / output types
# ---------------------------------------------------------------------------


@dataclass
class RawLog:
    """A raw log record as received from a source before normalization."""

    source_id: str
    source_type: Literal["syslog", "windows_event", "cloud_audit", "application"]
    raw_bytes: bytes
    received_at: str  # ISO 8601


@dataclass
class ParseError:
    """Returned when a raw log cannot be parsed."""

    source_id: str
    raw_bytes: bytes
    reason: str


# ---------------------------------------------------------------------------
# Syslog parsing helpers (RFC 3164 / RFC 5424 best-effort)
# ---------------------------------------------------------------------------

# RFC 5424: <PRI>VERSION TIMESTAMP HOSTNAME APP-ID PROCID MSGID STRUCTURED-DATA MSG
_RFC5424 = re.compile(
    r"^<\d+>\d+\s+"
    r"(?P<timestamp>\S+)\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<app>\S+)\s+"
    r"\S+\s+\S+\s+\S+\s*"
    r"(?P<message>.*)$",
    re.DOTALL,
)

# RFC 3164: <PRI>TIMESTAMP HOST TAG: MSG
_RFC3164 = re.compile(
    r"^<\d+>"
    r"(?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<message>.*)$",
    re.DOTALL,
)


def _parse_syslog(raw: str) -> dict:
    m = _RFC5424.match(raw)
    if m:
        return {
            "host": m.group("host"),
            "timestamp": m.group("timestamp"),
            "message": m.group("message").strip(),
            "app": m.group("app"),
        }
    m = _RFC3164.match(raw)
    if m:
        return {
            "host": m.group("host"),
            "timestamp": m.group("timestamp"),
            "message": m.group("message").strip(),
        }
    raise ValueError(f"Unrecognised syslog format: {raw[:80]!r}")


# ---------------------------------------------------------------------------
# Normalization pipeline
# ---------------------------------------------------------------------------


class NormalizationPipeline:
    """
    Normalizes raw log records into ``NormalizedLog`` instances.

    Inject an ``AbstractClock`` to control ``ingested_at`` stamping in tests.
    """

    def __init__(self, clock: AbstractClock | None = None) -> None:
        self._clock = clock or SystemClock()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def normalize(self, raw: RawLog) -> NormalizedLog | ParseError:
        """
        Attempt to parse *raw* and return a ``NormalizedLog``.

        Returns a ``ParseError`` on any failure — never raises.
        """
        try:
            return self._dispatch(raw)
        except Exception as exc:  # noqa: BLE001
            return ParseError(
                source_id=raw.source_id,
                raw_bytes=raw.raw_bytes,
                reason=str(exc),
            )

    # ------------------------------------------------------------------
    # Per-source-type handlers
    # ------------------------------------------------------------------

    def _dispatch(self, raw: RawLog) -> NormalizedLog:
        handlers = {
            "syslog": self._handle_syslog,
            "windows_event": self._handle_windows_event,
            "cloud_audit": self._handle_cloud_audit,
            "application": self._handle_application,
        }
        handler = handlers.get(raw.source_type)
        if handler is None:
            raise ValueError(f"Unknown source_type: {raw.source_type!r}")
        return handler(raw)

    def _handle_syslog(self, raw: RawLog) -> NormalizedLog:
        text = raw.raw_bytes.decode("utf-8", errors="replace")
        parsed = _parse_syslog(text)
        return NormalizedLog(
            log_id=str(uuid.uuid4()),
            source_id=raw.source_id,
            source_type="syslog",
            timestamp=parsed.get("timestamp", raw.received_at),
            host=parsed["host"],
            event_type="syslog",
            raw_message=text,
            fields=parsed,
            ingested_at=self._clock.utcnow_iso(),
        )

    def _handle_windows_event(self, raw: RawLog) -> NormalizedLog:
        text = raw.raw_bytes.decode("utf-8", errors="replace")
        data = json.loads(text)
        return NormalizedLog(
            log_id=str(uuid.uuid4()),
            source_id=raw.source_id,
            source_type="windows_event",
            timestamp=data.get("TimeCreated", raw.received_at),
            host=data.get("Computer", "unknown"),
            user=data.get("SubjectUserName"),
            event_type=str(data.get("EventID", "windows_event")),
            raw_message=text,
            fields=data,
            ingested_at=self._clock.utcnow_iso(),
        )

    def _handle_cloud_audit(self, raw: RawLog) -> NormalizedLog:
        text = raw.raw_bytes.decode("utf-8", errors="replace")
        data = json.loads(text)
        return NormalizedLog(
            log_id=str(uuid.uuid4()),
            source_id=raw.source_id,
            source_type="cloud_audit",
            timestamp=data.get("timestamp", raw.received_at),
            host=data.get("resource", data.get("host", "unknown")),
            user=data.get("principalEmail") or data.get("user"),
            event_type=data.get("methodName", data.get("event_type", "cloud_audit")),
            raw_message=text,
            fields=data,
            ingested_at=self._clock.utcnow_iso(),
        )

    def _handle_application(self, raw: RawLog) -> NormalizedLog:
        text = raw.raw_bytes.decode("utf-8", errors="replace")
        data = json.loads(text)
        return NormalizedLog(
            log_id=str(uuid.uuid4()),
            source_id=raw.source_id,
            source_type="application",
            timestamp=data.get("timestamp", raw.received_at),
            host=data.get("host", data.get("hostname", "unknown")),
            user=data.get("user"),
            event_type=data.get("event_type", data.get("level", "application")),
            raw_message=text,
            fields=data,
            ingested_at=self._clock.utcnow_iso(),
        )

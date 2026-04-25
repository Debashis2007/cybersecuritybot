"""
Tests for the Log_Ingestion_Agent components.

Covers:
  - SourceRegistry (sub-task 2.1)
  - NormalizationPipeline (sub-task 2.3)
  - LogIngestionAgent ingestion loop and heartbeat (sub-tasks 2.6, 2.9)

Requirements: 1.1, 1.2, 1.3, 1.4, 1.5, 1.6, 7.1
"""

from __future__ import annotations

import asyncio
import json
from datetime import datetime, timezone

import pytest

from shared.broker import (
    TOPIC_ALERTS,
    TOPIC_DEAD_LETTER,
    TOPIC_HEARTBEATS,
    TOPIC_NORMALIZED_LOGS,
    InMemoryBroker,
)
from shared.clock import MockClock
from shared.models import NormalizedLog

from log_ingestion.agent import LogIngestionAgent
from log_ingestion.normalizer import NormalizationPipeline, ParseError, RawLog
from log_ingestion.source_registry import LogSourceConfig, SourceRegistry


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_T0 = datetime(2024, 1, 1, tzinfo=timezone.utc)


def _make_config(
    source_id: str = "src-1",
    source_type: str = "syslog",
    host: str = "10.0.0.1",
    port: int = 514,
) -> LogSourceConfig:
    return LogSourceConfig(
        source_id=source_id,
        source_type=source_type,
        host=host,
        port=port,
    )


# ---------------------------------------------------------------------------
# SourceRegistry
# ---------------------------------------------------------------------------


class TestSourceRegistry:
    def test_add_and_list(self):
        reg = SourceRegistry()
        cfg = _make_config()
        reg.add_source(cfg)
        assert reg.list_sources() == [cfg]

    def test_add_replaces_existing(self):
        reg = SourceRegistry()
        cfg1 = _make_config(host="10.0.0.1")
        cfg2 = _make_config(host="10.0.0.2")  # same source_id
        reg.add_source(cfg1)
        reg.add_source(cfg2)
        assert len(reg.list_sources()) == 1
        assert reg.list_sources()[0].host == "10.0.0.2"

    def test_remove_source(self):
        reg = SourceRegistry()
        reg.add_source(_make_config("s1"))
        reg.add_source(_make_config("s2"))
        reg.remove_source("s1")
        ids = [s.source_id for s in reg.list_sources()]
        assert "s1" not in ids
        assert "s2" in ids

    def test_remove_nonexistent_is_noop(self):
        reg = SourceRegistry()
        reg.remove_source("does-not-exist")  # must not raise

    def test_get_source_found(self):
        reg = SourceRegistry()
        cfg = _make_config("s1")
        reg.add_source(cfg)
        assert reg.get_source("s1") == cfg

    def test_get_source_not_found(self):
        reg = SourceRegistry()
        assert reg.get_source("missing") is None

    def test_list_empty(self):
        assert SourceRegistry().list_sources() == []

    def test_default_poll_interval(self):
        cfg = _make_config()
        assert cfg.poll_interval_seconds == 5.0

    def test_default_enabled(self):
        cfg = _make_config()
        assert cfg.enabled is True

    def test_all_source_types_accepted(self):
        for st in ("syslog", "windows_event", "cloud_audit", "application"):
            cfg = LogSourceConfig(
                source_id="x", source_type=st, host="h", port=514
            )
            assert cfg.source_type == st


# ---------------------------------------------------------------------------
# NormalizationPipeline
# ---------------------------------------------------------------------------


class TestNormalizationPipeline:
    def _pipeline(self) -> NormalizationPipeline:
        return NormalizationPipeline(clock=MockClock(_T0))

    # --- syslog ---

    def test_syslog_rfc3164(self):
        raw = RawLog(
            source_id="s1",
            source_type="syslog",
            raw_bytes=b"<34>Jan  1 00:00:00 myhost sshd: login attempt",
            received_at="2024-01-01T00:00:00Z",
        )
        result = self._pipeline().normalize(raw)
        assert isinstance(result, NormalizedLog)
        assert result.source_type == "syslog"
        assert result.host == "myhost"
        assert result.log_id  # non-empty UUID
        assert result.ingested_at

    def test_syslog_rfc5424(self):
        raw = RawLog(
            source_id="s1",
            source_type="syslog",
            raw_bytes=b"<165>1 2024-01-01T00:00:00Z myhost myapp 1234 ID47 - BOM message",
            received_at="2024-01-01T00:00:00Z",
        )
        result = self._pipeline().normalize(raw)
        assert isinstance(result, NormalizedLog)
        assert result.host == "myhost"

    def test_syslog_invalid_returns_parse_error(self):
        raw = RawLog(
            source_id="s1",
            source_type="syslog",
            raw_bytes=b"not a syslog message at all",
            received_at="2024-01-01T00:00:00Z",
        )
        result = self._pipeline().normalize(raw)
        assert isinstance(result, ParseError)
        assert result.source_id == "s1"
        assert result.raw_bytes == b"not a syslog message at all"
        assert result.reason  # non-empty

    # --- windows_event ---

    def test_windows_event_valid(self):
        payload = json.dumps({
            "EventID": 4624,
            "TimeCreated": "2024-01-01T00:00:00Z",
            "Computer": "WIN-HOST",
            "SubjectUserName": "alice",
        }).encode()
        raw = RawLog(
            source_id="s2",
            source_type="windows_event",
            raw_bytes=payload,
            received_at="2024-01-01T00:00:00Z",
        )
        result = self._pipeline().normalize(raw)
        assert isinstance(result, NormalizedLog)
        assert result.host == "WIN-HOST"
        assert result.user == "alice"
        assert result.event_type == "4624"

    def test_windows_event_invalid_json(self):
        raw = RawLog(
            source_id="s2",
            source_type="windows_event",
            raw_bytes=b"not json",
            received_at="2024-01-01T00:00:00Z",
        )
        result = self._pipeline().normalize(raw)
        assert isinstance(result, ParseError)

    # --- cloud_audit ---

    def test_cloud_audit_valid(self):
        payload = json.dumps({
            "timestamp": "2024-01-01T00:00:00Z",
            "principalEmail": "user@example.com",
            "methodName": "storage.objects.get",
            "resource": "projects/my-project",
        }).encode()
        raw = RawLog(
            source_id="s3",
            source_type="cloud_audit",
            raw_bytes=payload,
            received_at="2024-01-01T00:00:00Z",
        )
        result = self._pipeline().normalize(raw)
        assert isinstance(result, NormalizedLog)
        assert result.user == "user@example.com"
        assert result.event_type == "storage.objects.get"

    def test_cloud_audit_invalid_json(self):
        raw = RawLog(
            source_id="s3",
            source_type="cloud_audit",
            raw_bytes=b"{bad json",
            received_at="2024-01-01T00:00:00Z",
        )
        result = self._pipeline().normalize(raw)
        assert isinstance(result, ParseError)

    # --- application ---

    def test_application_valid(self):
        payload = json.dumps({
            "timestamp": "2024-01-01T00:00:00Z",
            "level": "ERROR",
            "message": "DB connection failed",
            "host": "app-server-1",
        }).encode()
        raw = RawLog(
            source_id="s4",
            source_type="application",
            raw_bytes=payload,
            received_at="2024-01-01T00:00:00Z",
        )
        result = self._pipeline().normalize(raw)
        assert isinstance(result, NormalizedLog)
        assert result.host == "app-server-1"
        assert result.event_type == "ERROR"

    def test_application_invalid_json(self):
        raw = RawLog(
            source_id="s4",
            source_type="application",
            raw_bytes=b"plain text log",
            received_at="2024-01-01T00:00:00Z",
        )
        result = self._pipeline().normalize(raw)
        assert isinstance(result, ParseError)

    # --- required fields ---

    def test_normalized_log_required_fields_present(self):
        """All required NormalizedLog fields must be non-null."""
        payload = json.dumps({
            "EventID": 1,
            "TimeCreated": "2024-01-01T00:00:00Z",
            "Computer": "host",
        }).encode()
        raw = RawLog(
            source_id="s1",
            source_type="windows_event",
            raw_bytes=payload,
            received_at="2024-01-01T00:00:00Z",
        )
        result = self._pipeline().normalize(raw)
        assert isinstance(result, NormalizedLog)
        for field in ("log_id", "source_id", "source_type", "timestamp", "host",
                      "event_type", "raw_message", "ingested_at"):
            assert getattr(result, field), f"Field {field!r} must be non-empty"

    def test_ingested_at_from_clock(self):
        """ingested_at must come from the injected clock."""
        clock = MockClock(_T0)
        pipeline = NormalizationPipeline(clock=clock)
        payload = json.dumps({
            "timestamp": "2024-01-01T00:00:00Z",
            "level": "INFO",
            "message": "ok",
            "host": "h",
        }).encode()
        raw = RawLog(
            source_id="s1",
            source_type="application",
            raw_bytes=payload,
            received_at="2024-01-01T00:00:00Z",
        )
        result = pipeline.normalize(raw)
        assert isinstance(result, NormalizedLog)
        assert "2024-01-01" in result.ingested_at  # MockClock set to _T0


# ---------------------------------------------------------------------------
# LogIngestionAgent
# ---------------------------------------------------------------------------


class TestLogIngestionAgent:
    def _make_agent(
        self,
        registry: SourceRegistry | None = None,
        pipeline: NormalizationPipeline | None = None,
        broker: InMemoryBroker | None = None,
        clock: MockClock | None = None,
    ) -> tuple[LogIngestionAgent, InMemoryBroker]:
        broker = broker or InMemoryBroker()
        clock = clock or MockClock(_T0)
        registry = registry or SourceRegistry()
        pipeline = pipeline or NormalizationPipeline(clock=clock)
        agent = LogIngestionAgent(
            registry=registry,
            pipeline=pipeline,
            broker=broker,
            clock=clock,
        )
        return agent, broker

    @pytest.mark.asyncio
    async def test_parse_error_goes_to_dead_letter(self):
        """ParseError must publish raw bytes to dead.letter and increment counter."""
        broker = InMemoryBroker()
        clock = MockClock(_T0)
        pipeline = NormalizationPipeline(clock=clock)
        agent, _ = self._make_agent(broker=broker, clock=clock, pipeline=pipeline)

        raw = RawLog(
            source_id="s1",
            source_type="syslog",
            raw_bytes=b"garbage",
            received_at="2024-01-01T00:00:00Z",
        )
        await agent._process_raw(raw)

        assert agent.parsing_failure_count == 1
        assert broker.get_published(TOPIC_DEAD_LETTER) == [b"garbage"]
        assert broker.get_published(TOPIC_NORMALIZED_LOGS) == []

    @pytest.mark.asyncio
    async def test_valid_log_published_to_normalized_logs(self):
        broker = InMemoryBroker()
        clock = MockClock(_T0)
        pipeline = NormalizationPipeline(clock=clock)
        agent, _ = self._make_agent(broker=broker, clock=clock, pipeline=pipeline)

        payload = json.dumps({
            "EventID": 4624,
            "TimeCreated": "2024-01-01T00:00:00Z",
            "Computer": "WIN-HOST",
        }).encode()
        raw = RawLog(
            source_id="s1",
            source_type="windows_event",
            raw_bytes=payload,
            received_at="2024-01-01T00:00:00Z",
        )
        await agent._process_raw(raw)

        assert agent.events_processed == 1
        assert agent.parsing_failure_count == 0
        msgs = broker.get_published(TOPIC_NORMALIZED_LOGS)
        assert len(msgs) == 1
        log = NormalizedLog.model_validate_json(msgs[0])
        assert log.source_type == "windows_event"

    @pytest.mark.asyncio
    async def test_source_unavailability_emits_alert(self):
        """When a source raises, an alert must be published to alerts topic."""
        broker = InMemoryBroker()
        clock = MockClock(_T0)
        registry = SourceRegistry()
        registry.add_source(_make_config("s1"))

        # Patch _fetch_from_source to raise
        agent, _ = self._make_agent(registry=registry, broker=broker, clock=clock)

        async def _fail(source):
            raise ConnectionError("refused")

        agent._fetch_from_source = _fail  # type: ignore[method-assign]

        await agent._poll_all_sources()

        assert agent.source_unavailability_count == 1
        alerts = broker.get_published(TOPIC_ALERTS)
        assert len(alerts) == 1
        alert_data = json.loads(alerts[0])
        assert "s1" in alert_data["anomaly_description"]

    @pytest.mark.asyncio
    async def test_source_failure_does_not_stop_other_sources(self):
        """One failing source must not prevent other sources from being polled."""
        broker = InMemoryBroker()
        clock = MockClock(_T0)
        registry = SourceRegistry()
        registry.add_source(_make_config("fail-src", host="10.0.0.1"))
        registry.add_source(_make_config("ok-src", source_type="application", host="10.0.0.2"))

        agent, _ = self._make_agent(registry=registry, broker=broker, clock=clock)

        polled = []

        async def _selective_fetch(source):
            polled.append(source.source_id)
            if source.source_id == "fail-src":
                raise ConnectionError("down")
            payload = json.dumps({
                "timestamp": "2024-01-01T00:00:00Z",
                "level": "INFO",
                "message": "ok",
                "host": "app-host",
            }).encode()
            from log_ingestion.normalizer import RawLog as RL
            return [RL(
                source_id=source.source_id,
                source_type=source.source_type,
                raw_bytes=payload,
                received_at="2024-01-01T00:00:00Z",
            )]

        agent._fetch_from_source = _selective_fetch  # type: ignore[method-assign]

        await agent._poll_all_sources()

        assert "fail-src" in polled
        assert "ok-src" in polled
        assert agent.events_processed == 1
        assert agent.source_unavailability_count == 1

    @pytest.mark.asyncio
    async def test_heartbeat_emitted_with_metrics(self):
        """_emit_heartbeat must publish a valid Heartbeat to heartbeats topic."""
        from shared.models import Heartbeat

        broker = InMemoryBroker()
        clock = MockClock(_T0)
        agent, _ = self._make_agent(broker=broker, clock=clock)
        agent.events_processed = 42

        await agent._emit_heartbeat()

        msgs = broker.get_published(TOPIC_HEARTBEATS)
        assert len(msgs) == 1
        hb = Heartbeat.model_validate_json(msgs[0])
        assert hb.agent_type == "Log_Ingestion_Agent"
        assert hb.metrics["events_processed"] == 42.0
        assert hb.metrics["queue_depth"] == 0.0
        assert hb.status in ("healthy", "degraded")

    @pytest.mark.asyncio
    async def test_initial_counters_zero(self):
        agent, _ = self._make_agent()
        assert agent.parsing_failure_count == 0
        assert agent.source_unavailability_count == 0
        assert agent.events_processed == 0

    @pytest.mark.asyncio
    async def test_multiple_parse_failures_increment_counter(self):
        broker = InMemoryBroker()
        clock = MockClock(_T0)
        pipeline = NormalizationPipeline(clock=clock)
        agent, _ = self._make_agent(broker=broker, clock=clock, pipeline=pipeline)

        for i in range(3):
            raw = RawLog(
                source_id="s1",
                source_type="syslog",
                raw_bytes=f"garbage-{i}".encode(),
                received_at="2024-01-01T00:00:00Z",
            )
            await agent._process_raw(raw)

        assert agent.parsing_failure_count == 3
        assert len(broker.get_published(TOPIC_DEAD_LETTER)) == 3

    @pytest.mark.asyncio
    async def test_disabled_source_not_polled(self):
        """Disabled sources must be skipped during polling."""
        broker = InMemoryBroker()
        clock = MockClock(_T0)
        registry = SourceRegistry()
        registry.add_source(LogSourceConfig(
            source_id="disabled-src",
            source_type="syslog",
            host="10.0.0.1",
            port=514,
            enabled=False,
        ))

        agent, _ = self._make_agent(registry=registry, broker=broker, clock=clock)
        polled = []

        async def _track(source):
            polled.append(source.source_id)
            return []

        agent._fetch_from_source = _track  # type: ignore[method-assign]
        await agent._poll_all_sources()

        assert "disabled-src" not in polled

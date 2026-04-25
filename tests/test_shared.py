"""
Unit tests for shared data models, clock abstraction, and broker abstraction.

Requirements: 1.1, 2.1, 3.1, 4.1, 5.1, 6.1, 7.1, 8.1
"""

from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest

from shared.broker import (
    ALL_TOPICS,
    TOPIC_ALERTS,
    TOPIC_DEAD_LETTER,
    TOPIC_HEARTBEATS,
    TOPIC_INCIDENTS,
    TOPIC_IOC_UPDATES,
    TOPIC_NETWORK_FLOWS,
    TOPIC_NORMALIZED_LOGS,
    TOPIC_ACTION_OUTCOMES,
    InMemoryBroker,
)
from shared.clock import MockClock, SystemClock
from shared.models import (
    ActionRecord,
    Alert,
    AuditEntry,
    DetectionRule,
    Evidence,
    Heartbeat,
    IOC,
    Incident,
    NetworkFlow,
    NormalizedLog,
)


# ---------------------------------------------------------------------------
# NormalizedLog
# ---------------------------------------------------------------------------


class TestNormalizedLog:
    def test_valid_construction(self):
        log = NormalizedLog(
            log_id="abc-123",
            source_id="src-1",
            source_type="syslog",
            timestamp="2024-01-01T00:00:00Z",
            host="host-a",
            event_type="auth.login",
            raw_message="Jan 1 00:00:00 host-a sshd: login",
            ingested_at="2024-01-01T00:00:01Z",
        )
        assert log.log_id == "abc-123"
        assert log.user is None
        assert log.fields == {}

    def test_all_source_types_accepted(self):
        for src_type in ("syslog", "windows_event", "cloud_audit", "application"):
            log = NormalizedLog(
                log_id="x",
                source_id="s",
                source_type=src_type,
                timestamp="2024-01-01T00:00:00Z",
                host="h",
                event_type="e",
                raw_message="r",
                ingested_at="2024-01-01T00:00:00Z",
            )
            assert log.source_type == src_type

    def test_invalid_source_type_rejected(self):
        from pydantic import ValidationError

        with pytest.raises(ValidationError):
            NormalizedLog(
                log_id="x",
                source_id="s",
                source_type="unknown",  # invalid
                timestamp="2024-01-01T00:00:00Z",
                host="h",
                event_type="e",
                raw_message="r",
                ingested_at="2024-01-01T00:00:00Z",
            )


# ---------------------------------------------------------------------------
# NetworkFlow
# ---------------------------------------------------------------------------


class TestNetworkFlow:
    def test_valid_construction(self):
        flow = NetworkFlow(
            flow_id="f1",
            sensor_id="sensor-1",
            protocol="TCP",
            src_ip="10.0.0.1",
            src_port=12345,
            dst_ip="10.0.0.2",
            dst_port=443,
            bytes=1024,
            packets=10,
            start_time="2024-01-01T00:00:00Z",
            end_time="2024-01-01T00:00:01Z",
        )
        assert flow.classified_at is None

    def test_classified_at_optional(self):
        flow = NetworkFlow(
            flow_id="f2",
            sensor_id="s",
            protocol="UDP",
            src_ip="1.2.3.4",
            src_port=1000,
            dst_ip="5.6.7.8",
            dst_port=53,
            bytes=100,
            packets=1,
            start_time="2024-01-01T00:00:00Z",
            end_time="2024-01-01T00:00:00Z",
            classified_at="2024-01-01T00:00:02Z",
        )
        assert flow.classified_at == "2024-01-01T00:00:02Z"


# ---------------------------------------------------------------------------
# Alert
# ---------------------------------------------------------------------------


class TestAlert:
    def test_valid_alert(self):
        alert = Alert(
            alert_id="a1",
            timestamp="2024-01-01T00:00:00Z",
            source_agent="threat_detection",
            affected_entity="host-a",
            severity="High",
            evidence=[
                Evidence(type="log", ref_id="log-1", description="Suspicious login")
            ],
        )
        assert alert.status == "Open"
        assert alert.rule_id is None

    def test_severity_values(self):
        for sev in ("Critical", "High", "Medium", "Low"):
            a = Alert(
                alert_id="x",
                timestamp="2024-01-01T00:00:00Z",
                source_agent="agent",
                affected_entity="e",
                severity=sev,
            )
            assert a.severity == sev

    def test_invalid_severity_rejected(self):
        from pydantic import ValidationError

        with pytest.raises(ValidationError):
            Alert(
                alert_id="x",
                timestamp="2024-01-01T00:00:00Z",
                source_agent="agent",
                affected_entity="e",
                severity="Unknown",
            )


# ---------------------------------------------------------------------------
# Incident
# ---------------------------------------------------------------------------


class TestIncident:
    def test_default_status_open(self):
        inc = Incident(
            incident_id="i1",
            created_at="2024-01-01T00:00:00Z",
            updated_at="2024-01-01T00:00:00Z",
            severity="Critical",
            affected_entity="host-b",
            playbook_ref="playbook-1",
        )
        assert inc.status == "Open"
        assert inc.actions_taken == []

    def test_closure_fields_optional(self):
        inc = Incident(
            incident_id="i2",
            created_at="2024-01-01T00:00:00Z",
            updated_at="2024-01-01T00:00:00Z",
            severity="Low",
            affected_entity="host-c",
            playbook_ref="pb-2",
            status="Closed",
            closure_reason="False positive",
            closed_by="analyst-1",
        )
        assert inc.closure_reason == "False positive"


# ---------------------------------------------------------------------------
# IOC
# ---------------------------------------------------------------------------


class TestIOC:
    def test_valid_ioc(self):
        ioc = IOC(
            ioc_id="ioc-1",
            type="ip",
            value="192.168.1.100",
            source_feed="feed-a",
            ingested_at="2024-01-01T00:00:00Z",
            confidence=85,
        )
        assert ioc.expires_at is None
        assert ioc.tags == []

    def test_confidence_bounds(self):
        from pydantic import ValidationError

        with pytest.raises(ValidationError):
            IOC(
                ioc_id="x",
                type="ip",
                value="1.2.3.4",
                source_feed="f",
                ingested_at="2024-01-01T00:00:00Z",
                confidence=101,  # out of range
            )


# ---------------------------------------------------------------------------
# AuditEntry
# ---------------------------------------------------------------------------


class TestAuditEntry:
    def test_valid_entry(self):
        entry = AuditEntry(
            entry_id="e1",
            sequence=1,
            timestamp="2024-01-01T00:00:00Z",
            actor="threat_hunter",
            action_type="ALERT_CREATED",
            target_entity="host-a",
            outcome="SUCCESS",
            prev_hash="0" * 64,
            entry_hash="a" * 64,
        )
        assert entry.outcome == "SUCCESS"
        assert entry.details == {}

    def test_outcome_values(self):
        for outcome in ("SUCCESS", "FAILURE", "PENDING"):
            e = AuditEntry(
                entry_id="x",
                sequence=1,
                timestamp="2024-01-01T00:00:00Z",
                actor="a",
                action_type="T",
                target_entity="e",
                outcome=outcome,
                prev_hash="0" * 64,
                entry_hash="0" * 64,
            )
            assert e.outcome == outcome


# ---------------------------------------------------------------------------
# DetectionRule
# ---------------------------------------------------------------------------


class TestDetectionRule:
    def test_valid_rule(self):
        rule = DetectionRule(
            rule_id="r1",
            format="sigma",
            name="Brute Force",
            description="Detects brute force login attempts",
            severity="High",
            cvss_score=7.5,
            playbook_ref="pb-brute-force",
            rule_body="title: Brute Force\n...",
            version=1,
            updated_at="2024-01-01T00:00:00Z",
        )
        assert rule.format == "sigma"

    def test_cvss_score_bounds(self):
        from pydantic import ValidationError

        with pytest.raises(ValidationError):
            DetectionRule(
                rule_id="r2",
                format="yara-l",
                name="Test",
                description="d",
                severity="Low",
                cvss_score=11.0,  # out of range
                playbook_ref="pb",
                rule_body="",
                version=1,
                updated_at="2024-01-01T00:00:00Z",
            )


# ---------------------------------------------------------------------------
# Heartbeat
# ---------------------------------------------------------------------------


class TestHeartbeat:
    def test_valid_heartbeat(self):
        hb = Heartbeat(
            agent_id="log-agent-1",
            agent_type="Log_Ingestion_Agent",
            timestamp="2024-01-01T00:00:00Z",
            status="healthy",
        )
        assert hb.metrics == {}

    def test_all_agent_types(self):
        for agent_type in (
            "Log_Ingestion_Agent",
            "Network_Monitor_Agent",
            "Threat_Detection_Engine",
            "Response_Agent",
        ):
            hb = Heartbeat(
                agent_id="a",
                agent_type=agent_type,
                timestamp="2024-01-01T00:00:00Z",
                status="degraded",
            )
            assert hb.agent_type == agent_type


# ---------------------------------------------------------------------------
# MockClock
# ---------------------------------------------------------------------------


class TestMockClock:
    def test_initial_time(self):
        clock = MockClock()
        assert clock.utcnow() == datetime(1970, 1, 1, tzinfo=timezone.utc)

    def test_advance(self):
        clock = MockClock()
        clock.advance(30)
        assert clock.elapsed_seconds(datetime(1970, 1, 1, tzinfo=timezone.utc)) == 30.0

    def test_set(self):
        clock = MockClock()
        t = datetime(2024, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
        clock.set(t)
        assert clock.utcnow() == t

    def test_utcnow_iso(self):
        clock = MockClock(datetime(2024, 1, 1, tzinfo=timezone.utc))
        iso = clock.utcnow_iso()
        assert "2024-01-01" in iso

    def test_naive_datetime_rejected(self):
        with pytest.raises(ValueError):
            MockClock(datetime(2024, 1, 1))  # no tzinfo

    def test_set_naive_rejected(self):
        clock = MockClock()
        with pytest.raises(ValueError):
            clock.set(datetime(2024, 1, 1))


class TestSystemClock:
    def test_returns_aware_datetime(self):
        clock = SystemClock()
        now = clock.utcnow()
        assert now.tzinfo is not None


# ---------------------------------------------------------------------------
# InMemoryBroker
# ---------------------------------------------------------------------------


class TestInMemoryBroker:
    @pytest.mark.asyncio
    async def test_publish_and_subscribe(self):
        broker = InMemoryBroker()
        received: list[bytes] = []

        async def handler(msg: bytes) -> None:
            received.append(msg)

        await broker.subscribe(TOPIC_ALERTS, handler)
        await broker.publish(TOPIC_ALERTS, b"hello")
        assert received == [b"hello"]

    @pytest.mark.asyncio
    async def test_publish_json(self):
        broker = InMemoryBroker()
        received: list[bytes] = []

        async def handler(msg: bytes) -> None:
            received.append(msg)

        await broker.subscribe(TOPIC_NORMALIZED_LOGS, handler)
        await broker.publish_json(TOPIC_NORMALIZED_LOGS, {"key": "value"})
        assert json.loads(received[0]) == {"key": "value"}

    @pytest.mark.asyncio
    async def test_multiple_subscribers(self):
        broker = InMemoryBroker()
        received_a: list[bytes] = []
        received_b: list[bytes] = []

        async def handler_a(msg: bytes) -> None:
            received_a.append(msg)

        async def handler_b(msg: bytes) -> None:
            received_b.append(msg)

        await broker.subscribe(TOPIC_HEARTBEATS, handler_a)
        await broker.subscribe(TOPIC_HEARTBEATS, handler_b)
        await broker.publish(TOPIC_HEARTBEATS, b"beat")

        assert received_a == [b"beat"]
        assert received_b == [b"beat"]

    @pytest.mark.asyncio
    async def test_no_cross_topic_delivery(self):
        broker = InMemoryBroker()
        received: list[bytes] = []

        async def handler(msg: bytes) -> None:
            received.append(msg)

        await broker.subscribe(TOPIC_ALERTS, handler)
        await broker.publish(TOPIC_INCIDENTS, b"incident-msg")
        assert received == []

    @pytest.mark.asyncio
    async def test_get_published(self):
        broker = InMemoryBroker()
        await broker.publish(TOPIC_DEAD_LETTER, b"raw1")
        await broker.publish(TOPIC_DEAD_LETTER, b"raw2")
        assert broker.get_published(TOPIC_DEAD_LETTER) == [b"raw1", b"raw2"]

    @pytest.mark.asyncio
    async def test_clear(self):
        broker = InMemoryBroker()
        await broker.publish(TOPIC_ALERTS, b"msg")
        broker.clear()
        assert broker.get_published(TOPIC_ALERTS) == []

    @pytest.mark.asyncio
    async def test_context_manager(self):
        async with InMemoryBroker() as broker:
            await broker.publish(TOPIC_IOC_UPDATES, b"ioc")
            assert broker.get_published(TOPIC_IOC_UPDATES) == [b"ioc"]

    def test_all_topic_constants_defined(self):
        expected = {
            "normalized.logs",
            "network.flows",
            "ioc.updates",
            "alerts",
            "incidents",
            "action.outcomes",
            "heartbeats",
            "dead.letter",
        }
        assert set(ALL_TOPICS) == expected

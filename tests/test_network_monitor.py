"""
Tests for the Network_Monitor_Agent components.

Covers:
  - FlowClassifier: stamps classified_at, returns ClassifiedFlow
  - AnomalyDetector.check_volume: alert when >300% baseline, no alert within
    threshold, severity bands
  - AnomalyDetector.check_port_scan: alert when >15 distinct ports in 60s
    window, no alert when <=15
  - IOCCorrelator.check_ioc_match: alert on IP match, no alert on no match,
    exactly one alert per flow
  - SensorMonitor: alert emitted within threshold, no duplicate alerts,
    record_heartbeat resets timer
  - NetworkMonitorAgent: flows_processed increments, alerts published to broker

Requirements: 2.1, 2.2, 2.3, 2.4, 2.5, 2.6, 7.1
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone

import pytest

from shared.broker import (
    TOPIC_ALERTS,
    TOPIC_HEARTBEATS,
    TOPIC_NETWORK_FLOWS,
    InMemoryBroker,
)
from shared.clock import MockClock
from shared.models import Alert, IOC, NetworkFlow

from network_monitor.anomaly_detector import AnomalyDetector, BaselineStore
from network_monitor.classifier import ClassifiedFlow, FlowClassifier
from network_monitor.ioc_correlator import IOCCorrelator
from network_monitor.sensor_monitor import SensorMonitor
from network_monitor.agent import NetworkMonitorAgent


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_T0 = datetime(2024, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
_T0_ISO = _T0.isoformat()


def _make_flow(
    flow_id: str | None = None,
    src_ip: str = "10.0.0.1",
    dst_ip: str = "10.0.0.2",
    src_port: int = 12345,
    dst_port: int = 80,
    bytes_: int = 1000,
    packets: int = 10,
    start_time: str = "2024-01-01T00:00:00+00:00",
    end_time: str = "2024-01-01T00:00:01+00:00",
    sensor_id: str = "sensor-1",
    protocol: str = "TCP",
) -> NetworkFlow:
    return NetworkFlow(
        flow_id=flow_id or str(uuid.uuid4()),
        sensor_id=sensor_id,
        protocol=protocol,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        bytes=bytes_,
        packets=packets,
        start_time=start_time,
        end_time=end_time,
    )


def _make_ioc(
    type_: str = "ip",
    value: str = "1.2.3.4",
    confidence: int = 90,
    ioc_id: str | None = None,
) -> IOC:
    return IOC(
        ioc_id=ioc_id or str(uuid.uuid4()),
        type=type_,
        value=value,
        source_feed="test-feed",
        ingested_at=_T0_ISO,
        confidence=confidence,
    )


# ---------------------------------------------------------------------------
# FlowClassifier
# ---------------------------------------------------------------------------


class TestFlowClassifier:
    def test_returns_classified_flow(self):
        clock = MockClock(_T0)
        classifier = FlowClassifier(clock=clock)
        flow = _make_flow()
        result = classifier.classify(flow)
        assert isinstance(result, ClassifiedFlow)

    def test_stamps_classified_at_from_clock(self):
        clock = MockClock(_T0)
        classifier = FlowClassifier(clock=clock)
        flow = _make_flow()
        result = classifier.classify(flow)
        assert result.classified_at == clock.utcnow_iso()

    def test_classified_at_advances_with_clock(self):
        clock = MockClock(_T0)
        classifier = FlowClassifier(clock=clock)
        flow1 = _make_flow()
        r1 = classifier.classify(flow1)
        clock.advance(3)
        flow2 = _make_flow()
        r2 = classifier.classify(flow2)
        assert r2.classified_at > r1.classified_at

    def test_default_classification_is_normal(self):
        clock = MockClock(_T0)
        classifier = FlowClassifier(clock=clock)
        result = classifier.classify(_make_flow())
        assert result.classification == "normal"

    def test_preserves_flow_fields(self):
        clock = MockClock(_T0)
        classifier = FlowClassifier(clock=clock)
        flow = _make_flow(src_ip="192.168.1.1", dst_port=443, bytes_=9999)
        result = classifier.classify(flow)
        assert result.src_ip == "192.168.1.1"
        assert result.dst_port == 443
        assert result.bytes == 9999


# ---------------------------------------------------------------------------
# AnomalyDetector — check_volume
# ---------------------------------------------------------------------------


class TestAnomalyDetectorVolume:
    def _detector(self) -> AnomalyDetector:
        return AnomalyDetector(clock=MockClock(_T0), agent_id="test-agent")

    def test_no_alert_when_no_baseline(self):
        detector = self._detector()
        store = BaselineStore()
        flow = _make_flow(bytes_=10_000)
        assert detector.check_volume("10.0.0.1", flow, store) is None

    def test_no_alert_within_threshold(self):
        detector = self._detector()
        store = BaselineStore()
        store.update("10.0.0.1", 1000)
        # 300% of 1000 = 3000 — exactly at threshold, should NOT alert
        flow = _make_flow(bytes_=3000)
        assert detector.check_volume("10.0.0.1", flow, store) is None

    def test_no_alert_below_threshold(self):
        detector = self._detector()
        store = BaselineStore()
        store.update("10.0.0.1", 1000)
        flow = _make_flow(bytes_=2000)
        assert detector.check_volume("10.0.0.1", flow, store) is None

    def test_alert_when_above_300_percent(self):
        detector = self._detector()
        store = BaselineStore()
        store.update("10.0.0.1", 1000)
        # 3001 bytes > 300% of 1000
        flow = _make_flow(bytes_=3001)
        alert = detector.check_volume("10.0.0.1", flow, store)
        assert alert is not None
        assert isinstance(alert, Alert)

    def test_severity_medium_between_300_and_500(self):
        detector = self._detector()
        store = BaselineStore()
        store.update("10.0.0.1", 1000)
        # 400% of 1000 = 4000 → Medium
        flow = _make_flow(bytes_=4000)
        alert = detector.check_volume("10.0.0.1", flow, store)
        assert alert is not None
        assert alert.severity == "Medium"

    def test_severity_high_between_500_and_1000(self):
        detector = self._detector()
        store = BaselineStore()
        store.update("10.0.0.1", 1000)
        # 700% of 1000 = 7000 → High
        flow = _make_flow(bytes_=7000)
        alert = detector.check_volume("10.0.0.1", flow, store)
        assert alert is not None
        assert alert.severity == "High"

    def test_severity_critical_above_1000(self):
        detector = self._detector()
        store = BaselineStore()
        store.update("10.0.0.1", 1000)
        # 1001% of 1000 = 10010 → Critical
        flow = _make_flow(bytes_=10_010)
        alert = detector.check_volume("10.0.0.1", flow, store)
        assert alert is not None
        assert alert.severity == "Critical"

    def test_severity_monotonically_non_decreasing(self):
        """Higher deviation must not produce lower severity."""
        detector = self._detector()
        store = BaselineStore()
        store.update("10.0.0.1", 1000)

        severities = []
        for bytes_ in [3001, 4000, 5001, 7000, 10_001]:
            flow = _make_flow(bytes_=bytes_)
            alert = detector.check_volume("10.0.0.1", flow, store)
            assert alert is not None
            severities.append(alert.severity)

        order = {"Low": 0, "Medium": 1, "High": 2, "Critical": 3}
        for i in range(len(severities) - 1):
            assert order[severities[i]] <= order[severities[i + 1]], (
                f"Severity decreased from {severities[i]} to {severities[i+1]}"
            )

    def test_alert_affected_entity_is_host(self):
        detector = self._detector()
        store = BaselineStore()
        store.update("10.0.0.1", 1000)
        flow = _make_flow(bytes_=5000)
        alert = detector.check_volume("10.0.0.1", flow, store)
        assert alert is not None
        assert alert.affected_entity == "10.0.0.1"


# ---------------------------------------------------------------------------
# AnomalyDetector — check_port_scan
# ---------------------------------------------------------------------------


class TestAnomalyDetectorPortScan:
    def _detector(self) -> AnomalyDetector:
        return AnomalyDetector(clock=MockClock(_T0), agent_id="test-agent")

    def _flows_for_ports(
        self,
        src_ip: str,
        ports: list[int],
        base_time: str = "2024-01-01T00:00:00+00:00",
    ) -> list[NetworkFlow]:
        return [
            _make_flow(src_ip=src_ip, dst_port=p, end_time=base_time)
            for p in ports
        ]

    def test_no_alert_with_empty_flows(self):
        detector = self._detector()
        assert detector.check_port_scan("10.0.0.1", []) is None

    def test_no_alert_with_15_distinct_ports(self):
        detector = self._detector()
        flows = self._flows_for_ports("10.0.0.1", list(range(1, 16)))
        assert detector.check_port_scan("10.0.0.1", flows) is None

    def test_no_alert_with_fewer_than_15_ports(self):
        detector = self._detector()
        flows = self._flows_for_ports("10.0.0.1", list(range(1, 10)))
        assert detector.check_port_scan("10.0.0.1", flows) is None

    def test_alert_with_16_distinct_ports(self):
        detector = self._detector()
        flows = self._flows_for_ports("10.0.0.1", list(range(1, 17)))
        alert = detector.check_port_scan("10.0.0.1", flows)
        assert alert is not None
        assert isinstance(alert, Alert)

    def test_alert_severity_is_high(self):
        detector = self._detector()
        flows = self._flows_for_ports("10.0.0.1", list(range(1, 20)))
        alert = detector.check_port_scan("10.0.0.1", flows)
        assert alert is not None
        assert alert.severity == "High"

    def test_alert_affected_entity_is_src_ip(self):
        detector = self._detector()
        flows = self._flows_for_ports("10.0.0.1", list(range(1, 20)))
        alert = detector.check_port_scan("10.0.0.1", flows)
        assert alert is not None
        assert alert.affected_entity == "10.0.0.1"

    def test_flows_outside_window_excluded(self):
        """Flows older than window_seconds should not count."""
        detector = self._detector()
        # 10 flows at t=0, 10 flows at t=120 (outside 60s window)
        old_flows = self._flows_for_ports(
            "10.0.0.1",
            list(range(1, 11)),
            base_time="2024-01-01T00:00:00+00:00",
        )
        recent_flows = self._flows_for_ports(
            "10.0.0.1",
            list(range(11, 21)),
            base_time="2024-01-01T00:02:00+00:00",  # 120s later
        )
        all_flows = old_flows + recent_flows
        # Only 10 recent ports in the 60s window → no alert
        alert = detector.check_port_scan("10.0.0.1", all_flows)
        assert alert is None

    def test_only_src_ip_flows_counted(self):
        """Flows from other IPs must not count toward the scan threshold."""
        detector = self._detector()
        # 16 ports from a different IP
        other_flows = self._flows_for_ports("10.0.0.99", list(range(1, 17)))
        # 5 ports from the target IP
        target_flows = self._flows_for_ports("10.0.0.1", list(range(1, 6)))
        alert = detector.check_port_scan("10.0.0.1", other_flows + target_flows)
        assert alert is None

    def test_duplicate_ports_not_double_counted(self):
        """Same port contacted multiple times counts as one distinct port."""
        detector = self._detector()
        # 16 flows but only 5 distinct ports
        flows = self._flows_for_ports("10.0.0.1", [80] * 16 + list(range(81, 85)))
        alert = detector.check_port_scan("10.0.0.1", flows)
        assert alert is None


# ---------------------------------------------------------------------------
# IOCCorrelator
# ---------------------------------------------------------------------------


class TestIOCCorrelator:
    def _correlator(self) -> IOCCorrelator:
        return IOCCorrelator(clock=MockClock(_T0), agent_id="test-agent")

    def test_no_alert_when_no_iocs(self):
        correlator = self._correlator()
        flow = _make_flow(src_ip="1.2.3.4", dst_ip="5.6.7.8")
        assert correlator.check_ioc_match(flow, []) is None

    def test_no_alert_when_no_match(self):
        correlator = self._correlator()
        flow = _make_flow(src_ip="1.2.3.4", dst_ip="5.6.7.8")
        ioc = _make_ioc(type_="ip", value="9.9.9.9")
        assert correlator.check_ioc_match(flow, [ioc]) is None

    def test_alert_on_src_ip_match(self):
        correlator = self._correlator()
        flow = _make_flow(src_ip="1.2.3.4", dst_ip="5.6.7.8")
        ioc = _make_ioc(type_="ip", value="1.2.3.4", confidence=90)
        alert = correlator.check_ioc_match(flow, [ioc])
        assert alert is not None
        assert alert.affected_entity == "1.2.3.4"

    def test_alert_on_dst_ip_match(self):
        correlator = self._correlator()
        flow = _make_flow(src_ip="1.2.3.4", dst_ip="5.6.7.8")
        ioc = _make_ioc(type_="ip", value="5.6.7.8", confidence=90)
        alert = correlator.check_ioc_match(flow, [ioc])
        assert alert is not None
        assert alert.affected_entity == "5.6.7.8"

    def test_exactly_one_alert_per_flow_first_match_wins(self):
        """When multiple IOCs match, only one alert is emitted (first match)."""
        correlator = self._correlator()
        flow = _make_flow(src_ip="1.2.3.4", dst_ip="5.6.7.8")
        ioc1 = _make_ioc(type_="ip", value="1.2.3.4", confidence=90)
        ioc2 = _make_ioc(type_="ip", value="5.6.7.8", confidence=70)
        alert = correlator.check_ioc_match(flow, [ioc1, ioc2])
        assert alert is not None
        # Only one alert returned (not two)
        assert isinstance(alert, Alert)
        # First match wins — should be src_ip
        assert alert.affected_entity == "1.2.3.4"

    def test_severity_high_for_confidence_80_plus(self):
        correlator = self._correlator()
        flow = _make_flow(src_ip="1.2.3.4")
        ioc = _make_ioc(value="1.2.3.4", confidence=80)
        alert = correlator.check_ioc_match(flow, [ioc])
        assert alert is not None
        assert alert.severity == "High"

    def test_severity_medium_for_confidence_50_to_79(self):
        correlator = self._correlator()
        flow = _make_flow(src_ip="1.2.3.4")
        ioc = _make_ioc(value="1.2.3.4", confidence=65)
        alert = correlator.check_ioc_match(flow, [ioc])
        assert alert is not None
        assert alert.severity == "Medium"

    def test_severity_low_for_confidence_below_50(self):
        correlator = self._correlator()
        flow = _make_flow(src_ip="1.2.3.4")
        ioc = _make_ioc(value="1.2.3.4", confidence=30)
        alert = correlator.check_ioc_match(flow, [ioc])
        assert alert is not None
        assert alert.severity == "Low"

    def test_domain_ioc_match(self):
        """Domain IOCs should match against flow fields containing the domain."""
        correlator = self._correlator()
        # Use a flow where src_ip happens to contain a domain-like string
        # In practice, domain matching is against string fields in the flow
        flow = _make_flow(src_ip="malicious.example.com", dst_ip="5.6.7.8")
        ioc = _make_ioc(type_="domain", value="malicious.example.com", confidence=90)
        alert = correlator.check_ioc_match(flow, [ioc])
        assert alert is not None

    def test_non_ip_non_domain_ioc_not_matched(self):
        """Hash and URL IOCs are not matched by this correlator."""
        correlator = self._correlator()
        flow = _make_flow(src_ip="1.2.3.4", dst_ip="5.6.7.8")
        ioc = _make_ioc(type_="hash", value="1.2.3.4")
        # hash type should not match even if value looks like an IP
        alert = correlator.check_ioc_match(flow, [ioc])
        assert alert is None


# ---------------------------------------------------------------------------
# SensorMonitor
# ---------------------------------------------------------------------------


class TestSensorMonitor:
    def _monitor(
        self, threshold: float = 30.0
    ) -> tuple[SensorMonitor, MockClock]:
        clock = MockClock(_T0)
        monitor = SensorMonitor(
            clock=clock,
            agent_id="test-agent",
            failure_threshold_seconds=threshold,
        )
        return monitor, clock

    def test_no_alert_before_threshold(self):
        monitor, clock = self._monitor(threshold=30.0)
        monitor.register_sensor("sensor-1")
        clock.advance(29)
        alerts = monitor.check_failures()
        assert alerts == []

    def test_alert_emitted_after_threshold(self):
        monitor, clock = self._monitor(threshold=30.0)
        monitor.register_sensor("sensor-1")
        clock.advance(31)
        alerts = monitor.check_failures()
        assert len(alerts) == 1
        assert alerts[0].affected_entity == "sensor-1"
        assert alerts[0].severity == "High"

    def test_no_duplicate_alerts_for_same_failure(self):
        """check_failures must not re-emit an alert for the same outage."""
        monitor, clock = self._monitor(threshold=30.0)
        monitor.register_sensor("sensor-1")
        clock.advance(31)
        alerts1 = monitor.check_failures()
        clock.advance(10)
        alerts2 = monitor.check_failures()
        assert len(alerts1) == 1
        assert len(alerts2) == 0  # no duplicate

    def test_record_heartbeat_resets_timer(self):
        """After a heartbeat, the failure timer resets."""
        monitor, clock = self._monitor(threshold=30.0)
        monitor.register_sensor("sensor-1")
        clock.advance(25)
        monitor.record_heartbeat("sensor-1")
        clock.advance(25)  # only 25s since last heartbeat
        alerts = monitor.check_failures()
        assert alerts == []

    def test_record_heartbeat_clears_alerted_state(self):
        """A heartbeat after a failure allows a new alert on next failure."""
        monitor, clock = self._monitor(threshold=30.0)
        monitor.register_sensor("sensor-1")
        clock.advance(31)
        alerts1 = monitor.check_failures()
        assert len(alerts1) == 1

        # Sensor recovers
        monitor.record_heartbeat("sensor-1")
        clock.advance(31)
        alerts2 = monitor.check_failures()
        assert len(alerts2) == 1  # new alert for new failure episode

    def test_multiple_sensors_independent(self):
        monitor, clock = self._monitor(threshold=30.0)
        monitor.register_sensor("sensor-1")
        monitor.register_sensor("sensor-2")
        clock.advance(31)
        alerts = monitor.check_failures()
        assert len(alerts) == 2
        entities = {a.affected_entity for a in alerts}
        assert entities == {"sensor-1", "sensor-2"}

    def test_get_sensor_ids(self):
        monitor, _ = self._monitor()
        monitor.register_sensor("s1")
        monitor.register_sensor("s2")
        ids = monitor.get_sensor_ids()
        assert set(ids) == {"s1", "s2"}

    def test_alert_within_30s_of_last_heartbeat(self):
        """Requirement 2.5: alert must be emittable within 30s of last heartbeat."""
        monitor, clock = self._monitor(threshold=30.0)
        monitor.register_sensor("sensor-1")
        # Advance exactly to threshold + 1 second
        clock.advance(31)
        alerts = monitor.check_failures()
        assert len(alerts) == 1


# ---------------------------------------------------------------------------
# NetworkMonitorAgent
# ---------------------------------------------------------------------------


class TestNetworkMonitorAgent:
    def _make_agent(self) -> tuple[NetworkMonitorAgent, InMemoryBroker, MockClock]:
        broker = InMemoryBroker()
        clock = MockClock(_T0)
        agent = NetworkMonitorAgent(broker=broker, clock=clock)
        return agent, broker, clock

    @pytest.mark.asyncio
    async def test_flows_processed_increments(self):
        agent, broker, _ = self._make_agent()
        flow = _make_flow()
        assert agent.flows_processed == 0
        await agent.process_flow(flow)
        assert agent.flows_processed == 1

    @pytest.mark.asyncio
    async def test_flows_processed_increments_multiple(self):
        agent, broker, _ = self._make_agent()
        for _ in range(5):
            await agent.process_flow(_make_flow())
        assert agent.flows_processed == 5

    @pytest.mark.asyncio
    async def test_classified_flow_published_to_network_flows(self):
        agent, broker, _ = self._make_agent()
        flow = _make_flow()
        await agent.process_flow(flow)
        msgs = broker.get_published(TOPIC_NETWORK_FLOWS)
        assert len(msgs) == 1
        # Should be a valid ClassifiedFlow
        data = json.loads(msgs[0])
        assert data["flow_id"] == flow.flow_id
        assert data["classified_at"] is not None

    @pytest.mark.asyncio
    async def test_ioc_match_alert_published_to_broker(self):
        agent, broker, _ = self._make_agent()
        # Inject an IOC matching the flow's src_ip
        ioc = _make_ioc(type_="ip", value="10.0.0.1", confidence=90)
        agent._iocs = [ioc]
        flow = _make_flow(src_ip="10.0.0.1")
        await agent.process_flow(flow)
        alerts = broker.get_published(TOPIC_ALERTS)
        assert len(alerts) >= 1
        alert_data = json.loads(alerts[0])
        assert alert_data["affected_entity"] == "10.0.0.1"

    @pytest.mark.asyncio
    async def test_alerts_generated_counter_increments(self):
        agent, broker, _ = self._make_agent()
        ioc = _make_ioc(type_="ip", value="10.0.0.1", confidence=90)
        agent._iocs = [ioc]
        flow = _make_flow(src_ip="10.0.0.1")
        assert agent.alerts_generated == 0
        await agent.process_flow(flow)
        assert agent.alerts_generated >= 1

    @pytest.mark.asyncio
    async def test_no_alert_for_clean_flow(self):
        agent, broker, _ = self._make_agent()
        # No IOCs, no anomaly (first flow, no baseline yet)
        flow = _make_flow(src_ip="10.0.0.1", bytes_=100)
        await agent.process_flow(flow)
        alerts = broker.get_published(TOPIC_ALERTS)
        assert len(alerts) == 0

    @pytest.mark.asyncio
    async def test_ioc_update_subscription_updates_ioc_list(self):
        agent, broker, _ = self._make_agent()
        ioc = _make_ioc(type_="ip", value="9.9.9.9", confidence=85)
        msg = ioc.model_dump_json().encode()
        await agent._handle_ioc_update(msg)
        assert any(i.value == "9.9.9.9" for i in agent._iocs)

    @pytest.mark.asyncio
    async def test_emit_heartbeat_publishes_to_heartbeats_topic(self):
        from shared.models import Heartbeat
        agent, broker, _ = self._make_agent()
        await agent._emit_heartbeat()
        msgs = broker.get_published(TOPIC_HEARTBEATS)
        assert len(msgs) == 1
        hb = Heartbeat.model_validate_json(msgs[0])
        assert hb.agent_type == "Network_Monitor_Agent"
        assert hb.agent_id == agent._agent_id

    @pytest.mark.asyncio
    async def test_volume_anomaly_alert_published(self):
        """Volume anomaly should produce an alert when baseline is exceeded."""
        agent, broker, _ = self._make_agent()
        # Establish a baseline by processing a small flow
        # BaselineStore uses EMA; seed with a known value directly
        agent._baseline_store.update("10.0.0.1", 1000)
        # Now send a flow with bytes >> 300% of baseline
        flow = _make_flow(src_ip="10.0.0.1", bytes_=10_000)
        await agent.process_flow(flow)
        alerts = broker.get_published(TOPIC_ALERTS)
        assert len(alerts) >= 1
        descriptions = [json.loads(a)["anomaly_description"] for a in alerts]
        assert any("Volume anomaly" in d for d in descriptions)

    @pytest.mark.asyncio
    async def test_initial_state(self):
        agent, _, _ = self._make_agent()
        assert agent.flows_processed == 0
        assert agent.alerts_generated == 0
        assert agent._iocs == []

"""
Network_Monitor_Agent — main agent loop.

Subscribes to ioc.updates, processes network flows, runs anomaly detection
and IOC correlation, publishes alerts and classified flows, and emits a
heartbeat every 15 seconds.

Requirements: 2.1, 7.1
"""

from __future__ import annotations

import asyncio
import json
import logging
import uuid

from shared.broker import (
    AbstractBroker,
    TOPIC_ALERTS,
    TOPIC_HEARTBEATS,
    TOPIC_IOC_UPDATES,
    TOPIC_NETWORK_FLOWS,
)
from shared.clock import AbstractClock, SystemClock
from shared.models import Alert, Heartbeat, IOC, NetworkFlow

from network_monitor.anomaly_detector import AnomalyDetector, BaselineStore
from network_monitor.classifier import FlowClassifier
from network_monitor.ioc_correlator import IOCCorrelator
from network_monitor.sensor_monitor import SensorMonitor

logger = logging.getLogger(__name__)

_HEARTBEAT_INTERVAL = 15  # seconds
_SENSOR_CHECK_INTERVAL = 5  # seconds


class NetworkMonitorAgent:
    """
    Main agent class for the Network_Monitor_Agent.

    Parameters
    ----------
    broker:
        Message broker for publishing and subscribing to topics.
    clock:
        Injectable clock for timestamps and SLA measurement.
    agent_id:
        Unique identifier for this agent instance.
    """

    def __init__(
        self,
        broker: AbstractBroker,
        clock: AbstractClock | None = None,
        agent_id: str = "network-monitor-agent-1",
    ) -> None:
        self._broker = broker
        self._clock = clock or SystemClock()
        self._agent_id = agent_id

        # Internal components
        self._classifier = FlowClassifier(clock=self._clock)
        self._anomaly_detector = AnomalyDetector(clock=self._clock, agent_id=agent_id)
        self._ioc_correlator = IOCCorrelator(clock=self._clock, agent_id=agent_id)
        self._sensor_monitor = SensorMonitor(clock=self._clock, agent_id=agent_id)
        self._baseline_store = BaselineStore()

        # Active IOC list (updated via ioc.updates subscription)
        self._iocs: list[IOC] = []

        # Metrics
        self.flows_processed: int = 0
        self.alerts_generated: int = 0

        self._running: bool = False

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    async def run(self) -> None:
        """
        Start the agent:
          - Subscribe to ioc.updates
          - Start heartbeat loop (15s)
          - Start sensor check loop
        """
        self._running = True

        # Subscribe to IOC updates
        await self._broker.subscribe(TOPIC_IOC_UPDATES, self._handle_ioc_update)

        # Background tasks
        heartbeat_task = asyncio.create_task(self._heartbeat_loop())
        sensor_task = asyncio.create_task(self._sensor_check_loop())

        try:
            # Keep running until stopped
            while self._running:
                await asyncio.sleep(1)
        finally:
            heartbeat_task.cancel()
            sensor_task.cancel()
            for t in (heartbeat_task, sensor_task):
                try:
                    await t
                except asyncio.CancelledError:
                    pass

    async def stop(self) -> None:
        """Signal the agent to stop."""
        self._running = False

    # ------------------------------------------------------------------
    # Flow processing
    # ------------------------------------------------------------------

    async def process_flow(self, flow: NetworkFlow) -> None:
        """
        Process a single NetworkFlow:
          1. Classify the flow
          2. Run volume anomaly check
          3. Run port scan check (using a single-flow window)
          4. Run IOC correlation
          5. Publish any alerts to the alerts topic
          6. Publish the classified flow to network.flows
          7. Update baseline store
        """
        # 1. Classify
        classified = self._classifier.classify(flow)
        self.flows_processed += 1

        # 2. Volume anomaly check (before updating baseline so we compare
        #    against the pre-existing baseline, not the current flow)
        volume_alert = self._anomaly_detector.check_volume(
            flow.src_ip, flow, self._baseline_store
        )

        # Update baseline with this flow's bytes (after anomaly check)
        self._baseline_store.update(flow.src_ip, flow.bytes)
        if volume_alert:
            await self._publish_alert(volume_alert)

        # 3. Port scan check (single-flow window — callers can pass richer windows)
        port_scan_alert = self._anomaly_detector.check_port_scan(
            flow.src_ip, [flow]
        )
        if port_scan_alert:
            await self._publish_alert(port_scan_alert)

        # 4. IOC correlation
        ioc_alert = self._ioc_correlator.check_ioc_match(flow, self._iocs)
        if ioc_alert:
            await self._publish_alert(ioc_alert)

        # 5. Publish classified flow
        await self._broker.publish(
            TOPIC_NETWORK_FLOWS, classified.model_dump_json().encode()
        )

    # ------------------------------------------------------------------
    # IOC update handler
    # ------------------------------------------------------------------

    async def _handle_ioc_update(self, message: bytes) -> None:
        """Handle an incoming IOC update message."""
        try:
            data = json.loads(message)
            ioc = IOC.model_validate(data)
            # Simple upsert: replace existing IOC with same ioc_id or append
            self._iocs = [i for i in self._iocs if i.ioc_id != ioc.ioc_id]
            self._iocs.append(ioc)
            logger.debug("IOC updated: %s (%s=%s)", ioc.ioc_id, ioc.type, ioc.value)
        except Exception as exc:  # noqa: BLE001
            logger.warning("Failed to process IOC update: %s", exc)

    # ------------------------------------------------------------------
    # Alert publishing
    # ------------------------------------------------------------------

    async def _publish_alert(self, alert: Alert) -> None:
        self.alerts_generated += 1
        await self._broker.publish(TOPIC_ALERTS, alert.model_dump_json().encode())

    # ------------------------------------------------------------------
    # Heartbeat
    # ------------------------------------------------------------------

    async def _heartbeat_loop(self) -> None:
        """Emit a heartbeat every 15 seconds."""
        while True:
            await asyncio.sleep(_HEARTBEAT_INTERVAL)
            await self._emit_heartbeat()

    async def _emit_heartbeat(self) -> None:
        hb = Heartbeat(
            agent_id=self._agent_id,
            agent_type="Network_Monitor_Agent",
            timestamp=self._clock.utcnow_iso(),
            status="healthy",
            metrics={
                "flows_processed": float(self.flows_processed),
                "alerts_generated": float(self.alerts_generated),
            },
        )
        await self._broker.publish(TOPIC_HEARTBEATS, hb.model_dump_json().encode())

    # ------------------------------------------------------------------
    # Sensor check loop
    # ------------------------------------------------------------------

    async def _sensor_check_loop(self) -> None:
        """Periodically check for sensor failures and publish alerts."""
        while True:
            await asyncio.sleep(_SENSOR_CHECK_INTERVAL)
            alerts = self._sensor_monitor.check_failures()
            for alert in alerts:
                await self._publish_alert(alert)

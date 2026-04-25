"""
Sensor heartbeat monitor for the Network_Monitor_Agent.

Tracks last-seen heartbeat per sensor and emits sensor-failure alerts when
a sensor exceeds the failure threshold without a heartbeat.

Requirements: 2.5
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Optional

from shared.clock import AbstractClock, SystemClock
from shared.models import Alert, Evidence


class SensorMonitor:
    """
    Monitors network sensor liveness via heartbeat timestamps.

    Parameters
    ----------
    clock:
        Injectable clock for recording heartbeats and measuring elapsed time.
    agent_id:
        Source agent identifier embedded in produced alerts.
    failure_threshold_seconds:
        How long (in seconds) a sensor can go without a heartbeat before a
        failure alert is emitted.  Defaults to 30.0 s (Requirement 2.5).
    """

    def __init__(
        self,
        clock: AbstractClock | None = None,
        agent_id: str = "network-monitor-agent-1",
        failure_threshold_seconds: float = 30.0,
    ) -> None:
        self._clock = clock or SystemClock()
        self._agent_id = agent_id
        self._threshold = failure_threshold_seconds

        # sensor_id → last heartbeat datetime
        self._last_heartbeat: dict[str, datetime] = {}
        # sensor_id → whether a failure alert has already been emitted
        self._alerted: set[str] = set()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def register_sensor(self, sensor_id: str) -> None:
        """
        Register *sensor_id* and initialise its last heartbeat to now.

        Calling register_sensor on an already-registered sensor resets its
        heartbeat time and clears any outstanding failure alert state.
        """
        self._last_heartbeat[sensor_id] = self._clock.utcnow()
        self._alerted.discard(sensor_id)

    def record_heartbeat(self, sensor_id: str) -> None:
        """
        Record the current clock time as the last heartbeat for *sensor_id*.

        Also clears any outstanding failure-alert state so that a recovered
        sensor can trigger a new alert if it fails again later.
        """
        self._last_heartbeat[sensor_id] = self._clock.utcnow()
        self._alerted.discard(sensor_id)

    def check_failures(self) -> list[Alert]:
        """
        Check all registered sensors for missed heartbeats.

        For each sensor whose elapsed time since last heartbeat exceeds the
        threshold, emit a sensor-failure Alert (severity "High") — but only
        once per failure episode (no duplicate alerts for the same outage).

        Returns the list of newly emitted alerts.
        """
        alerts: list[Alert] = []
        now = self._clock.utcnow()

        for sensor_id, last_hb in self._last_heartbeat.items():
            elapsed = (now - last_hb).total_seconds()
            if elapsed > self._threshold and sensor_id not in self._alerted:
                self._alerted.add(sensor_id)
                alerts.append(self._make_failure_alert(sensor_id, elapsed))

        return alerts

    def get_sensor_ids(self) -> list[str]:
        """Return the list of all registered sensor IDs."""
        return list(self._last_heartbeat.keys())

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _make_failure_alert(self, sensor_id: str, elapsed: float) -> Alert:
        return Alert(
            alert_id=str(uuid.uuid4()),
            timestamp=self._clock.utcnow_iso(),
            source_agent=self._agent_id,
            affected_entity=sensor_id,
            anomaly_description=(
                f"Sensor {sensor_id!r} has not reported for {elapsed:.1f}s "
                f"(threshold {self._threshold}s)"
            ),
            severity="High",
            evidence=[
                Evidence(
                    type="log",
                    ref_id=sensor_id,
                    description=f"No heartbeat received for {elapsed:.1f}s",
                )
            ],
            playbook_ref="playbook/sensor-failure",
        )

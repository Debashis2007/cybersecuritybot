"""
Log_Ingestion_Agent — main ingestion loop.

Polls each enabled source, normalizes logs, publishes to ``normalized.logs``,
routes parse failures to ``dead.letter``, emits source-unavailability alerts,
and sends a heartbeat every 15 seconds.

Requirements: 1.4, 1.5, 7.1
"""

from __future__ import annotations

import asyncio
import json
import logging
import uuid
from typing import Any

from shared.broker import (
    AbstractBroker,
    TOPIC_ALERTS,
    TOPIC_DEAD_LETTER,
    TOPIC_HEARTBEATS,
    TOPIC_NORMALIZED_LOGS,
)
from shared.clock import AbstractClock, SystemClock
from shared.models import Alert, Evidence, Heartbeat

from log_ingestion.normalizer import NormalizationPipeline, ParseError, RawLog
from log_ingestion.source_registry import LogSourceConfig, SourceRegistry

logger = logging.getLogger(__name__)

_HEARTBEAT_INTERVAL = 15  # seconds
_POLL_INTERVAL = 1  # seconds between full source sweeps


class LogIngestionAgent:
    """
    Main agent class for the Log_Ingestion_Agent.

    Parameters
    ----------
    registry:
        Source configuration registry.
    pipeline:
        Normalization pipeline.
    broker:
        Message broker for publishing events.
    clock:
        Injectable clock for ``ingested_at`` stamping and heartbeat timestamps.
    agent_id:
        Unique identifier for this agent instance.
    """

    def __init__(
        self,
        registry: SourceRegistry,
        pipeline: NormalizationPipeline,
        broker: AbstractBroker,
        clock: AbstractClock | None = None,
        agent_id: str = "log-ingestion-agent-1",
    ) -> None:
        self._registry = registry
        self._pipeline = pipeline
        self._broker = broker
        self._clock = clock or SystemClock()
        self._agent_id = agent_id

        self.parsing_failure_count: int = 0
        self.source_unavailability_count: int = 0
        self.events_processed: int = 0
        self._last_poll_had_errors: bool = False
        self._running: bool = False

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    async def run(self) -> None:
        """Main loop: poll sources, normalize, publish. Runs until ``stop()``."""
        self._running = True
        heartbeat_task = asyncio.create_task(self._heartbeat_loop())
        try:
            while self._running:
                await self._poll_all_sources()
                await asyncio.sleep(_POLL_INTERVAL)
        finally:
            heartbeat_task.cancel()
            try:
                await heartbeat_task
            except asyncio.CancelledError:
                pass

    async def stop(self) -> None:
        """Signal the agent to stop after the current poll cycle."""
        self._running = False

    # ------------------------------------------------------------------
    # Polling
    # ------------------------------------------------------------------

    async def _poll_all_sources(self) -> None:
        had_errors = False
        for source in self._registry.list_sources():
            if not source.enabled:
                continue
            try:
                raw_logs = await self._fetch_from_source(source)
                for raw in raw_logs:
                    await self._process_raw(raw)
            except Exception as exc:  # noqa: BLE001
                had_errors = True
                logger.warning("Source %s unavailable: %s", source.source_id, exc)
                await self._emit_source_unavailability_alert(source, str(exc))
                self.source_unavailability_count += 1
        self._last_poll_had_errors = had_errors

    async def _fetch_from_source(self, source: LogSourceConfig) -> list[RawLog]:
        """
        Fetch raw logs from a source.

        In production this would open a TCP/UDP socket or call a cloud API.
        The base implementation returns an empty list (no-op); real adapters
        override this by subclassing or injecting a fetch callable.
        """
        return []

    async def _process_raw(self, raw: RawLog) -> None:
        """Normalize one raw log and publish to the appropriate topic."""
        result = self._pipeline.normalize(raw)
        if isinstance(result, ParseError):
            self.parsing_failure_count += 1
            await self._broker.publish(TOPIC_DEAD_LETTER, result.raw_bytes)
            logger.debug(
                "Parse failure for source %s: %s", result.source_id, result.reason
            )
        else:
            self.events_processed += 1
            await self._broker.publish(
                TOPIC_NORMALIZED_LOGS, result.model_dump_json().encode()
            )

    # ------------------------------------------------------------------
    # Alerts
    # ------------------------------------------------------------------

    async def _emit_source_unavailability_alert(
        self, source: LogSourceConfig, reason: str
    ) -> None:
        alert = Alert(
            alert_id=str(uuid.uuid4()),
            timestamp=self._clock.utcnow_iso(),
            source_agent=self._agent_id,
            affected_entity=source.host,
            anomaly_description=f"Source {source.source_id!r} unavailable: {reason}",
            severity="High",
            evidence=[
                Evidence(
                    type="log",
                    ref_id=source.source_id,
                    description=f"Source unreachable: {reason}",
                )
            ],
            playbook_ref="playbook/source-unavailability",
        )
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
        status = "degraded" if self._last_poll_had_errors else "healthy"
        hb = Heartbeat(
            agent_id=self._agent_id,
            agent_type="Log_Ingestion_Agent",
            timestamp=self._clock.utcnow_iso(),
            status=status,
            metrics={
                "events_processed": float(self.events_processed),
                "queue_depth": 0.0,
            },
        )
        await self._broker.publish(TOPIC_HEARTBEATS, hb.model_dump_json().encode())

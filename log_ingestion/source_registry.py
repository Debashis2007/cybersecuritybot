"""
Source configuration registry for the Log_Ingestion_Agent.

Manages the set of active log sources. Sources are registered via
``add_source()`` and must be ready to start polling within 60 seconds
(SLA per Requirement 1.2).

Requirements: 1.1, 1.2
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


class LogSourceConfig(BaseModel):
    """Configuration for a single log source."""

    source_id: str = Field(..., description="Unique identifier for this source")
    source_type: Literal["syslog", "windows_event", "cloud_audit", "application"]
    host: str
    port: int
    poll_interval_seconds: float = Field(5.0, description="Polling interval in seconds")
    enabled: bool = True


class SourceRegistry:
    """
    Registry of configured log sources.

    Sources added via ``add_source()`` are immediately available for polling.
    The SLA guarantee (first normalized log within 60 s) is enforced by the
    ingestion loop in ``LogIngestionAgent``, which starts polling as soon as
    a source appears in this registry.
    """

    def __init__(self) -> None:
        self._sources: dict[str, LogSourceConfig] = {}

    def add_source(self, config: LogSourceConfig) -> None:
        """Register a log source. Replaces any existing config with the same source_id."""
        self._sources[config.source_id] = config

    def remove_source(self, source_id: str) -> None:
        """Deregister a log source. No-op if source_id is not registered."""
        self._sources.pop(source_id, None)

    def list_sources(self) -> list[LogSourceConfig]:
        """Return all registered log source configurations."""
        return list(self._sources.values())

    def get_source(self, source_id: str) -> LogSourceConfig | None:
        """Return the config for *source_id*, or None if not registered."""
        return self._sources.get(source_id)

"""
Shared Pydantic data models for the Cybersecurity Threat Hunting Agents platform.

All inter-agent messages are typed using these models.
"""

from __future__ import annotations

from typing import Any, Literal, Optional

from pydantic import BaseModel, Field


# ---------------------------------------------------------------------------
# Supporting sub-models
# ---------------------------------------------------------------------------


class Evidence(BaseModel):
    """A single piece of evidence attached to an Alert."""

    type: Literal["log", "flow", "ioc_match", "baseline_deviation"]
    ref_id: str = Field(..., description="ID of the source log / flow / IOC")
    description: str


class ActionRecord(BaseModel):
    """Record of a single response action taken as part of an Incident."""

    action_type: str
    target_entity: str
    outcome: str
    timestamp: str = Field(..., description="ISO 8601 UTC")


# ---------------------------------------------------------------------------
# Primary data models
# ---------------------------------------------------------------------------


class NormalizedLog(BaseModel):
    """
    A log event that has been normalized into the common schema by the
    Log_Ingestion_Agent.

    Requirements: 1.1, 1.3
    """

    log_id: str = Field(..., description="UUID")
    source_id: str = Field(..., description="Configured source identifier")
    source_type: Literal["syslog", "windows_event", "cloud_audit", "application"]
    timestamp: str = Field(..., description="ISO 8601 UTC — event generation time")
    host: str
    user: Optional[str] = None
    event_type: str = Field(..., description="Normalized event category")
    raw_message: str
    fields: dict[str, Any] = Field(
        default_factory=dict,
        description="Source-specific parsed fields",
    )
    ingested_at: str = Field(
        ..., description="ISO 8601 UTC — used to measure ingestion lag"
    )


class NetworkFlow(BaseModel):
    """
    A classified network flow record produced by the Network_Monitor_Agent.

    Requirements: 2.1, 2.4
    """

    flow_id: str
    sensor_id: str
    protocol: str = Field(..., description="TCP | UDP | ICMP or other protocol string")
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    bytes: int
    packets: int
    start_time: str = Field(..., description="ISO 8601 UTC")
    end_time: str = Field(..., description="ISO 8601 UTC")
    classified_at: Optional[str] = Field(
        None,
        description="Set by Network_Monitor_Agent after classification; ISO 8601 UTC",
    )


class Alert(BaseModel):
    """
    A structured record produced when a potential threat is identified.

    Requirements: 3.4, 3.6
    """

    alert_id: str = Field(..., description="UUID")
    timestamp: str = Field(..., description="ISO 8601 UTC")
    source_agent: str = Field(..., description="Agent that generated the alert")
    affected_entity: str = Field(..., description="Host, IP, user, etc.")
    rule_id: Optional[str] = Field(
        None, description="Matched Sigma/YARA-L rule ID, if applicable"
    )
    anomaly_description: Optional[str] = None
    severity: Literal["Critical", "High", "Medium", "Low"]
    evidence: list[Evidence] = Field(default_factory=list)
    playbook_ref: Optional[str] = Field(
        None, description="Reference to recommended playbook"
    )
    status: Literal["Open", "Correlated", "Closed"] = "Open"


class Incident(BaseModel):
    """
    A confirmed or high-confidence threat event managed by the Threat_Hunter.

    Requirements: 6.2, 6.3, 6.4
    """

    incident_id: str = Field(..., description="UUID")
    created_at: str = Field(..., description="ISO 8601 UTC")
    updated_at: str = Field(..., description="ISO 8601 UTC")
    status: Literal["Open", "Investigating", "Contained", "Closed"] = "Open"
    severity: Literal["Critical", "High", "Medium", "Low"]
    source_alerts: list[str] = Field(
        default_factory=list, description="alert_ids that contributed"
    )
    affected_entity: str
    assigned_analyst: Optional[str] = None
    playbook_ref: str
    actions_taken: list[ActionRecord] = Field(default_factory=list)
    closure_reason: Optional[str] = Field(
        None, description="Required when status = Closed"
    )
    closed_by: Optional[str] = Field(
        None, description="Analyst ID; required when status = Closed"
    )


class IOC(BaseModel):
    """
    Indicator of Compromise sourced from STIX/TAXII feeds.

    Requirements: 5.1, 5.3, 5.4
    """

    ioc_id: str = Field(..., description="UUID")
    type: Literal["ip", "domain", "hash", "url"]
    value: str
    source_feed: str
    ingested_at: str = Field(..., description="ISO 8601 UTC")
    expires_at: Optional[str] = Field(
        None, description="ISO 8601 UTC — None means no expiry"
    )
    confidence: int = Field(..., ge=0, le=100, description="Confidence score 0–100")
    tags: list[str] = Field(default_factory=list)


class AuditEntry(BaseModel):
    """
    An append-only, tamper-evident audit log entry.

    Requirements: 8.1, 8.2, 8.3
    """

    entry_id: str = Field(..., description="UUID, monotonically ordered")
    sequence: int = Field(..., description="Monotonically increasing integer")
    timestamp: str = Field(..., description="ISO 8601 UTC")
    actor: str = Field(..., description="Agent ID or analyst ID")
    action_type: str = Field(
        ...,
        description="e.g. ALERT_CREATED, INCIDENT_TRANSITIONED, IP_BLOCKED",
    )
    target_entity: str
    outcome: Literal["SUCCESS", "FAILURE", "PENDING"]
    details: dict[str, Any] = Field(default_factory=dict)
    prev_hash: str = Field(
        ..., description="SHA-256 of previous entry's canonical JSON"
    )
    entry_hash: str = Field(
        ...,
        description="SHA-256 of this entry's canonical JSON (excluding entry_hash field)",
    )


class DetectionRule(BaseModel):
    """
    A Sigma or YARA-L detection rule loaded into the Threat_Detection_Engine.

    Requirements: 3.1, 3.5
    """

    rule_id: str
    format: Literal["sigma", "yara-l"]
    name: str
    description: str
    severity: Literal["Critical", "High", "Medium", "Low"]
    cvss_score: float = Field(..., ge=0.0, le=10.0)
    playbook_ref: str
    rule_body: str = Field(..., description="Raw Sigma YAML or YARA-L text")
    version: int = Field(..., ge=1)
    updated_at: str = Field(..., description="ISO 8601 UTC")


class Heartbeat(BaseModel):
    """
    A 15-second liveness signal emitted by every sub-agent.

    Requirements: 7.1
    """

    agent_id: str
    agent_type: Literal[
        "Log_Ingestion_Agent",
        "Network_Monitor_Agent",
        "Threat_Detection_Engine",
        "Response_Agent",
    ]
    timestamp: str = Field(..., description="ISO 8601 UTC")
    status: Literal["healthy", "degraded"]
    metrics: dict[str, float] = Field(
        default_factory=dict,
        description="e.g. events_processed, queue_depth",
    )

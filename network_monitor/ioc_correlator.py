"""
IOC correlator for the Network_Monitor_Agent.

Matches network flows against active IOCs (IP and domain types) and emits
exactly one alert per matching flow (first match wins).

Requirements: 2.6
"""

from __future__ import annotations

import uuid
from typing import Optional

from shared.clock import AbstractClock, SystemClock
from shared.models import Alert, Evidence, IOC, NetworkFlow


class IOCCorrelator:
    """
    Correlates network flows against a list of IOCs.

    Parameters
    ----------
    clock:
        Injectable clock for alert timestamps.
    agent_id:
        Source agent identifier embedded in produced alerts.
    """

    def __init__(
        self,
        clock: AbstractClock | None = None,
        agent_id: str = "network-monitor-agent-1",
    ) -> None:
        self._clock = clock or SystemClock()
        self._agent_id = agent_id

    def check_ioc_match(
        self,
        flow: NetworkFlow,
        iocs: list[IOC],
    ) -> Optional[Alert]:
        """
        Match *flow* against *iocs*.

        Checks:
          - flow.src_ip and flow.dst_ip against IOCs of type "ip"
          - Any domain present in flow fields against IOCs of type "domain"

        Emits exactly one alert per matching flow (first match wins).
        Returns None if no match.

        Severity is derived from IOC confidence:
          ≥80 → "High"
          ≥50 → "Medium"
          else → "Low"
        """
        for ioc in iocs:
            matched_entity: Optional[str] = None

            if ioc.type == "ip":
                if flow.src_ip == ioc.value:
                    matched_entity = flow.src_ip
                elif flow.dst_ip == ioc.value:
                    matched_entity = flow.dst_ip

            elif ioc.type == "domain":
                # Check all string fields in the flow for domain matches
                flow_data = flow.model_dump()
                for val in flow_data.values():
                    if isinstance(val, str) and ioc.value in val:
                        matched_entity = val
                        break

            if matched_entity is not None:
                severity = _confidence_to_severity(ioc.confidence)
                return Alert(
                    alert_id=str(uuid.uuid4()),
                    timestamp=self._clock.utcnow_iso(),
                    source_agent=self._agent_id,
                    affected_entity=matched_entity,
                    anomaly_description=(
                        f"IOC match: {matched_entity} matches {ioc.type} IOC "
                        f"{ioc.ioc_id} (confidence {ioc.confidence})"
                    ),
                    severity=severity,
                    evidence=[
                        Evidence(
                            type="ioc_match",
                            ref_id=ioc.ioc_id,
                            description=(
                                f"{ioc.type.upper()} {matched_entity} matched "
                                f"IOC value {ioc.value}"
                            ),
                        )
                    ],
                    playbook_ref="playbook/ioc-match",
                )

        return None


def _confidence_to_severity(confidence: int) -> str:
    if confidence >= 80:
        return "High"
    if confidence >= 50:
        return "Medium"
    return "Low"

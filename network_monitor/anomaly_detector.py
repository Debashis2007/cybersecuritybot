"""
Volume anomaly detector and port-scan detector for the Network_Monitor_Agent.

Requirements: 2.2, 2.3, 2.6
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Optional

from shared.clock import AbstractClock, SystemClock
from shared.models import Alert, Evidence, IOC, NetworkFlow


# ---------------------------------------------------------------------------
# Baseline store
# ---------------------------------------------------------------------------


class BaselineStore:
    """
    Stores a per-host rolling average of observed bytes.

    update() incorporates a new observation using an exponential moving
    average (alpha=0.3) so that the baseline adapts over time without
    requiring unbounded storage.
    """

    _ALPHA = 0.3  # EMA smoothing factor

    def __init__(self) -> None:
        self._baselines: dict[str, float] = {}

    def update(self, host: str, bytes_observed: int) -> None:
        """Incorporate *bytes_observed* into the rolling average for *host*."""
        if host not in self._baselines:
            self._baselines[host] = float(bytes_observed)
        else:
            prev = self._baselines[host]
            self._baselines[host] = self._ALPHA * bytes_observed + (1 - self._ALPHA) * prev

    def get_baseline(self, host: str) -> Optional[float]:
        """Return the current baseline for *host*, or None if not established."""
        return self._baselines.get(host)


# ---------------------------------------------------------------------------
# Anomaly detector
# ---------------------------------------------------------------------------


class AnomalyDetector:
    """
    Detects volume anomalies, port scans, and IOC matches in network flows.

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

    # ------------------------------------------------------------------
    # Volume anomaly
    # ------------------------------------------------------------------

    def check_volume(
        self,
        host: str,
        flow: NetworkFlow,
        baseline_store: BaselineStore,
    ) -> Optional[Alert]:
        """
        Return an Alert when flow.bytes exceeds 3× the stored baseline.

        Severity bands:
          >300% and ≤500%  → "Medium"
          >500% and ≤1000% → "High"
          >1000%           → "Critical"

        Returns None when no baseline exists or traffic is within threshold.
        """
        baseline = baseline_store.get_baseline(host)
        if baseline is None or baseline <= 0:
            return None

        ratio = flow.bytes / baseline  # e.g. 4.0 = 400%
        pct = ratio * 100  # percentage of baseline

        if pct <= 300:
            return None

        if pct <= 500:
            severity = "Medium"
        elif pct <= 1000:
            severity = "High"
        else:
            severity = "Critical"

        return Alert(
            alert_id=str(uuid.uuid4()),
            timestamp=self._clock.utcnow_iso(),
            source_agent=self._agent_id,
            affected_entity=host,
            anomaly_description=(
                f"Volume anomaly: {flow.bytes} bytes is {pct:.0f}% of baseline "
                f"({baseline:.0f} bytes) for host {host}"
            ),
            severity=severity,
            evidence=[
                Evidence(
                    type="baseline_deviation",
                    ref_id=flow.flow_id,
                    description=f"Observed {flow.bytes} bytes vs baseline {baseline:.0f}",
                )
            ],
            playbook_ref="playbook/volume-anomaly",
        )

    # ------------------------------------------------------------------
    # Port scan
    # ------------------------------------------------------------------

    def check_port_scan(
        self,
        src_ip: str,
        recent_flows: list[NetworkFlow],
        window_seconds: float = 60.0,
    ) -> Optional[Alert]:
        """
        Return an Alert (severity "High") when *src_ip* contacted more than
        15 distinct destination ports within *window_seconds* of the most
        recent flow's end_time.

        Returns None when ≤15 distinct ports or no flows provided.
        """
        if not recent_flows:
            return None

        # Find the most recent end_time
        def _parse_dt(s: str) -> datetime:
            dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt

        latest_end = max(_parse_dt(f.end_time) for f in recent_flows)
        cutoff = latest_end.timestamp() - window_seconds

        distinct_ports: set[int] = set()
        for flow in recent_flows:
            if flow.src_ip != src_ip:
                continue
            end_ts = _parse_dt(flow.end_time).timestamp()
            if end_ts >= cutoff:
                distinct_ports.add(flow.dst_port)

        if len(distinct_ports) <= 15:
            return None

        return Alert(
            alert_id=str(uuid.uuid4()),
            timestamp=self._clock.utcnow_iso(),
            source_agent=self._agent_id,
            affected_entity=src_ip,
            anomaly_description=(
                f"Port scan detected: {src_ip} contacted {len(distinct_ports)} "
                f"distinct ports within {window_seconds}s window"
            ),
            severity="High",
            evidence=[
                Evidence(
                    type="flow",
                    ref_id=src_ip,
                    description=f"Distinct destination ports: {sorted(distinct_ports)}",
                )
            ],
            playbook_ref="playbook/port-scan",
        )

    # ------------------------------------------------------------------
    # IOC match
    # ------------------------------------------------------------------

    def check_ioc_match(
        self,
        flow: NetworkFlow,
        iocs: list[IOC],
    ) -> Optional[Alert]:
        """
        Return an Alert when flow.src_ip or flow.dst_ip matches an IOC of
        type "ip".

        Severity is derived from IOC confidence:
          ≥80 → "High"
          ≥50 → "Medium"
          else → "Low"

        First match wins; returns None if no match.
        """
        ip_iocs = [i for i in iocs if i.type == "ip"]
        for ioc in ip_iocs:
            if flow.src_ip == ioc.value or flow.dst_ip == ioc.value:
                if ioc.confidence >= 80:
                    severity = "High"
                elif ioc.confidence >= 50:
                    severity = "Medium"
                else:
                    severity = "Low"

                matched_ip = flow.src_ip if flow.src_ip == ioc.value else flow.dst_ip
                return Alert(
                    alert_id=str(uuid.uuid4()),
                    timestamp=self._clock.utcnow_iso(),
                    source_agent=self._agent_id,
                    affected_entity=matched_ip,
                    anomaly_description=(
                        f"IOC match: {matched_ip} matches IOC {ioc.ioc_id} "
                        f"(confidence {ioc.confidence})"
                    ),
                    severity=severity,
                    evidence=[
                        Evidence(
                            type="ioc_match",
                            ref_id=ioc.ioc_id,
                            description=f"IP {matched_ip} matched IOC value {ioc.value}",
                        )
                    ],
                    playbook_ref="playbook/ioc-match",
                )
        return None

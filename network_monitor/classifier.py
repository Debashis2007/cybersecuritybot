"""
Flow classifier for the Network_Monitor_Agent.

Stamps classified_at from the injected clock and assigns a classification
label to each NetworkFlow.

Requirements: 2.1, 2.4
"""

from __future__ import annotations

from typing import Literal

from shared.clock import AbstractClock, SystemClock
from shared.models import NetworkFlow


class ClassifiedFlow(NetworkFlow):
    """
    A NetworkFlow that has been classified by the Network_Monitor_Agent.

    Extends NetworkFlow with a classification label and a classified_at
    timestamp (ISO 8601 UTC) stamped by the injected clock.
    """

    classification: Literal["normal", "suspicious", "malicious"] = "normal"
    # classified_at is inherited from NetworkFlow (Optional[str]) but we
    # always populate it here.


class FlowClassifier:
    """
    Classifies NetworkFlow records.

    The classify() method must complete within 5 seconds (enforced by the
    caller via the clock abstraction — the stamp itself is instantaneous).

    Parameters
    ----------
    clock:
        Injectable clock used to stamp classified_at.
    """

    def __init__(self, clock: AbstractClock | None = None) -> None:
        self._clock = clock or SystemClock()

    def classify(self, flow: NetworkFlow) -> ClassifiedFlow:
        """
        Classify *flow* and return a ClassifiedFlow.

        Stamps classified_at from the injected clock.  Real ML classification
        is out of scope; all flows are classified as "normal" by default.
        """
        data = flow.model_dump()
        data.pop("classified_at", None)
        return ClassifiedFlow(
            **data,
            classification="normal",
            classified_at=self._clock.utcnow_iso(),
        )

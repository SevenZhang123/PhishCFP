"""Return types for the SECD detector."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class DetectionResult:
    """Credential predictions, actual dispatched steps and their supporting trajectory."""

    predicted_elements: list[dict] = field(default_factory=list)
    steps_taken: int = 0
    endpoint_page: Any = field(default=None, repr=False, compare=False)
    trajectory: list[dict] = field(default_factory=list)
    metadata: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        """Serialize method outputs while keeping the live browser handle in memory."""
        return {
            "predicted_elements": self.predicted_elements,
            "steps_taken": self.steps_taken,
            "trajectory": self.trajectory,
            "metadata": self.metadata,
        }

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any
@dataclass(frozen=True)
class PollResult:
    check_id: str
    status: str
    value: Any
    duration_ms: float
    error: str | None = None
class Poller(ABC):
    @abstractmethod
    def execute(self, config: dict[str, Any]) -> PollResult: ...

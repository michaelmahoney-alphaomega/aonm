from dataclasses import dataclass
from typing import Any, Callable
@dataclass(frozen=True)
class Event:
    name: str
    payload: dict[str, Any]
EventHandler = Callable[[Event], None]
class EventBus:
    def subscribe(self, event_name: str, handler: EventHandler) -> None: raise NotImplementedError
    def unsubscribe(self, event_name: str, handler: EventHandler) -> None: raise NotImplementedError
    def publish(self, event: Event) -> None: raise NotImplementedError

from typing import Protocol
from network_monitor.models import ElectionContext, Message, ZoneMembership
class ElectionStore(Protocol):
    def load_election_state(self) -> ElectionContext: ...
    def save_election_state(self, state: ElectionContext) -> None: ...
class LocalStore:
    def __init__(self, database_path: str): self.database_path = database_path
    def open(self) -> None: raise NotImplementedError
    def close(self) -> None: raise NotImplementedError
    def enqueue_message(self, message: Message) -> None: raise NotImplementedError
    def get_pending_messages(self, limit: int = 100) -> list[Message]: raise NotImplementedError
    def acknowledge_message(self, message_id: str) -> None: raise NotImplementedError
    def load_election_state(self) -> ElectionContext: raise NotImplementedError
    def save_election_state(self, state: ElectionContext) -> None: raise NotImplementedError
    def load_membership(self) -> ZoneMembership: raise NotImplementedError
    def save_membership(self, membership: ZoneMembership) -> None: raise NotImplementedError
    def get_queue_depth(self) -> int: raise NotImplementedError

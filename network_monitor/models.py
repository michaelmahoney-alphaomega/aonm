from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Any

class NodeState(Enum):
    STARTING = auto()
    RUNNING = auto()
    DEGRADED = auto()
    STOPPING = auto()
    STOPPED = auto()

class ZoneRole(Enum):
    MEMBER = auto()
    CANDIDATE = auto()
    CONTROLLER = auto()

class ElectionState(Enum):
    IDLE = auto()
    DISCOVERING = auto()
    ELECTING = auto()
    HUNG = auto()
    BACKOFF = auto()
    DEGRADED = auto()

class MessageType(Enum):
    HELLO = auto()
    HEARTBEAT = auto()
    DISCOVER_CONTROLLER = auto()
    CONTROLLER_ANNOUNCEMENT = auto()
    REQUEST_VOTE = auto()
    VOTE_RESPONSE = auto()
    HEARTBEAT_RESPONSE = auto()
    METRIC = auto()
    ACK = auto()

@dataclass(frozen=True)
class NodeIdentity:
    node_id: str
    zone_id: str

@dataclass(frozen=True)
class MemberInfo:
    node_id: str
    address: str
    port: int
    can_vote: bool
    can_control: bool
    priority: int = 0
    def __post_init__(self):
        if self.can_control and not self.can_vote:
            raise ValueError('Controller candidates must be voters')

@dataclass(frozen=True)
class ZoneMembership:
    zone_id: str
    version: int
    members: tuple[MemberInfo, ...]
    @property
    def quorum_size(self) -> int:
        return sum(m.can_vote for m in self.members) // 2 + 1

@dataclass(frozen=True)
class ControllerInfo:
    node_id: str
    term: int
    zone_token: str

@dataclass(frozen=True)
class Message:
    message_id: str
    message_type: MessageType
    source_node: str
    destination_node: str | None
    payload: dict[str, Any]
    term: int | None = None

@dataclass
class ElectionContext:
    term: int = 0
    voted_for: str | None = None
    state: ElectionState = ElectionState.IDLE
    votes_received: set[str] = field(default_factory=set)
    failed_attempts: int = 0

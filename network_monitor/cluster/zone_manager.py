from network_monitor.core.lifecycle import ManagedService
from network_monitor.models import NodeIdentity, ZoneMembership, ZoneRole, ElectionContext, ControllerInfo, Message
from network_monitor.storage.local_store import LocalStore
from network_monitor.network.transport import TransportManager
class ZoneManager(ManagedService):
    def __init__(self, identity: NodeIdentity, membership: ZoneMembership, transport: TransportManager, store: LocalStore):
        self.identity, self.membership, self.transport, self.store = identity, membership, transport, store
        self.role = ZoneRole.MEMBER
        self.election = ElectionContext()
        self.controller: ControllerInfo | None = None
    def start(self) -> None: raise NotImplementedError
    def stop(self) -> None: raise NotImplementedError
    def is_healthy(self) -> bool: raise NotImplementedError
    def discover_controller(self) -> None: raise NotImplementedError
    def start_election(self) -> None: raise NotImplementedError
    def request_votes(self) -> None: raise NotImplementedError
    def handle_vote_request(self, message: Message) -> None: raise NotImplementedError
    def handle_vote_response(self, message: Message) -> None: raise NotImplementedError
    def handle_heartbeat(self, message: Message) -> None: raise NotImplementedError
    def handle_election_timeout(self) -> None: raise NotImplementedError
    def become_controller(self) -> None: raise NotImplementedError
    def step_down(self, new_term: int) -> None: raise NotImplementedError
    def get_controller(self) -> ControllerInfo | None: return self.controller
    def get_role(self) -> ZoneRole: return self.role

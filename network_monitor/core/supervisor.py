from network_monitor.models import NodeIdentity, NodeState, ZoneRole
from network_monitor.core.lifecycle import ManagedService
class NodeSupervisor:
    def __init__(self, identity: NodeIdentity, services: dict[str, ManagedService], max_workers: int = 20):
        self.identity, self.services, self.max_workers = identity, services, max_workers
        self.state = NodeState.STOPPED
    def start(self) -> None: raise NotImplementedError
    def stop(self) -> None: raise NotImplementedError
    def run(self) -> None: raise NotImplementedError
    def restart_service(self, name: str) -> None: raise NotImplementedError
    def get_service(self, name: str) -> ManagedService: return self.services[name]
    def get_health(self) -> dict[str, bool]: return {n: s.is_healthy() for n, s in self.services.items()}
    def on_role_changed(self, old_role: ZoneRole, new_role: ZoneRole) -> None: raise NotImplementedError

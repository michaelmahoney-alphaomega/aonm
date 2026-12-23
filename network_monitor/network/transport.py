from typing import Callable
from network_monitor.core.lifecycle import ManagedService
from network_monitor.models import NodeIdentity, MemberInfo, Message, MessageType
MessageHandler = Callable[[Message], None]
class TransportManager(ManagedService):
    def __init__(self, identity: NodeIdentity, bind_address: str, bind_port: int):
        self.identity, self.bind_address, self.bind_port = identity, bind_address, bind_port
    def start(self) -> None: raise NotImplementedError
    def stop(self) -> None: raise NotImplementedError
    def is_healthy(self) -> bool: raise NotImplementedError
    def connect(self, member: MemberInfo) -> None: raise NotImplementedError
    def disconnect(self, node_id: str) -> None: raise NotImplementedError
    def send(self, node_id: str, message: Message) -> None: raise NotImplementedError
    def broadcast(self, message: Message, voters_only: bool = False) -> None: raise NotImplementedError
    def register_handler(self, message_type: MessageType, handler: MessageHandler) -> None: raise NotImplementedError
    def get_connected_nodes(self) -> set[str]: raise NotImplementedError

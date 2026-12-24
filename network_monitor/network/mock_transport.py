"""Deterministic, in-memory transport for testing distributed zone behavior.

No sockets, TLS, identities, or real time. Delivery occurs only when the test calls
network.deliver_next()/drain(). Link partitions are directional; partition() blocks
both directions. Messages are copied on send to avoid accidental mutation.
"""
from __future__ import annotations
from collections import deque
from copy import deepcopy
from dataclasses import dataclass
from typing import Callable

from network_monitor.models import NodeIdentity, MemberInfo, Message, MessageType
from network_monitor.network.transport import TransportManager, MessageHandler

@dataclass(frozen=True)
class DeliveryRecord:
    sender: str
    recipient: str
    message_type: MessageType
    delivered: bool
    reason: str

class MockNetwork:
    def __init__(self, *, max_pending: int = 100_000):
        if max_pending < 1: raise ValueError('max_pending must be positive')
        self.max_pending = max_pending
        self.nodes: dict[str, MockTransportManager] = {}
        self._pending: deque[tuple[str, str, Message]] = deque()
        self._blocked: set[tuple[str, str]] = set()
        self.history: list[DeliveryRecord] = []
        self.sent_count = 0

    def register(self, node: 'MockTransportManager') -> None:
        name = node.identity.node_id
        if name in self.nodes and self.nodes[name] is not node:
            raise ValueError(f'Duplicate node ID: {name}')
        self.nodes[name] = node

    def unregister(self, node: 'MockTransportManager') -> None:
        if self.nodes.get(node.identity.node_id) is node:
            del self.nodes[node.identity.node_id]

    def block(self, sender: str, recipient: str) -> None:
        self._blocked.add((sender, recipient))

    def unblock(self, sender: str, recipient: str) -> None:
        self._blocked.discard((sender, recipient))

    def partition(self, group_a: set[str], group_b: set[str]) -> None:
        if group_a & group_b: raise ValueError('Partition groups overlap')
        for a in group_a:
            for b in group_b:
                self.block(a,b)
                self.block(b,a)

    def heal(self) -> None:
        self._blocked.clear()

    def send(self, sender: str, recipient: str, message: Message) -> None:
        if message.source_node != sender:
            raise ValueError('Message source does not match sender')
        if message.destination_node not in (None, recipient):
            raise ValueError('Message destination mismatch')
        if len(self._pending) >= self.max_pending:
            raise OverflowError('Mock network queue full')
        self._pending.append((sender, recipient, deepcopy(message)))
        self.sent_count += 1

    @property
    def pending_count(self) -> int:
        return len(self._pending)

    def deliver_next(self) -> bool:
        """Process exactly one queued delivery; returns False if queue is empty."""
        if not self._pending: return False
        sender, recipient, message = self._pending.popleft()
        source = self.nodes.get(sender)
        target = self.nodes.get(recipient)
        if (sender,recipient) in self._blocked:
            reason = 'partitioned'
        elif source is None or not source.is_healthy():
            reason = 'sender_offline'
        elif target is None or not target.is_healthy():
            reason = 'recipient_offline'
        elif source.identity.zone_id != target.identity.zone_id:
            reason = 'different_zone'
        else:
            reason = 'delivered'
        ok = reason == 'delivered'
        self.history.append(DeliveryRecord(sender,recipient,message.message_type,ok,reason))
        if ok:
            target._receive(message)
        return True

    def drain(self, *, max_steps: int = 10_000) -> int:
        """Deliver queued traffic FIFO. Bound prevents infinite message feedback."""
        if max_steps < 1: raise ValueError('max_steps must be positive')
        count = 0
        while self._pending and count < max_steps:
            self.deliver_next()
            count += 1
        if self._pending:
            raise RuntimeError(f'Mock network did not quiesce within {max_steps} deliveries')
        return count

    def clear_pending(self) -> None:
        self._pending.clear()

class MockTransportManager(TransportManager):
    """TransportManager-compatible in-memory endpoint, driven by MockNetwork."""
    def __init__(self, identity: NodeIdentity, network: MockNetwork,
                 bind_address: str = '127.0.0.1', bind_port: int = 8500):
        super().__init__(identity, bind_address, bind_port)
        self.network = network
        self._running = False
        self._handlers: dict[MessageType, Callable[[Message], None]] = {}
        self.received: list[Message] = []

    def start(self) -> None:
        if self._running: return
        self.network.register(self)
        self._running = True

    def stop(self) -> None:
        self._running = False
        self.network.unregister(self)

    def is_healthy(self) -> bool:
        return self._running

    def connect(self, member: MemberInfo) -> None:
        if not self._running: raise RuntimeError('Transport not started')
        # No real connection exists; discovery/availability is controlled by MockNetwork.
        if member.node_id not in self.network.nodes:
            raise ConnectionError(f'Node {member.node_id} is unavailable')

    def disconnect(self, node_id: str) -> None:
        # Stateless simulated transport; use network.block() to simulate disconnection.
        pass

    def send(self, node_id: str, message: Message) -> None:
        if not self._running: raise RuntimeError('Transport not started')
        self.network.send(self.identity.node_id, node_id, message)

    def broadcast(self, message: Message, voters_only: bool = False) -> None:
        """Send to registered same-zone nodes. Voting filter requires explicit voter map.

        ZoneManager already selects voter recipients itself; to avoid implicit
        authorization, this generic broadcast rejects voters_only=True.
        """
        if voters_only:
            raise ValueError('Voting broadcast requires explicit authorized recipient list')
        for node_id, node in tuple(self.network.nodes.items()):
            if node_id != self.identity.node_id and node.identity.zone_id == self.identity.zone_id:
                from dataclasses import replace
                self.send(node_id, replace(message, destination_node=node_id))

    def register_handler(self, message_type: MessageType, handler: MessageHandler) -> None:
        self._handlers[message_type] = handler

    def get_connected_nodes(self) -> set[str]:
        return {name for name, node in self.network.nodes.items()
                if name != self.identity.node_id and node.is_healthy()
                and node.identity.zone_id == self.identity.zone_id
                and (self.identity.node_id,name) not in self.network._blocked
                and (name,self.identity.node_id) not in self.network._blocked}

    def _receive(self, message: Message) -> None:
        if not self._running: return
        self.received.append(deepcopy(message))
        handler = self._handlers.get(message.message_type)
        if handler is not None:
            handler(deepcopy(message))

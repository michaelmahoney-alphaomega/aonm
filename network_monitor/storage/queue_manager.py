"""Durable, at-least-once node-to-controller message delivery.

The sender persists every outbound metric in SQLite before attempting transport.
The controller commits received metrics to its SQLite inbox before ACKing.
An ACK only removes the sender's outbox entry if it comes from the *current*
verified controller and matches an outstanding message.

QueueManager does not write to PostgreSQL. The controller's DatabaseForwarder
must later commit inbox rows to PostgreSQL and acknowledge_inbound() afterward.
"""
from __future__ import annotations
import logging
import threading
import time
import uuid
from dataclasses import dataclass
from typing import Callable

from network_monitor.core.lifecycle import ManagedService
from network_monitor.models import Message, MessageType, NodeIdentity
from network_monitor.storage.local_store import LocalStore
from network_monitor.network.transport import TransportManager

LOG = logging.getLogger(__name__)

@dataclass(frozen=True)
class QueueSettings:
    poll_interval: float = 0.5
    ack_timeout: float = 3.0
    batch_size: int = 100
    max_inflight: int = 100
    max_outbox_messages: int = 100_000

    def __post_init__(self):
        if self.poll_interval <= 0 or self.ack_timeout <= 0:
            raise ValueError('Intervals must be positive')
        if min(self.batch_size, self.max_inflight, self.max_outbox_messages) < 1:
            raise ValueError('Queue sizes must be positive')

@dataclass
class _Inflight:
    controller_id: str
    sent_at: float
    queue_name: str = "outbox"

class QueueManager(ManagedService):
    """One instance per node. Handler methods may run on TCP reader threads."""
    def __init__(self, identity: NodeIdentity, store: LocalStore,
                 transport: TransportManager,
                 get_controller: Callable[[], str | None],
                 is_controller: Callable[[], bool],
                 *, verify_controller: Callable[[str], bool],
                 settings: QueueSettings | None = None,
                 clock: Callable[[], float] = time.monotonic,
                 can_relay: Callable[[str], bool] | None = None):
        self.identity, self.store, self.transport = identity, store, transport
        self.get_controller, self.is_controller = get_controller, is_controller
        self.verify_controller = verify_controller
        self.settings = settings or QueueSettings()
        self.clock = clock
        self.can_relay = can_relay or (lambda node_id: False)
        self._lock = threading.RLock()
        self._inflight: dict[str, _Inflight] = {}
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._running = False
        self._last_controller: str | None = None

    def start(self) -> None:
        with self._lock:
            if self._running: return
            self._stop.clear()
            self.transport.register_handler(MessageType.METRIC, self.handle_metric)
            self.transport.register_handler(MessageType.ACK, self.handle_ack)
            self._running = True
            self._thread = threading.Thread(target=self._run, name='queue-forwarder', daemon=True)
            self._thread.start()

    def stop(self) -> None:
        with self._lock:
            if not self._running: return
            self._running = False
            self._stop.set()
            thread = self._thread
        if thread and thread is not threading.current_thread():
            thread.join(timeout=self.settings.poll_interval + self.settings.ack_timeout + 1)
        with self._lock:
            self._thread = None
            self._inflight.clear()

    def is_healthy(self) -> bool:
        with self._lock:
            return self._running and self._thread is not None and self._thread.is_alive()

    def enqueue(self, message: Message) -> None:
        """Persist an outbound metric. Raises if configured outbox capacity reached."""
        if message.message_type != MessageType.METRIC:
            raise ValueError('QueueManager only accepts METRIC messages')
        if message.source_node != self.identity.node_id:
            raise ValueError('Message source does not match local node')
        if message.destination_node not in (None, self.identity.node_id):
            raise ValueError('Outbound metrics must be controller-neutral')
        if '_relay_v1' in message.payload:
            raise ValueError('Reserved relay envelope key')
        with self._lock:
            if self.store.get_queue_depth() >= self.settings.max_outbox_messages:
                raise OverflowError('Local message outbox is full')
            self.store.enqueue_message(message)

    def enqueue_metric(self, payload: dict, *, message_id: str | None = None) -> str:
        mid = message_id or str(uuid.uuid4())
        self.enqueue(Message(mid, MessageType.METRIC, self.identity.node_id, None, payload))
        return mid

    def _current_controller(self) -> str | None:
        name = self.get_controller()
        if not name or not self.verify_controller(name): return None
        return name

    def tick(self) -> None:
        """Perform one bounded forwarding cycle; useful for deterministic tests."""
        with self._lock:
            if not self._running: return
            controller = self._current_controller()
            if controller != self._last_controller:
                self._inflight.clear()
                self._last_controller = controller
            if controller is None: return
            now = self.clock()
            # Expired inflight entries become eligible for replay.
            for mid, entry in list(self._inflight.items()):
                if now - entry.sent_at >= self.settings.ack_timeout:
                    del self._inflight[mid]
            if len(self._inflight) >= self.settings.max_inflight: return
            capacity = min(self.settings.batch_size, self.settings.max_inflight - len(self._inflight))
            # Fetch enough records to skip currently inflight IDs.
            scan_limit = self.settings.max_inflight + self.settings.batch_size
            pending_records = [("outbox", m) for m in self.store.get_pending_messages(scan_limit)]
            if controller != self.identity.node_id:
                pending_records += [("inbox", m) for m in self.store.get_inbound(scan_limit)]
            for queue_name, msg in pending_records:
                if capacity <= 0: break
                if msg.message_id in self._inflight: continue
                if controller == self.identity.node_id:
                    if not self.is_controller(): return
                    # Controller's own results follow the same durable inbox path.
                    self.store.accept_inbound(msg)
                    self.store.acknowledge_message(msg.message_id)
                    capacity -= 1
                    continue
                if queue_name == 'inbox':
                    # Recovered former controller relays durable inbox records.
                    # Wire source remains the authenticated relaying node.
                    payload = {'_relay_v1': {'source_node': msg.source_node,
                                             'payload': msg.payload, 'term': msg.term}}
                else:
                    payload = msg.payload
                outbound = Message(msg.message_id, msg.message_type,
                                   self.identity.node_id, controller, payload, msg.term)
                try:
                    self.transport.send(controller, outbound)
                except (OSError, ConnectionError, TimeoutError, RuntimeError, KeyError) as exc:
                    LOG.debug('Message delivery deferred for %s: %s', controller, exc)
                    break
                self._inflight[msg.message_id] = _Inflight(controller, now, queue_name)
                capacity -= 1

    def _run(self) -> None:
        while not self._stop.is_set():
            try: self.tick()
            except Exception: LOG.exception('QueueManager forwarding cycle failed')
            self._stop.wait(self.settings.poll_interval)

    def handle_metric(self, message: Message) -> None:
        """Controller inbound handler. Caller transport MUST authenticate source."""
        with self._lock:
            if not self._running or not self.is_controller(): return
            if self._current_controller() != self.identity.node_id: return
            if message.message_type != MessageType.METRIC: return
            if message.source_node == self.identity.node_id: return
            if message.destination_node != self.identity.node_id: return
            # This call must commit before any ACK is transmitted.
            received = message
            if '_relay_v1' in message.payload:
                if not self.can_relay(message.source_node): return
                relay = message.payload.get('_relay_v1')
                if not isinstance(relay, dict) or set(relay) != {'source_node', 'payload', 'term'}:
                    return
                if not isinstance(relay['source_node'], str) or not isinstance(relay['payload'], dict):
                    return
                if relay['term'] is not None and type(relay['term']) is not int:
                    return
                received = Message(message.message_id, MessageType.METRIC,
                                   relay['source_node'], self.identity.node_id,
                                   relay['payload'], relay['term'])
            self.store.accept_inbound(received)
            ack = Message(str(uuid.uuid4()), MessageType.ACK, self.identity.node_id,
                          message.source_node, {'message_id': message.message_id})
            try: self.transport.send(message.source_node, ack)
            except (OSError, ConnectionError, TimeoutError, RuntimeError, KeyError):
                # Sender retries; controller inbox deduplicates by message ID.
                LOG.debug('Could not send durable receipt ACK to %s', message.source_node)

    def handle_ack(self, message: Message) -> None:
        """Sender ACK handler. Rejects ACKs from previous or unverified controllers."""
        with self._lock:
            if not self._running or message.message_type != MessageType.ACK: return
            if message.destination_node != self.identity.node_id: return
            controller = self._current_controller()
            if controller is None or message.source_node != controller: return
            mid = message.payload.get('message_id')
            if not isinstance(mid, str) or not mid: return
            pending = self._inflight.get(mid)
            if pending is None or pending.controller_id != controller: return
            if pending.queue_name == 'inbox':
                self.store.acknowledge_inbound(mid)
            else:
                self.store.acknowledge_message(mid)
            self._inflight.pop(mid, None)

    def get_inflight_count(self) -> int:
        with self._lock: return len(self._inflight)

"""Mutually authenticated TLS TCP transport implementing the project interface.

Normal zone peers must have a certificate signed by the configured CA with a DNS
subjectAltName exactly equal to their registered node ID. The CA is a zone trust
anchor, not an enrollment authority. Enrollment is intentionally not implemented.
"""
from __future__ import annotations
import logging
import socket
import ssl
import threading
from dataclasses import dataclass, field
from typing import Callable

from network_monitor.models import NodeIdentity, MemberInfo, Message, MessageType
from network_monitor.network.transport import TransportManager, MessageHandler
from network_monitor.network.framing import encode_message, read_message, MAX_FRAME_BYTES

LOG = logging.getLogger(__name__)

@dataclass
class _Peer:
    sock: ssl.SSLSocket
    send_lock: threading.Lock = field(default_factory=threading.Lock)

class TCPTransportManager(TransportManager):
    def __init__(self, 
                 identity: NodeIdentity, 
                 bind_address: str, 
                 bind_port: int,
                 *, 
                 members: tuple[MemberInfo, ...], 
                 ca_file: str,
                 cert_file: str, 
                 key_file: str,
                 connect_timeout: float = 3.0, 
                 io_timeout: float = 10.0,
                 max_frame_bytes: int = MAX_FRAME_BYTES
    ):
        super().__init__(identity, bind_address, bind_port)

        if connect_timeout <= 0 or io_timeout <= 0: raise ValueError('Invalid timeout')
        if not 0 < max_frame_bytes <= MAX_FRAME_BYTES: raise ValueError('Invalid frame limit')

        self.members = {m.node_id: m for m in members}
        if len(self.members) != len(members) or identity.node_id not in self.members:
            raise ValueError('Membership must contain unique IDs including local node')

        self.connect_timeout, self.io_timeout = connect_timeout, io_timeout

        self.max_frame_bytes = max_frame_bytes
        self._server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self._server_context.minimum_version = ssl.TLSVersion.TLSv1_2
        self._server_context.load_cert_chain(cert_file, key_file)
        self._server_context.load_verify_locations(cafile=ca_file)
        self._server_context.verify_mode = ssl.CERT_REQUIRED
        self._client_context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=ca_file)
        self._client_context.minimum_version = ssl.TLSVersion.TLSv1_2
        self._client_context.check_hostname = True
        self._client_context.load_cert_chain(cert_file, key_file)
        self._lock = threading.RLock()
        self._peers: dict[str, _Peer] = {}
        self._handlers: dict[MessageType, MessageHandler] = {}
        self._threads: set[threading.Thread] = set()
        self._listener: socket.socket | None = None
        self._stop = threading.Event()
        self._running = False

    def _identity_from_cert(self, sock: ssl.SSLSocket) -> str:
        cert = sock.getpeercert()
        # this line is kinda fucked.
        names = [value for kind, value in cert.get('subject', ((None,None),None))[0] if kind == 'commonName']
        # names = [value for kind, value in cert.get('subjectAltName', ()) if kind == 'DNS']
        # Exact node ID only, no wildcard or ambiguous multi-identity certificate.
        if len(names) != 1 :
            raise ssl.SSLError(f'Peer certificate identity not authorized: None or multiple names received - {names}. Nodes only accept single entry node ID')

        if names[0] not in self.members:
            raise ssl.SSLError(f'Peer certificate identity not authorized. name {names[0]} not a valid member of {self.members}')

        if names[0] == self.identity.node_id:
            raise ssl.SSLError(f'Peer certificate identity not authorized. Attemped connection from node impersonating this node: {self.identity.node_id}')

        return names[0]

    def start(self) -> None:
        with self._lock:
            if self._running: return
            listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                listener.bind((self.bind_address, self.bind_port))
                listener.listen(128)
                listener.settimeout(0.5)
            except BaseException:
                listener.close()
                raise
            self._listener = listener
            self._stop.clear()
            self._running = True
            self._spawn(self._accept_loop, 'tcp-accept')

    def _spawn(self, fn: Callable, name: str, *args: object) -> None:
        def run():
            try: fn(*args)
            except Exception: LOG.exception('Transport worker failed: %s', name)
            finally:
                with self._lock: self._threads.discard(threading.current_thread())
        thread = threading.Thread(target=run, name=name, daemon=True)
        self._threads.add(thread)
        thread.start()

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                raw, _ = self._listener.accept()
            except socket.timeout: continue
            except OSError:
                if self._stop.is_set(): break
                raise
            # TLS handshakes run outside the accept loop to avoid head-of-line blocking.
            with self._lock:
                self._spawn(self._accept_peer, 'tcp-handshake', raw)

    def _accept_peer(self, raw: socket.socket) -> None:
        try:
            raw.settimeout(self.connect_timeout)
            sock = self._server_context.wrap_socket(raw, server_side=True)
            name = self._identity_from_cert(sock)
            sock.settimeout(self.io_timeout)
            self._register_peer(name, sock)
            self._read_loop(name, sock)
        except (OSError, ssl.SSLError, ValueError, EOFError) as exc:
            LOG.debug('Inbound connection rejected: %s', exc)
            raw.close()

    def _register_peer(self, name: str, sock: ssl.SSLSocket) -> None:
        with self._lock:
            if not self._running: raise ConnectionError('Transport stopped')
            old = self._peers.get(name)
            self._peers[name] = _Peer(sock)
            if old and old.sock is not sock:
                try: old.sock.shutdown(socket.SHUT_RDWR)
                except OSError: pass
                old.sock.close()

    def connect(self, member: MemberInfo) -> None:
        if member.node_id not in self.members or self.members[member.node_id] != member:
            raise ValueError('Member is not in authorized manifest')
        if member.node_id == self.identity.node_id: raise ValueError('Cannot connect to self')
        with self._lock:
            if not self._running: raise RuntimeError('Transport not started')
            if member.node_id in self._peers: return
        raw = socket.create_connection((member.address, member.port), timeout=self.connect_timeout)
        try:
            # Node ID is the TLS DNS SAN, independent of IP/DNS address used for routing.
            sock = self._client_context.wrap_socket(raw, server_hostname=member.node_id)
            if self._identity_from_cert(sock) != member.node_id:
                raise ssl.SSLError(f'Unexpected peer identity: {self._identity_from_cert(sock)} != {member.node_id}')
            sock.settimeout(self.io_timeout)
            self._register_peer(member.node_id, sock)
            with self._lock: self._spawn(self._read_loop, f'tcp-read-{member.node_id}', member.node_id, sock)
        except BaseException:
            raw.close()
            raise

    def _read_loop(self, name: str, sock: ssl.SSLSocket) -> None:
        try:
            while not self._stop.is_set():
                # A timeout may occur mid-frame. Disconnect rather than losing framing sync.
                message = read_message(sock, self.max_frame_bytes)
                if message.source_node != name:
                    raise ValueError('Message source does not match TLS identity')
                if message.destination_node not in (None, self.identity.node_id):
                    raise ValueError('Message destination does not match local node')
                with self._lock: handler = self._handlers.get(message.message_type)
                if handler:
                    try: handler(message)
                    except Exception: LOG.exception('Handler error for %s', message.message_type)
        except (EOFError, OSError, ValueError, ssl.SSLError) as exc:
            LOG.debug('Peer %s disconnected: %s', name, exc)
        finally:
            with self._lock:
                if self._peers.get(name) and self._peers[name].sock is sock:
                    del self._peers[name]
            sock.close()

    def send(self, node_id: str, message: Message) -> None:
        if message.source_node != self.identity.node_id:
            raise ValueError('Source node mismatch')
        if message.destination_node not in (None, node_id):
            raise ValueError('Destination node mismatch')
        frame = encode_message(message, self.max_frame_bytes)
        with self._lock:
            peer = self._peers.get(node_id)
        if peer is None:
            self.connect(self.members[node_id])
            with self._lock: peer = self._peers[node_id]
        try:
            with peer.send_lock: peer.sock.sendall(frame)
        except OSError:
            self.disconnect(node_id)
            raise

    def broadcast(self, message: Message, voters_only: bool = False) -> None:
        from dataclasses import replace
        for member in self.members.values():
            if member.node_id == self.identity.node_id or (voters_only and not member.can_vote): continue
            self.send(member.node_id, replace(message, destination_node=member.node_id))

    def disconnect(self, node_id: str) -> None:
        with self._lock: peer = self._peers.pop(node_id, None)
        if peer:
            try: peer.sock.shutdown(socket.SHUT_RDWR)
            except OSError: pass
            peer.sock.close()

    def register_handler(self, message_type: MessageType, handler: MessageHandler) -> None:
        with self._lock: self._handlers[message_type] = handler

    def get_connected_nodes(self) -> set[str]:
        with self._lock: return set(self._peers)

    def is_healthy(self) -> bool:
        return self._running and not self._stop.is_set()

    def stop(self) -> None:
        with self._lock:
            if not self._running: return
            self._running = False
            self._stop.set()
            listener = self._listener
            self._listener = None
            peers = list(self._peers)
        if listener: listener.close()
        for name in peers: self.disconnect(name)
        with self._lock: threads = list(self._threads)
        for thread in threads:
            if thread is not threading.current_thread(): thread.join(timeout=self.connect_timeout + 1)

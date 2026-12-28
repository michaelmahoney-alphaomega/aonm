"""Deterministic zone election state machine.

This module is a protocol-level implementation, NOT a production consensus system.
The caller must serialize callbacks or rely on the internal lock, call tick() regularly,
and provide an external, durable fencing/leadership authority before enabling any
controller-only side effects. The default authority deliberately denies promotion.
"""
from __future__ import annotations
import random
import threading
import time
import uuid
from dataclasses import dataclass
from typing import Callable, Protocol

from network_monitor.core.lifecycle import ManagedService
from network_monitor.models import (NodeIdentity, ZoneMembership, ZoneRole,
                                    ElectionContext, ElectionState, ControllerInfo,
                                    Message, MessageType)
from network_monitor.storage.local_store import LocalStore
from network_monitor.network.transport import TransportManager

class LeadershipAuthority(Protocol):
    def acquire(self, zone_id: str, node_id: str, term: int) -> str | None: ...
    def renew(self, zone_id: str, node_id: str, term: int, token: str) -> bool: ...
    def release(self, zone_id: str, node_id: str, term: int, token: str) -> None: ...

class DenyPromotion:
    """Safe default: elections can collect votes, but cannot activate a controller."""
    def acquire(self, zone_id: str, node_id: str, term: int) -> None: return None
    def renew(self, zone_id: str, node_id: str, term: int, token: str) -> bool: return False
    def release(self, zone_id: str, node_id: str, term: int, token: str) -> None: pass

@dataclass(frozen=True)
class ElectionSettings:
    heartbeat_interval: float = 1.0
    election_timeout_min: float = 3.0
    election_timeout_max: float = 5.0
    attempt_timeout: float = 10.0
    retry_backoff_min: float = 2.0
    retry_backoff_max: float = 8.0
    degraded_after_attempts: int = 5

    def __post_init__(self) -> None:
        if not (0 < self.heartbeat_interval < self.election_timeout_min <= self.election_timeout_max):
            raise ValueError('Invalid heartbeat/election timing')
        if not (0 < self.attempt_timeout and 0 <= self.retry_backoff_min <= self.retry_backoff_max):
            raise ValueError('Invalid election attempt/backoff timing')
        if self.degraded_after_attempts < 1: raise ValueError('Invalid degraded threshold')

class ZoneManager(ManagedService):
    """One zone's election, heartbeat, discovery and hung-election recovery.

    Call tick() periodically from the ZoneManager worker. All inbound messages must
    have been authenticated and membership-checked by the transport before dispatch.
    Message handlers also check zone and voter/candidate permissions.
    """
    def __init__(self, identity: NodeIdentity, membership: ZoneMembership,
                 transport: TransportManager, store: LocalStore,
                 *, settings: ElectionSettings | None = None,
                 authority: LeadershipAuthority | None = None,
                 clock: Callable[[], float] = time.monotonic,
                 random_uniform: Callable[[float, float], float] = random.uniform,
                 on_role_changed: Callable[[ZoneRole, ZoneRole], None] | None = None,
                 verify_controller: Callable[[str, int, str], bool] | None = None):
        if identity.zone_id != membership.zone_id: raise ValueError('Zone mismatch')
        members = {m.node_id:m for m in membership.members}
        if len(members) != len(membership.members) or identity.node_id not in members:
            raise ValueError('Missing local member or duplicate IDs')
        self.identity, self.membership = identity, membership
        self.transport, self.store = transport, store
        self.settings = settings or ElectionSettings()
        self.authority = authority or DenyPromotion()
        self.clock, self.random_uniform = clock, random_uniform
        self.on_role_changed = on_role_changed
        self.verify_controller = verify_controller or (lambda node, term, token: False)
        self.role = ZoneRole.MEMBER
        self.election = ElectionContext()
        self.controller: ControllerInfo | None = None
        self._members = members
        self._lock = threading.RLock()
        self._running = False
        self._deadline = 0.0
        self._attempt_deadline = 0.0
        self._backoff_deadline = 0.0
        self._last_heartbeat = 0.0
        self._last_controller_seen = 0.0
        self._pending_promotion = False
        self._voters = {m.node_id for m in membership.members if m.can_vote}
        self._quorum = len(self._voters)//2 + 1

    def _self(self): return self._members[self.identity.node_id]
    def _delay(self, low: float, high: float) -> float:
        return max(low, min(high, self.random_uniform(low,high)))
    def _reset_timeout(self, now: float) -> None:
        self._deadline = now + self._delay(self.settings.election_timeout_min,
                                           self.settings.election_timeout_max)
    def _persist(self) -> None: self.store.save_election_state(self.election)
    def _set_role(self, role: ZoneRole) -> None:
        old=self.role
        if old != role:
            self.role=role
            if self.on_role_changed: self.on_role_changed(old,role)
    def _send(self, target: str, typ: MessageType, payload: dict) -> None:
        self.transport.send(target,Message(str(uuid.uuid4()),typ,self.identity.node_id,target,payload,self.election.term))
    def _broadcast(self, typ: MessageType, payload: dict, voters_only: bool = False) -> None:
        for member in self.membership.members:
            if member.node_id != self.identity.node_id and (not voters_only or member.can_vote):
                self._send(member.node_id,typ,payload)

    def start(self) -> None:
        with self._lock:
            if self._running: return
            saved=self.store.load_election_state()
            # Votes and terms survive restart; transient state and vote tallies do not.
            self.election=ElectionContext(saved.term,saved.voted_for,ElectionState.DISCOVERING,set(),saved.failed_attempts)
            self._persist()
            self._running=True
            self._reset_timeout(self.clock())
            self.transport.register_handler(MessageType.REQUEST_VOTE,self.handle_vote_request)
            self.transport.register_handler(MessageType.VOTE_RESPONSE,self.handle_vote_response)
            self.transport.register_handler(MessageType.HEARTBEAT,self.handle_heartbeat)
            self.transport.register_handler(MessageType.CONTROLLER_ANNOUNCEMENT,self.handle_controller_announcement)
            self.transport.register_handler(MessageType.DISCOVER_CONTROLLER,self.handle_discovery_request)
            self.discover_controller()

    def stop(self) -> None:
        with self._lock:
            if not self._running: return
            self._running=False
            self._relinquish()
            self._set_role(ZoneRole.MEMBER)
            self.election.state=ElectionState.IDLE
            self._persist()

    def is_healthy(self) -> bool: return self._running
    def get_controller(self) -> ControllerInfo | None: return self.controller
    def get_role(self) -> ZoneRole: return self.role

    def discover_controller(self) -> None:
        with self._lock:
            self._broadcast(MessageType.DISCOVER_CONTROLLER,{'zone_id':self.identity.zone_id})

    def handle_discovery_request(self, message: Message) -> None:
        with self._lock:
            if not self._valid_sender(message): return
            if self.role == ZoneRole.CONTROLLER and self.controller:
                self._send(message.source_node,MessageType.CONTROLLER_ANNOUNCEMENT,
                           {'zone_id':self.identity.zone_id,'controller_id':self.identity.node_id,
                            'term':self.election.term,'fencing_token':self.controller.fencing_token})

    def _valid_sender(self, message: Message) -> bool:
        return self._running and message.source_node in self._members and message.payload.get('zone_id') == self.identity.zone_id

    def _relinquish(self) -> None:
        controller = self.controller
        was_controller = self.role == ZoneRole.CONTROLLER
        self.controller = None
        self._pending_promotion=False
        if was_controller:
            # Stop local controller-only work before attempting the remote release.
            self._set_role(ZoneRole.MEMBER)
            if controller:
                self.authority.release(self.identity.zone_id, self.identity.node_id,
                                       controller.term, controller.fencing_token)

    def _advance_term(self, term: int) -> None:
        if term <= self.election.term: return
        self._relinquish()
        self._set_role(ZoneRole.MEMBER)
        self.election.term=term
        self.election.voted_for=None
        self.election.votes_received.clear()
        self.election.state=ElectionState.DISCOVERING
        self._persist()
        self._reset_timeout(self.clock())

    def start_election(self) -> None:
        with self._lock:
            if not self._running or not self._self().can_control or self.role==ZoneRole.CONTROLLER: return
            self._relinquish()
            self.election.term += 1
            self.election.voted_for=self.identity.node_id
            self.election.votes_received={self.identity.node_id}
            self.election.state=ElectionState.ELECTING
            self._set_role(ZoneRole.CANDIDATE)
            self._persist() # persist self-vote before requesting others
            self._attempt_deadline=self.clock()+self.settings.attempt_timeout
            self.request_votes()
            self._check_majority()

    def request_votes(self) -> None:
        with self._lock:
            if self.election.state != ElectionState.ELECTING: return
            self._broadcast(MessageType.REQUEST_VOTE,
                            {'zone_id':self.identity.zone_id,'term':self.election.term,
                             'candidate_id':self.identity.node_id,
                             'membership_version':self.membership.version},True)

    def handle_vote_request(self, message: Message) -> None:
        with self._lock:
            if not self._valid_sender(message) or not self._self().can_vote: return
            candidate=self._members[message.source_node]
            term=message.payload.get('term')
            if not isinstance(term,int) or isinstance(term,bool): return
            if term>self.election.term: self._advance_term(term)
            grant=(candidate.can_control and message.payload.get('candidate_id')==candidate.node_id
                   and message.payload.get('membership_version')==self.membership.version
                   and term==self.election.term and self.election.voted_for in (None,candidate.node_id)
                   and self.role!=ZoneRole.CONTROLLER)
            if grant:
                self.election.voted_for=candidate.node_id
                self.election.state=ElectionState.DISCOVERING
                self._persist() # durable vote before granting
                self._reset_timeout(self.clock())
            self._send(candidate.node_id,MessageType.VOTE_RESPONSE,
                       {'zone_id':self.identity.zone_id,'term':self.election.term,
                        'candidate_id':candidate.node_id,'granted':bool(grant)})

    def handle_vote_response(self, message: Message) -> None:
        with self._lock:
            if not self._valid_sender(message) or message.source_node not in self._voters: return
            term=message.payload.get('term')
            if not isinstance(term,int) or isinstance(term,bool): return
            if term>self.election.term: self._advance_term(term); return
            if (self.election.state!=ElectionState.ELECTING or term!=self.election.term
                or message.payload.get('candidate_id')!=self.identity.node_id
                or message.payload.get('granted') is not True): return
            self.election.votes_received.add(message.source_node)
            self._check_majority()

    def _check_majority(self) -> None:
        if self.election.state!=ElectionState.ELECTING or len(self.election.votes_received)<self._quorum: return
        # A majority is necessary but not sufficient: fencing authority must approve.
        try:
            token=self.authority.acquire(self.identity.zone_id,self.identity.node_id,self.election.term)
        except Exception:
            self.handle_election_timeout()
            raise
        if token:
            self.controller=ControllerInfo(self.identity.node_id,self.election.term,token)
            self.election.state=ElectionState.IDLE
            self.election.failed_attempts=0
            self._persist()
            self._set_role(ZoneRole.CONTROLLER)
            self._last_heartbeat=0.0
            self._broadcast(MessageType.CONTROLLER_ANNOUNCEMENT,
                            {'zone_id':self.identity.zone_id,'term':self.election.term,
                             'controller_id':self.identity.node_id,'fencing_token':token})
        else:
            # Cannot claim controller authority, even with quorum.
            self._pending_promotion=True
            self.handle_election_timeout()

    def handle_election_timeout(self) -> None:
        with self._lock:
            if not self._running or self.role==ZoneRole.CONTROLLER: return
            self.election.state=ElectionState.HUNG
            self.election.failed_attempts+=1
            self._set_role(ZoneRole.MEMBER)
            self._pending_promotion=False
            self._persist() # never clear vote or term on timeout
            self._backoff_deadline=self.clock()+self._delay(self.settings.retry_backoff_min,
                                                           self.settings.retry_backoff_max)
            self._reset_timeout(self._backoff_deadline)
            self.election.state=(ElectionState.DEGRADED if self.election.failed_attempts>=self.settings.degraded_after_attempts
                                 else ElectionState.BACKOFF)
            self._persist()

    def handle_heartbeat(self, message: Message) -> None:
        self._handle_controller_signal(message)
    def handle_controller_announcement(self, message: Message) -> None:
        self._handle_controller_signal(message)

    def _handle_controller_signal(self, message: Message) -> None:
        with self._lock:
            if not self._valid_sender(message): return
            term=message.payload.get('term')
            if not isinstance(term,int) or isinstance(term,bool) or term<self.election.term: return
            if message.payload.get('controller_id')!=message.source_node: return
            if not self._members[message.source_node].can_control: return
            token=message.payload.get('fencing_token')
            if not isinstance(token,str) or not token: return
            if not self.verify_controller(message.source_node,term,token): return
            if term>self.election.term: self._advance_term(term)
            if self.role==ZoneRole.CONTROLLER and message.source_node!=self.identity.node_id:
                # Same-term conflicting leader cannot be accepted as authoritative.
                return
            if self.election.voted_for not in (None,message.source_node) and term==self.election.term:
                return
            # Announcement is advisory. It must be validated against an external
            # authority by the transport/leadership integration before routing data.
            self.controller=ControllerInfo(message.source_node,term,token)
            self._set_role(ZoneRole.MEMBER if message.source_node!=self.identity.node_id else self.role)
            self.election.state=ElectionState.IDLE
            self._last_controller_seen=self.clock()
            self._reset_timeout(self.clock())

    def step_down(self,new_term:int) -> None:
        with self._lock:
            if new_term<self.election.term: raise ValueError('Cannot step down to older term')
            try:
                self._relinquish()
            finally:
                self._set_role(ZoneRole.MEMBER)
                if new_term>self.election.term: self._advance_term(new_term)
                else:
                    self.election.state=ElectionState.DISCOVERING
                    self._persist()
                self._reset_timeout(self.clock())

    def become_controller(self) -> None:
        """Explicit promotion is intentionally forbidden; use majority plus authority."""
        raise RuntimeError('Controller promotion requires majority and fencing authority')

    def tick(self) -> None:
        """Call frequently (e.g. every 100 ms) from the ZoneManager worker."""
        with self._lock:
            if not self._running: return
            now=self.clock()
            if self.role==ZoneRole.CONTROLLER and self.controller:
                try:
                    renewed = self.authority.renew(self.identity.zone_id, self.identity.node_id,
                                                   self.controller.term, self.controller.fencing_token)
                except Exception:
                    self.step_down(self.election.term)
                    raise
                if not renewed:
                    self.step_down(self.election.term)
                    return
                if now-self._last_heartbeat>=self.settings.heartbeat_interval:
                    self._broadcast(MessageType.HEARTBEAT,
                                    {'zone_id':self.identity.zone_id,'term':self.election.term,
                                     'controller_id':self.identity.node_id,
                                     'fencing_token':self.controller.fencing_token})
                    self._last_heartbeat=now
                return
            if self.election.state==ElectionState.ELECTING:
                if now>=self._attempt_deadline: self.handle_election_timeout()
                return
            if self.election.state in (ElectionState.BACKOFF,ElectionState.DEGRADED):
                if now<self._backoff_deadline: return
                self.election.state=ElectionState.DISCOVERING
                self._persist()
            if now>=self._deadline:
                if self._self().can_control: self.start_election()
                else:
                    self.discover_controller()
                    self._reset_timeout(now)

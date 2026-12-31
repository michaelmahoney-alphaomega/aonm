"""Quorum-elected zone controller with voter-granted, durable leadership leases."""
from __future__ import annotations
import random
import logging
import threading
import time
import uuid
from dataclasses import dataclass
from typing import Callable

from network_monitor.core.lifecycle import ManagedService
from network_monitor.models import (NodeIdentity, ZoneMembership, ZoneRole,
                                    ElectionContext, ElectionState, ControllerInfo,
                                    Message, MessageType)
from network_monitor.storage.local_store import LocalStore
from network_monitor.network.transport import TransportManager

LOG = logging.getLogger(__name__)

@dataclass(frozen=True)
class ElectionSettings:
    heartbeat_interval: float = 1.0
    election_timeout_min: float = 3.0
    election_timeout_max: float = 5.0
    attempt_timeout: float = 10.0
    retry_backoff_min: float = 2.0
    retry_backoff_max: float = 8.0
    degraded_after_attempts: int = 5
    leader_lease_duration: float = 2.0
    clock_skew_margin: float = 0.25

    def __post_init__(self) -> None:
        if not (0 < self.heartbeat_interval < self.election_timeout_min <= self.election_timeout_max):
            raise ValueError('Invalid heartbeat/election timing')
        if not (0 < self.attempt_timeout and 0 <= self.retry_backoff_min <= self.retry_backoff_max):
            raise ValueError('Invalid election attempt/backoff timing')
        if self.degraded_after_attempts < 1: raise ValueError('Invalid degraded threshold')
        if not (self.heartbeat_interval < self.leader_lease_duration
                and 0 < self.clock_skew_margin
                and self.heartbeat_interval < self.leader_lease_duration - self.clock_skew_margin):
            raise ValueError('Invalid zone lease timing')

class ZoneManager(ManagedService):
    """One zone's election, heartbeat, discovery and hung-election recovery.

    Call tick() periodically from the ZoneManager worker. All inbound messages must
    have been authenticated and membership-checked by the transport before dispatch.
    Message handlers also check zone and voter/candidate permissions.
    """
    def __init__(self, identity: NodeIdentity, membership: ZoneMembership,
                 transport: TransportManager, store: LocalStore,
                 *, settings: ElectionSettings | None = None,
                 clock: Callable[[], float] = time.monotonic,
                 wall_clock: Callable[[], float] = time.time,
                 random_uniform: Callable[[float, float], float] = random.uniform,
                 on_role_changed: Callable[[ZoneRole, ZoneRole], None] | None = None):
        if identity.zone_id != membership.zone_id: raise ValueError('Zone mismatch')
        members = {m.node_id:m for m in membership.members}
        if len(members) != len(membership.members) or identity.node_id not in members:
            raise ValueError('Missing local member or duplicate IDs')
        self.identity, self.membership = identity, membership
        self.transport, self.store = transport, store
        self.settings = settings or ElectionSettings()
        self.clock, self.wall_clock, self.random_uniform = clock, wall_clock, random_uniform
        self.on_role_changed = on_role_changed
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
        self._lease_deadline = 0.0
        self._lease_request_id: str | None = None
        self._lease_request_started = 0.0
        self._lease_acks: set[str] = set()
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
        try:
            self.transport.send(target,Message(str(uuid.uuid4()),typ,self.identity.node_id,target,payload,self.election.term))
        except (OSError, ConnectionError, TimeoutError, RuntimeError, KeyError) as exc:
            LOG.debug("Deferring %s message to %s: %s", typ.name, target, exc)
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
            self.transport.register_handler(MessageType.HEARTBEAT_RESPONSE,self.handle_heartbeat_response)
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

    def _expire_controller_lease(self) -> None:
        if self.role == ZoneRole.CONTROLLER and self.clock() >= self._lease_deadline:
            self.step_down(self.election.term)

    def get_controller(self) -> ControllerInfo | None:
        with self._lock:
            self._expire_controller_lease()
            if (
                self.role != ZoneRole.CONTROLLER
                and self.controller is not None
                and self.clock() - self._last_controller_seen >= self.settings.leader_lease_duration
            ):
                self.controller = None
            return self.controller

    def get_role(self) -> ZoneRole:
        with self._lock:
            self._expire_controller_lease()
            return self.role

    def discover_controller(self) -> None:
        with self._lock:
            self._broadcast(MessageType.DISCOVER_CONTROLLER,{'zone_id':self.identity.zone_id})

    def handle_discovery_request(self, message: Message) -> None:
        with self._lock:
            if not self._valid_sender(message): return
            if self.role == ZoneRole.CONTROLLER and self.controller:
                self._send(message.source_node,MessageType.CONTROLLER_ANNOUNCEMENT,
                           {'zone_id':self.identity.zone_id,'controller_id':self.identity.node_id,
                            'term':self.election.term,'zone_token':self.controller.zone_token})

    def _valid_sender(self, message: Message) -> bool:
        return self._running and message.source_node in self._members and message.payload.get('zone_id') == self.identity.zone_id

    def _relinquish(self) -> None:
        self.controller = None
        self._lease_deadline = 0.0
        self._lease_request_id = None
        self._lease_acks.clear()
        self._set_role(ZoneRole.MEMBER)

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
            if (
                type(term) is not int
                or term < 1
                or not candidate.can_control
                or message.payload.get('candidate_id') != candidate.node_id
                or message.payload.get('membership_version') != self.membership.version
            ):
                return
            now = self.wall_clock()
            lease = self.store.load_zone_lease()
            if lease is not None and lease[2] > now and (
                lease[0] != term or lease[1] != candidate.node_id
            ):
                self._send(candidate.node_id,MessageType.VOTE_RESPONSE,
                           {'zone_id':self.identity.zone_id,'term':self.election.term,
                            'candidate_id':candidate.node_id,'granted':False})
                return
            if term>self.election.term: self._advance_term(term)
            grant=(term==self.election.term and self.election.voted_for in (None,candidate.node_id)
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
        self._begin_lease_round()

    def _begin_lease_round(self) -> None:
        if self.election.voted_for != self.identity.node_id:
            return
        now = self.clock()
        self._last_heartbeat = now
        request_id = str(uuid.uuid4())
        self._lease_request_id = request_id
        self._lease_request_started = now
        self._lease_acks = set()
        if self._grant_own_lease():
            self._lease_acks.add(self.identity.node_id)
        self._broadcast(
            MessageType.HEARTBEAT,
            {
                'zone_id': self.identity.zone_id,
                'term': self.election.term,
                'controller_id': self.identity.node_id,
                'lease_request_id': request_id,
                'membership_version': self.membership.version,
            },
            True,
        )
        self._complete_lease_round()

    def _grant_own_lease(self) -> bool:
        now = self.wall_clock()
        return self.store.grant_zone_lease(
            self.election.term,
            self.identity.node_id,
            now,
            now + self.settings.leader_lease_duration + self.settings.clock_skew_margin,
        )

    def handle_heartbeat(self, message: Message) -> None:
        with self._lock:
            if not self._valid_sender(message) or not self._self().can_vote:
                return
            leader = self._members[message.source_node]
            term = message.payload.get('term')
            request_id = message.payload.get('lease_request_id')
            known_controller = (
                self.controller is not None
                and self.controller.node_id == leader.node_id
                and self.controller.term == term
            )
            if known_controller:
                self._last_controller_seen = self.clock()
                self._reset_timeout(self.clock())
            grant = (
                leader.can_control
                and message.payload.get('controller_id') == leader.node_id
                and message.payload.get('membership_version') == self.membership.version
                and type(term) is int
                and term == self.election.term
                and self.election.voted_for == leader.node_id
                and isinstance(request_id, str)
                and bool(request_id)
            )
            if grant:
                now = self.wall_clock()
                grant = self.store.grant_zone_lease(
                    term,
                    leader.node_id,
                    now,
                    now + self.settings.leader_lease_duration + self.settings.clock_skew_margin,
                )
                if grant:
                    self._reset_timeout(self.clock())
            self._send(
                leader.node_id,
                MessageType.HEARTBEAT_RESPONSE,
                {
                    'zone_id': self.identity.zone_id,
                    'term': self.election.term,
                    'controller_id': leader.node_id,
                    'lease_request_id': request_id if isinstance(request_id, str) else '',
                    'granted': bool(grant),
                },
            )

    def handle_heartbeat_response(self, message: Message) -> None:
        with self._lock:
            if not self._valid_sender(message) or message.source_node not in self._voters:
                return
            if message.payload.get('term') != self.election.term:
                return
            if message.payload.get('controller_id') != self.identity.node_id:
                return
            if message.payload.get('lease_request_id') != self._lease_request_id:
                return
            if message.payload.get('granted') is not True:
                return
            self._lease_acks.add(message.source_node)
            self._complete_lease_round()

    def _complete_lease_round(self) -> None:
        if len(self._lease_acks) < self._quorum:
            return
        deadline = (
            self._lease_request_started
            + self.settings.leader_lease_duration
            - self.settings.clock_skew_margin
        )
        if deadline <= self.clock():
            return
        self._lease_deadline = deadline
        if self.role == ZoneRole.CANDIDATE:
            token = f"zone:{self.election.term}:{uuid.uuid4()}"
            self.controller = ControllerInfo(self.identity.node_id, self.election.term, token)
            self.election.state = ElectionState.IDLE
            self.election.failed_attempts = 0
            self._persist()
            self._set_role(ZoneRole.CONTROLLER)
            self._broadcast(
                MessageType.CONTROLLER_ANNOUNCEMENT,
                {
                    'zone_id': self.identity.zone_id,
                    'term': self.election.term,
                    'controller_id': self.identity.node_id,
                    'zone_token': token,
                },
            )

    def handle_election_timeout(self) -> None:
        with self._lock:
            if not self._running or self.role==ZoneRole.CONTROLLER: return
            self.election.state=ElectionState.HUNG
            self.election.failed_attempts+=1
            self._set_role(ZoneRole.MEMBER)
            self._persist() # never clear vote or term on timeout
            self._backoff_deadline=self.clock()+self._delay(self.settings.retry_backoff_min,
                                                           self.settings.retry_backoff_max)
            self._reset_timeout(self._backoff_deadline)
            self.election.state=(ElectionState.DEGRADED if self.election.failed_attempts>=self.settings.degraded_after_attempts
                                 else ElectionState.BACKOFF)
            self._persist()

    def handle_controller_announcement(self, message: Message) -> None:
        self._handle_controller_signal(message)

    def _handle_controller_signal(self, message: Message) -> None:
        with self._lock:
            if not self._valid_sender(message): return
            term=message.payload.get('term')
            if not isinstance(term,int) or isinstance(term,bool) or term<self.election.term: return
            if message.payload.get('controller_id')!=message.source_node: return
            if not self._members[message.source_node].can_control: return
            token=message.payload.get('zone_token')
            if not isinstance(token,str) or not token: return
            if term>self.election.term: self._advance_term(term)
            if self.role==ZoneRole.CONTROLLER and message.source_node!=self.identity.node_id:
                # Same-term conflicting leader cannot be accepted as authoritative.
                return
            if self.election.voted_for not in (None,message.source_node) and term==self.election.term:
                return
            self.controller=ControllerInfo(message.source_node,term,token)
            self._set_role(ZoneRole.MEMBER if message.source_node!=self.identity.node_id else self.role)
            self.election.state=ElectionState.IDLE
            self._reset_timeout(self.clock())
            self._last_controller_seen=self.clock()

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
        """Explicit promotion is forbidden; voters must grant a quorum lease."""
        raise RuntimeError('Controller promotion requires a voter quorum lease')

    def tick(self) -> None:
        """Call frequently (e.g. every 100 ms) from the ZoneManager worker."""
        with self._lock:
            if not self._running: return
            now=self.clock()
            if self.role==ZoneRole.CONTROLLER:
                self._expire_controller_lease()
                if self.role != ZoneRole.CONTROLLER:
                    return
                if now-self._last_heartbeat>=self.settings.heartbeat_interval:
                    self._begin_lease_round()
                    self._last_heartbeat=now
                return
            if self.role==ZoneRole.CANDIDATE and self._lease_request_id is None:
                if now>=self._attempt_deadline:
                    self.handle_election_timeout()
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

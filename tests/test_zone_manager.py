"""Contract tests. Run after copying the patch into network_monitor v0.2."""
import unittest
from network_monitor.cluster.zone_manager import ZoneManager, ElectionSettings
from network_monitor.models import (NodeIdentity,MemberInfo,ZoneMembership,Message,MessageType,
                                    ElectionContext,ElectionState,ZoneRole)

class FakeStore:
    def __init__(self): self.state=ElectionContext(); self.zone_lease=None
    def load_election_state(self): return self.state
    def save_election_state(self,state):
        if state.term<self.state.term: raise ValueError('rollback')
        if state.term==self.state.term and self.state.voted_for is not None and self.state.voted_for!=state.voted_for:
            raise ValueError('vote changed')
        self.state=ElectionContext(state.term,state.voted_for,state.state,set(state.votes_received),state.failed_attempts)
    def load_zone_lease(self): return self.zone_lease
    def grant_zone_lease(self,term,holder,now,expires_at):
        if self.state.term!=term or self.state.voted_for!=holder: return False
        if self.zone_lease and self.zone_lease[2]>now and self.zone_lease[:2]!=(term,holder): return False
        self.zone_lease=(term,holder,expires_at)
        return True
class FakeTransport:
    def __init__(self): self.handlers={}; self.sent=[]
    def register_handler(self,t,h): self.handlers[t]=h
    def send(self,n,m): self.sent.append((n,m))
class Tests(unittest.TestCase):
    def setUp(self):
        self.now=0.0
        self.members=ZoneMembership('z',1,(MemberInfo('a','a',1,True,True),
                  MemberInfo('b','b',1,True,True),MemberInfo('c','c',1,True,False),
                  MemberInfo('d','d',1,False,False)))
        self.store=FakeStore();self.transport=FakeTransport()
        self.manager=ZoneManager(NodeIdentity('a','z'),self.members,self.transport,self.store,
           settings=ElectionSettings(1,3,5,10,2,8,3,2,.25),
           clock=lambda:self.now,wall_clock=lambda:self.now,random_uniform=lambda a,b:a)
        self.manager.start()
    def msg(self,src,typ,payload):
        return Message('x',typ,src,'a',{'zone_id':'z',**payload})
    def grant_heartbeat_from(self, node_id):
        response=next(m for target,m in reversed(self.transport.sent)
                     if target==node_id and m.message_type==MessageType.HEARTBEAT)
        self.manager.handle_heartbeat_response(self.msg(node_id,MessageType.HEARTBEAT_RESPONSE,
            {'term':response.term,'controller_id':'a',
             'lease_request_id':response.payload['lease_request_id'],'granted':True}))
    def test_majority_and_no_double_count(self):
        self.manager.start_election()
        self.assertEqual(self.manager.role,ZoneRole.CANDIDATE)
        self.manager.handle_vote_response(self.msg('d',MessageType.VOTE_RESPONSE,
                {'term':1,'candidate_id':'a','granted':True}))
        self.assertEqual(self.manager.role,ZoneRole.CANDIDATE)
        self.manager.handle_vote_response(self.msg('b',MessageType.VOTE_RESPONSE,
                {'term':1,'candidate_id':'a','granted':True}))
        self.grant_heartbeat_from('b')
        self.assertEqual(self.manager.role,ZoneRole.CONTROLLER)
        self.assertEqual(self.manager.controller.term,1)
    def test_hung_retry_preserves_vote_and_advances_term(self):
        self.manager.start_election();self.now=11;self.manager.tick()
        self.assertEqual(self.manager.election.state,ElectionState.BACKOFF)
        self.assertEqual(self.store.state.voted_for,'a')
        self.now=16;self.manager.tick()
        self.assertEqual(self.manager.election.term,2)
        self.assertEqual(self.store.state.voted_for,'a')
    def test_voter_grants_only_authorized_candidate(self):
        self.manager.handle_vote_request(self.msg('d',MessageType.REQUEST_VOTE,
            {'term':1,'candidate_id':'d','membership_version':1}))
        self.assertEqual(self.store.state.voted_for,None)
        self.manager.handle_vote_request(self.msg('b',MessageType.REQUEST_VOTE,
            {'term':1,'candidate_id':'b','membership_version':1}))
        self.assertEqual(self.store.state.voted_for,'b')
        self.manager.handle_vote_request(self.msg('a',MessageType.REQUEST_VOTE,
            {'term':1,'candidate_id':'a','membership_version':1}))
        self.assertEqual(self.store.state.voted_for,'b')
    def test_voter_quorum_is_zone_authority_without_database(self):
        m=ZoneManager(NodeIdentity('a','z'),self.members,FakeTransport(),FakeStore(),
                      clock=lambda:self.now,wall_clock=lambda:self.now,random_uniform=lambda a,b:a)
        m.start();m.start_election()
        m.handle_vote_response(self.msg('b',MessageType.VOTE_RESPONSE,
             {'term':1,'candidate_id':'a','granted':True}))
        response=next(msg for target,msg in reversed(m.transport.sent)
                      if target=='b' and msg.message_type==MessageType.HEARTBEAT)
        m.handle_heartbeat_response(self.msg('b',MessageType.HEARTBEAT_RESPONSE,
            {'term':1,'controller_id':'a','lease_request_id':response.payload['lease_request_id'],
             'granted':True}))
        self.assertEqual(m.role,ZoneRole.CONTROLLER)
        self.assertGreater(m._lease_deadline,self.now)
    def test_controller_steps_down_without_voter_quorum_lease_renewal(self):
        self.manager.start_election()
        self.manager.handle_vote_response(self.msg('b',MessageType.VOTE_RESPONSE,
            {'term':1,'candidate_id':'a','granted':True}))
        self.grant_heartbeat_from('b')
        self.assertEqual(self.manager.role,ZoneRole.CONTROLLER)
        self.now=self.manager._lease_deadline
        self.manager.tick()
        self.assertEqual(self.manager.role,ZoneRole.MEMBER)
        self.assertIsNone(self.manager.controller)
    def test_controller_getter_expires_lease_when_worker_tick_is_delayed(self):
        self.manager.start_election()
        self.manager.handle_vote_response(self.msg('b',MessageType.VOTE_RESPONSE,
            {'term':1,'candidate_id':'a','granted':True}))
        self.grant_heartbeat_from('b')
        self.now=self.manager._lease_deadline
        self.assertEqual(self.manager.get_role(),ZoneRole.MEMBER)
        self.assertIsNone(self.manager.get_controller())
    def test_vote_request_cannot_override_live_voter_lease(self):
        self.manager.start_election()
        self.manager.handle_vote_response(self.msg('b',MessageType.VOTE_RESPONSE,
            {'term':1,'candidate_id':'a','granted':True}))
        voter_store=FakeStore()
        voter_store.save_election_state(ElectionContext(1,'a',ElectionState.IDLE))
        voter_store.zone_lease=(1,'a',self.now+5)
        voter=ZoneManager(NodeIdentity('b','z'),self.members,FakeTransport(),voter_store,
            clock=lambda:self.now,wall_clock=lambda:self.now,random_uniform=lambda a,b:a)
        voter.start()
        voter.handle_vote_request(self.msg('b',MessageType.REQUEST_VOTE,
            {'term':2,'candidate_id':'b','membership_version':1}))
        self.assertEqual(voter_store.state.term,1)
        self.assertEqual(voter_store.state.voted_for,'a')
    def test_unauthorized_announcement_rejected(self):
        self.manager.handle_controller_announcement(self.msg('d',MessageType.CONTROLLER_ANNOUNCEMENT,
            {'term':2,'controller_id':'d','zone_token':'fake'}))
        self.assertIsNone(self.manager.controller)
    def test_restart_restores_vote(self):
        self.manager.start_election();self.manager.stop()
        m=ZoneManager(NodeIdentity('a','z'),self.members,FakeTransport(),self.store,
                      clock=lambda:self.now,wall_clock=lambda:self.now,random_uniform=lambda a,b:a)
        m.start();self.assertEqual(m.election.term,1)
        self.assertEqual(m.election.voted_for,'a')

if __name__=='__main__': unittest.main()

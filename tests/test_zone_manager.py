"""Contract tests. Run after copying the patch into network_monitor v0.2."""
import unittest
from network_monitor.cluster.zone_manager import ZoneManager, ElectionSettings
from network_monitor.models import (NodeIdentity,MemberInfo,ZoneMembership,Message,MessageType,
                                    ElectionContext,ElectionState,ZoneRole)

class FakeStore:
    def __init__(self): self.state=ElectionContext()
    def load_election_state(self): return self.state
    def save_election_state(self,state):
        if state.term<self.state.term: raise ValueError('rollback')
        if state.term==self.state.term and self.state.voted_for is not None and self.state.voted_for!=state.voted_for:
            raise ValueError('vote changed')
        self.state=ElectionContext(state.term,state.voted_for,state.state,set(state.votes_received),state.failed_attempts)
class FakeTransport:
    def __init__(self): self.handlers={}; self.sent=[]
    def register_handler(self,t,h): self.handlers[t]=h
    def send(self,n,m): self.sent.append((n,m))
class FakeAuthority:
    def __init__(self): self.owner=None
    def acquire(self,zone,node,term):
        if self.owner is None: self.owner=(node,term); return f'{node}:{term}'
        return None
    def renew(self,zone,node,term,token): return self.owner==(node,term)
    def release(self,zone,node,term,token):
        if self.owner==(node,term): self.owner=None

class Tests(unittest.TestCase):
    def setUp(self):
        self.now=0.0
        self.members=ZoneMembership('z',1,(MemberInfo('a','a',1,True,True),
                  MemberInfo('b','b',1,True,True),MemberInfo('c','c',1,True,False),
                  MemberInfo('d','d',1,False,False)))
        self.store=FakeStore();self.transport=FakeTransport();self.auth=FakeAuthority()
        self.manager=ZoneManager(NodeIdentity('a','z'),self.members,self.transport,self.store,
           settings=ElectionSettings(1,3,5,10,2,8,3),authority=self.auth,
           clock=lambda:self.now,random_uniform=lambda a,b:a)
        self.manager.start()
    def msg(self,src,typ,payload):
        return Message('x',typ,src,'a',{'zone_id':'z',**payload})
    def test_majority_and_no_double_count(self):
        self.manager.start_election()
        self.assertEqual(self.manager.role,ZoneRole.CANDIDATE)
        self.manager.handle_vote_response(self.msg('d',MessageType.VOTE_RESPONSE,
                {'term':1,'candidate_id':'a','granted':True}))
        self.assertEqual(self.manager.role,ZoneRole.CANDIDATE)
        self.manager.handle_vote_response(self.msg('b',MessageType.VOTE_RESPONSE,
                {'term':1,'candidate_id':'a','granted':True}))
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
    def test_default_authority_denies_promotion(self):
        m=ZoneManager(NodeIdentity('a','z'),self.members,FakeTransport(),FakeStore(),
                      clock=lambda:self.now,random_uniform=lambda a,b:a)
        m.start();m.start_election()
        m.handle_vote_response(self.msg('b',MessageType.VOTE_RESPONSE,
             {'term':1,'candidate_id':'a','granted':True}))
        self.assertNotEqual(m.role,ZoneRole.CONTROLLER)
    def test_authority_renewal_error_steps_down_and_surfaces(self):
        self.manager.start_election()
        self.manager.handle_vote_response(self.msg('b',MessageType.VOTE_RESPONSE,
            {'term':1,'candidate_id':'a','granted':True}))
        self.assertEqual(self.manager.role,ZoneRole.CONTROLLER)

        def unavailable(*args):
            raise ConnectionError('authority unavailable')
        self.auth.renew = unavailable
        with self.assertRaisesRegex(ConnectionError, 'authority unavailable'):
            self.manager.tick()
        self.assertEqual(self.manager.role,ZoneRole.MEMBER)
        self.assertIsNone(self.manager.controller)
    def test_unauthorized_announcement_rejected(self):
        self.manager.handle_controller_announcement(self.msg('b',MessageType.CONTROLLER_ANNOUNCEMENT,
            {'term':2,'controller_id':'b','fencing_token':'fake'}))
        self.assertIsNone(self.manager.controller)
    def test_restart_restores_vote(self):
        self.manager.start_election();self.manager.stop()
        m=ZoneManager(NodeIdentity('a','z'),self.members,FakeTransport(),self.store,
                      clock=lambda:self.now,random_uniform=lambda a,b:a)
        m.start();self.assertEqual(m.election.term,1)
        self.assertEqual(m.election.voted_for,'a')

if __name__=='__main__': unittest.main()

import tempfile
import threading
import unittest
from pathlib import Path
from network_monitor.models import Message,MessageType,ElectionContext,ElectionState,ZoneMembership,MemberInfo
from network_monitor.storage.local_store import LocalStore

class TestLocalStore(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.path=str(Path(self.tmp.name)/'db.sqlite')
        self.store=LocalStore(self.path)
        self.store.open()
    def tearDown(self):
        self.store.close(); self.tmp.cleanup()
    def msg(self,i): return Message(str(i),MessageType.METRIC,'n1',None,{'value':i})
    def test_outbox_durable_and_ack(self):
        self.store.enqueue_message(self.msg(1)); self.store.enqueue_message(self.msg(1))
        self.assertEqual(self.store.get_queue_depth(),1)
        self.store.close(); self.store.open()
        self.assertEqual(self.store.get_pending_messages(),[self.msg(1)])
        self.store.acknowledge_message('1'); self.assertEqual(self.store.get_queue_depth(),0)
    def test_inbox_dedup(self):
        self.assertTrue(self.store.accept_inbound(self.msg(2)))
        self.assertFalse(self.store.accept_inbound(self.msg(2)))
        self.store.close(); self.store.open()
        self.assertEqual(self.store.get_inbound(),[self.msg(2)])
        self.store.acknowledge_inbound('2'); self.assertEqual(self.store.get_inbound_depth(),0)
    def test_election_vote_persists_and_cannot_change(self):
        self.store.save_election_state(ElectionContext(1,'a',ElectionState.ELECTING))
        self.store.close(); self.store.open()
        self.assertEqual(self.store.load_election_state().voted_for,'a')
        with self.assertRaises(ValueError):
            self.store.save_election_state(ElectionContext(1,'b'))
        with self.assertRaises(ValueError):
            self.store.save_election_state(ElectionContext(0,None))
        self.store.save_election_state(ElectionContext(2,'b'))
    def test_zone_lease_grant_is_durable_and_conflict_is_denied(self):
        self.store.save_election_state(ElectionContext(1,'leader',ElectionState.IDLE))
        self.assertTrue(self.store.grant_zone_lease(1,'leader',100,105))
        self.store.close(); self.store.open()
        self.assertEqual(self.store.load_zone_lease(),(1,'leader',105.0))
        self.assertFalse(self.store.grant_zone_lease(2,'other',101,106))
        self.store.save_election_state(ElectionContext(2,'other',ElectionState.IDLE))
        self.assertTrue(self.store.grant_zone_lease(2,'other',106,111))
    def test_membership_version(self):
        m=MemberInfo('n1','127.0.0.1',8500,True,True)
        self.store.save_membership(ZoneMembership('z',1,(m,)))
        self.store.close(); self.store.open()
        self.assertEqual(self.store.load_membership().members,(m,))
        with self.assertRaises(ValueError): self.store.save_membership(ZoneMembership('z',0,(m,)))
        with self.assertRaises(ValueError): self.store.save_membership(ZoneMembership('other',2,(m,)))
    def test_multithreaded_enqueue(self):
        threads=[threading.Thread(target=lambda n=n: [self.store.enqueue_message(self.msg(n*100+i)) for i in range(100)]) for n in range(4)]
        for t in threads:t.start()
        for t in threads:t.join()
        self.assertEqual(self.store.get_queue_depth(),400)
    def test_closed_and_invalid_limit(self):
        with self.assertRaises(ValueError): self.store.get_pending_messages(0)
        self.store.close()
        with self.assertRaises(RuntimeError): self.store.get_queue_depth()

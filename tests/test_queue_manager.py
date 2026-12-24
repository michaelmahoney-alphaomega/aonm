import unittest
from network_monitor.models import NodeIdentity,Message,MessageType
from network_monitor.storage.queue_manager import QueueManager,QueueSettings

class FakeStore:
    def __init__(self):self.outbox={};self.inbox={}
    def get_queue_depth(self):return len(self.outbox)
    def enqueue_message(self,m):self.outbox.setdefault(m.message_id,m)
    def get_pending_messages(self,limit=100):return list(self.outbox.values())[:limit]
    def acknowledge_message(self,mid):self.outbox.pop(mid,None)
    def get_inbound(self,limit=100):return list(self.inbox.values())[:limit]
    def acknowledge_inbound(self,mid):self.inbox.pop(mid,None)
    def accept_inbound(self,m):
        if m.message_id in self.inbox:return False
        self.inbox[m.message_id]=m;return True

class FakeTransport:
    def __init__(self):self.handlers={};self.sent=[];self.fail=False
    def register_handler(self,t,h):self.handlers[t]=h
    def send(self,n,m):
        if self.fail:raise ConnectionError('offline')
        self.sent.append((n,m))

class Tests(unittest.TestCase):
    def setUp(self):
        self.time=0.0
        self.leader='B'
        self.stores={n:FakeStore() for n in ('A','B','C')}
        self.transports={n:FakeTransport() for n in ('A','B','C')}
        self.managers={}
        for n in ('A','B','C'):
            self.managers[n]=QueueManager(NodeIdentity(n,'z'),self.stores[n],self.transports[n],
                get_controller=lambda:self.leader,
                is_controller=lambda n=n:self.leader==n,
                verify_controller=lambda name:name==self.leader,
                settings=QueueSettings(poll_interval=100,ack_timeout=3),clock=lambda:self.time,
                can_relay=lambda source:source=='B')
            self.managers[n].start()
    def tearDown(self):
        for m in self.managers.values():m.stop()
    def deliver(self,source):
        while self.transports[source].sent:
            target,msg=self.transports[source].sent.pop(0)
            self.transports[target].handlers[msg.message_type](msg)
    def test_durable_ack(self):
        mid=self.managers['A'].enqueue_metric({'x':1})
        self.managers['A'].tick();self.deliver('A')
        self.assertIn(mid,self.stores['A'].outbox)
        self.assertIn(mid,self.stores['B'].inbox)
        self.deliver('B')
        self.assertNotIn(mid,self.stores['A'].outbox)
    def test_retry_after_lost_ack_dedup(self):
        mid=self.managers['A'].enqueue_metric({'x':2})
        self.managers['A'].tick();self.deliver('A')
        self.transports['B'].sent.clear() # ACK lost
        self.time=4;self.managers['A'].tick();self.deliver('A');self.deliver('B')
        self.assertEqual(len(self.stores['B'].inbox),1)
        self.assertEqual(len(self.stores['A'].outbox),0)
    def test_failover_replay(self):
        mid=self.managers['A'].enqueue_metric({'x':3})
        self.managers['A'].tick()
        self.transports['A'].sent.clear() # B unreachable
        self.leader='C'
        self.managers['A'].tick();self.deliver('A');self.deliver('C')
        self.assertIn(mid,self.stores['C'].inbox)
        self.assertNotIn(mid,self.stores['A'].outbox)
    def test_reject_old_controller_ack(self):
        mid=self.managers['A'].enqueue_metric({'x':4})
        self.managers['A'].tick()
        self.leader='C'
        old=Message('ack',MessageType.ACK,'B','A',{'message_id':mid})
        self.managers['A'].handle_ack(old)
        self.assertIn(mid,self.stores['A'].outbox)
    def test_controller_local_metric(self):
        mid=self.managers['B'].enqueue_metric({'x':5})
        self.managers['B'].tick()
        self.assertIn(mid,self.stores['B'].inbox)
        self.assertNotIn(mid,self.stores['B'].outbox)
    def test_recovered_controller_inbox_relay(self):
        original=Message('old-record',MessageType.METRIC,'A','B',{'reading':17})
        self.stores['B'].accept_inbound(original)
        self.leader='C'
        self.managers['B'].tick();self.deliver('B');self.deliver('C')
        self.assertNotIn('old-record',self.stores['B'].inbox)
        received=self.stores['C'].inbox['old-record']
        self.assertEqual(received.source_node,'A')
        self.assertEqual(received.payload,{'reading':17})
    def test_offline_buffering(self):
        self.transports['A'].fail=True
        mid=self.managers['A'].enqueue_metric({'x':6})
        self.managers['A'].tick()
        self.assertIn(mid,self.stores['A'].outbox)

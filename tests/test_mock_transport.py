import unittest
from network_monitor.models import NodeIdentity, Message, MessageType
from network_monitor.network.mock_transport import MockNetwork, MockTransportManager

class MockTransportTests(unittest.TestCase):
    def setUp(self):
        self.network=MockNetwork()
        self.a=MockTransportManager(NodeIdentity('a','zone'),self.network)
        self.b=MockTransportManager(NodeIdentity('b','zone'),self.network)
        self.a.start();self.b.start()
    def tearDown(self):
        self.a.stop();self.b.stop()
    def message(self):
        return Message('m1',MessageType.HEARTBEAT,'a','b',{'zone_id':'zone'})
    def test_fifo_and_handler(self):
        got=[]
        self.b.register_handler(MessageType.HEARTBEAT,got.append)
        self.a.send('b',self.message())
        self.assertEqual(got,[])
        self.assertEqual(self.network.drain(),1)
        self.assertEqual(got,[self.message()])
    def test_partition_and_heal(self):
        self.network.partition({'a'},{'b'})
        self.a.send('b',self.message());self.network.drain()
        self.assertEqual(len(self.b.received),0)
        self.assertEqual(self.network.history[-1].reason,'partitioned')
        self.network.heal()
        self.a.send('b',self.message());self.network.drain()
        self.assertEqual(len(self.b.received),1)
    def test_offline(self):
        self.a.send('b',self.message());self.b.stop();self.network.drain()
        self.assertEqual(self.network.history[-1].reason,'recipient_offline')
    def test_queue_limit(self):
        n=MockNetwork(max_pending=1)
        a=MockTransportManager(NodeIdentity('x','z'),n);a.start()
        m=Message('m',MessageType.HEARTBEAT,'x','y',{})
        a.send('y',m)
        with self.assertRaises(OverflowError):a.send('y',m)
    def test_different_zone(self):
        c=MockTransportManager(NodeIdentity('c','other'),self.network);c.start()
        self.a.send('c',Message('m',MessageType.HEARTBEAT,'a','c',{}))
        self.network.drain()
        self.assertEqual(self.network.history[-1].reason,'different_zone')
        c.stop()

import socket
import struct
import unittest
from network_monitor.models import Message,MessageType
from network_monitor.network.framing import encode_message,read_message
class FramingTests(unittest.TestCase):
    def test_roundtrip(self):
        a,b=socket.socketpair()
        try:
            msg=Message('m',MessageType.METRIC,'A','B',{'text':'hello'},1)
            data=encode_message(msg)
            for byte in data: a.sendall(bytes([byte]))
            self.assertEqual(read_message(b),msg)
        finally: a.close();b.close()
    def test_roundtrip_zone_lease_response_type(self):
        a,b=socket.socketpair()
        try:
            msg=Message('lease',MessageType.HEARTBEAT_RESPONSE,'voter','leader',
                        {'zone_id':'z','granted':True},4)
            a.sendall(encode_message(msg))
            self.assertEqual(read_message(b),msg)
        finally:a.close();b.close()
    def test_oversize_rejected(self):
        a,b=socket.socketpair()
        try:
            a.sendall(struct.pack('!I',2_000_000))
            with self.assertRaises(ValueError):read_message(b)
        finally:a.close();b.close()

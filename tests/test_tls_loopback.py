import os
import shutil
import socket
import subprocess
import ssl
import tempfile
import threading
import unittest
from pathlib import Path
from network_monitor.models import NodeIdentity,MemberInfo,Message,MessageType
from network_monitor.network.tcp_transport import TCPTransportManager

@unittest.skipUnless(shutil.which('openssl'),'openssl required for TLS integration test')
class TLSLoopback(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.dir=Path(self.tmp.name)
        def run(*args):subprocess.run(['openssl',*args],cwd=self.dir,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        run('req','-x509','-newkey','rsa:2048','-nodes','-keyout','ca.key','-out','ca.pem','-addext','keyUsage = digitalSignature,keyCertSign', '-days','1','-subj','/CN=Zone Test CA')
        for n in ('node-a','node-b'):
            run('req','-newkey','rsa:2048','-nodes','-keyout',f'{n}.key','-out',f'{n}.csr','-addext', f'subjectAltName=DNS:{n}', '-subj',f'/CN={n}')
            ext=self.dir/f'{n}.cnf'
            ext.write_text(f'[extensions]\nsubjectAltName=DNS:{n}\nextendedKeyUsage=serverAuth,clientAuth\nkeyUsage=digitalSignature,keyEncipherment\n')
            run('x509','-req','-in',f'{n}.csr','-CA','ca.pem','-CAkey','ca.key','-CAcreateserial','-out',f'{n}.pem','-days','1','-extfile',str(ext),'-extensions','extensions')
        ports=[]
        for _ in range(2):
            with socket.socket() as s:
                s.bind(('127.0.0.1',0));ports.append(s.getsockname()[1])
        members=(MemberInfo('node-a','127.0.0.1',ports[0],True,True),MemberInfo('node-b','127.0.0.1',ports[1],True,True))
        self.a=TCPTransportManager(NodeIdentity('node-a','zone'),'127.0.0.1',ports[0],members=members,
            ca_file=str(self.dir/'ca.pem'),cert_file=str(self.dir/'node-a.pem'),key_file=str(self.dir/'node-a.key'))
        self.b=TCPTransportManager(NodeIdentity('node-b','zone'),'127.0.0.1',ports[1],members=members,
            ca_file=str(self.dir/'ca.pem'),cert_file=str(self.dir/'node-b.pem'),key_file=str(self.dir/'node-b.key'))
        self.a.start();self.b.start()
    def tearDown(self):
        self.a.stop();self.b.stop();self.tmp.cleanup()
    def test_mutual_tls_message(self):
        received=[];event=threading.Event()
        self.b.register_handler(MessageType.METRIC,lambda m:(received.append(m),event.set()))
        msg=Message('id',MessageType.METRIC,'node-a','node-b',{'value':42},1)
        self.a.send('node-b',msg)
        self.assertTrue(event.wait(3),'TLS message not received')
        self.assertEqual(received,[msg])

    def test_peer_identity_requires_registered_dns_san(self):
        class FakeSocket:
            def getpeercert(self):
                return {"subject": ((("commonName", "node-b"),),)}

        with self.assertRaises(ssl.SSLError):
            self.a._identity_from_cert(FakeSocket())

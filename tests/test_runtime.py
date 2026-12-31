import base64
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from network_monitor.core.lifecycle import ManagedService
from network_monitor.runtime import build_supervisor, load_config


class RuntimeConfigTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        private_key = Ed25519PrivateKey.generate()
        self.public_key = self.root / "membership-public.pem"
        self.public_key.write_bytes(
            private_key.public_key().public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )
        self.private_key = private_key
        self.manifest_payload = json.dumps(
            {
                "zone_id": "zone-a",
                "version": 1,
                "members": [
                    {
                        "node_id": "node-a",
                        "address": "127.0.0.1",
                        "port": 8500,
                        "can_vote": True,
                        "can_control": True,
                        "priority": 0,
                    }
                ],
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
        self.manifest_signature = private_key.sign(self.manifest_payload)
        self.config_path = self.root / "config.yaml"
        self._write_config()

    def tearDown(self):
        self.temp.cleanup()

    def _write_config(self, *, signature=None, zone="zone-a", port=8500):
        signature = signature or self.manifest_signature
        (self.root / "manifest.bundle.json").write_text(
            json.dumps(
                {
                    "manifest_payload": base64.b64encode(self.manifest_payload).decode(),
                    "manifest_signature": base64.b64encode(signature).decode(),
                }
            ),
            encoding="utf-8",
        )
        for filename in (
            "postgres-ca.pem",
            "authority.crt",
            "authority.key",
            "sink.crt",
            "sink.key",
            "zone-ca.pem",
            "node.crt",
            "node.key",
        ):
            (self.root / filename).write_text("test", encoding="utf-8")
        document = {
            "node": {"id": "node-a", "zone": zone},
            "transport": {
                "bind_address": "127.0.0.1",
                "port": port,
                "tls_required": True,
                "ca_file": "zone-ca.pem",
                "certificate_file": "node.crt",
                "private_key_file": "node.key",
            },
            "storage": {
                "sqlite_path": "node.sqlite3",
                "postgres": {
                    "authority_dsn": "postgresql://authority@localhost/db",
                    "sink_dsn": "postgresql://sink@localhost/db",
                    "tls": {
                        "root_certificate": "postgres-ca.pem",
                        "authority_certificate": "authority.crt",
                        "authority_key": "authority.key",
                        "sink_certificate": "sink.crt",
                        "sink_key": "sink.key",
                    },
                    "forward_interval_seconds": 0.5,
                    "batch_size": 100,
                },
            },
            "zone": {
                "membership_manifest": "manifest.bundle.json",
                "membership_public_key": "membership-public.pem",
                "election": {
                    "heartbeat_interval_ms": 1000,
                    "timeout_min_ms": 3000,
                    "timeout_max_ms": 5000,
                    "hung_attempt_timeout_ms": 10000,
                    "leader_lease_duration_ms": 2000,
                    "clock_skew_margin_ms": 250,
                },
            },
        }
        self.config_path.write_text(yaml.safe_dump(document), encoding="utf-8")

    def test_loads_verified_signed_manifest_and_relative_paths(self):
        config = load_config(self.config_path)

        self.assertEqual(config.identity.node_id, "node-a")
        self.assertEqual(config.membership.zone_id, "zone-a")
        self.assertEqual(config.membership.version, 1)
        self.assertEqual(config.sqlite_path, self.root / "node.sqlite3")

    def test_rejects_invalid_manifest_signature(self):
        self._write_config(signature=b"invalid")

        with self.assertRaisesRegex(ValueError, "signature is invalid"):
            load_config(self.config_path)

    def test_rejects_zone_or_port_not_authorized_by_membership(self):
        self._write_config(zone="zone-b")
        with self.assertRaisesRegex(ValueError, "does not match"):
            load_config(self.config_path)

        self._write_config(port=8501)
        with self.assertRaisesRegex(ValueError, "membership port"):
            load_config(self.config_path)

    def test_builds_and_stops_the_node_service_graph(self):
        class FakeTransport(ManagedService):
            def __init__(self, *args, **kwargs):
                self.running = False

            def start(self):
                self.running = True

            def stop(self):
                self.running = False

            def is_healthy(self):
                return self.running

            def register_handler(self, *_args):
                pass

        config = load_config(self.config_path)
        with patch("network_monitor.runtime.TCPTransportManager", FakeTransport):
            supervisor = build_supervisor(config)
            supervisor.start()
            self.assertTrue(all(supervisor.get_health().values()))
            supervisor.stop()
        self.assertFalse(any(supervisor.get_health().values()))


if __name__ == "__main__":
    unittest.main()

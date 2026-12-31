import unittest
from contextlib import contextmanager
import threading
from pathlib import Path
from tempfile import TemporaryDirectory
from types import ModuleType
from unittest.mock import Mock, patch

from network_monitor.cluster.ownership import LeaseLostError
from network_monitor.models import ControllerInfo, Message, MessageType
from network_monitor.storage.forwarder import DatabaseForwarder, ForwarderSettings
from network_monitor.storage.local_store import LocalStore
from network_monitor.storage.postgres import PostgresConnectionFactory, PostgresTLSConfig


class FakeCursor:
    def __init__(self):
        self.executions = []

    def execute(self, sql, params=None):
        self.executions.append((sql, params))

    def close(self):
        pass


class FakeAuthority:
    def __init__(self):
        self.cursor = FakeCursor()
        self.grants = []
        self.acquisitions = []
        self.renewals = []
        self.releases = []
        self.reject = False
        self.fail_commit = False
        self.next_token = "db-fence"
        self.fail_acquire = False
        self.renew_result = True

    def acquire(self, zone_id, node_id, term):
        self.acquisitions.append((zone_id, node_id, term))
        if self.fail_acquire:
            raise ConnectionError("database unavailable")
        return self.next_token

    def renew(self, zone_id, node_id, term, token):
        self.renewals.append((zone_id, node_id, term, token))
        return self.renew_result

    def release(self, zone_id, node_id, term, token):
        self.releases.append((zone_id, node_id, term, token))

    @contextmanager
    def fenced_transaction(self, zone_id, node_id, term, token):
        self.grants.append((zone_id, node_id, term, token))
        if self.reject:
            raise LeaseLostError("stale fence")
        yield self.cursor
        if self.fail_commit:
            raise RuntimeError("commit failed")


class Tests(unittest.TestCase):
    def setUp(self):
        self.store = LocalStore(":memory:")
        self.store.open()
        self.authority = FakeAuthority()

    def tearDown(self):
        self.store.close()

    def forwarder(self, *, is_controller=lambda: True, node_id="B"):
        return DatabaseForwarder(
            self.store,
            self.authority,
            "zone",
            node_id,
            get_controller=lambda: ControllerInfo(node_id, 7, "zone:7:opaque"),
            is_controller=is_controller,
            settings=ForwarderSettings(batch_size=10),
        )

    def test_controller_only_and_ack_after_commit(self):
        message = Message("m1", MessageType.METRIC, "A", "B", {"x": 1})
        self.store.accept_inbound(message)

        forwarded = self.forwarder().tick()

        self.assertEqual(forwarded, 1)
        self.assertEqual(self.store.get_inbound_depth(), 0)
        self.assertEqual(self.authority.acquisitions, [("zone", "B", 7)])
        self.assertEqual(self.authority.grants, [("zone", "B", 7, "db-fence")])
        self.assertIn("network_monitor_insert_metric", self.authority.cursor.executions[0][0])
        self.assertEqual(
            self.authority.cursor.executions[0][1][:4],
            ("zone", "B", 7, "db-fence"),
        )

    def test_member_does_not_drain_inbox(self):
        message = Message("m2", MessageType.METRIC, "A", "B", {"x": 2})
        self.store.accept_inbound(message)

        self.assertEqual(self.forwarder(is_controller=lambda: False).tick(), 0)
        self.assertEqual(self.store.get_inbound_depth(), 1)
        self.assertEqual(self.authority.grants, [])
        self.assertEqual(self.authority.acquisitions, [])

    def test_controller_check_defaults_to_deny(self):
        message = Message("m-no-role", MessageType.METRIC, "A", "B", {"x": 1})
        self.store.accept_inbound(message)
        forwarder = DatabaseForwarder(
            self.store,
            self.authority,
            "zone",
            "B",
            get_controller=lambda: ControllerInfo("B", 7, "zone:7:opaque"),
        )

        self.assertEqual(forwarder.tick(), 0)
        self.assertEqual(self.authority.acquisitions, [])
        self.assertEqual(self.store.get_inbound_depth(), 1)

    def test_leaving_zone_controller_releases_database_lease_and_keeps_inbox(self):
        state = {"controller": True}
        forwarder = self.forwarder(is_controller=lambda: state["controller"])
        message = Message("m-stepdown", MessageType.METRIC, "A", "B", {"x": 3})
        self.store.accept_inbound(message)
        self.assertEqual(forwarder.tick(), 1)

        message = Message("m-after-stepdown", MessageType.METRIC, "A", "B", {"x": 4})
        self.store.accept_inbound(message)
        state["controller"] = False
        self.assertEqual(forwarder.tick(), 0)
        self.assertEqual(self.store.get_inbound_depth(), 1)
        self.assertEqual(self.authority.releases, [("zone", "B", 7, "db-fence")])

    def test_failed_commit_keeps_inbox(self):
        message = Message("m3", MessageType.METRIC, "A", "B", {"x": 3})
        self.store.accept_inbound(message)
        self.authority.fail_commit = True

        with self.assertRaises(RuntimeError):
            self.forwarder().tick()

        self.assertEqual(self.store.get_inbound_depth(), 1)

    def test_duplicate_inbox_records_are_idempotent(self):
        message = Message("m4", MessageType.METRIC, "A", "B", {"x": 4})
        self.assertTrue(self.store.accept_inbound(message))
        self.assertFalse(self.store.accept_inbound(message))

        self.assertEqual(self.forwarder().tick(), 1)
        self.assertEqual(self.store.get_inbound_depth(), 0)

    def test_database_lease_is_renewed_and_released_independently(self):
        forwarder = self.forwarder()
        self.store.accept_inbound(Message("m-lease", MessageType.METRIC, "A", "B", {"x": 8}))

        self.assertEqual(forwarder.tick(), 1)
        self.store.accept_inbound(Message("m-lease-2", MessageType.METRIC, "A", "B", {"x": 9}))
        self.assertEqual(forwarder.tick(), 1)
        self.assertEqual(self.authority.renewals, [("zone", "B", 7, "db-fence")])

        forwarder.stop()
        self.assertEqual(self.authority.releases, [("zone", "B", 7, "db-fence")])

    def test_idle_forwarder_releases_database_lease(self):
        forwarder = self.forwarder()
        self.store.accept_inbound(Message("m-idle", MessageType.METRIC, "A", "B", {"x": 1}))
        self.assertEqual(forwarder.tick(), 1)

        self.assertEqual(forwarder.tick(), 0)
        self.assertEqual(self.authority.releases, [("zone", "B", 7, "db-fence")])

    def test_expired_database_lease_is_reacquired_before_retry(self):
        forwarder = self.forwarder()
        self.store.accept_inbound(Message("m-expire", MessageType.METRIC, "A", "B", {"x": 1}))
        self.assertEqual(forwarder.tick(), 1)

        self.authority.renew_result = False
        self.authority.next_token = "new-db-fence"
        self.store.accept_inbound(Message("m-after-expire", MessageType.METRIC, "A", "B", {"x": 2}))
        self.assertEqual(forwarder.tick(), 1)
        self.assertEqual(self.authority.grants[-1], ("zone", "B", 7, "new-db-fence"))
        self.assertEqual(self.store.get_inbound_depth(), 0)

    def test_database_connection_failure_keeps_records_for_same_worker_retry(self):
        forwarder = self.forwarder()
        message = Message("m-connection-fail", MessageType.METRIC, "A", "B", {"x": 1})
        self.store.accept_inbound(message)
        self.authority.fail_acquire = True

        with self.assertRaisesRegex(ConnectionError, "database unavailable"):
            forwarder.tick()
        self.assertEqual(self.store.get_inbound_depth(), 1)

        self.authority.fail_acquire = False
        self.assertEqual(forwarder.tick(), 1)
        self.assertEqual(self.store.get_inbound_depth(), 0)

    def test_database_rejects_stale_fencing_token_without_ack(self):
        message = Message("m5", MessageType.METRIC, "A", "B", {"x": 5})
        self.store.accept_inbound(message)
        self.authority.reject = True

        self.assertEqual(self.forwarder().tick(), 0)
        self.assertEqual(self.store.get_inbound_depth(), 1)

    def test_database_outage_keeps_zone_inbox_and_retries_independent_lease(self):
        message = Message("m-db-outage", MessageType.METRIC, "A", "B", {"x": 7})
        self.store.accept_inbound(message)
        self.authority.next_token = None

        forwarder = self.forwarder()
        self.assertEqual(forwarder.tick(), 0)
        self.assertEqual(self.store.get_inbound_depth(), 1)
        self.assertEqual(self.authority.acquisitions, [("zone", "B", 7)])

        self.authority.next_token = "new-db-fence"
        self.assertEqual(forwarder.tick(), 1)
        self.assertEqual(self.store.get_inbound_depth(), 0)
        self.assertEqual(self.authority.grants[-1], ("zone", "B", 7, "new-db-fence"))

    def test_stop_timeout_keeps_worker_reference_and_blocks_restart(self):
        forwarder = DatabaseForwarder(
            self.store,
            self.authority,
            "zone",
            "B",
            get_controller=lambda: None,
            settings=ForwarderSettings(poll_interval=0.01, stop_timeout=0.01),
        )
        entered = threading.Event()
        release = threading.Event()

        def blocked_tick():
            entered.set()
            release.wait()
            return 0

        forwarder.tick = blocked_tick
        forwarder.start()
        self.assertTrue(entered.wait(1))

        with self.assertRaises(TimeoutError):
            forwarder.stop()
        with self.assertRaisesRegex(RuntimeError, "still stopping"):
            forwarder.start()

        release.set()
        forwarder.stop()
        forwarder.start()
        forwarder.stop()

    def test_does_not_write_when_controller_identity_does_not_match_node(self):
        message = Message("m6", MessageType.METRIC, "A", "B", {"x": 6})
        self.store.accept_inbound(message)
        forwarder = DatabaseForwarder(
            self.store,
            self.authority,
            "zone",
            "B",
            get_controller=lambda: ControllerInfo("C", 8, "10:nonce"),
        )

        self.assertEqual(forwarder.tick(), 0)
        self.assertEqual(self.authority.grants, [])
        self.assertEqual(self.authority.acquisitions, [])
        self.assertEqual(self.store.get_inbound_depth(), 1)

    def test_postgres_connection_requires_mutual_tls_files_and_verify_full(self):
        with TemporaryDirectory() as temp_dir:
            root = Path(temp_dir, "root.pem")
            certificate = Path(temp_dir, "node.crt")
            key = Path(temp_dir, "node.key")
            for path in (root, certificate, key):
                path.write_text("test")

            connect = Mock(return_value=object())
            psycopg = ModuleType("psycopg")
            psycopg.connect = connect
            tls = PostgresTLSConfig(str(root), str(certificate), str(key))

            with patch.dict("sys.modules", {"psycopg": psycopg}):
                factory = PostgresConnectionFactory(
                    "postgresql://node_role@db.example/monitor", tls
                )
                factory()

            self.assertEqual(connect.call_args.kwargs["sslmode"], "verify-full")
            self.assertEqual(connect.call_args.kwargs["sslrootcert"], str(root))
            self.assertEqual(connect.call_args.kwargs["sslcert"], str(certificate))
            self.assertEqual(connect.call_args.kwargs["sslkey"], str(key))

    def test_postgres_tls_configuration_rejects_missing_certificate(self):
        with self.assertRaises(ValueError):
            PostgresTLSConfig("missing-root.pem", "missing-node.crt", "missing-node.key")


if __name__ == "__main__":
    unittest.main()

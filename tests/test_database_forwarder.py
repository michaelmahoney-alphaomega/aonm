import unittest

from network_monitor.models import Message, MessageType
from network_monitor.storage.forwarder import DatabaseForwarder, ForwarderSettings
from network_monitor.storage.local_store import LocalStore


class FakeCursor:
    def __init__(self):
        self.executions = []

    def execute(self, sql, params=None):
        self.executions.append((sql, params))

    def close(self):
        pass


class FakeConnection:
    def __init__(self):
        self.cursor_obj = FakeCursor()
        self.commits = 0
        self.rollbacks = 0
        self.closed = False

    def cursor(self):
        return self.cursor_obj

    def commit(self):
        self.commits += 1

    def rollback(self):
        self.rollbacks += 1

    def close(self):
        self.closed = True


class Tests(unittest.TestCase):
    def setUp(self):
        self.store = LocalStore(":memory:")
        self.store.open()
        self.connections = []

    def tearDown(self):
        self.store.close()

    def factory(self):
        connection = FakeConnection()
        self.connections.append(connection)
        return connection

    def test_controller_only_and_ack_after_commit(self):
        message = Message("m1", MessageType.METRIC, "A", "B", {"x": 1})
        self.store.accept_inbound(message)
        forwarder = DatabaseForwarder(
            self.store,
            is_controller=lambda: True,
            connection_factory=self.factory,
            settings=ForwarderSettings(batch_size=10),
        )

        forwarded = forwarder.tick()

        self.assertEqual(forwarded, 1)
        self.assertEqual(self.store.get_inbound_depth(), 0)
        self.assertEqual(len(self.connections), 1)
        self.assertGreaterEqual(self.connections[0].commits, 2)

    def test_member_does_not_drain_inbox(self):
        message = Message("m2", MessageType.METRIC, "A", "B", {"x": 2})
        self.store.accept_inbound(message)
        forwarder = DatabaseForwarder(
            self.store,
            is_controller=lambda: False,
            connection_factory=self.factory,
        )

        self.assertEqual(forwarder.tick(), 0)
        self.assertEqual(self.store.get_inbound_depth(), 1)
        self.assertEqual(self.connections, [])

    def test_failed_commit_keeps_inbox(self):
        class FailingConnection(FakeConnection):
            def commit(self):
                raise RuntimeError("commit failed")

        def failing_factory():
            connection = FailingConnection()
            self.connections.append(connection)
            return connection

        message = Message("m3", MessageType.METRIC, "A", "B", {"x": 3})
        self.store.accept_inbound(message)
        forwarder = DatabaseForwarder(
            self.store,
            is_controller=lambda: True,
            connection_factory=failing_factory,
        )

        with self.assertRaises(RuntimeError):
            forwarder.tick()

        self.assertEqual(self.store.get_inbound_depth(), 1)
        self.assertEqual(self.connections[0].rollbacks, 1)

    def test_duplicate_inbox_records_are_idempotent(self):
        message = Message("m4", MessageType.METRIC, "A", "B", {"x": 4})
        self.assertTrue(self.store.accept_inbound(message))
        self.assertFalse(self.store.accept_inbound(message))
        forwarder = DatabaseForwarder(
            self.store,
            is_controller=lambda: True,
            connection_factory=self.factory,
        )

        self.assertEqual(forwarder.tick(), 1)
        self.assertEqual(self.store.get_inbound_depth(), 0)


if __name__ == "__main__":
    unittest.main()

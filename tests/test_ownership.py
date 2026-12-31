import unittest
import uuid
from math import inf, nan

from network_monitor.cluster.ownership import LeaseLostError, PostgresLeadershipAuthority


class FakeCursor:
    def __init__(self, rows=(), rowcount=0):
        self.rows = list(rows)
        self.rowcount = rowcount
        self.executed = []
        self.closed = False

    def execute(self, operation, parameters=()):
        self.executed.append((operation, parameters))

    def fetchone(self):
        return self.rows.pop(0) if self.rows else None

    def close(self):
        self.closed = True


class FakeConnection:
    def __init__(self, cursor):
        self._cursor = cursor
        self.commits = 0
        self.rollbacks = 0
        self.closed = False

    def cursor(self):
        return self._cursor

    def commit(self):
        self.commits += 1

    def rollback(self):
        self.rollbacks += 1

    def close(self):
        self.closed = True


class PostgresAuthorityTests(unittest.TestCase):
    def authority(self, rows=(), rowcount=0):
        cursor = FakeCursor(rows, rowcount)
        connection = FakeConnection(cursor)
        authority = PostgresLeadershipAuthority(lambda: connection, lease_seconds=4)
        return authority, cursor, connection

    def test_acquire_uses_locked_row_and_returns_fencing_generation(self):
        authority, cursor, connection = self.authority([(0, False), (7,)])
        token = authority.acquire("zone-a", "node-1", 1)

        self.assertRegex(token, r"^7:[0-9a-f-]{36}$")
        statements = [sql.upper() for sql, _ in cursor.executed]
        self.assertTrue(any("FOR UPDATE" in sql for sql in statements))
        self.assertTrue(any("CLOCK_TIMESTAMP()" in sql for sql in statements))
        self.assertEqual(connection.commits, 1)
        self.assertTrue(connection.closed)

    def test_acquire_rejects_live_lease_and_older_term(self):
        authority, cursor, _ = self.authority([(5, True)])
        self.assertIsNone(authority.acquire("zone-a", "node-2", 6))
        self.assertEqual(len(cursor.executed), 2)

        authority, cursor, _ = self.authority([(5, False), (8,)])
        self.assertEqual(authority.acquire("zone-a", "node-2", 5).split(":")[0], "8")
        self.assertEqual(len(cursor.executed), 3)

        authority, cursor, _ = self.authority([(5, False)])
        self.assertIsNone(authority.acquire("zone-a", "node-2", 4))
        self.assertEqual(len(cursor.executed), 2)

    def test_renew_verify_and_release_bind_exact_token(self):
        nonce = uuid.uuid4()
        token = f"3:{nonce}"
        authority, cursor, _ = self.authority(rowcount=1)

        self.assertTrue(authority.renew("zone-a", "node-1", 9, token))
        self.assertEqual(cursor.executed[0][1], (4, "zone-a", "node-1", 9, 3, nonce))
        self.assertIn("lease_expires_at > clock_timestamp()", cursor.executed[0][0])

        authority, cursor, _ = self.authority([(True,)])
        self.assertTrue(authority.verify("zone-a", "node-1", 9, token))
        self.assertEqual(cursor.executed[0][1], ("zone-a", "node-1", 9, 3, nonce))

        authority, cursor, _ = self.authority()
        authority.release("zone-a", "node-1", 9, token)
        self.assertEqual(cursor.executed[0][1], ("zone-a", "node-1", 9, 3, nonce))
        self.assertIn("fencing_number = %s", cursor.executed[0][0])

    def test_invalid_token_fails_closed_without_database_access(self):
        authority, cursor, connection = self.authority()
        self.assertFalse(authority.verify("zone-a", "node-1", 1, "bad"))
        self.assertFalse(authority.renew("zone-a", "node-1", 1, "bad"))
        authority.release("zone-a", "node-1", 1, "bad")
        self.assertEqual(cursor.executed, [])
        self.assertEqual(connection.commits, 0)

    def test_fenced_transaction_holds_lease_row_lock_for_sink_write(self):
        authority, cursor, connection = self.authority([(True,)])
        nonce = uuid.uuid4()
        token = f"3:{nonce}"
        with authority.fenced_transaction("zone-a", "node-1", 9, token) as sink_cursor:
            self.assertIs(sink_cursor, cursor)
            sink_cursor.execute("INSERT INTO monitored_data VALUES (%s)", (42,))
        self.assertIn("network_monitor_check_fence", cursor.executed[0][0])
        self.assertEqual(cursor.executed[0][1], ("zone-a", "node-1", 9, token))
        self.assertEqual(connection.commits, 1)

    def test_fenced_transaction_uses_separate_sink_credentials(self):
        authority_cursor = FakeCursor()
        authority_connection = FakeConnection(authority_cursor)
        sink_cursor = FakeCursor([(True,)])
        sink_connection = FakeConnection(sink_cursor)
        authority = PostgresLeadershipAuthority(
            lambda: authority_connection,
            sink_connection_factory=lambda: sink_connection,
        )

        with authority.fenced_transaction(
            "zone-a", "node-1", 9, f"3:{uuid.uuid4()}"
        ) as cursor:
            cursor.execute("INSERT INTO monitored_data VALUES (%s)", (42,))

        self.assertIs(cursor, sink_cursor)
        self.assertEqual(authority_connection.commits, 0)
        self.assertEqual(sink_connection.commits, 1)
        self.assertIn("network_monitor_check_fence", sink_cursor.executed[0][0])

    def test_fenced_transaction_rejects_lost_lease_and_rolls_back(self):
        authority, cursor, connection = self.authority([None])
        with self.assertRaises(LeaseLostError):
            with authority.fenced_transaction("zone-a", "node-1", 9, f"3:{uuid.uuid4()}"):
                self.fail("stale controller must not enter the sink transaction")
        self.assertEqual(connection.rollbacks, 1)
        self.assertEqual(connection.commits, 0)
        self.assertEqual(len(cursor.executed), 1)

    def test_acquire_rejects_invalid_terms(self):
        authority, _, _ = self.authority()
        for term in (0, -1, True):
            with self.subTest(term=term), self.assertRaises(ValueError):
                authority.acquire("zone-a", "node-1", term)

    def test_lease_duration_must_be_finite_and_positive(self):
        for duration in (0, -1, inf, nan, True):
            with self.subTest(duration=duration), self.assertRaises(ValueError):
                PostgresLeadershipAuthority(lambda: None, lease_seconds=duration)


if __name__ == "__main__":
    unittest.main()

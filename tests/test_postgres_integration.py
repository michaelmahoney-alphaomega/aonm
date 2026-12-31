"""Opt-in integration tests against a local PostgreSQL database.

Run scripts/setup_postgres_integration.ps1 to create the isolated test database,
apply the fencing migration, and execute these tests.
"""
import os
import unittest
import uuid

from network_monitor.cluster.ownership import LeaseLostError, PostgresLeadershipAuthority
from network_monitor.models import ControllerInfo, Message, MessageType
from network_monitor.storage.forwarder import DatabaseForwarder
from network_monitor.storage.local_store import LocalStore


POSTGRES_TEST_DSN = os.environ.get("AONM_POSTGRES_TEST_DSN")


@unittest.skipUnless(POSTGRES_TEST_DSN, "set AONM_POSTGRES_TEST_DSN to run PostgreSQL integration tests")
class PostgresIntegrationTests(unittest.TestCase):
    def setUp(self):
        try:
            import psycopg
        except ImportError:
            self.skipTest("install the optional PostgreSQL dependency with pip install -e '.[postgres]'")

        self.psycopg = psycopg
        self.zone_id = f"integration-{uuid.uuid4()}"
        self.node_id = f"node-{uuid.uuid4()}"
        self.message_ids = []
        self.admin_connection = psycopg.connect(POSTGRES_TEST_DSN)
        self.database_role = self.admin_connection.execute(
            "SELECT SESSION_USER"
        ).fetchone()[0]
        self.admin_connection.execute(
            """
            INSERT INTO network_monitor_db_principals
                (database_role, zone_id, node_id, can_forward)
            VALUES (%s, %s, %s, TRUE)
            """,
            (self.database_role, self.zone_id, self.node_id),
        )
        self.admin_connection.commit()
        self.addCleanup(self._cleanup_database)
        self.authority = PostgresLeadershipAuthority(
            lambda: psycopg.connect(POSTGRES_TEST_DSN),
            lease_seconds=30,
        )

    def _cleanup_database(self):
        if self.admin_connection.closed:
            return
        self.admin_connection.execute(
            "DELETE FROM network_metrics WHERE message_id = ANY(%s)",
            (self.message_ids,),
        )
        self.admin_connection.execute(
            "DELETE FROM network_monitor_db_principals WHERE zone_id = %s",
            (self.zone_id,),
        )
        self.admin_connection.execute(
            "DELETE FROM network_monitor_zone_leases WHERE zone_id = %s",
            (self.zone_id,),
        )
        self.admin_connection.commit()
        self.admin_connection.close()

    def _insert_metric(self, token, message_id):
        from psycopg.types.json import Jsonb

        with self.authority.fenced_transaction(
            self.zone_id, self.node_id, 1, token
        ) as cursor:
            cursor.execute(
                """
                SELECT public.network_monitor_insert_metric(
                    %s, %s, %s, %s, %s, %s, %s, %s
                )
                """,
                (
                    self.zone_id,
                    self.node_id,
                    1,
                    token,
                    message_id,
                    "integration-source",
                    Jsonb({"metric": "latency", "value": 12.5}),
                    1,
                ),
            )

    def test_database_forwarder_commits_metric_before_acknowledging_inbox(self):
        message_id = str(uuid.uuid4())
        self.message_ids.append(message_id)
        store = LocalStore(":memory:")
        store.open()
        self.addCleanup(store.close)
        store.accept_inbound(
            Message(
                message_id,
                MessageType.METRIC,
                "integration-source",
                self.node_id,
                {"metric": "latency", "value": 12.5},
                term=1,
            )
        )
        forwarder = DatabaseForwarder(
            store,
            self.authority,
            self.zone_id,
            self.node_id,
            get_controller=lambda: ControllerInfo(
                self.node_id, 1, f"{self.zone_id}:1:test"
            ),
            is_controller=lambda: True,
        )
        self.addCleanup(forwarder.stop)

        self.assertEqual(forwarder.tick(), 1)
        self.assertEqual(store.get_inbound_depth(), 0)
        row = self.admin_connection.execute(
            """
            SELECT source_node, payload, election_term
            FROM network_metrics
            WHERE message_id = %s
            """,
            (message_id,),
        ).fetchone()
        self.assertEqual(row, ("integration-source", {"metric": "latency", "value": 12.5}, 1))

    def test_fenced_insert_is_idempotent_and_stale_token_is_rejected(self):
        first_token = self.authority.acquire(self.zone_id, self.node_id, 1)
        self.assertIsNotNone(first_token)
        self.assertTrue(self.authority.renew(self.zone_id, self.node_id, 1, first_token))
        message_id = str(uuid.uuid4())
        self.message_ids.append(message_id)

        self._insert_metric(first_token, message_id)
        self._insert_metric(first_token, message_id)
        count = self.admin_connection.execute(
            "SELECT count(*) FROM network_metrics WHERE message_id = %s",
            (message_id,),
        ).fetchone()[0]
        self.assertEqual(count, 1)

        self.authority.release(self.zone_id, self.node_id, 1, first_token)
        second_token = self.authority.acquire(self.zone_id, self.node_id, 1)
        self.assertIsNotNone(second_token)
        self.assertGreater(int(second_token.split(":", 1)[0]), int(first_token.split(":", 1)[0]))
        self.assertFalse(self.authority.verify(self.zone_id, self.node_id, 1, first_token))
        stale_message_id = str(uuid.uuid4())
        self.message_ids.append(stale_message_id)
        with self.assertRaises(LeaseLostError):
            self._insert_metric(first_token, stale_message_id)
        self.assertTrue(self.authority.verify(self.zone_id, self.node_id, 1, second_token))


if __name__ == "__main__":
    unittest.main()

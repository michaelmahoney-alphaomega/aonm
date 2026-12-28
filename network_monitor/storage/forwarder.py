"""Controller-only forwarding of durable SQLite inbox records to PostgreSQL."""
from __future__ import annotations

import logging
import re
import threading
from dataclasses import dataclass
from typing import Callable
import json

from network_monitor.core.lifecycle import ManagedService
from network_monitor.models import Message
from network_monitor.storage.local_store import LocalStore

LOG = logging.getLogger(__name__)


@dataclass(frozen=True)
class ForwarderSettings:
    poll_interval: float = 0.5
    batch_size: int = 100
    connect_timeout: float = 5.0
    table_name: str = "network_metrics"

    def __post_init__(self) -> None:
        if self.poll_interval <= 0 or self.connect_timeout <= 0:
            raise ValueError("Forwarder intervals must be positive")
        if self.batch_size < 1:
            raise ValueError("batch_size must be positive")
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", self.table_name):
            raise ValueError("table_name must be a safe SQL identifier")


class DatabaseForwarder(ManagedService):
    """Drain controller inbox records into PostgreSQL exactly once per commit.

    PostgreSQL is the authoritative central sink.  The SQLite inbox remains
    intact until PostgreSQL confirms a transaction commit, so repeated or
    interrupted forwarding is safe because message IDs are primary keys.
    """

    def __init__(
        self,
        store: LocalStore,
        dsn: str | None = None,
        is_controller: Callable[[], bool] | None = None,
        *,
        connection_factory: Callable[[], object] | None = None,
        settings: ForwarderSettings | None = None,
        table_name: str | None = None,
        database_url: str | None = None,
        postgres_dsn: str | None = None,
    ) -> None:
        self.store = store
        self.dsn = dsn or database_url or postgres_dsn
        self.is_controller = is_controller or (lambda: True)
        self.connection_factory = connection_factory
        self.settings = settings or ForwarderSettings()
        if table_name is not None:
            if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", table_name):
                raise ValueError("table_name must be a safe SQL identifier")
            object.__setattr__(self.settings, "table_name", table_name)

        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._running = False
        self._schema_ready = False

    def start(self) -> None:
        with self._lock:
            if self._running:
                return
            self._stop.clear()
            self._running = True
            self._thread = threading.Thread(
                target=self._run,
                name="postgres-forwarder",
                daemon=True,
            )
            self._thread.start()

    def stop(self) -> None:
        with self._lock:
            if not self._running:
                return
            self._running = False
            self._stop.set()
            thread = self._thread
        if thread and thread is not threading.current_thread():
            thread.join(timeout=self.settings.poll_interval + 1)
        with self._lock:
            self._thread = None

    def is_healthy(self) -> bool:
        with self._lock:
            return self._running and self._thread is not None and self._thread.is_alive()

    def _connect(self) -> object:
        if self.connection_factory is not None:
            connection = self.connection_factory()
            if connection is None:
                raise RuntimeError("PostgreSQL connection factory returned no connection")
            return connection
        if not self.dsn:
            raise RuntimeError("A PostgreSQL DSN or connection factory is required")

        try:
            import psycopg

            return psycopg.connect(
                self.dsn,
                connect_timeout=int(max(1, round(self.settings.connect_timeout))),
            )
        except ImportError:
            try:
                import psycopg2
            except ImportError as exc:
                raise RuntimeError(
                    "Install psycopg (recommended) or psycopg2 to use PostgreSQL forwarding"
                ) from exc
            return psycopg2.connect(
                self.dsn,
                connect_timeout=int(max(1, round(self.settings.connect_timeout))),
            )

    def _close(self, connection: object) -> None:
        close = getattr(connection, "close", None)
        if close is not None:
            close()

    def _rollback(self, connection: object) -> None:
        rollback = getattr(connection, "rollback", None)
        if rollback is not None:
            rollback()

    def _commit(self, connection: object) -> None:
        commit = getattr(connection, "commit", None)
        if commit is None:
            raise RuntimeError("PostgreSQL connection does not support commit")
        commit()

    @staticmethod
    def _encode_payload(payload: dict) -> object:
        try:
            import psycopg
            from psycopg.types.json import Jsonb

            return Jsonb(payload)
        except ImportError:
            try:
                import psycopg2.extras

                return psycopg2.extras.Json(payload)
            except ImportError:
                return json.dumps(payload, separators=(",", ":"), allow_nan=False)

    def _ensure_schema(self, connection: object) -> None:
        cursor = connection.cursor()
        try:
            cursor.execute(
                f"""
                CREATE TABLE IF NOT EXISTS {self.settings.table_name} (
                    message_id TEXT PRIMARY KEY,
                    source_node TEXT NOT NULL,
                    payload JSONB NOT NULL,
                    election_term BIGINT,
                    received_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
            self._commit(connection)
            self._schema_ready = True
        finally:
            close = getattr(cursor, "close", None)
            if close is not None:
                close()

    def tick(self) -> int:
        """Forward one bounded batch. Returns the number of committed records."""
        if not self.is_controller():
            return 0

        messages = self.store.get_inbound(self.settings.batch_size)
        if not messages:
            return 0

        connection = self._connect()
        cursor = None
        try:
            if not self._schema_ready:
                self._ensure_schema(connection)
            cursor = connection.cursor()
            table = self.settings.table_name
            insert_sql = (
                f"INSERT INTO {table} "
                "(message_id, source_node, payload, election_term) "
                "VALUES (%s, %s, %s, %s) "
                "ON CONFLICT (message_id) DO NOTHING"
            )
            for message in messages:
                cursor.execute(
                    insert_sql,
                    (
                        message.message_id,
                        message.source_node,
                        self._encode_payload(message.payload),
                        message.term,
                    ),
                )
            self._commit(connection)
        except BaseException:
            self._rollback(connection)
            raise
        finally:
            if cursor is not None:
                close = getattr(cursor, "close", None)
                if close is not None:
                    close()
            self._close(connection)

        # ACK only after the complete batch commits.  On a crash, PostgreSQL's
        # primary key makes replay idempotent and the SQLite row remains.
        for message in messages:
            self.store.acknowledge_inbound(message.message_id)
        return len(messages)

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                self.tick()
            except Exception:
                LOG.exception("PostgreSQL forwarding cycle failed")
            self._stop.wait(self.settings.poll_interval)


# A concise compatibility name for deployments that prefer the sink's role.
PostgresForwarder = DatabaseForwarder

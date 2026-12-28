"""Controller-only forwarding of durable SQLite inbox records to PostgreSQL."""
from __future__ import annotations

import json
import logging
import threading
from dataclasses import dataclass
from typing import Callable

from network_monitor.cluster.ownership import LeaseLostError, PostgresLeadershipAuthority
from network_monitor.core.lifecycle import ManagedService
from network_monitor.models import ControllerInfo, Message
from network_monitor.storage.local_store import LocalStore

LOG = logging.getLogger(__name__)


@dataclass(frozen=True)
class ForwarderSettings:
    poll_interval: float = 0.5
    batch_size: int = 100

    def __post_init__(self) -> None:
        if self.poll_interval <= 0:
            raise ValueError("poll_interval must be positive")
        if self.batch_size < 1:
            raise ValueError("batch_size must be positive")


class DatabaseForwarder(ManagedService):
    """Drain controller inbox records into PostgreSQL with idempotent retries.

    PostgreSQL is the authoritative central sink.  The SQLite inbox remains
    intact until PostgreSQL confirms a transaction commit, so repeated or
    interrupted forwarding is safe because message IDs are primary keys.
    """

    def __init__(
        self,
        store: LocalStore,
        authority: PostgresLeadershipAuthority,
        zone_id: str,
        node_id: str,
        get_controller: Callable[[], ControllerInfo | None],
        *,
        settings: ForwarderSettings | None = None,
        is_controller: Callable[[], bool] | None = None,
    ) -> None:
        self.store = store
        if not zone_id or not node_id:
            raise ValueError("zone_id and node_id must be non-empty")
        self.authority = authority
        self.zone_id = zone_id
        self.node_id = node_id
        self.get_controller = get_controller
        self.is_controller = is_controller or (lambda: True)
        self.settings = settings or ForwarderSettings()

        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._running = False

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

    def tick(self) -> int:
        """Forward one fenced batch; returns the number of committed records."""
        if not self.is_controller():
            return 0

        controller = self.get_controller()
        if (
            controller is None
            or controller.node_id != self.node_id
            or not controller.fencing_token
        ):
            return 0

        messages = self.store.get_inbound(self.settings.batch_size)
        if not messages:
            return 0

        try:
            with self.authority.fenced_transaction(
                self.zone_id,
                controller.node_id,
                controller.term,
                controller.fencing_token,
            ) as cursor:
                insert_sql = """
                    SELECT public.network_monitor_insert_metric(%s, %s, %s, %s, %s, %s, %s, %s)
                """
                for message in messages:
                    cursor.execute(
                        insert_sql,
                        (
                            self.zone_id,
                            controller.node_id,
                            controller.term,
                            controller.fencing_token,
                            message.message_id,
                            message.source_node,
                            self._encode_payload(message.payload),
                            message.term,
                        ),
                    ),
        except LeaseLostError:
            LOG.warning(
                "PostgreSQL rejected stale controller %s in zone %s",
                controller.node_id,
                self.zone_id,
            )
            return 0

        # fenced_transaction commits before returning. On crash/replay the DB
        # primary key makes inserts idempotent.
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

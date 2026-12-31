"""Controller-only forwarding of durable SQLite inbox records to PostgreSQL."""
from __future__ import annotations

import json
import logging
import math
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
    stop_timeout: float = 10.0

    def __post_init__(self) -> None:
        if (
            isinstance(self.poll_interval, bool)
            or not math.isfinite(self.poll_interval)
            or self.poll_interval <= 0
        ):
            raise ValueError("poll_interval must be finite and positive")
        if type(self.batch_size) is not int or self.batch_size < 1:
            raise ValueError("batch_size must be positive")
        if (
            isinstance(self.stop_timeout, bool)
            or not math.isfinite(self.stop_timeout)
            or self.stop_timeout <= 0
        ):
            raise ValueError("stop_timeout must be finite and positive")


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
        self.is_controller = is_controller or (lambda: False)
        self.settings = settings or ForwarderSettings()

        self._lock = threading.RLock()
        self._tick_lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._running = False
        self._lease_owner: tuple[str, int] | None = None
        self._database_token: str | None = None

    def start(self) -> None:
        with self._lock:
            if self._running:
                return
            if self._thread is not None and self._thread.is_alive():
                raise RuntimeError("Previous DatabaseForwarder worker is still stopping")
            self._thread = None
            self._stop.clear()
            thread = threading.Thread(
                target=self._run,
                name="postgres-forwarder",
                daemon=True,
            )
            self._thread = thread
            try:
                thread.start()
            except BaseException:
                self._thread = None
                raise
            self._running = True

    def stop(self) -> None:
        with self._lock:
            self._running = False
            self._stop.set()
            thread = self._thread
        if thread is threading.current_thread():
            raise RuntimeError("DatabaseForwarder cannot stop itself from its worker thread")
        if thread is not None:
            thread.join(timeout=self.settings.stop_timeout)
            if thread.is_alive():
                raise TimeoutError("DatabaseForwarder worker did not stop before the timeout")
        with self._tick_lock:
            with self._lock:
                if self._thread is thread:
                    self._thread = None
                self._release_database_lease()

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
        with self._tick_lock:
            return self._tick_once()

    def _tick_once(self) -> int:
        if not self.is_controller():
            with self._lock:
                self._release_database_lease()
            return 0

        controller = self.get_controller()
        if (
            controller is None
            or controller.node_id != self.node_id
        ):
            with self._lock:
                self._release_database_lease()
            return 0

        messages = self.store.get_inbound(self.settings.batch_size)
        if not messages:
            with self._lock:
                self._release_database_lease()
            return 0

        with self._lock:
            token = self._ensure_database_lease(controller)
        if token is None:
            return 0

        try:
            with self.authority.fenced_transaction(
                self.zone_id,
                controller.node_id,
                controller.term,
                token,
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
                            token,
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

    def _ensure_database_lease(self, controller: ControllerInfo) -> str | None:
        owner = (controller.node_id, controller.term)
        if self._lease_owner != owner:
            self._release_database_lease()
            self._lease_owner = owner
            self._database_token = None

        if self._database_token is not None:
            if self.authority.renew(
                self.zone_id, controller.node_id, controller.term, self._database_token
            ):
                return self._database_token
            self._database_token = None

        token = self.authority.acquire(self.zone_id, controller.node_id, controller.term)
        self._database_token = token
        return token

    def _release_database_lease(self) -> None:
        if self._lease_owner is None or self._database_token is None:
            self._lease_owner = None
            self._database_token = None
            return
        node_id, term = self._lease_owner
        token = self._database_token
        self._lease_owner = None
        self._database_token = None
        self.authority.release(self.zone_id, node_id, term, token)

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                self.tick()
            except Exception:
                LOG.exception("PostgreSQL forwarding cycle failed")
            self._stop.wait(self.settings.poll_interval)


# A concise compatibility name for deployments that prefer the sink's role.
PostgresForwarder = DatabaseForwarder

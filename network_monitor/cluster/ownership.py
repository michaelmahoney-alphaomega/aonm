"""PostgreSQL-backed leases and monotonically increasing fencing tokens.

All nodes in a zone must use the same strongly consistent PostgreSQL primary.
Controller-only sinks must validate the current token in the same transaction as
their write; an in-process lease check alone cannot fence a paused former leader.
"""
from __future__ import annotations

import re
import uuid
from contextlib import contextmanager
from math import isfinite
from typing import Callable, Iterator, Protocol


class Cursor(Protocol):
    rowcount: int

    def execute(self, operation: str, parameters: tuple[object, ...] = ()) -> object: ...
    def fetchone(self) -> tuple[object, ...] | None: ...
    def close(self) -> None: ...


class Connection(Protocol):
    def cursor(self) -> Cursor: ...
    def commit(self) -> None: ...
    def rollback(self) -> None: ...
    def close(self) -> None: ...


ConnectionFactory = Callable[[], Connection]


class LeaseLostError(RuntimeError):
    """Raised when a controller attempts a sink transaction with a stale lease."""


class PostgresLeadershipAuthority:
    """Database-forwarding lease authority shared through PostgreSQL row locking.

    ``connection_factory`` should return a new DB-API connection to the zone's
    authoritative PostgreSQL primary. Credentials and TLS settings belong in
    that factory, not in application configuration. Call ``ensure_schema`` as
    part of deployment/migration setup before starting ZoneManagers.
    """

    def __init__(
        self,
        connection_factory: ConnectionFactory,
        *,
        lease_seconds: float = 6.0,
        sink_connection_factory: ConnectionFactory | None = None,
    ):
        if isinstance(lease_seconds, bool) or not isfinite(lease_seconds) or lease_seconds <= 0:
            raise ValueError("lease_seconds must be positive")
        self._connection_factory = connection_factory
        self._sink_connection_factory = sink_connection_factory or connection_factory
        self.lease_seconds = lease_seconds

    @contextmanager
    def _transaction(
        self, connection_factory: ConnectionFactory | None = None
    ) -> Iterator[Cursor]:
        connection = (connection_factory or self._connection_factory)()
        cursor: Cursor | None = None
        try:
            cursor = connection.cursor()
            yield cursor
            connection.commit()
        except BaseException:
            connection.rollback()
            raise
        finally:
            try:
                if cursor is not None:
                    cursor.close()
            finally:
                connection.close()

    def ensure_schema(self) -> None:
        """Create the lease table; use the deployment migration for full setup."""
        with self._transaction() as cursor:
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS network_monitor_zone_leases (
                    zone_id TEXT PRIMARY KEY,
                    term BIGINT NOT NULL CHECK (term >= 0),
                    node_id TEXT,
                    fencing_number BIGINT NOT NULL DEFAULT 0
                        CHECK (fencing_number >= 0),
                    nonce UUID,
                    lease_expires_at TIMESTAMPTZ
                )
                """
            )

    @staticmethod
    def _validate_identity(zone_id: str, node_id: str, term: int) -> None:
        if not zone_id or not node_id:
            raise ValueError("zone_id and node_id must be non-empty")
        if type(term) is not int or term < 0:
            raise ValueError("term must be a non-negative integer")

    @staticmethod
    def _token_parts(token: str) -> tuple[int, uuid.UUID] | None:
        if not isinstance(token, str):
            return None
        match = re.fullmatch(r"([1-9][0-9]{0,18}):([0-9a-fA-F-]{36})", token)
        if match is None:
            return None
        try:
            nonce = uuid.UUID(match.group(2))
        except ValueError:
            return None
        if str(nonce) != match.group(2).lower():
            return None
        return int(match.group(1)), nonce

    def acquire(self, zone_id: str, node_id: str, term: int) -> str | None:
        """Acquire an expired/unowned DB lease using a monotonic fencing number."""
        self._validate_identity(zone_id, node_id, term)
        if term == 0:
            raise ValueError("controller terms must be positive")
        nonce = uuid.uuid4()
        with self._transaction() as cursor:
            cursor.execute(
                """
                INSERT INTO network_monitor_zone_leases
                    (zone_id, term, fencing_number)
                VALUES (%s, 0, 0)
                ON CONFLICT (zone_id) DO NOTHING
                """,
                (zone_id,),
            )
            cursor.execute(
                """
                SELECT term, lease_expires_at > clock_timestamp()
                FROM network_monitor_zone_leases
                WHERE zone_id = %s
                FOR UPDATE
                """,
                (zone_id,),
            )
            row = cursor.fetchone()
            if row is None:
                raise RuntimeError("Lease row disappeared while locked")
            current_term, lease_active = row
            if bool(lease_active) or term < int(current_term):
                return None

            cursor.execute(
                """
                UPDATE network_monitor_zone_leases
                SET term = %s,
                    node_id = %s,
                    fencing_number = fencing_number + 1,
                    nonce = %s,
                    lease_expires_at = clock_timestamp() + (%s * INTERVAL '1 second')
                WHERE zone_id = %s
                RETURNING fencing_number
                """,
                (term, node_id, nonce, self.lease_seconds, zone_id),
            )
            updated = cursor.fetchone()
            if updated is None:
                raise RuntimeError("Lease row disappeared while updating")
            return f"{int(updated[0])}:{nonce}"

    def renew(self, zone_id: str, node_id: str, term: int, token: str) -> bool:
        """Extend only the exact, still-live lease; expired leases cannot revive."""
        self._validate_identity(zone_id, node_id, term)
        parts = self._token_parts(token)
        if parts is None:
            return False
        fencing_number, nonce = parts
        with self._transaction() as cursor:
            cursor.execute(
                """
                UPDATE network_monitor_zone_leases
                SET lease_expires_at = clock_timestamp() + (%s * INTERVAL '1 second')
                WHERE zone_id = %s
                  AND node_id = %s
                  AND term = %s
                  AND fencing_number = %s
                  AND nonce = %s
                  AND lease_expires_at > clock_timestamp()
                """,
                (self.lease_seconds, zone_id, node_id, term, fencing_number, nonce),
            )
            return cursor.rowcount == 1

    def verify(self, zone_id: str, node_id: str, term: int, token: str) -> bool:
        """Check that the token is the current unexpired grant for this zone."""
        self._validate_identity(zone_id, node_id, term)
        parts = self._token_parts(token)
        if parts is None:
            return False
        fencing_number, nonce = parts
        with self._transaction() as cursor:
            cursor.execute(
                """
                SELECT EXISTS (
                    SELECT 1
                    FROM network_monitor_zone_leases
                    WHERE zone_id = %s
                      AND node_id = %s
                      AND term = %s
                      AND fencing_number = %s
                      AND nonce = %s
                      AND lease_expires_at > clock_timestamp()
                )
                """,
                (zone_id, node_id, term, fencing_number, nonce),
            )
            row = cursor.fetchone()
            return row is not None and row[0] is True

    @contextmanager
    def fenced_transaction(
        self, zone_id: str, node_id: str, term: int, token: str
    ) -> Iterator[Cursor]:
        """Run controller-only PostgreSQL writes while holding the lease row lock.

        The lease check and caller's writes share one transaction. A successor
        cannot acquire this zone's lease until the transaction commits or rolls
        back, so a paused stale controller cannot commit after a newer owner.
        """
        self._validate_identity(zone_id, node_id, term)
        parts = self._token_parts(token)
        if parts is None:
            raise LeaseLostError("Invalid fencing token")
        with self._transaction(self._sink_connection_factory) as cursor:
            cursor.execute(
                """
                SELECT public.network_monitor_check_fence(%s, %s, %s, %s)
                """,
                (zone_id, node_id, term, token),
            )
            row = cursor.fetchone()
            if row is None or row[0] is not True:
                raise LeaseLostError("Leadership lease is no longer current")
            yield cursor

    def release(self, zone_id: str, node_id: str, term: int, token: str) -> None:
        """Expire the matching lease without resetting its term or fence counter."""
        self._validate_identity(zone_id, node_id, term)
        parts = self._token_parts(token)
        if parts is None:
            return
        fencing_number, nonce = parts
        with self._transaction() as cursor:
            cursor.execute(
                """
                UPDATE network_monitor_zone_leases
                SET node_id = NULL, nonce = NULL, lease_expires_at = clock_timestamp()
                WHERE zone_id = %s
                  AND node_id = %s
                  AND term = %s
                  AND fencing_number = %s
                  AND nonce = %s
                  AND lease_expires_at > clock_timestamp()
                """,
                (zone_id, node_id, term, fencing_number, nonce),
            )

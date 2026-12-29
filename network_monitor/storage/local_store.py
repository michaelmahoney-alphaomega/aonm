"""Transactional SQLite persistence for node outbox, controller inbox, election and membership.

One SQLite connection is shared only under an RLock (check_same_thread=False).
All public operations are synchronous. Future storage-worker integration may wrap these
methods in a request queue. Do not call them from latency-sensitive socket callbacks.
"""
from __future__ import annotations
import json
import sqlite3
import threading
from pathlib import Path
from typing import Protocol
from network_monitor.models import ElectionContext, ElectionState, MemberInfo, Message, MessageType, ZoneMembership

class ElectionStore(Protocol):
    def load_election_state(self) -> ElectionContext: ...
    def save_election_state(self, state: ElectionContext) -> None: ...

class LocalStore:
    SCHEMA_VERSION = 1
    def __init__(self, database_path: str):
        self.database_path = database_path
        self._lock = threading.RLock()
        self._conn: sqlite3.Connection | None = None

    def _db(self) -> sqlite3.Connection:
        if self._conn is None: raise RuntimeError('LocalStore is not open')
        return self._conn

    def open(self) -> None:
        with self._lock:
            if self._conn is not None: return
            if self.database_path != ':memory:':
                Path(self.database_path).expanduser().parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(self.database_path, timeout=10, check_same_thread=False, isolation_level=None)
            try:
                conn.execute('PRAGMA busy_timeout=10000')
                conn.execute('PRAGMA foreign_keys=ON')
                conn.execute('PRAGMA synchronous=FULL')
                if self.database_path != ':memory:': conn.execute('PRAGMA journal_mode=WAL')
                version = conn.execute('PRAGMA user_version').fetchone()[0]
                if version > self.SCHEMA_VERSION: raise RuntimeError('Database schema newer than application')
                try:
                    conn.executescript('''
                    CREATE TABLE IF NOT EXISTS outbox (
                        message_id TEXT PRIMARY KEY, message_json TEXT NOT NULL,
                        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
                    CREATE TABLE IF NOT EXISTS inbox (
                        message_id TEXT PRIMARY KEY, message_json TEXT NOT NULL,
                        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
                    CREATE TABLE IF NOT EXISTS election (
                        id INTEGER PRIMARY KEY CHECK(id=1), term INTEGER NOT NULL,
                        voted_for TEXT, state TEXT NOT NULL, failed_attempts INTEGER NOT NULL);
                    CREATE TABLE IF NOT EXISTS zone_lease (
                        id INTEGER PRIMARY KEY CHECK(id=1), term INTEGER NOT NULL,
                        holder TEXT NOT NULL, expires_at REAL NOT NULL);
                    CREATE TABLE IF NOT EXISTS membership (
                        id INTEGER PRIMARY KEY CHECK(id=1), zone_id TEXT NOT NULL,
                        version INTEGER NOT NULL, manifest_json TEXT NOT NULL);
                    ''')
                    conn.execute('INSERT OR IGNORE INTO election VALUES (1,0,NULL,?,0)', (ElectionState.IDLE.name,))
                    conn.execute(f'PRAGMA user_version={self.SCHEMA_VERSION}')
                except BaseException:
                    if conn.in_transaction: conn.execute('ROLLBACK')
                    raise
                self._conn = conn
            except BaseException:
                conn.close()
                raise

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None

    @staticmethod
    def _encode_message(message: Message) -> str:
        return json.dumps({'message_id':message.message_id,'message_type':message.message_type.name,
                           'source_node':message.source_node,'destination_node':message.destination_node,
                           'payload':message.payload,'term':message.term}, separators=(',',':'),allow_nan=False)

    @staticmethod
    def _decode_message(data: str) -> Message:
        d=json.loads(data)
        d['message_type']=MessageType[d['message_type']]
        return Message(**d)

    def enqueue_message(self, message: Message) -> None:
        """Persist local outgoing message. Repeated identical IDs are ignored."""
        with self._lock:
            self._db().execute('INSERT OR IGNORE INTO outbox(message_id,message_json) VALUES (?,?)',
                               (message.message_id,self._encode_message(message)))

    def get_pending_messages(self, limit: int = 100) -> list[Message]:
        if limit < 1: raise ValueError('limit must be positive')
        with self._lock:
            rows=self._db().execute('SELECT message_json FROM outbox ORDER BY rowid LIMIT ?', (limit,)).fetchall()
            return [self._decode_message(row[0]) for row in rows]

    def acknowledge_message(self, message_id: str) -> None:
        """Only call after the active controller confirms durable receipt."""
        with self._lock:
            self._db().execute('DELETE FROM outbox WHERE message_id=?',(message_id,))

    def accept_inbound(self, message: Message) -> bool:
        """Durably accept controller inbound message; returns False if already accepted."""
        with self._lock:
            cur=self._db().execute('INSERT OR IGNORE INTO inbox(message_id,message_json) VALUES (?,?)',
                                   (message.message_id,self._encode_message(message)))
            return cur.rowcount == 1

    def get_inbound(self, limit: int = 100) -> list[Message]:
        if limit < 1: raise ValueError('limit must be positive')
        with self._lock:
            rows=self._db().execute('SELECT message_json FROM inbox ORDER BY rowid LIMIT ?', (limit,)).fetchall()
            return [self._decode_message(r[0]) for r in rows]

    def acknowledge_inbound(self, message_id: str) -> None:
        """Only call after central PostgreSQL transaction commits."""
        with self._lock:
            self._db().execute('DELETE FROM inbox WHERE message_id=?',(message_id,))

    def load_election_state(self) -> ElectionContext:
        with self._lock:
            term,voted_for,state,failed=self._db().execute(
                'SELECT term,voted_for,state,failed_attempts FROM election WHERE id=1').fetchone()
            return ElectionContext(term,voted_for,ElectionState[state],set(),failed)

    def save_election_state(self, state: ElectionContext) -> None:
        """Persist term/vote atomically. Never regress term or change vote within a term."""
        if state.term < 0 or state.failed_attempts < 0: raise ValueError('Negative election counters')
        with self._lock:
            db=self._db()
            db.execute('BEGIN IMMEDIATE')
            try:
                term,old_vote=db.execute('SELECT term,voted_for FROM election WHERE id=1').fetchone()
                if state.term < term: raise ValueError('Election term cannot decrease')
                if state.term == term and old_vote is not None and state.voted_for != old_vote:
                    raise ValueError('Cannot clear or change a persisted vote within the same term')
                db.execute('UPDATE election SET term=?,voted_for=?,state=?,failed_attempts=? WHERE id=1',
                           (state.term,state.voted_for,state.state.name,state.failed_attempts))
                db.execute('COMMIT')
            except BaseException:
                db.execute('ROLLBACK')
                raise

    def load_zone_lease(self) -> tuple[int, str, float] | None:
        with self._lock:
            row = self._db().execute(
                'SELECT term,holder,expires_at FROM zone_lease WHERE id=1'
            ).fetchone()
            return None if row is None else (int(row[0]), str(row[1]), float(row[2]))

    def grant_zone_lease(self, term: int, holder: str, now: float, expires_at: float) -> bool:
        """Durably grant/renew this voter's zone leadership lease."""
        if term < 1 or not holder or expires_at <= now:
            raise ValueError('Invalid zone lease grant')
        with self._lock:
            db=self._db()
            db.execute('BEGIN IMMEDIATE')
            try:
                election=db.execute(
                    'SELECT term,voted_for FROM election WHERE id=1'
                ).fetchone()
                if election is None or election[0] != term or election[1] != holder:
                    db.execute('ROLLBACK')
                    return False
                current=db.execute(
                    'SELECT term,holder,expires_at FROM zone_lease WHERE id=1'
                ).fetchone()
                if current is not None:
                    old_term,old_holder,old_expiry=int(current[0]),str(current[1]),float(current[2])
                    if old_expiry > now and (old_term != term or old_holder != holder):
                        db.execute('ROLLBACK')
                        return False
                    if term < old_term:
                        db.execute('ROLLBACK')
                        return False
                db.execute(
                    'INSERT INTO zone_lease(id,term,holder,expires_at) VALUES (1,?,?,?) '
                    'ON CONFLICT(id) DO UPDATE SET term=excluded.term, '
                    'holder=excluded.holder, expires_at=excluded.expires_at',
                    (term,holder,expires_at),
                )
                db.execute('COMMIT')
                return True
            except BaseException:
                if db.in_transaction:
                    db.execute('ROLLBACK')
                raise

    def load_membership(self) -> ZoneMembership:
        with self._lock:
            row=self._db().execute('SELECT manifest_json FROM membership WHERE id=1').fetchone()
            if row is None: raise LookupError('No authorized membership installed')
            d=json.loads(row[0]); return ZoneMembership(d['zone_id'],d['version'],
                    tuple(MemberInfo(**m) for m in d['members']))

    def save_membership(self, membership: ZoneMembership) -> None:
        """Only call with an externally authenticated and authorized manifest."""
        ids=[m.node_id for m in membership.members]
        if len(ids)!=len(set(ids)): raise ValueError('Duplicate member IDs')
        if membership.version < 0: raise ValueError('Negative membership version')
        payload=json.dumps({'zone_id':membership.zone_id,'version':membership.version,
                            'members':[vars(m) for m in membership.members]},sort_keys=True)
        with self._lock:
            db=self._db(); db.execute('BEGIN IMMEDIATE')
            try:
                row=db.execute('SELECT zone_id,version,manifest_json FROM membership WHERE id=1').fetchone()
                if row:
                    if row[0]!=membership.zone_id: raise ValueError('Zone cannot change')
                    if membership.version<row[1]: raise ValueError('Membership version rollback')
                    if membership.version==row[1] and payload!=row[2]: raise ValueError('Conflicting membership at same version')
                db.execute('INSERT INTO membership(id,zone_id,version,manifest_json) VALUES (1,?,?,?) '
                           'ON CONFLICT(id) DO UPDATE SET version=excluded.version,manifest_json=excluded.manifest_json',
                           (membership.zone_id,membership.version,payload))
                db.execute('COMMIT')
            except BaseException:
                db.execute('ROLLBACK'); raise

    def get_queue_depth(self) -> int:
        with self._lock:
            return self._db().execute('SELECT COUNT(*) FROM outbox').fetchone()[0]

    def get_inbound_depth(self) -> int:
        with self._lock:
            return self._db().execute('SELECT COUNT(*) FROM inbox').fetchone()[0]

    def __enter__(self) -> 'LocalStore': self.open(); return self
    def __exit__(self, *args: object) -> None: self.close()

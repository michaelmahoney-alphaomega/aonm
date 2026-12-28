"""One-time-token node enrollment with pluggable CA and manifest signing."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import math
import secrets
import sqlite3
import ssl
import threading
import time
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Callable, Protocol
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import (
    HTTPSHandler,
    HTTPRedirectHandler,
    Request,
    build_opener,
)

from network_monitor.core.lifecycle import ManagedService
from network_monitor.models import MemberInfo, ZoneMembership
from network_monitor.storage.local_store import LocalStore

LOG = logging.getLogger(__name__)
MAX_CSR_BYTES = 64 * 1024
MAX_HTTP_BODY_BYTES = 96 * 1024
MAX_HTTP_RESPONSE_BYTES = 3 * 1024 * 1024
MAX_CERTIFICATE_BYTES = 32 * 1024
MAX_MANIFEST_BYTES = 1536 * 1024
MAX_TOKEN_TTL_SECONDS = 24 * 60 * 60


class RegistrationError(ValueError):
    """Expected enrollment rejection or invalid registration data."""


class RegistrationRejected(RegistrationError):
    """The one-time enrollment token is unknown, expired, or already used."""


class CertificateIssuer(Protocol):
    """Adapter to the deployment CA.

    Implementations must verify the CSR signature and issue a certificate whose
    identity and usages match the approved member, never a caller-provided identity.
    """

    def issue(
        self, *, zone_id: str, member: MemberInfo, csr_pem: bytes
    ) -> "IssuedCertificate": ...


class ManifestSigner(Protocol):
    """Signs canonical membership bytes using a registrar-controlled key."""

    def sign(self, payload: bytes) -> bytes: ...


class ManifestVerifier(Protocol):
    """Verifies signed membership using a deployment-pinned public key."""

    def verify(self, payload: bytes, signature: bytes) -> bool: ...


@dataclass(frozen=True)
class IssuedCertificate:
    certificate_pem: bytes
    serial_number: str


@dataclass(frozen=True)
class EnrollmentResult:
    node_id: str
    certificate_pem: bytes
    manifest_payload: bytes
    manifest_signature: bytes


def _validate_member(member: MemberInfo) -> None:
    if not isinstance(member.node_id, str) or not member.node_id:
        raise ValueError("node_id must be non-empty")
    if not isinstance(member.address, str) or not member.address:
        raise ValueError("address must be non-empty")
    if type(member.port) is not int or not 1 <= member.port <= 65535:
        raise ValueError("port must be between 1 and 65535")
    if type(member.can_vote) is not bool or type(member.can_control) is not bool:
        raise ValueError("member permissions must be booleans")
    if type(member.priority) is not int:
        raise ValueError("priority must be an integer")
    if member.can_control and not member.can_vote:
        raise ValueError("controller candidates must be voters")


def _member_dict(member: MemberInfo) -> dict[str, object]:
    return {
        "node_id": member.node_id,
        "address": member.address,
        "port": member.port,
        "can_vote": member.can_vote,
        "can_control": member.can_control,
        "priority": member.priority,
    }


def _membership_payload(membership: ZoneMembership) -> bytes:
    obj = {
        "zone_id": membership.zone_id,
        "version": membership.version,
        "members": [_member_dict(member) for member in membership.members],
    }
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def verify_membership_manifest(
    payload: bytes,
    signature: bytes,
    verifier: ManifestVerifier,
) -> ZoneMembership:
    """Verify the signature before parsing or trusting a membership manifest."""
    if (
        not payload
        or len(payload) > MAX_MANIFEST_BYTES
        or not signature
        or len(signature) > MAX_CERTIFICATE_BYTES
        or not verifier.verify(payload, signature)
    ):
        raise RegistrationError("Membership manifest signature is invalid")
    try:
        obj = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RegistrationError("Membership manifest is malformed") from exc
    if not isinstance(obj, dict) or set(obj) != {"zone_id", "version", "members"}:
        raise RegistrationError("Membership manifest has an invalid envelope")
    zone_id, version, raw_members = obj["zone_id"], obj["version"], obj["members"]
    if not isinstance(zone_id, str) or not zone_id:
        raise RegistrationError("Membership manifest has an invalid zone")
    if type(version) is not int or version < 0:
        raise RegistrationError("Membership manifest has an invalid version")
    if not isinstance(raw_members, list):
        raise RegistrationError("Membership manifest has invalid members")

    members: list[MemberInfo] = []
    for raw in raw_members:
        if not isinstance(raw, dict) or set(raw) != {
            "node_id", "address", "port", "can_vote", "can_control", "priority"
        }:
            raise RegistrationError("Membership manifest contains an invalid member")
        try:
            member = MemberInfo(**raw)
            _validate_member(member)
        except (TypeError, ValueError) as exc:
            raise RegistrationError("Membership manifest contains an invalid member") from exc
        members.append(member)
    if len({member.node_id for member in members}) != len(members):
        raise RegistrationError("Membership manifest contains duplicate node IDs")
    return ZoneMembership(zone_id, version, tuple(members))


class SQLiteRegistrationStore:
    """Registrar persistence for approved tokens, membership, and public certs.

    Raw enrollment tokens and node private keys are never stored. Restrict the
    database file to the registrar's operating-system account.
    """

    def __init__(
        self,
        database_path: str,
        initial_membership: ZoneMembership,
        *,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if (
            not initial_membership.zone_id
            or type(initial_membership.version) is not int
            or initial_membership.version < 0
        ):
            raise ValueError("Invalid initial membership")
        if len({member.node_id for member in initial_membership.members}) != len(
            initial_membership.members
        ):
            raise ValueError("Initial membership contains duplicate node IDs")
        for member in initial_membership.members:
            _validate_member(member)
        self.database_path = (
            database_path
            if database_path == ":memory:"
            else str(Path(database_path).expanduser())
        )
        self.initial_membership = initial_membership
        self.clock = clock
        self._lock = threading.RLock()
        self._conn: sqlite3.Connection | None = None

    def open(self) -> None:
        with self._lock:
            if self._conn is not None:
                return
            if self.database_path != ":memory:":
                Path(self.database_path).expanduser().parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(
                self.database_path,
                timeout=10,
                check_same_thread=False,
                isolation_level=None,
            )
            try:
                conn.execute("PRAGMA busy_timeout=10000")
                conn.execute("PRAGMA foreign_keys=ON")
                conn.execute("PRAGMA synchronous=FULL")
                if self.database_path != ":memory:":
                    conn.execute("PRAGMA journal_mode=WAL")
                conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS registrar_membership (
                        id INTEGER PRIMARY KEY CHECK (id = 1),
                        zone_id TEXT NOT NULL,
                        version INTEGER NOT NULL,
                        members_json TEXT NOT NULL
                    );
                    CREATE TABLE IF NOT EXISTS enrollment_tokens (
                        token_hash TEXT PRIMARY KEY,
                        node_id TEXT NOT NULL,
                        member_json TEXT NOT NULL,
                        expires_at REAL NOT NULL,
                        consumed_at REAL,
                        csr_hash TEXT,
                        completed_certificate BLOB,
                        completed_manifest BLOB,
                        completed_signature BLOB
                    );
                    CREATE TABLE IF NOT EXISTS issued_certificates (
                        node_id TEXT PRIMARY KEY,
                        serial_number TEXT NOT NULL UNIQUE,
                        certificate_pem BLOB NOT NULL,
                        issued_at REAL NOT NULL
                    );
                    """
                )
                initial = self.initial_membership
                initial_json = json.dumps(
                    [_member_dict(member) for member in initial.members],
                    sort_keys=True,
                    separators=(",", ":"),
                )
                conn.execute(
                    "INSERT OR IGNORE INTO registrar_membership "
                    "(id, zone_id, version, members_json) VALUES (1, ?, ?, ?)",
                    (initial.zone_id, initial.version, initial_json),
                )
                row = conn.execute(
                    "SELECT zone_id FROM registrar_membership WHERE id=1"
                ).fetchone()
                if row is None or row[0] != initial.zone_id:
                    raise RuntimeError("Registrar database belongs to a different zone")
                self._conn = conn
            except BaseException:
                conn.close()
                raise

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None

    def _db(self) -> sqlite3.Connection:
        if self._conn is None:
            raise RuntimeError("Registration store is not open")
        return self._conn

    @staticmethod
    def _encode_member(member: MemberInfo) -> str:
        return json.dumps(_member_dict(member), sort_keys=True, separators=(",", ":"))

    @staticmethod
    def _decode_member(payload: str | dict[str, object]) -> MemberInfo:
        data = json.loads(payload) if isinstance(payload, str) else payload
        return MemberInfo(**data)

    def create_token(self, member: MemberInfo, ttl_seconds: float) -> str:
        _validate_member(member)
        if (
            isinstance(ttl_seconds, bool)
            or not isinstance(ttl_seconds, (int, float))
            or not math.isfinite(ttl_seconds)
            or ttl_seconds <= 0
            or ttl_seconds > MAX_TOKEN_TTL_SECONDS
        ):
            raise ValueError("Enrollment token lifetime must be within one day")
        token = secrets.token_urlsafe(32)
        digest = hashlib.sha256(token.encode("ascii")).hexdigest()
        now = self.clock()
        db = self._db()
        with self._lock:
            db.execute("BEGIN IMMEDIATE")
            try:
                _, members_json = db.execute(
                    "SELECT zone_id, members_json FROM registrar_membership WHERE id=1"
                ).fetchone()
                members = json.loads(members_json)
                if any(existing["node_id"] == member.node_id for existing in members):
                    raise RegistrationError("Node is already registered")
                pending = db.execute(
                    "SELECT 1 FROM enrollment_tokens "
                    "WHERE node_id=? AND "
                    "((consumed_at IS NULL AND expires_at>?) OR "
                    "(consumed_at IS NOT NULL AND completed_manifest IS NULL "
                    "AND expires_at>?))",
                    (member.node_id, now, now),
                ).fetchone()
                if pending:
                    raise RegistrationError("Node already has an active enrollment token")
                db.execute(
                    "INSERT INTO enrollment_tokens "
                    "(token_hash, node_id, member_json, expires_at) VALUES (?, ?, ?, ?)",
                    (digest, member.node_id, self._encode_member(member), now + ttl_seconds),
                )
                db.execute("COMMIT")
            except BaseException:
                db.execute("ROLLBACK")
                raise
        return token

    def begin_enrollment(
        self, token: str, csr_hash: str
    ) -> tuple[MemberInfo | None, EnrollmentResult | None]:
        if not isinstance(token, str) or not token.isascii() or not 1 <= len(token) <= 128:
            raise RegistrationRejected("Enrollment token is invalid")
        digest = hashlib.sha256(token.encode("ascii")).hexdigest()
        now = self.clock()
        db = self._db()
        with self._lock:
            db.execute("BEGIN IMMEDIATE")
            try:
                row = db.execute(
                    "SELECT token_hash, member_json, expires_at, consumed_at, csr_hash, "
                    "completed_certificate, completed_manifest, completed_signature "
                    "FROM enrollment_tokens WHERE token_hash=?",
                    (digest,),
                ).fetchone()
                if (
                    row is None
                    or not hmac.compare_digest(row[0], digest)
                ):
                    raise RegistrationRejected("Enrollment token is invalid or expired")
                if row[3] is not None:
                    if (
                        row[4] == csr_hash
                        and row[5] is not None
                        and row[6] is not None
                        and row[7] is not None
                    ):
                        db.execute("COMMIT")
                        return None, EnrollmentResult(
                            self._decode_member(row[1]).node_id,
                            bytes(row[5]),
                            bytes(row[6]),
                            bytes(row[7]),
                        )
                    raise RegistrationRejected("Enrollment token was already used")
                if row[2] <= now:
                    raise RegistrationRejected("Enrollment token is invalid or expired")
                changed = db.execute(
                    "UPDATE enrollment_tokens SET consumed_at=?, csr_hash=? "
                    "WHERE token_hash=? AND consumed_at IS NULL",
                    (now, csr_hash, digest),
                ).rowcount
                if changed != 1:
                    raise RegistrationRejected("Enrollment token was already used")
                member = self._decode_member(row[1])
                db.execute("COMMIT")
                return member, None
            except BaseException:
                db.execute("ROLLBACK")
                raise

    def complete_enrollment(
        self,
        token_hash: str,
        member: MemberInfo,
        certificate: IssuedCertificate,
        signer: ManifestSigner,
    ) -> EnrollmentResult:
        _validate_member(member)
        if (
            not isinstance(certificate.certificate_pem, bytes)
            or not certificate.certificate_pem
            or len(certificate.certificate_pem) > MAX_CERTIFICATE_BYTES
        ):
            raise RegistrationError("Issuer returned an invalid certificate")
        if not isinstance(certificate.serial_number, str) or not certificate.serial_number:
            raise RegistrationError("Issuer returned a certificate without a serial number")
        db = self._db()
        with self._lock:
            db.execute("BEGIN IMMEDIATE")
            try:
                zone_id, version, members_json = db.execute(
                    "SELECT zone_id, version, members_json "
                    "FROM registrar_membership WHERE id=1"
                ).fetchone()
                current = json.loads(members_json)
                if any(existing["node_id"] == member.node_id for existing in current):
                    raise RegistrationError("Node is already registered")
                token_row = db.execute(
                    "SELECT csr_hash, completed_manifest FROM enrollment_tokens "
                    "WHERE token_hash=? AND node_id=? AND consumed_at IS NOT NULL",
                    (token_hash, member.node_id),
                ).fetchone()
                if token_row is None or token_row[0] is None or token_row[1] is not None:
                    raise RegistrationRejected("Enrollment is not pending")
                current.append(_member_dict(member))
                membership = ZoneMembership(
                    zone_id,
                    version + 1,
                    tuple(self._decode_member(json.dumps(raw)) for raw in current),
                )
                payload = _membership_payload(membership)
                signature = signer.sign(payload)
                if not isinstance(signature, bytes) or not signature:
                    raise RegistrationError("Manifest signer returned an invalid signature")
                if (
                    len(payload) > MAX_MANIFEST_BYTES
                    or len(signature) > MAX_CERTIFICATE_BYTES
                ):
                    raise RegistrationError("Signed membership manifest is too large")
                db.execute(
                    "UPDATE registrar_membership SET version=?, members_json=? WHERE id=1",
                    (
                        membership.version,
                        json.dumps(current, sort_keys=True, separators=(",", ":")),
                    ),
                )
                db.execute(
                    "INSERT INTO issued_certificates "
                    "(node_id, serial_number, certificate_pem, issued_at) VALUES (?, ?, ?, ?)",
                    (
                        member.node_id,
                        certificate.serial_number,
                        certificate.certificate_pem,
                        self.clock(),
                    ),
                )
                db.execute(
                    "UPDATE enrollment_tokens SET completed_certificate=?, "
                    "completed_manifest=?, completed_signature=? "
                    "WHERE token_hash=? AND completed_manifest IS NULL",
                    (
                        certificate.certificate_pem,
                        payload,
                        signature,
                        token_hash,
                    ),
                )
                db.execute("COMMIT")
                return EnrollmentResult(
                    member.node_id,
                    certificate.certificate_pem,
                    payload,
                    signature,
                )
            except BaseException:
                db.execute("ROLLBACK")
                raise

    def load_membership(self) -> ZoneMembership:
        with self._lock:
            row = self._db().execute(
                "SELECT zone_id, version, members_json "
                "FROM registrar_membership WHERE id=1"
            ).fetchone()
            if row is None:
                raise RuntimeError("Registrar membership is missing")
            members = tuple(self._decode_member(item) for item in json.loads(row[2]))
            return ZoneMembership(row[0], row[1], members)

    def __enter__(self) -> "SQLiteRegistrationStore":
        self.open()
        return self

    def __exit__(self, *args: object) -> None:
        self.close()


class RegistrationManager:
    """Operator-authorized enrollment coordinator."""

    def __init__(
        self,
        store: SQLiteRegistrationStore,
        certificate_issuer: CertificateIssuer,
        manifest_signer: ManifestSigner,
    ) -> None:
        self.store = store
        self.certificate_issuer = certificate_issuer
        self.manifest_signer = manifest_signer

    def create_enrollment_token(
        self, approved_member: MemberInfo, *, ttl_seconds: float = 600
    ) -> str:
        """Create a one-time token for an operator-approved node and permissions."""
        return self.store.create_token(approved_member, ttl_seconds)

    def enroll(self, token: str, csr_pem: bytes) -> EnrollmentResult:
        if not isinstance(csr_pem, bytes) or not 1 <= len(csr_pem) <= MAX_CSR_BYTES:
            raise RegistrationError("CSR is empty or too large")
        if not isinstance(token, str) or not token.isascii() or not 1 <= len(token) <= 128:
            raise RegistrationRejected("Enrollment token is invalid")
        token_hash = hashlib.sha256(token.encode("ascii")).hexdigest()
        csr_hash = hashlib.sha256(csr_pem).hexdigest()
        member, cached = self.store.begin_enrollment(token, csr_hash)
        if cached is not None:
            return cached
        if member is None:
            raise RegistrationRejected("Enrollment token is invalid")
        zone_id = self.store.load_membership().zone_id
        certificate = self.certificate_issuer.issue(
            zone_id=zone_id,
            member=member,
            csr_pem=csr_pem,
        )
        return self.store.complete_enrollment(
            token_hash,
            member,
            certificate,
            self.manifest_signer,
        )


def install_membership_result(
    result: EnrollmentResult,
    verifier: ManifestVerifier,
    local_store: LocalStore,
    expected_node_id: str,
) -> ZoneMembership:
    """Verify registrar signature and identity before persisting local membership."""
    membership = verify_membership_manifest(
        result.manifest_payload, result.manifest_signature, verifier
    )
    if expected_node_id != result.node_id or not any(
        member.node_id == expected_node_id for member in membership.members
    ):
        raise RegistrationError("Enrollment result does not authorize this node")
    local_store.save_membership(membership)
    return membership


class _BoundedThreadingHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 32

    def __init__(self, *args: object, max_workers: int, **kwargs: object) -> None:
        if type(max_workers) is not int or max_workers < 1:
            raise ValueError("max_workers must be positive")
        self._worker_slots = threading.BoundedSemaphore(max_workers)
        super().__init__(*args, **kwargs)

    def process_request(self, request: object, client_address: object) -> None:
        if not self._worker_slots.acquire(blocking=False):
            request.close()
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._worker_slots.release()
            raise

    def process_request_thread(self, request: object, client_address: object) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._worker_slots.release()

    def get_request(self) -> tuple[object, object]:
        request, client_address = super().get_request()
        request.settimeout(10)
        return request, client_address


class RegistrationHTTPSService(ManagedService):
    """Central HTTPS endpoint; node processes only make outbound requests."""

    def __init__(
        self,
        host: str,
        port: int,
        manager: RegistrationManager,
        *,
        certificate_file: str,
        private_key_file: str,
        max_workers: int = 16,
    ) -> None:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(certificate_file, private_key_file)

        class Handler(BaseHTTPRequestHandler):
            server_version = "NetworkMonitorRegistrar/1"

            def do_POST(self) -> None:
                if self.path != "/v1/enroll":
                    self._respond(404, {"error": "not found"})
                    return
                try:
                    length = int(self.headers.get("Content-Length", ""))
                except ValueError:
                    self._respond(411, {"error": "content length required"})
                    return
                if length < 1:
                    self._respond(400, {"error": "request body required"})
                    return
                if length > MAX_HTTP_BODY_BYTES:
                    self._respond(413, {"error": "request too large"})
                    return
                if self.headers.get_content_type() != "application/json":
                    self._respond(415, {"error": "application/json required"})
                    return
                try:
                    body = self.rfile.read(length)
                    request = json.loads(body.decode("utf-8"))
                    if not isinstance(request, dict) or set(request) != {"token", "csr_pem"}:
                        raise RegistrationError("invalid request")
                    if not isinstance(request["token"], str) or not isinstance(request["csr_pem"], str):
                        raise RegistrationError("invalid request")
                    result = self.server.registration_manager.enroll(
                        request["token"], request["csr_pem"].encode("utf-8")
                    )
                except RegistrationRejected:
                    self._respond(401, {"error": "enrollment rejected"})
                    return
                except (UnicodeDecodeError, json.JSONDecodeError, RegistrationError):
                    self._respond(400, {"error": "invalid enrollment request"})
                    return
                except Exception:
                    LOG.exception("Registration request failed")
                    self._respond(502, {"error": "registration provider failed"})
                    return
                self._respond(
                    200,
                    {
                        "node_id": result.node_id,
                        "certificate_pem": base64.b64encode(result.certificate_pem).decode("ascii"),
                        "manifest_payload": base64.b64encode(result.manifest_payload).decode("ascii"),
                        "manifest_signature": base64.b64encode(result.manifest_signature).decode("ascii"),
                    },
                )

            def _respond(self, status: int, payload: dict[str, str]) -> None:
                data = json.dumps(payload, separators=(",", ":")).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, fmt: str, *args: object) -> None:
                LOG.info(
                    "Registration HTTPS %s - %s",
                    self.client_address[0],
                    fmt % args,
                )

        server = _BoundedThreadingHTTPServer(
            (host, port),
            Handler,
            max_workers=max_workers,
        )
        server.registration_manager = manager
        server.socket = context.wrap_socket(server.socket, server_side=True)
        self._server = server
        self._thread: threading.Thread | None = None

    @property
    def address(self) -> tuple[str, int]:
        host, port = self._server.server_address[:2]
        return str(host), int(port)

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            name="registration-https",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        if self._thread is None:
            return
        self._server.shutdown()
        self._server.server_close()
        if self._thread is not threading.current_thread():
            self._thread.join(timeout=5)
        self._thread = None

    def is_healthy(self) -> bool:
        return self._thread is not None and self._thread.is_alive()


def request_enrollment(
    registrar_url: str,
    token: str,
    csr_pem: bytes,
    *,
    registrar_ca_file: str,
    timeout: float = 10,
) -> EnrollmentResult:
    """Submit a CSR to the HTTPS registrar with normal server-certificate validation."""
    parsed_url = urlsplit(registrar_url)
    if (
        parsed_url.scheme != "https"
        or not parsed_url.hostname
        or parsed_url.username is not None
        or parsed_url.password is not None
        or parsed_url.query
        or parsed_url.fragment
    ):
        raise ValueError("Registrar URL must be an HTTPS URL without query or fragment")
    if (
        not isinstance(token, str)
        or not token.isascii()
        or not 1 <= len(token) <= 128
        or not isinstance(csr_pem, bytes)
        or not 1 <= len(csr_pem) <= MAX_CSR_BYTES
    ):
        raise ValueError("Token and bounded CSR are required")
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(timeout)
        or timeout <= 0
    ):
        raise ValueError("timeout must be positive")
    context = ssl.create_default_context(cafile=registrar_ca_file)
    body = json.dumps(
        {"token": token, "csr_pem": csr_pem.decode("utf-8")},
        separators=(",", ":"),
    ).encode("utf-8")
    request = Request(
        registrar_url.rstrip("/") + "/v1/enroll",
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    class RejectRedirects(HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, new_url):
            return None

    opener = build_opener(RejectRedirects(), HTTPSHandler(context=context))
    try:
        with opener.open(request, timeout=timeout) as response:
            response_body = response.read(MAX_HTTP_RESPONSE_BYTES + 1)
            if len(response_body) > MAX_HTTP_RESPONSE_BYTES:
                raise RegistrationError("Registrar response is too large")
            payload = json.loads(response_body.decode("utf-8"))
    except (HTTPError, URLError, TimeoutError) as exc:
        raise RegistrationError("Could not complete HTTPS enrollment") from exc
    try:
        if not isinstance(payload, dict) or set(payload) != {
            "node_id", "certificate_pem", "manifest_payload", "manifest_signature"
        }:
            raise ValueError("invalid response envelope")
        if not all(
            isinstance(payload[key], str)
            for key in ("node_id", "certificate_pem", "manifest_payload", "manifest_signature")
        ):
            raise ValueError("invalid response values")
        certificate = base64.b64decode(payload["certificate_pem"], validate=True)
        manifest = base64.b64decode(payload["manifest_payload"], validate=True)
        signature = base64.b64decode(payload["manifest_signature"], validate=True)
        if (
            len(certificate) > MAX_CERTIFICATE_BYTES
            or len(manifest) > MAX_MANIFEST_BYTES
        ):
            raise ValueError("oversized response")
        return EnrollmentResult(payload["node_id"], certificate, manifest, signature)
    except (TypeError, ValueError, KeyError) as exc:
        raise RegistrationError("Registrar returned an invalid enrollment response") from exc

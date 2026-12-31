"""Configuration loading and construction of the steady-state node runtime."""
from __future__ import annotations

import base64
import json
import math
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from network_monitor.cluster.ownership import PostgresLeadershipAuthority
from network_monitor.cluster.registration import verify_membership_manifest
from network_monitor.cluster.zone_manager import ElectionSettings, ZoneManager
from network_monitor.core.lifecycle import ManagedService
from network_monitor.core.supervisor import NodeSupervisor, PeriodicService
from network_monitor.models import NodeIdentity, ZoneMembership, ZoneRole
from network_monitor.network.tcp_transport import TCPTransportManager
from network_monitor.storage.forwarder import DatabaseForwarder, ForwarderSettings
from network_monitor.storage.local_store import LocalStore
from network_monitor.storage.postgres import PostgresConnectionFactory, PostgresTLSConfig
from network_monitor.storage.queue_manager import QueueManager, QueueSettings

MAX_MANIFEST_BUNDLE_BYTES = 2 * 1024 * 1024


class Ed25519ManifestVerifier:
    """Verify membership signatures using a deployment-pinned Ed25519 PEM key."""

    def __init__(self, public_key_file: str | Path):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        try:
            key = serialization.load_pem_public_key(
                Path(public_key_file).read_bytes()
            )
        except (OSError, ValueError) as exc:
            raise ValueError(f"Unable to load membership public key: {public_key_file}") from exc
        if not isinstance(key, Ed25519PublicKey):
            raise ValueError("Membership public key must be Ed25519")
        self._key = key

    def verify(self, payload: bytes, signature: bytes) -> bool:
        from cryptography.exceptions import InvalidSignature

        try:
            self._key.verify(signature, payload)
            return True
        except InvalidSignature:
            return False


@dataclass(frozen=True)
class RuntimeConfig:
    identity: NodeIdentity
    bind_address: str
    bind_port: int
    ca_file: Path
    certificate_file: Path
    private_key_file: Path
    sqlite_path: Path
    membership: ZoneMembership
    election_settings: ElectionSettings
    authority_factory: PostgresConnectionFactory
    sink_factory: PostgresConnectionFactory
    forwarder_settings: ForwarderSettings


class _StoreService(ManagedService):
    def __init__(self, store: LocalStore, membership: ZoneMembership):
        self.store = store
        self.membership = membership
        self._opened = False

    def start(self) -> None:
        self.store.open()
        try:
            self.store.save_membership(self.membership)
        except BaseException:
            self.store.close()
            raise
        self._opened = True

    def stop(self) -> None:
        self.store.close()
        self._opened = False

    def is_healthy(self) -> bool:
        return self._opened


def _mapping(value: object, name: str) -> dict[str, Any]:
    if not isinstance(value, dict) or any(not isinstance(key, str) for key in value):
        raise ValueError(f"{name} must be a mapping")
    return value


def _required(mapping: dict[str, Any], key: str, section: str) -> Any:
    if key not in mapping:
        raise ValueError(f"Missing configuration value: {section}.{key}")
    return mapping[key]


def _string(mapping: dict[str, Any], key: str, section: str) -> str:
    value = _required(mapping, key, section)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{section}.{key} must be a non-empty string")
    return value


def _positive_number(value: object, field: str) -> float:
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
        or value <= 0
    ):
        raise ValueError(f"{field} must be a positive finite number")
    return float(value)


def _path(config_dir: Path, value: str) -> Path:
    path = Path(value).expanduser()
    if not path.is_absolute():
        path = config_dir / path
    return path.resolve()


def _configured_path(
    config_dir: Path,
    mapping: dict[str, Any],
    key: str,
    section: str,
) -> Path:
    return _path(config_dir, _string(mapping, key, section))


def _milliseconds(mapping: dict[str, Any], key: str) -> float:
    return _positive_number(
        _required(mapping, key, "zone.election"),
        key,
    ) / 1000


def _load_signed_membership(
    manifest_path: Path,
    public_key_path: Path,
) -> ZoneMembership:
    try:
        bundle_bytes = manifest_path.read_bytes()
    except OSError as exc:
        raise ValueError(f"Unable to read membership manifest: {manifest_path}") from exc
    if not bundle_bytes or len(bundle_bytes) > MAX_MANIFEST_BUNDLE_BYTES:
        raise ValueError("Membership manifest bundle is empty or too large")
    try:
        bundle = json.loads(bundle_bytes.decode("utf-8"))
        if not isinstance(bundle, dict) or set(bundle) != {
            "manifest_payload",
            "manifest_signature",
        }:
            raise ValueError("invalid bundle fields")
        payload = base64.b64decode(bundle["manifest_payload"], validate=True)
        signature = base64.b64decode(bundle["manifest_signature"], validate=True)
    except (UnicodeDecodeError, json.JSONDecodeError, TypeError, ValueError) as exc:
        raise ValueError("Membership manifest bundle is malformed") from exc
    verifier = Ed25519ManifestVerifier(public_key_path)
    return verify_membership_manifest(payload, signature, verifier)


def load_config(path: str | Path) -> RuntimeConfig:
    """Load YAML config and reject any unsigned, invalid, or mismatched membership."""
    config_path = Path(path).expanduser().resolve()
    try:
        import yaml
    except ImportError as exc:
        raise RuntimeError("Install the project dependencies to load YAML configuration") from exc
    try:
        with config_path.open("r", encoding="utf-8") as file:
            root = _mapping(yaml.safe_load(file), "configuration")
    except OSError as exc:
        raise ValueError(f"Unable to read configuration: {config_path}") from exc

    node = _mapping(_required(root, "node", "root"), "node")
    identity = NodeIdentity(_string(node, "id", "node"), _string(node, "zone", "node"))
    transport = _mapping(_required(root, "transport", "root"), "transport")
    if _required(transport, "tls_required", "transport") is not True:
        raise ValueError("transport.tls_required must be true")
    bind_address = _string(transport, "bind_address", "transport")
    bind_port = _required(transport, "port", "transport")
    if type(bind_port) is not int or not 1 <= bind_port <= 65535:
        raise ValueError("transport.port must be between 1 and 65535")
    config_dir = config_path.parent
    ca_file = _configured_path(config_dir, transport, "ca_file", "transport")
    certificate_file = _configured_path(
        config_dir, transport, "certificate_file", "transport"
    )
    private_key_file = _configured_path(
        config_dir, transport, "private_key_file", "transport"
    )

    zone = _mapping(_required(root, "zone", "root"), "zone")
    manifest_path = _configured_path(
        config_dir, zone, "membership_manifest", "zone"
    )
    public_key_path = _configured_path(
        config_dir, zone, "membership_public_key", "zone"
    )
    membership = _load_signed_membership(manifest_path, public_key_path)
    if membership.zone_id != identity.zone_id:
        raise ValueError("Configured node zone does not match signed membership")
    local_member = [member for member in membership.members if member.node_id == identity.node_id]
    if len(local_member) != 1:
        raise ValueError("Signed membership must authorize this node exactly once")
    if local_member[0].port != bind_port:
        raise ValueError("transport.port must match this node's signed membership port")

    election = _mapping(_required(zone, "election", "zone"), "zone.election")
    election_settings = ElectionSettings(
        heartbeat_interval=_milliseconds(election, "heartbeat_interval_ms"),
        election_timeout_min=_milliseconds(election, "timeout_min_ms"),
        election_timeout_max=_milliseconds(election, "timeout_max_ms"),
        attempt_timeout=_milliseconds(election, "hung_attempt_timeout_ms"),
        leader_lease_duration=_milliseconds(
            election, "leader_lease_duration_ms"
        ),
        clock_skew_margin=_milliseconds(election, "clock_skew_margin_ms"),
    )

    storage = _mapping(_required(root, "storage", "root"), "storage")
    sqlite_path = _configured_path(config_dir, storage, "sqlite_path", "storage")
    postgres = _mapping(_required(storage, "postgres", "storage"), "storage.postgres")
    tls = _mapping(_required(postgres, "tls", "storage.postgres"), "storage.postgres.tls")
    root_certificate = _configured_path(
        config_dir, tls, "root_certificate", "storage.postgres.tls"
    )

    def connection_factory(identity_name: str) -> PostgresConnectionFactory:
        return PostgresConnectionFactory(
            _string(postgres, f"{identity_name}_dsn", "storage.postgres"),
            PostgresTLSConfig(
                str(root_certificate),
                str(
                    _configured_path(
                        config_dir,
                        tls,
                        f"{identity_name}_certificate",
                        "storage.postgres.tls",
                    )
                ),
                str(
                    _configured_path(
                        config_dir,
                        tls,
                        f"{identity_name}_key",
                        "storage.postgres.tls",
                    )
                ),
            ),
        )

    forwarder_settings = ForwarderSettings(
        poll_interval=_positive_number(
            _required(postgres, "forward_interval_seconds", "storage.postgres"),
            "forward_interval_seconds",
        ),
        batch_size=_required(postgres, "batch_size", "storage.postgres"),
    )
    return RuntimeConfig(
        identity,
        bind_address,
        bind_port,
        ca_file,
        certificate_file,
        private_key_file,
        sqlite_path,
        membership,
        election_settings,
        connection_factory("authority"),
        connection_factory("sink"),
        forwarder_settings,
    )


def build_supervisor(config: RuntimeConfig) -> NodeSupervisor:
    """Construct services with explicit startup/shutdown dependency order."""
    store = LocalStore(str(config.sqlite_path))
    store_service = _StoreService(store, config.membership)
    transport = TCPTransportManager(
        config.identity,
        config.bind_address,
        config.bind_port,
        members=config.membership.members,
        ca_file=str(config.ca_file),
        cert_file=str(config.certificate_file),
        key_file=str(config.private_key_file),
    )
    zone = ZoneManager(
        config.identity,
        config.membership,
        transport,
        store,
        settings=config.election_settings,
    )
    authorized_members = {member.node_id: member for member in config.membership.members}
    queue = QueueManager(
        config.identity,
        store,
        transport,
        get_controller=lambda: (
            controller.node_id if (controller := zone.get_controller()) else None
        ),
        is_controller=lambda: zone.get_role() == ZoneRole.CONTROLLER,
        verify_controller=lambda node_id: node_id in authorized_members,
        can_relay=lambda node_id: (
            node_id in authorized_members and authorized_members[node_id].can_control
        ),
        settings=QueueSettings(),
    )
    authority = PostgresLeadershipAuthority(
        config.authority_factory,
        lease_seconds=max(6.0, config.election_settings.leader_lease_duration * 3),
        sink_connection_factory=config.sink_factory,
    )
    forwarder = DatabaseForwarder(
        store,
        authority,
        config.identity.zone_id,
        config.identity.node_id,
        zone.get_controller,
        settings=config.forwarder_settings,
        is_controller=lambda: zone.get_role() == ZoneRole.CONTROLLER,
    )
    zone_ticker = PeriodicService(
        zone.tick,
        config.election_settings.heartbeat_interval / 4,
        name="zone-manager-tick",
    )
    return NodeSupervisor(
        config.identity,
        {
            "local-store": store_service,
            "tcp-transport": transport,
            "zone-manager": zone,
            "queue-manager": queue,
            "zone-manager-ticker": zone_ticker,
            "database-forwarder": forwarder,
        },
    )


def run_node(config_path: str | Path) -> None:
    config = load_config(config_path)
    supervisor = build_supervisor(config)
    LOG.info(
        "Starting node %s in zone %s with signed membership version %d",
        config.identity.node_id,
        config.identity.zone_id,
        config.membership.version,
    )
    LOG.warning("No monitoring poller plugins are configured; no probe metrics will be produced")
    supervisor.run()

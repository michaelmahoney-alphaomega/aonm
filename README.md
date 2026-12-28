# Network Monitor: Architecture and Decision Record

**Status:** Incremental Python prototype. Election, durable queue, transport, lease-fencing,
and initial registration workflows have focused tests; production CA integration and the full
monitoring service are not complete.

## Architecture
One identical single-process, multithreaded Python artifact per node. Configuration determines polling scope and capabilities. Each isolated zone has an elected controller. No cross-zone failover or coordination.

Data path: `Poller -> node SQLite outbox -> authenticated TCP -> active zone controller -> controller SQLite durable inbox/outbox -> central PostgreSQL`.

Every node buffers locally. A recovered former controller rejoins as a member and forwards its backlog to the *current controller*, never directly to PostgreSQL. Originators remove messages after durable controller ACK; controller removes records only after PostgreSQL commit. Unique IDs, idempotent inserts, retry and backpressure are required.

## Agreed decisions
- Roles are dynamic; nodes can monitor while acting as controller.
- Controller discovery is dynamic but membership is administratively static.
- Membership changes require a separate one-time registration using secrets outside zone configuration; approved signed/versioned manifests propagate within the zone.
- Voting and controller eligibility are separate permissions; controller candidates must be voters.
- Election requires a majority of *configured* voters, not just reachable voters.
- Network reachability/topology informs candidate suitability, not authorization.
- Hung elections cancel the local attempt, back off randomly and retry at a higher term. Never clear durable term/vote or bypass quorum.
- No automatic failback. A recovered controller becomes a member.
- Only the current zone controller forwards to PostgreSQL.
- New nodes enroll by outbound HTTPS using an operator-issued, short-lived, single-use token.
- Polling and alert delivery are plugin-based (ICMP, TCP, SNMP, HTTP; MQTT, SNMP traps, SMS, etc.).

## Safety invariants
- Authenticate node identity using mutual TLS and a verified signed membership manifest. Enrollment is a separate restricted trust path.
- Persist term and vote before responding to vote requests.
- A reset cannot elect a controller when quorum is unavailable. Fence stale controllers at the authoritative sink.
- Commit inbound records durably before ACK; deduplicate retries.
- Serialize SQLite writes through a storage worker or carefully managed connections and transactions.

## Node registration
The registrar runs centrally; nodes do not open inbound ports. An operator approves a
`MemberInfo` (address, port, voting and controller permissions) and calls
`RegistrationManager.create_enrollment_token` from an administrative process. There is no
unauthenticated or network-exposed token-creation endpoint. The raw, high-entropy token is returned once;
only its SHA-256 hash and approved membership data are persisted in the registrar SQLite file.
Tokens expire after ten minutes by default.

The node generates its keypair locally and sends only a CSR and token to the registrar's
`POST /v1/enroll` endpoint over HTTPS. `request_enrollment` validates the registrar's TLS
certificate using the configured CA file. The issuer adapter must validate the CSR signature
and issue a certificate for the operator-approved node identity and usages; the registrar
never receives or stores the node's private key. The registrar signs the canonical membership
manifest and stores its version, certificate serial, and public certificate. The node must
verify the manifest with a deployment-pinned `ManifestVerifier` before calling
`install_membership_result`; certificate and private-key installation belongs in the
deployment's secure OS key store.

The `CertificateIssuer`, `ManifestSigner`, and `ManifestVerifier` are explicit integration
interfaces. The project does not ship a CA or manifest-signing key implementation. Protect the
registrar SQLite file and signer key as sensitive control-plane assets. A repeated request with
the same token and CSR returns the original result, so a dropped HTTPS response is recoverable;
using the token with a different CSR is rejected. If issuance fails after token consumption,
wait for expiry and issue a replacement token. Certificate renewal and revocation workflows
remain future work.

The central host is started with `RegistrationHTTPSService(host, port, manager, ...)`; nodes
use `request_enrollment(...)` as an outbound client and never listen for registration traffic.
After wiring a deployment's issuer and signer, an operator can initialize the registrar store,
create a token for the approved `MemberInfo`, and give that token to the node through a secure
out-of-band channel. Keep the registrar's HTTPS server certificate distinct from node
certificates and configure the listener behind the deployment's normal firewall controls.

## Leadership fencing
`PostgresLeadershipAuthority` stores one lease row per zone in the authoritative PostgreSQL database. Acquisition locks that row, uses PostgreSQL time for expiry, and increments a persistent fencing generation. Renewal and release require an exact node/term/token match; expired leases cannot be revived. PostgreSQL errors fail closed: an acquiring candidate is not promoted, and a controller steps down when renewal fails.

All nodes in a zone must use the same strongly consistent PostgreSQL primary. Apply
`migrations/001_postgres_fencing.sql` once with a deployment administrator, then pass the
authority to each `ZoneManager`. For `ZoneManager.verify_controller`, bind the zone explicitly,
for example `verify_controller=lambda node, term, token: authority.verify(zone_id, node, term, token)`.
Keep credentials and TLS settings inside `PostgresConnectionFactory`.

Controller-only writes to that PostgreSQL instance must use `authority.fenced_transaction(zone_id, node_id, term, token)` and perform the write using the yielded cursor in the same transaction. The row lock prevents a new lease from being granted until an already-authorized sink transaction finishes. `verify()` is only a point-in-time check and is not sufficient by itself to fence a write. Keep fenced transactions short and configure PostgreSQL transaction timeouts; a long-running transaction can delay takeover. This authority does not make PostgreSQL failover safe if the database promotes a replica that has lost acknowledged lease updates.

The default `DenyPromotion` remains enabled unless a caller explicitly configures an authority.
`DatabaseForwarder` now requires the local `ControllerInfo` and runs all sink writes through
`authority.fenced_transaction`; it retains inbox records if the database rejects a stale token
or a transaction fails. Give it the same authority instance used by `ZoneManager`, configured
with separate authenticated connection factories:

```python
authority_db = PostgresConnectionFactory(authority_dsn, controller_tls)
sink_db = PostgresConnectionFactory(sink_dsn, sink_tls)
authority = PostgresLeadershipAuthority(
    authority_db, sink_connection_factory=sink_db
)
forwarder = DatabaseForwarder(
    local_store, authority, identity.zone_id, identity.node_id,
    zone_manager.get_controller,
    is_controller=lambda: zone_manager.get_role() == ZoneRole.CONTROLLER,
)
```

`DatabaseForwarder` drains durable SQLite inbox records and removes them only after the
row-locked PostgreSQL transaction commits. Lease acquisitions increment a per-zone fencing
number that is never reset; sink transactions reject expired or superseded tokens. Apply
`migrations/001_postgres_fencing.sql` as a deployment administrator and configure distinct,
least-privilege PostgreSQL roles for eligible controller candidates and sink writers. Runtime
connections use mutual TLS with server certificate verification; PostgreSQL must enforce
client-certificate authentication and map each node certificate to its own database role.
Install the optional dependency with `pip install -e ".[postgres]"`.

The candidate role needs only `SELECT`, `INSERT`, and `UPDATE` on
`network_monitor_zone_leases`. The sink role needs only `EXECUTE` on
`network_monitor_check_fence` and `network_monitor_insert_metric`; never grant it direct
table access. The security-definer database functions verify the active fence and map
`SESSION_USER` to an authorized zone/node principal before inserting. Configure PostgreSQL
`pg_hba.conf` with `hostssl` and `cert` authentication (or `clientcert=verify-full`), and
map certificate identities to individual node roles. Keep controller-authority credentials
only on approved election candidates. The application cannot replace server-side PostgreSQL
role grants or certificate validation.

After creating the per-node login roles, grant privileges explicitly, for example:

```sql
GRANT SELECT, INSERT, UPDATE ON network_monitor_zone_leases
    TO "den-node-001-controller";
GRANT EXECUTE ON FUNCTION network_monitor_check_fence(TEXT, TEXT, BIGINT, TEXT)
    TO "den-node-001-sink";
GRANT EXECUTE ON FUNCTION network_monitor_insert_metric(
    TEXT, TEXT, BIGINT, TEXT, TEXT, TEXT, JSONB, BIGINT
) TO "den-node-001-sink";
INSERT INTO network_monitor_db_principals
    (database_role, zone_id, node_id, can_forward)
VALUES ('den-node-001-sink', 'denver', 'den-node-001', TRUE);
```

The client certificate identity must map to the role named in that connection's DSN;
do not share a role or private key among nodes.

## Open decisions
Voter-set reconfiguration protocol, reachability scoring, buffer limits, PostgreSQL failover policy, CA/manifest signer key custody, certificate renewal and revocation.

## Build sequence
1. Complete service wiring and run an end-to-end multi-node lifecycle test with PostgreSQL.
2. Plan database failover behavior and operational certificate rotation.
3. Add certificate renewal/revocation, pollers and alerts.

Run `python -m network_monitor` for a scaffold status message. No monitoring services start yet.

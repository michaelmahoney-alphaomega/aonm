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
- Controller discovery is dynamic, but membership is static for initial deployments.
- Adding or removing a node in an initial deployment requires an operator-approved, signed membership update and redeployment/restart of the zone nodes. A certificate or enrollment token alone does not activate membership.
- Dynamic membership onboarding and voter-set changes are deferred until the transition protocol is designed and implemented.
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

## Leadership authority
Zone leadership and database forwarding have independent authorities:

- **Zone controller:** A majority of configured voters elects the candidate and then grants it short, renewable leases. Voters persist their vote and lease in each node's SQLite store. A controller remains active only while it can renew a quorum; it steps down when its lease expires. These voter exchanges do not contact PostgreSQL, so zone-local monitoring, alerts, and durable inbox buffering can continue during a database outage.
- **Database forwarding:** `PostgresLeadershipAuthority` independently grants a database lease when a zone controller has records to forward. It increments a persistent fencing generation and uses PostgreSQL time and row locks. The `DatabaseForwarder` renews this lease and sends writes through `authority.fenced_transaction`; if PostgreSQL is unavailable or rejects the lease, it leaves inbox records queued and retries later.

Voter leases use wall-clock expirations persisted on each voter. Configure synchronized clocks and set `clock_skew_margin` above the maximum expected clock offset between voters; abrupt or unbounded clock changes invalidate the lease-safety assumption. Keep `leader_lease_duration` longer than `heartbeat_interval`, and call `ZoneManager.tick()` regularly. This is a prototype quorum lease protocol, not a substitute for a reviewed consensus implementation in production.

All forwarding-capable nodes in a zone must use the same strongly consistent PostgreSQL primary. Apply `migrations/001_postgres_fencing.sql` once with a deployment administrator. Keep credentials and TLS settings inside `PostgresConnectionFactory`.

Controller-only writes to PostgreSQL use `authority.fenced_transaction(zone_id, node_id, term, token)` and perform the write using the yielded cursor in the same transaction. The row lock prevents a new database lease from being granted until an already-authorized sink transaction finishes. Keep fenced transactions short and configure PostgreSQL transaction timeouts; a long-running transaction can delay takeover. This authority does not make PostgreSQL failover safe if the database promotes a replica that has lost acknowledged lease updates.

`DatabaseForwarder` independently acquires and renews the PostgreSQL lease and runs all sink
writes through `authority.fenced_transaction`; it retains inbox records if the database rejects
a stale token or a transaction fails. Configure its authority with separate authenticated
connection factories:

```python
authority_db = PostgresConnectionFactory(authority_dsn, controller_tls)
sink_db = PostgresConnectionFactory(sink_dsn, sink_tls)
database_authority = PostgresLeadershipAuthority(
    authority_db, sink_connection_factory=sink_db
)
forwarder = DatabaseForwarder(
    local_store, database_authority, identity.zone_id, identity.node_id,
    zone_manager.get_controller,
    is_controller=lambda: zone_manager.get_role() == ZoneRole.CONTROLLER,
)
```

`DatabaseForwarder` drains durable SQLite inbox records and removes them only after the
row-locked PostgreSQL transaction commits. Lease acquisitions increment a per-zone fencing
number that is never reset; sink transactions reject expired or superseded tokens. Apply
`migrations/001_postgres_fencing.sql` as a deployment administrator and configure distinct,
least-privilege PostgreSQL roles for database-authority clients and sink writers. Runtime
connections use mutual TLS with server certificate verification; PostgreSQL must enforce
client-certificate authentication and map each node certificate to its own database role.
Install the optional dependency with `pip install -e ".[postgres]"`.

### Local PostgreSQL integration tests

On Windows, configure local PostgreSQL credentials in `%APPDATA%\postgresql\pgpass.conf`
or set `PGPASSWORD`, then run:

```powershell
.\scripts\setup_postgres_integration.ps1
```

The script creates (but never drops) the dedicated `aonm_integration_test` database,
applies the fencing migration, and runs opt-in tests against the live database. These
tests cover forwarding, lease renewal and release, stale-token rejection, and idempotent
metric insertion. Use a disposable local PostgreSQL instance; the script connects with
the configured `AdminUser` because the migration and cleanup require database-owner
privileges.

The database-authority role needs only `SELECT`, `INSERT`, and `UPDATE` on
`network_monitor_zone_leases`. The sink role needs only `EXECUTE` on
`network_monitor_check_fence` and `network_monitor_insert_metric`; never grant it direct
table access. The security-definer database functions verify the active fence and map
`SESSION_USER` to an authorized zone/node principal before inserting. Configure PostgreSQL
`pg_hba.conf` with `hostssl` and `cert` authentication (or `clientcert=verify-full`), and
map certificate identities to individual node roles. Keep database-authority credentials
only on nodes permitted to forward for their zone. Zone election voters do not need PostgreSQL
credentials. The application cannot replace server-side PostgreSQL role grants or certificate validation.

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

## Certificate lifecycle hooks
The CA remains deployment-provided through `CertificateIssuer`. Its `renew` implementation
must validate the replacement CSR for the already-approved node and revoke the superseded
serial; `revoke` must revoke the named serial. The registrar stores certificate history and
requires the currently active serial before rotation.

Renewal is `RegistrationManager.renew_certificate(node_id, active_serial, csr_pem)`. The
`node_id` and serial must come from a trusted mTLS client-certificate validator, not from an
HTTP request body. For HTTPS, configure `RegistrationHTTPSService` with `client_ca_file` and
`resolve_client_certificate`; the latter receives the TLS-verified certificate DER and returns
its authorized node ID and serial. Nodes call `request_certificate_renewal` using their active
certificate and locally held private key. The returned signed membership is unchanged and the
new certificate must be installed in the node's secure key store.

Revocation is an operator-only in-process call. Configure `authorize_revocation` with the
deployment's authenticated operator check before calling
`RegistrationManager.revoke_node(node_id)`. It first removes the node from the signed
membership and invalidates the registrar's active serial, then requests CA revocation. Publish
the returned manifest to all nodes. If the CA is unavailable, the result has `ca_revoked=False`;
the node is already removed from registrar membership, and
`retry_pending_revocations()` retries the CA operation. Nodes must apply the newer signed
membership, and the deployment TLS stack must enforce revocation status. These hooks do not
distribute manifests or terminate existing peer connections automatically.

## Deferred TODOs
- **Dynamic membership changes:** Add a controller-coordinated, serialized transition with durable transition ID and phase. Do not start a second membership change until the first is finalized.
- **Transition agreement and recovery:** Require acknowledgments from the configured voters for ordinary member changes. Voter-set changes require a safe old/new quorum transition; persist progress so a successor controller can resume it after failover. Never infer completion from a timeout or silently lower the quorum.
- **Membership distribution:** Stage signed/versioned manifests, collect acknowledgments, activate only when the required voters agree, and apply updates to running transports and ZoneManagers. Define behavior for offline nodes and stale manifests.
- **Emergency revocation:** Preserve immediate certificate quarantine while keeping election quorum changes separate; document the availability consequences if a removed voter prevents a safe transition.
- **Initial deployment path:** Complete and validate a successful deployment with static membership; adding/removing nodes requires redeployment until the dynamic transition work above is complete.
- Also resolve reachability scoring, buffer limits, PostgreSQL failover policy, and CA/manifest signer key custody.

## Build sequence
1. Complete service wiring and validate an end-to-end multi-node deployment using static membership.
2. Plan database failover behavior and operational certificate rotation.
3. Add pollers and alerts.
4. Implement dynamic membership transitions and distribution from the deferred TODOs.

Install with `pip install '.[postgres]'`, copy `config.example.yaml` to `config.yaml`, and provision the referenced TLS credentials, PostgreSQL roles, signed membership bundle, and pinned Ed25519 public key. Apply `migrations/001_postgres_fencing.sql` separately with a deployment administrator; the node does not run privileged migrations.

Start a node with `python -m network_monitor --config config.yaml`. The runtime verifies the signed static membership before opening the local store, then supervises mutual-TLS transport, election, durable queues, and PostgreSQL forwarding. Poller plugins are not implemented yet, so the runtime currently produces no probe metrics.

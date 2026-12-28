# Network Monitor: Architecture and Decision Record

**Status:** Incremental Python prototype. Election, durable queue, transport, and lease-fencing components have focused tests; the full monitoring service and production integrations are not complete.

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
- Polling and alert delivery are plugin-based (ICMP, TCP, SNMP, HTTP; MQTT, SNMP traps, SMS, etc.).

## Safety invariants
- Authenticate node identity using mutual TLS and a verified signed membership manifest. Enrollment is a separate restricted trust path.
- Persist term and vote before responding to vote requests.
- A reset cannot elect a controller when quorum is unavailable. Fence stale controllers at the authoritative sink.
- Commit inbound records durably before ACK; deduplicate retries.
- Serialize SQLite writes through a storage worker or carefully managed connections and transactions.

## Leadership fencing
`PostgresLeadershipAuthority` stores one lease row per zone in the authoritative PostgreSQL database. Acquisition locks that row, uses PostgreSQL time for expiry, and increments a persistent fencing generation. Renewal and release require an exact node/term/token match; expired leases cannot be revived. PostgreSQL errors fail closed: an acquiring candidate is not promoted, and a controller steps down when renewal fails.

All nodes in a zone must use the same strongly consistent PostgreSQL primary. Set up the table once during deployment with `authority.ensure_schema()`, then pass the authority to each `ZoneManager`. For `ZoneManager.verify_controller`, bind the zone explicitly, for example `verify_controller=lambda node, term, token: authority.verify(zone_id, node, term, token)`. Keep credentials and TLS settings inside the connection factory.

Controller-only writes to that PostgreSQL instance must use `authority.fenced_transaction(zone_id, node_id, term, token)` and perform the write using the yielded cursor in the same transaction. The row lock prevents a new lease from being granted until an already-authorized sink transaction finishes. `verify()` is only a point-in-time check and is not sufficient by itself to fence a write. Keep fenced transactions short and configure PostgreSQL transaction timeouts; a long-running transaction can delay takeover. This authority does not make PostgreSQL failover safe if the database promotes a replica that has lost acknowledged lease updates.

The default `DenyPromotion` remains enabled unless a caller explicitly configures an authority. The current `DatabaseForwarder` is still a placeholder, so the fenced transaction must be integrated there before controller database writes are enabled.

## Modules
- `core`: NodeSupervisor, lifecycle, EventBus and injectable clock.
- `cluster`: ZoneManager election state machine, PostgreSQL lease fencing, registration placeholder.
- `network`: TransportManager, framing and simulated transport placeholders.
- `storage`: LocalStore, QueueManager and PostgreSQL forwarder contracts.
- PostgreSQL forwarding: controller-only `DatabaseForwarder` drains durable SQLite inbox records
  and removes them only after the PostgreSQL transaction commits. Install the optional
  dependency with `pip install -e ".[postgres]"`.
- `polling`: Poller interface and scheduler placeholder.
- `aggregation`, `alerts`: processing and notification placeholders.

## Open decisions
Voter-set reconfiguration protocol, reachability scoring, buffer limits, PostgreSQL failover policy, enrollment key management.

## Build sequence
1. Implement transactional SQLite LocalStore and tests.
2. Implement EventBus and mock transport, then election state machine and partition/hung-election tests.
3. Integrate fenced transactions into PostgreSQL forwarding and other controller-only sinks.
4. Add mutual TLS, length-prefixed TCP, durable ACK/replay.
5. Add pollers, PostgreSQL forwarding, alerts and registration.

Run `python -m network_monitor` for a scaffold status message. No monitoring services start yet.

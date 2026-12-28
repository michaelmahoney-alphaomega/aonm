# Network Monitor: Architecture and Decision Record

**Status:** Python interface scaffold, not a functional monitoring service.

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
- Persist term and vote before responding to vote requests. A correct consensus/lease/fencing implementation is required before production use; **not implemented here**.
- A reset cannot elect a controller when quorum is unavailable. Fence stale controllers at the authoritative sink.
- Commit inbound records durably before ACK; deduplicate retries.
- Serialize SQLite writes through a storage worker or carefully managed connections and transactions.

## Modules
- `core`: NodeSupervisor, lifecycle, EventBus and injectable clock.
- `cluster`: ZoneManager election state machine, registration and ownership placeholders.
- `network`: TransportManager, framing and simulated transport placeholders.
- `storage`: LocalStore, QueueManager and PostgreSQL forwarder contracts.
- PostgreSQL forwarding: controller-only `DatabaseForwarder` drains durable SQLite inbox records
  and removes them only after the PostgreSQL transaction commits. Install the optional
  dependency with `pip install -e ".[postgres]"`.
- `polling`: Poller interface and scheduler placeholder.
- `aggregation`, `alerts`: processing and notification placeholders.

## Open decisions
Consensus implementation, fencing authority, voter-set reconfiguration protocol, reachability scoring, buffer limits, PostgreSQL schema, enrollment key management.

## Build sequence
1. Implement transactional SQLite LocalStore and tests.
2. Implement EventBus and mock transport, then election state machine and partition/hung-election tests.
3. Integrate proven leadership/fencing semantics.
4. Add mutual TLS, length-prefixed TCP, durable ACK/replay.
5. Add pollers, PostgreSQL forwarding, alerts and registration.

Run `python -m network_monitor` for a scaffold status message. No monitoring services start yet.

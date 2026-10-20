# Architecture decision 001 — Zero central storage

**Status: accepted for the Aether project.**

## Constraint

An Aether-operated central service must not persist users' message bodies, ciphertext envelopes, private/public contact databases, identities, delivery queues, or conversation history. The MVP has **no central server at all**.

## Allowed in MVP 0.3

- Local SQLite on an endpoint user's own device, including encrypted inbox/outbox envelopes, retry state and explicitly configured contact endpoints.
- Recipient-hosted direct TCP listener on a device controlled by that recipient.
- Transient bytes in memory and on the wire needed for delivery.
- Locally saved public contact cards and raw identity secrets (prototype only; encryption-at-rest planned).

## Not implemented / not allowed

- Central encrypted message mailboxes or centrally retained backups.
- A cloud-hosted chat database, login account system, contact discovery database or telemetry collection.
- Automatic uploading of device profiles, contact cards, local DB, secrets or delivery logs.

## Future consideration

Optional **user-controlled store-and-forward nodes**, if the users explicitly opt in, are architecturally distinct from a central Aether message server. They would retain opaque ciphertext under strict local storage quotas and TTLs. Nothing of that kind is included in v0.3.

For global direct connectivity, NAT/firewall traversal and peer reachability need deliberate design. A storage-free public signaling service might be technically possible, but should not be introduced without reviewing metadata leakage and the project's decentralization goals.

## Testability

Review the workspace members: `aether-core`, `aether-storage`, `aether-peer`, `aether-cli`. There is no central relay crate or daemon. The demo runs two device profiles and direct TCP loopback only. The SQLite filename `messages.sqlite3` is always formed underneath the **device's profile directory**.

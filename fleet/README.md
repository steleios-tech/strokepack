# strokepack fleet: device agent, fleet server core and dashboard

Licensed under Apache-2.0, like the rest of strokepack (see `LICENSE` and
`NOTICE` at the repository root).

The device agent is the update client every fleet device runs. The fleet
server core is the command-and-control logic for a strokepack fleet:
enrolment, rollouts, revocation and status monitoring. It is therefore held
to the same CNSA 2.0 level as the devices, and refuses to start below it.

This is a library: it has no network listener. Transport, storage and
operator sign-in are listed below under the parts not built yet. The
dashboard page reads JSON from `/api/state` and `/api/audit`; serving those
from `FleetServer`'s snapshot and audit queries is left to the host
application.

## What is here

| File | What it does |
| --- | --- |
| `agent/DeviceAgent.ts` | The device agent: identity (ML-DSA-87 report key), A/B slots, sealed state, report sequence; picks the strongest pack a device verifies at or above its floor; pre-flight, digest check, trial install, health check, commit or abort, signed report |
| `agent/Report.ts` | The signed report wire format (v2, ML-DSA-87) |
| `agent/SeqRecovery.ts` | Report sequence recovery: the protocol and the device side |
| `agent/Download.ts`, `agent/Digest.ts` | Download size and digest checks (SHA-384, SHA-512) |
| `server/FleetServer.ts` | Wires everything at one security level; the CNSA 2.0 start-up gate; runs signed operator commands; the dashboard's read-only snapshot |
| `server/OperatorCommands.ts` | ML-DSA-87 signed operator commands: roles, approvals (two for anything that can take devices out of service or push code), 15-minute lifetime, no replay, hash-chained command log |
| `server/Enrolment.ts` | Device registry: ML-DSA-87 report keys, capabilities (hash suites, floor), binding profile; enrol, update, revoke, each logged with its operator |
| `server/Targeting.ts` | Offers each device the pack it takes in a mixed fleet; coverage check before a rollout |
| `server/ReportService.ts`, `server/ReportStore.ts` | Report intake: size, shape, enrolled key, signature, rate, replay, clock; append-only audit chain |
| `server/SeqRecoveryService.ts` | Answers a device's signed request for its last accepted report number (signed, nonce-bound) |
| `server/FleetStatus.ts`, `server/Triage.ts`, `server/Rollout.ts`, `server/AuditQuery.ts` | Fleet view, inventory, triage, rollout waves and decisions, audit queries |
| `dashboard/` | The read-only dashboard page (HTML, CSS, JS); it renders with `textContent` only |

## Security level (CNSA 2.0)

Enforced in code now:

- Device reports: ML-DSA-87 (v2) only; Ed25519 devices can't be enrolled.
- Server signatures (recovery answers): ML-DSA-87.
- Operator commands: ML-DSA-87 signatures, role checks, two approvers for
  rollout start, enrolment, device updates and revocation; one operator can
  always pause or stop a rollout.
- Logs (reports, registry, commands): SHA-384 hash chains; the snapshot
  shows whether each still verifies.
- Enrolment: `hardware` and `keyfile` profiles only, unless a test sets
  `allowDevProfile`.

Required of the parts not built yet:

- **Transport:** TLS 1.3 only, ML-KEM-1024 key establishment, AES-256-GCM,
  SHA-384; ML-DSA-87 certificates where the TLS stack supports them.
- **Server keys:** the ML-DSA-87 server key in an HSM; operator keys on
  hardware tokens, never on the server.
- **Operators:** sign-in with hardware-backed keys; RBAC in middleware before
  any service runs; signed commands are still required on every change, so
  a stolen session alone changes nothing.
- **Dashboard:** read-only for every role; commands are signed by an
  operator tool holding the operator's key, not by the browser.
- **Storage:** PostgreSQL repositories behind the existing interfaces
  (`DeviceRegistry`, `ReportStore`, `CommandLog`), with migrations; data at
  rest under AES-256; Redis for rate limits.
- **Audit:** the hash chains anchored outside the server (periodically
  signed and exported) so a compromised server can't rewrite history.

The module is CNSA 2.0 ready, not validated: none of it has been through
CAVP or FIPS 140-3 testing.

## Tests

    cd fleet && bun test

The agent tests drive the real strokepack binary: build it first with
`cargo build --release` in `tools/strokepack`.

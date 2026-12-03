# Gaza Bread Backend

Offline-first bread-distribution backend: server-authoritative planning, deterministic allocation, signed offline manifests, and append-only event ingestion.

**Stack:** NestJS 10+ · PostgreSQL 14+ (database `gaza_bread`, extension `btree_gist`) · Redis 7 / BullMQ · Ed25519 (`@noble/ed25519`) · CBOR-D1 (strict deterministic subset of RFC 8949 §4.2.1)

**Repository:** https://github.com/mohammed-dev-stack/gaza-bread-backend
**Normative spec:** Technical Contract v1.2 (supersedes v1.1) · **Evidence anchor:** commit `30fd3fe` on `main` (parent `16e25d6`)

---

## ⚠️ Project status (read first)

| Item | Status |
|---|---|
| Test environment | Full suite green at `30fd3fe`: **8/8 suites, 23/23 tests**, `--runInBand --detectOpenHandles` (no `--forceExit`) |
| Production readiness | **NOT production-ready.** Release blockers remain open (see [Conformance register](#conformance-register)). |
| Production signing keys | **No production key-provisioning path (R-6).** With `NODE_ENV=production`, signing fails with `NO_ACTIVE_KEY`. |
| Independent code review | **None.** Closures below are maintainer-reported and backed by test/DB output, not by an independent diff review. |

The contract is considered *fully satisfied for production* only when R-6…R-9 and R-11…R-13 are closed. Until then, v1.2 is satisfied for manifest publication, serialization, persistence and allocation persistence **in the test environment only**.

---

## Architecture overview

### Process and storage topology

| Plane | Component | Binding |
|---|---|---|
| Edge/API | NestJS HTTP (`/v1`), Zod-validated DTOs, global `HttpExceptionFilter` emitting `{code, msgKey, params}` | `PORT`, `MAX_PAYLOAD_BODY_BYTES` |
| Persistence | PostgreSQL `gaza_bread`, `pg.Pool(max=20)` | `DATABASE_URL` |
| Broker | Redis 7 (BullMQ); dedicated connection per queue, worker and DLQ; `maxRetriesPerRequest=null` | `REDIS_URL` (default `redis://localhost:6380`) |
| Trust root | `KmsSignerService` (in-process key store; seeds zeroized in `onModuleDestroy`) | `NODE_ENV` |
| Client | Offline-first device: verifies manifests, redeems offline, syncs events | n/a |

### Modules

| Module | Responsibility |
|---|---|
| `AppModule` | Root: `Pool` and `Redis` providers; Device, Manifest, Ingestion, Admin controllers |
| `DeviceModule` | Enrollment, `GET /v1/time`, `GET /v1/keyring` (unauthenticated) |
| `AdminModule` | Plan CRUD (optimistic `plan_version`), publish trigger, ticket void, enroll codes, incident ack/resolve; RBAC `ADMIN/DISPATCHER/AUDITOR` over opaque sessions |
| `AllocationModule` | Pure `allocate(...)` engine, issuance services, `AllocationWorker` |
| `PublisherModule` | `PublisherWorker.publishManifest(dp, day)`, the only writer of `manifest_rev` |
| `ManifestModule` | `ManifestService` (read-only), `ManifestBuildWorker` |
| `CryptoModule` | `KmsSignerService`, CBOR-D1 codec; sole holder of key material |
| `IngestionModule` | `POST /v1/events` batch ingest, per-device serialization |
| `IncidentsModule` / `ReconciliationModule` | Deterministic incident detection over `event`, `ticket`, `manifest_rev` |
| `MessagingModule` | `MessagingQueueService`: queues, DLQs, job-id deduplication |
| `Telemetry` | `AuditLoggerService`, `MetricsService` |

### Queue pipeline

```
allocation-jobs ──(commit)──▶ manifest-build-jobs ──(commit)──▶ incident-detection-jobs
```

| Queue | `jobId` | Delay | Concurrency | DLQ |
|---|---|---|---|---|
| `allocation-jobs` | `alloc-{dp}-{day}` | 50 ms | 2 | `allocation-dlq` |
| `manifest-build-jobs` | `manifest-{dp}-{day}` | none | 2 | `manifest-build-dlq` |
| `incident-detection-jobs` | `detect-{dp}-{day}` | 250 ms | 2 | `incident-detection-dlq` |

- Default: `attempts=5`, exponential backoff base 2000 ms; `incident-detection-jobs`: `attempts=3`, base 1000 ms.
- When `attemptsMade ≥ opts.attempts`, the worker forwards `{payload, attemptsMade, error}` to the DLQ. A failed DLQ push is logged `fatal` and never swallowed.
- **Workers are transport only.** Capacity, uniqueness and revision monotonicity are enforced by PostgreSQL constraints and row locks. Jobs are at-least-once and MUST be idempotent.
- **Connection isolation:** `queue-conn`, `dlq-conn`, `worker-${queueName}`, each with `maxRetriesPerRequest=null`, `enableReadyCheck=false`.
- **Ordered shutdown:** Workers → Queues → dedicated connections. The suite passes under `--detectOpenHandles` without `--forceExit`.

---

## Core design invariants

1. **The server is authoritative for time and plan.** A device needs only the signed manifest, the root-signed keyring and a bounded device clock.
2. **Sign-the-bytes (INV-8).** Ed25519 over `utf8(context) ‖ 0x00 ‖ payload`; verifiers verify the embedded bytes first and decode afterwards. Contexts: `bread/manifest/v1`, `bread/token/v1`, `bread/keyring/v1`.
3. **CBOR-D1 strict determinism (INV-9).** Shortest-form integers/lengths, map keys uint 0..23 ascending, no tags/floats/negatives/indefinite lengths, exact round-trip `encode(decode(b)) = b`.
4. **Payload ceiling (INV-20 / Gate G6).** `|gzip₉(envelope)| ≤ 40960` bytes, enforced in the publisher (before `INSERT`), by DB `CHECK`, and via `gz_len = octet_length(gz)`.
5. **Manifest expiry (AM-15).** `exp = max_w(e_w + gl_w) + 3600`; lifetime `0 < exp − gen ≤ 129600` (36 h), asserted before signing; DB `chk_manifest_lifetime` is the backstop.
6. **Integer-only clock arithmetic** (drift, trust classification); no wall-clock reads inside pure functions (`allocate`, CBOR codec, clock math); `srv` is injected.
7. **Events are append-only facts** (`event`, PK `(device_id, seq)`); derived state is recomputable.
8. **Immutability guards.** `event`, `event_reject`, `manifest_rev`, `keyring_pub`, `roster`: no `UPDATE`/`DELETE` (`INV17_IMMUTABLE`). `ticket`: no `DELETE`, `VOID` terminal.

### Manifest envelope

```
envelope = CBOR-D1 [ver:1, kid:tstr, payload:bstr, sig:bstr(64)]
payload  = CBOR-D1 map {0:ver, 1:dp, 2:day, 3:gen, 4:exp, 5:shc, 6:off_min, 7:sps,
                        8:wins[[win_idx,s,e,lane,ge,gl]], 9:tickets[[tid,kind,win_idx,shard,ordinal,code_payload]]}
```

- `manifest_rev.envelope` stores the bytes verbatim; `gz = gzip₉(envelope)`; `sha256 = SHA-256(envelope)` as 32 raw bytes.
- Ticket order is total: `(win_idx, shard, kind, COALESCE(slot_no, rank), tid)`.
- Rebuilding from an identical snapshot, `gen` and `kid` yields byte-identical output.

---

## Transactional safety

| Path | Isolation / locking | Retry |
|---|---|---|
| Manifest publish | `REPEATABLE READ` + `SELECT … FOR UPDATE` on the `day_plan` row | `40001` ⇒ whole-transaction retry, max 3 |
| Plan mutation (`PUT …/plan`) | `READ COMMITTED` + `FOR UPDATE` on `day_plan`; `If-Match` vs `plan_version` (`409 PLAN_CONFLICT`) | n/a |
| Single ticket issuance | `READ COMMITTED`; conditional `UPDATE win_shard … WHERE issued < cap RETURNING issued` is the sole capacity arbiter | `40001`/`40P01` ⇒ max 3; `23P01` ⇒ savepoint redraw (≤16 draws) |
| Bulk allocation persistence | One transaction; `win_shard … FOR UPDATE` first (CCR-3) | see below |
| Event ingestion | `READ COMMITTED` + `pg_advisory_xact_lock` per device; `ON CONFLICT DO NOTHING` | whole batch rolls back on error |

Rules: one explicit transaction on one `PoolClient`; on error `ROLLBACK` then rethrow the **original** error; `finally { client.release() }`; no network I/O (Redis, remote KMS) while a `win_shard` row lock is held.

### Allocation persistence (P1-2, commit `30fd3fe`)

Inside one transaction, before `COMMIT`, the allocation worker persists the output of the pure engine:

1. Reserve PRIMARY `slot_no` via `UPDATE win_shard SET issued = issued + 1 … WHERE issued < cap RETURNING issued`. Zero rows ⇒ cell FULL (typed failure, never a silent skip).
2. Insert PRIMARY (`kind=0, slot_no`) and STANDBY (`kind=1, rank, at_srv = e+gl+600, status=0`) rows; `tid` = 16 random bytes; `code_payload` drawn by CSPRNG rejection sampling inside `SAVEPOINT code_draw`.
3. **Required constraint-class handling (contract §5.4.1):**

| SQLSTATE / constraint | Required handling |
|---|---|
| `23P01` on `ex_ticket_code_day_window` | `ROLLBACK TO SAVEPOINT`, redraw |
| `23505` on `uq_ticket_hh_day` | Not a redraw case: abort and re-enter idempotently (existing ticket returned) |
| `23505` on `uq_ticket_slot` / `uq_ticket_standby_rank` | Invariant breach: abort, no redraw |
| `40001` / `40P01` | Whole-transaction retry, max 3 |

> **Unverified:** the reported behavior ("rollback to savepoint on `23P01` or `23505`") would be non-conformant if every `23505` triggers a redraw. See R-11.

---

## Getting started

### Prerequisites

- Node.js (version compatible with NestJS 10+)
- PostgreSQL 14+ with `btree_gist` available
- Redis 7

### Setup

```bash
git clone https://github.com/mohammed-dev-stack/gaza-bread-backend.git
cd gaza-bread-backend
npm install
```

Create the database and apply the schema (`sql/schema.sql`). Note R-9: `sql/guards.sql` overlaps with `schema.sql`, and `docker-compose.yml` mounts only `schema.sql`; verify which guard set your environment actually applies.

```sql
CREATE DATABASE gaza_bread;
-- then, connected to gaza_bread:
CREATE EXTENSION IF NOT EXISTS btree_gist;
```

### Environment

| Variable | Purpose | Default / note |
|---|---|---|
| `PORT` | HTTP port | per `bootstrap.ts` |
| `DATABASE_URL` | PostgreSQL connection string (database `gaza_bread`) | required outside tests |
| `REDIS_URL` | Redis connection | `redis://localhost:6380` |
| `NODE_ENV` | Controls fixture-key loading | fixture keys load only when `NODE_ENV ≠ production` |
| `MAX_PAYLOAD_BODY_BYTES` | HTTP body limit | see R-8 (constant and docs disagree) |

Check `package.json` for the exact start/build scripts; they are not restated here to avoid drift.

---

## Testing

```bash
npx jest --runInBand --detectOpenHandles
```

Do **not** add `--forceExit`: a clean exit under `--detectOpenHandles` is part of the acceptance criteria (it proves ordered shutdown).

**Reported results at commit `30fd3fe`:**

- Full run: **8/8 suites, 23/23 tests**: Publisher, Issuance, Ingestion, Incidents, CBOR, Clock, Code, Scenarios (S3–S9).
- Subset run without the `DATABASE_URL` env var: 3/3 suites, 5/5 tests.
- `publisher.spec`: `gz = 11654 B` (raw `16531 B`) against the 40960 B ceiling (Gate G6).
- psql on `gaza_bread` showed persisted rows with `kind=0` and `kind=1` and updated `win_shard.issued`.

**Note (R-13):** tests run without `DATABASE_URL`, which implies a default connection string in the test files. It must never be reachable in production.

### Acceptance criteria (contract §6.3)

1. Gate G6 (`CT-BUDGET`) and all 8 suites MUST pass on every change touching `publisher`, `crypto`, `primitives`, `sql/`, `allocation`, `messaging`.
2. Regression assertions for R-1…R-5 MUST remain: `exp` derivation and lifetime predicate; `kid` and 32-byte `sha256` persisted; snapshot-consistent publish under concurrent issuance; byte-identical rebuild from an identical snapshot, `gen` and `kid`.
3. **Required additions (not yet evidenced):** (a) a test forcing an `uq_ticket_hh_day` conflict inside allocation (R-11); (b) a concurrent allocation + publish test proving a manifest never mixes pre/post-issuance state (R-12).

---

## Conformance register

### Resolved (carried forward; suite green at `30fd3fe`)

| ID | Subject | Status |
|---|---|---|
| R-1 | AM-15 expiry / lifetime predicate | RESOLVED & VERIFIED (carried from v1.1) |
| R-2 | `kid` and `sha256` persisted | RESOLVED & VERIFIED (carried) |
| R-3 | `sha256 = SHA-256(envelope)`, raw 32 bytes | RESOLVED & VERIFIED (carried) |
| R-4 | `REPEATABLE READ` + `FOR UPDATE` + `40001` retry | RESOLVED & VERIFIED, anchored to `30fd3fe` (P1-1) |
| R-5 | Total ticket order, STANDBY ordinal | RESOLVED & VERIFIED (carried) |

> **Caveat:** the only commit-anchored evidence in v1.2 is R-4. For R-1/R-2/R-3/R-5 a green suite is the evidence; the individual regression assertions required by §6.3 item 2 were not itemized. Status is carried forward, not re-proven.

### Open / accepted

| ID | Location | Deviation | Status |
|---|---|---|---|
| R-6 | `kms-signer.service.ts` | No production key provisioning (`NO_ACTIVE_KEY` in production); fixture validity windows are fixed epoch ranges | **OPEN: release blocker for production** |
| R-7 | Publisher / service `catch` blocks | `ROLLBACK` possibly unguarded; a rollback failure could mask the root error | **OPEN** |
| R-8 | `constants.ts` / `bootstrap.ts` / `README.MD` | Body limit constant is 524288 B (512 KiB); some comments/docs state 256 KiB | **OPEN** |
| R-9 | `sql/schema.sql` vs `sql/guards.sql` | Duplicate guard sets; `v_redeem_effective` defined twice with different match semantics; compose mounts only `schema.sql` | **OPEN** |
| R-10 | `ManifestController` | `ETag` is `"<rev>"`, valid only while revisions are immutable; MUST NOT be reused for mutable resources | ACCEPTED (documented) |
| R-11 | `allocation.worker.ts` | `SAVEPOINT` loop must discriminate `23P01` (redraw) from `23505` on `uq_ticket_hh_day` (idempotent re-entry) and slot/rank uniqueness (abort) | **OPEN: unverified** |
| R-12 | `allocation.worker.ts` | Not evidenced: `FOR UPDATE` on `win_shard` (CCR-3) and mutual exclusion with the publisher via the `day_plan` lock | **OPEN: unverified** |
| R-13 | `messaging.queue.ts`, `tests/*` | Stub-handling `Proxy` lives in `src/` (test accommodation in production code); default DB string in tests must not be reachable in production | **OPEN (hygiene)** |
| R-14 | repo root | `LF will be replaced by CRLF` warnings; no `.gitattributes` policy (suggested: `* text=auto eol=lf`) | **OPEN (minor)** |

**Open question (not covered by evidence):** whether `gen` is re-sampled on a retried publish attempt. Contract §3.2 says `gen` is sampled once per publish; per-attempt re-sampling is acceptable only if the §3.2 lifetime predicate is re-evaluated before signing. Verify in `publisher.worker.ts`.

---

## Evidence ledger

| Claim | Evidence | Class |
|---|---|---|
| Commit `30fd3fe`, 7 files, +622/−409, pushed to `origin/main` | Git output | E2 |
| 3/3 suites, 5/5 tests, no `DATABASE_URL`, `--detectOpenHandles` | Jest | E2 |
| 8/8 suites, 23/23 tests, `--runInBand --detectOpenHandles` | Jest | E2 |
| `gz = 11654 B` < 40960 B | `publisher.spec` | E2 |
| PRIMARY/STANDBY rows and `issued` persisted | psql on `gaza_bread` | E3 |
| R-6…R-9 closed | none | remain OPEN |

Classes: **E1** commit/diff inspected by a reviewer · **E2** test output reported by the maintainer · **E3** direct DB observation reported by the maintainer. No entry above is E1.

---

## Changelog

### v1.2 (commit `30fd3fe`)

- **P0-1 / P0-2:** test suites run without the `DATABASE_URL` env var, with `--detectOpenHandles`.
- **P0-3:** `MessagingQueueService` fallback for stubs lacking `.duplicate()` (fixes `doc.split is not a function` in `RedisConnection.getRedisVersionAndType`); ordered shutdown without open handles.
- **P1-1:** publisher uses `REPEATABLE READ` + `FOR UPDATE` on `day_plan` + bounded retry on `40001`.
- **P1-2:** allocation worker persists PRIMARY/STANDBY output and updates `win_shard.issued` inside the transaction before `COMMIT`.

### v1.1

- Closed R-1…R-5 (expiry/lifetime, `kid`/`sha256` persistence, digest coverage, isolation level, byte reproducibility).

---

## Contributing rules

- Do not claim production readiness while R-6…R-9 and R-11…R-13 are open.
- Record a conformance item as closed only with direct evidence (commit, test output, or DB observation).
- Never add `--forceExit` to hide open handles.
- Keep test accommodations out of `src/` (see R-13).
- Any change to `publisher`, `crypto`, `primitives`, `sql/`, `allocation` or `messaging` must keep Gate G6 and all suites green.

---

## License

No license file has been specified. Add one before publishing for reuse.

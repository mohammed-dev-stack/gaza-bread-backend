# Gaza Bread System — Technical Contract v1

**Status:** normative, final · **Revision:** v1.1 (supersedes v1.0; conformance register R-1…R-5 closed) · **Scope:** `backend/` (NestJS 10+, PostgreSQL 14+ / database `gaza_bread`, Redis 7 / BullMQ) · **Keywords:** MUST / MUST NOT / SHALL per RFC 2119
**Conventions:** all instants are integer UTC epoch seconds (`srv`) unless suffixed `_ms`. All integers are non-negative and ≤ $2^{53}-1$. $\lfloor\cdot\rfloor$, $\lceil\cdot\rceil$ are integer floor and ceiling. `INV-n`, `AM-n`, `CCR-n`, `Gn` denote entries of the invariant, amendment, change-request and gate registers.

---

## §1. System Architecture & Component Topology

### 1.1 Process and storage topology

| Plane | Component | Binding |
|---|---|---|
| Edge/API | NestJS HTTP (`/v1`), Zod-validated DTOs (`ZodValidationPipe`), global `HttpExceptionFilter` emitting `{code, msgKey, params}` | `PORT`, body limit `MAX_PAYLOAD_BODY_BYTES` |
| Persistence | PostgreSQL, database `gaza_bread`, `pg.Pool(max=20)`, extension `btree_gist` | `DATABASE_URL` |
| Broker | Redis 7 (BullMQ); dedicated connections per queue, worker and DLQ; `maxRetriesPerRequest=null` | `REDIS_URL` (default `redis://localhost:6380`) |
| Trust root | `KmsSignerService` (in-process key store; private seeds zeroized in `onModuleDestroy`) | `NODE_ENV` |
| Client | Offline-first device: verifies manifests, issues/redeems offline, syncs events | — |

### 1.2 NestJS module graph

| Module | Responsibility | Boundary |
|---|---|---|
| `AppModule` | Root: `Pool` and `Redis` providers; controllers Device, Manifest, Ingestion, Admin | imports `MessagingModule` |
| `DeviceModule` | Enrollment (`enroll_code` claim → `device`), `GET /v1/time`, `GET /v1/keyring` | unauthenticated routes |
| `AdminModule` | Plan CRUD (optimistic `plan_version`), publish trigger, ticket void, enroll-code issuance, incident ack/resolve. `AdminAuthGuard` RBAC `ADMIN(0)/DISPATCHER(1)/AUDITOR(2)` over opaque sessions (`admin_session.token_hash = SHA-256(token)`) | Admin Bearer |
| `AllocationModule` | `allocation.engine` (pure), `AtomicIssuanceService` / `IssuanceService` (INV-1/2/4), `AllocationWorker` | engine is I/O-free |
| `PublisherModule` | `PublisherWorker.publishManifest(dp, day)`, the only writer of `manifest_rev` | single transaction |
| `ManifestModule` | `ManifestService` (list/get), `ManifestBuildWorker` (BullMQ → Publisher) | read-only over `manifest_rev` |
| `CryptoModule` | `KmsSignerService`, CBOR-D1 codec (`primitives/cbor-d1`) | sole holder of key material |
| `IngestionModule` | `POST /v1/events` batch ingest, per-device serialization | `DeviceAuthGuard` |
| `IncidentsModule` / `ReconciliationModule` | Deterministic incident detection (INV-19) over `event`, `ticket`, `manifest_rev` | set-based SQL |
| `MessagingModule` | `MessagingQueueService`: queues, DLQs, job-id deduplication | Redis only |
| `Telemetry` | `AuditLoggerService`, `MetricsService` | side effects only |

### 1.3 Queue / worker boundary (Redis/BullMQ)

| Queue | `jobId` (dedup key) | Enqueue delay | Worker concurrency | DLQ |
|---|---|---|---|---|
| `allocation-jobs` | `alloc-{dp}-{day}` | 50 ms | 2 | `allocation-dlq` |
| `manifest-build-jobs` | `manifest-{dp}-{day}` | none | 2 | `manifest-build-dlq` |
| `incident-detection-jobs` | `detect-{dp}-{day}` | 250 ms (commit debounce) | 2 | `incident-detection-dlq` |

- Default job options: `attempts=5`, exponential backoff base 2000 ms (2→4→8→16→32 s), `removeOnComplete={age:86400,count:5000}`, `removeOnFail=false`. `incident-detection-jobs` overrides to `attempts=3`, base 1000 ms.
- When `attemptsMade ≥ opts.attempts`, a worker MUST forward `{payload, attemptsMade, error}` to its DLQ with `removeOnComplete=false, removeOnFail=false`. A failed DLQ push is logged `fatal` and MUST NOT be swallowed.
- **Workers are transport only.** Capacity, uniqueness and revision monotonicity are enforced by PostgreSQL constraints and row locks, never by queue semantics. A job MAY execute more than once (at-least-once delivery) and MUST be idempotent.
- Pipeline: `allocation-jobs` →(commit)→ `manifest-build-jobs` →(commit)→ `incident-detection-jobs`. Each stage reads committed state only.

### 1.4 Offline-first deterministic boundary

1. **The server is authoritative for time and plan.** Devices hold no authority beyond the signed manifest and the root-signed keyring (`bread/keyring/v1`).
2. **Everything a device needs offline is inside one signed artifact** (`manifest_rev.envelope`): site, day, `gen`, `exp`, shard count, offset, standby depth, windows, ticket table. A device MUST be able to validate a ticket from (manifest, keyring, bounded device clock) alone.
3. **Determinism boundary:** the manifest payload is a pure function $M=f(\texttt{day\_plan},\texttt{win},\texttt{ticket}\mid\text{snapshot})$ encoded in CBOR-D1 (§2.2) over a total row order (§5.2). The signature is computed over the produced bytes, never over a re-serialization (§2.1).
4. **Events are append-only facts** (`event`, PK `(device_id, seq)`). Derived state (incidents, effective redemptions) is recomputable from the log. Clock trust is classified by integer arithmetic only (§3.4).
5. No wall-clock reads inside pure functions (`allocate`, CBOR codec, clock math); `srv` is injected by the caller.

---

## §2. Cryptographic & Serialization Invariants

### 2.1 INV-8 — Sign-the-bytes, Ed25519 via `KmsSignerService`

**Primitive:** Ed25519 (RFC 8032), `@noble/ed25519` with synchronous SHA-512. Private seed 32 B, public key 32 B, signature 64 B.

**Domain separation.** For context string $c$ (ASCII) and payload bytes $P$:

$$m=\mathrm{utf8}(c)\,\Vert\,\mathtt{0x00}\,\Vert\,P,\qquad \sigma=\mathrm{Ed25519.Sign}(sk,\,m)$$

| Context $c$ | Signed payload $P$ | Signer |
|---|---|---|
| `bread/manifest/v1` | manifest payload CBOR (`rawCbor`) | active leaf key (`kid`) |
| `bread/token/v1` | token payload CBOR | active leaf key |
| `bread/keyring/v1` | keyring payload CBOR | root key (`root0`) via `signWithRoot` |

`sign` MUST reject with `BadRequest`/`INTERNAL`: context ∉ whitelist (`INVALID_SIGNING_CONTEXT`), $|P|=0$ (`EMPTY_PAYLOAD`), non-canonical output (`NON_CANONICAL_SIGNATURE`). It MUST reject with `ServiceUnavailable`: unknown or privkey-less `kid` (`KID_UNKNOWN`), status `REVOKED` (`KEY_REVOKED`), no key valid at `gen` (`NO_ACTIVE_KEY`).

**Rules**
- **S1 Sign-the-bytes.** $\sigma$ covers the exact byte string $P$ embedded in the envelope. A verifier MUST verify over the embedded bytes and decode only afterwards. Re-encoding $P$ before verification is forbidden.
- **S2 Strict verification.** `verify` MUST enforce $|\sigma|=64$, $|pk|=32$, scalar canonicality $S<\ell$ with $\ell=2^{252}+27742317777372353535851937790883648493$ ($S$ = little-endian $\sigma[32..63]$), and `zip215:false`.
- **S3 Key validity.** A signature by key $k$ is acceptable iff $\mathrm{status}(k)\in\{\texttt{ACTIVE},\texttt{RETIRED}\}$ and $k.nbf\le\mathit{gen}\le k.exp$, where `gen` is the signed `gen` field. `getActiveKey(gen)` returns the first `ACTIVE` key in registration order whose window contains `gen`; overlapping windows resolve by registration order.
- **S4 Keyring.** Payload map `{0:1, 1:gen, 2:[{0:kid, 1:pub, 2:nbf, 3:exp, 4:status}], 3:seq}`, status ∈ {0 ACTIVE, 1 RETIRED, 2 REVOKED}; envelope `[1, "root0", payload, sig]`; persisted in append-only `keyring_pub(seq, envelope)`.
- **S5** Public-key comparison is constant-time (`timingSafeEqual`). Key material MUST be zeroized on module destroy.
- **S6** Deterministic fixtures (seeds `bread-contract-v1-{root-seed|test-seed}-000n`; leaf kids `t0`, `t1`(REVOKED), `t2`; roots `root0`, `root1`) are loaded only when `NODE_ENV≠production`. Fixture validity windows are fixed epoch ranges; `getActiveKey` fails with `NO_ACTIVE_KEY` outside them.

**Manifest envelope (CBOR-D1 array):** `[ver:1, kid:tstr, payload:bstr, sig:bstr(64)]`. `manifest_rev.envelope` stores these bytes verbatim; `manifest_rev.gz = gzip₉(envelope)`.

**Manifest payload (CBOR-D1 map):**

| Key | Field | Type | Source |
|---|---|---|---|
| 0 | `ver` | uint = 1 | constant |
| 1 | `dp` | tstr | `day_plan.dp_id` |
| 2 | `day` | uint | `day_plan.day_no` |
| 3 | `gen` | uint | publish instant `srv` |
| 4 | `exp` | uint | §3.1 (AM-15) |
| 5 | `shc` | uint 1..4 | `day_plan.shc` |
| 6 | `off_min` | uint ∈ {120,180} | `day_plan.off_min` |
| 7 | `sps` | uint 0..25 | `day_plan.standby_per_shard` |
| 8 | `wins` | array of `[win_idx, s, e, lane, ge, gl]`, ordered by `win_idx ASC` | `win` |
| 9 | `tickets` | array of `[tid:bstr(16), kind, win_idx, shard, ordinal, code_payload]`, `status=0` only, ordered by the total order of §5.2; `ordinal = slot_no` (kind 0) or `rank` (kind 1) | `ticket` |

STANDBY release instants are not carried; they are derivable by the verifier as $\mathrm{at}_w=e_w+gl_w+600$ from field 8.

### 2.2 INV-9 — CBOR-D1 strict determinism

Profile: subset of RFC 8949 §4.2.1. The decoder MUST reject everything the encoder cannot emit.

| Rule | Encoder | Decoder error |
|---|---|---|
| Major types | 0 (uint), 2 (bstr), 3 (tstr), 4 (array), 5 (map), 7 (`false`=0xF4, `true`=0xF5, `null`=0xF6) | `CBOR_FORBIDDEN` for major 1/6, tags, floats, `undefined`, simple ∉ {20,21,22} |
| Integers | shortest form: $<24$ inline; $\le$0xFF 1 B; $\le$0xFFFF 2 B; $\le$0xFFFFFFFF 4 B; else 8 B. Range $[0,2^{53}-1]$; negatives forbidden | `CBOR_NON_SHORTEST`, `CBOR_RANGE`, `CBOR_UNSUPPORTED` |
| Lengths | same shortest-form rule for every length head; indefinite length forbidden | `CBOR_NON_SHORTEST`, `CBOR_FORBIDDEN` |
| Map keys | **uint 0..23 only**, emitted strictly ascending (single-byte heads, so numeric order ≡ bytewise order); no duplicates | `CBOR_MAP_KEY`, `CBOR_MAP_ORDER` |
| Strings | UTF-8; decoder in fatal mode | `CBOR_INVALID_UTF8` |
| Framing | exactly one data item; non-empty; no trailing bytes | `CBOR_EMPTY_INPUT`, `CBOR_TRUNCATED`, `CBOR_TRAILING_BYTES` |
| Round-trip | $\forall b:\ \mathrm{encode}(\mathrm{decode}(b))=b$ byte-for-byte | `CBOR_DETERMINISM_FAIL` |

**Corollary (reproducibility).** For a fixed snapshot, payload bytes are identical across processes because every array in the payload is produced from a total SQL order (§5.2). Signature bytes are additionally deterministic (Ed25519 is deterministic), so a rebuilt manifest from an identical snapshot, `gen` and `kid` is byte-identical.

### 2.3 INV-20 & Gate G6 — Payload size hard ceiling

$$\bigl|\mathrm{gzip}_{9}(\mathit{envelope})\bigr|\le 40960\ \text{bytes}\qquad(\texttt{MAX\_MANIFEST\_GZ\_BYTES})$$

- Compression: zlib `gzipSync`, `level=9`, over the full **envelope** (not the inner payload).
- Enforcement is triple: (1) the publisher aborts with `INV_20_VIOLATION` **before** any `INSERT`; (2) DB `CHECK (gz_len <= 40960)`; (3) `gz_len = octet_length(gz)` on insert.
- **Gate G6 (release gate, `CT-BUDGET`):** a fixture of 500 PRIMARY + 50 STANDBY tickets (2 windows, 2 shards, `sps=25`) MUST publish at `rev=1` with `gz_len ≤ 40960`, a decodable envelope with `env[0]=1`, `env[1]=getActiveKey(gen).kid` and `|env[3]|=64`. A regression blocks release.
- Ingestion bounds (separate): `MAX_EVENT_BATCH=200` events per request; HTTP body ≤ `MAX_PAYLOAD_BODY_BYTES`.
- HTTP delivery: `GET /v1/dp/:dp/days/:day/manifest` streams `gz` unchanged with `Content-Type: application/cbor`, `Content-Encoding: gzip`, `ETag: "<rev>"`; `304` on `If-None-Match` hit.

---

## §3. Temporal & Mathematical Formulas (AM-15 / B4)

### 3.1 Manifest expiry derivation (AM-15)

For window set $W=\{w\}$ with window end $e_w$ and late grace $\mathrm{gl}_w$ (seconds):

$$\boxed{\ \mathrm{exp}=\max_{w\in W}\,(e_w+\mathrm{gl}_w)+3600\ }$$

- $W\neq\emptyset$ is a precondition; empty $W$ ⇒ publish fails (`PLAN_UNPUBLISHABLE`).
- $\mathrm{exp}$ is a pure function of the committed `win` rows read inside the publish snapshot; it MUST NOT depend on wall-clock.
- Standby release instant (AM-25 / INV-3): $\mathrm{at}_w=e_w+\mathrm{gl}_w+600$, hence $\mathrm{exp}-\mathrm{at}_w\ge3000$ for every $w$.

### 3.2 Lifetime constraint (36 h budget)

$$\boxed{\ \mathrm{exp}-\mathrm{gen}\le129600\ }\quad\text{and}\quad\mathrm{exp}>\mathrm{gen}$$

- $129600=36\cdot3600$. Equivalent publish-window condition: $\mathrm{gen}\in[\mathrm{exp}-129600,\ \mathrm{exp})$.
- The publisher evaluates the predicate **before signing** and fails with a typed error; the DB `chk_manifest_lifetime` is the backstop, not the primary control.
- `gen` is sampled once per publish and reused for key selection, payload field 3 and column `gen`.

### 3.3 Day geometry (AM-33)

With offset $o\in\{120,180\}$ minutes and day index $d$: $\;t_0(d)=86400\,d-60\,o,\quad t_1(d)=t_0(d)+86400.$
Window ordering: $\forall i<j:\ s_i\le s_j$ (`g_win_order`). Each window satisfies $e>s$, $0\le ge\le900$, $0\le gl\le3600$, $0\le\mathit{win\_idx}\le31$ (INV-22).

### 3.4 Clock arithmetic (INV-10, AM-10, §C1.1), integer-only

$$\mathrm{drift}_{ms}(E)=\Bigl\lceil\tfrac{200\,E}{1000}\Bigr\rceil\ (E=\text{elapsed s}),\quad\delta_s=\Bigl\lfloor\tfrac{\Delta_{ms}}{1000}\Bigr\rfloor,\quad d_s=\Bigl\lceil\tfrac{\mathrm{drift}_{ms}}{1000}\Bigr\rceil$$

$$t_{lo}=a+\delta_s-d_s,\qquad t_{hi}=a+\delta_s+d_s\qquad(a=\text{anchor }srv)$$

| Constant | Value | Meaning |
|---|---|---|
| `DRIFT_PPM` | 200 | maximum device drift |
| `MAX_DEV_STEP_S` | 600 | single clock step ⇒ `SHIFT_AT_SYNC` |
| `TIME_TRUST_S` | 7200 | TRUSTED → STALE after |
| `TIME_SUSPECT_S` | 43200 | STALE → SUSPECT after |
| `MAX_SKEW_EARLY_S` / `MAX_SKEW_LATE_S` | 1800 / 129600 | hard redemption skew bounds |
| `MAX_DEV_AHEAD_S` | 2 | reject if $t_{lo}>recv_{srv}+2$ |
| `LOCK_STREAK`, `LOCK_MIN_S`, `LOCK_MAX_S` | 5, 30, 900 | lockout policy |

Redemption admissibility per window: early bound $=ge$, late bound $=gl$. Overrides `ovr ∈ {NONE, OUT_EARLY, OUT_LATE, FOREIGN_SHARD, FOREIGN_SHARD_OUT_EARLY, FOREIGN_SHARD_OUT_LATE}` map to smallint 0..5.
Sequence-gap closure (INV-19): $t_{close}=\mathrm{exp}_{\text{latest rev}}+129600$; `SEQ_GAP` incidents are emitted only for $srv\ge t_{close}$.

### 3.5 Allocation determinism (§C3)

Request total order: $(carry\downarrow,\ score\downarrow,\ tie\uparrow)$, $tie=\mathrm{HMAC\text{-}SHA256}(K_{rot},\ hh\_ref\,\Vert\,\mathrm{u32be}(day))$ compared bytewise. Cell choice: lowest `win_idx` with `free>0`, then maximum `free`, then lowest `shard`. Phases: P1 priority → PRIORITY lane; P2 remainder → STANDARD lane; P3 STANDBY with $rank\le sps$ per cell. Band of a STANDARD window with 0-based rank $r$ among $n_S$ standard windows: $\lfloor3r/n_S\rfloor$; PRIORITY ⇒ 0.

---

## §4. Database DDL & Schema Contracts

Target: PostgreSQL ≥ 14 with `CREATE EXTENSION btree_gist`; database `gaza_bread`. The DDL below is normative.

### 4.1 Type conventions

| Logical | PG type | Constraint |
|---|---|---|
| Id16 (`tid`, `device_id`, `hh_ref`, `event_id`, `incident_id`) | `bytea` | `length(x)=16` |
| SHA-256 digest | `bytea` | `length(x)=32` |
| Instants | `bigint` (epoch s) | — |
| Enumerations | `smallint` | `CHECK` |
| Blobs (`envelope`, `gz`) | `bytea` | never `text` / hex strings |

### 4.2 `dp`

```sql
CREATE TABLE dp (
    dp_id text PRIMARY KEY CHECK (dp_id ~ '^[a-z0-9-]{3,12}$'),
    label text NOT NULL CHECK (char_length(label) <= 64)
);
```

### 4.3 `day_plan`

```sql
CREATE TABLE day_plan (
    dp_id text NOT NULL REFERENCES dp(dp_id),
    day_no int NOT NULL CHECK (day_no > 0),
    plan_version int NOT NULL DEFAULT 1,
    shc smallint NOT NULL CHECK (shc BETWEEN 1 AND 4),                          -- INV-14
    standby_per_shard int NOT NULL CHECK (standby_per_shard BETWEEN 0 AND 25),  -- AM-18
    off_min int NOT NULL CHECK (off_min IN (120, 180)),                         -- A7, AM-33
    published_rev int,
    PRIMARY KEY (dp_id, day_no)
);
```

`plan_version` is the optimistic-lock token (`If-Match`; mismatch ⇒ `409 PLAN_CONFLICT`). `published_rev` points to the latest `manifest_rev.rev`; non-NULL activates the capacity-decrease guard (AM-13). The `day_plan` row is the serialization point for plan edits, allocation and publication (§5).

### 4.4 `win`

```sql
CREATE TABLE win (
    dp_id text NOT NULL,
    day_no int NOT NULL,
    win_idx smallint NOT NULL CHECK (win_idx BETWEEN 0 AND 31),   -- INV-22
    s bigint NOT NULL,
    e bigint NOT NULL,
    lane smallint NOT NULL CHECK (lane IN (0, 1)),                -- 0 STANDARD, 1 PRIORITY
    ge int NOT NULL CHECK (ge BETWEEN 0 AND 900),
    gl int NOT NULL CHECK (gl BETWEEN 0 AND 3600),
    CONSTRAINT chk_win_duration CHECK (e > s),
    PRIMARY KEY (dp_id, day_no, win_idx),
    FOREIGN KEY (dp_id, day_no) REFERENCES day_plan(dp_id, day_no)
);
```

Trigger `trg_win_resync_at` (AFTER UPDATE OF e, gl): re-derives `ticket.at_srv = e + gl + 600` for STANDBY rows of the window (AM-25).

### 4.5 `win_shard`

```sql
CREATE TABLE win_shard (
    dp_id text NOT NULL,
    day_no int NOT NULL,
    win_idx smallint NOT NULL,
    shard smallint NOT NULL CHECK (shard BETWEEN 0 AND 3),
    cap int NOT NULL CHECK (cap >= 0),
    issued int NOT NULL DEFAULT 0 CHECK (issued >= 0),
    CONSTRAINT chk_win_shard_cap CHECK (issued <= cap),            -- INV-1 hard check
    PRIMARY KEY (dp_id, day_no, win_idx, shard),
    FOREIGN KEY (dp_id, day_no, win_idx) REFERENCES win(dp_id, day_no, win_idx)
);
```

Trigger `trg_guard_capacity_post_publish`: `cap` MUST NOT decrease once `day_plan.published_rev IS NOT NULL` (AM-13, `AM13_CAP_DECREASE`).

### 4.6 `roster`

```sql
CREATE TABLE roster (
    dp_id text NOT NULL,
    day_no int NOT NULL,
    shard smallint NOT NULL CHECK (shard BETWEEN 0 AND 3),
    device_id bytea NOT NULL REFERENCES device(device_id),
    PRIMARY KEY (dp_id, day_no, shard),
    CONSTRAINT uq_roster_device_day UNIQUE (dp_id, day_no, device_id),   -- AM-17: ≤1 shard per device-day
    FOREIGN KEY (dp_id, day_no) REFERENCES day_plan(dp_id, day_no)
);
```

Append-only (`trg_guard_roster_append_only`): `UPDATE`/`DELETE` ⇒ `INV17_IMMUTABLE`. Re-inserts use `ON CONFLICT … DO NOTHING`.

### 4.7 `ticket`

```sql
CREATE TABLE ticket (
    tid bytea PRIMARY KEY CHECK (length(tid) = 16),
    dp_id text NOT NULL,
    day_no int NOT NULL,
    kind smallint NOT NULL CHECK (kind IN (0, 1)),                 -- 0 PRIMARY, 1 STANDBY
    win_idx smallint NOT NULL,
    shard smallint NOT NULL,
    slot_no int CHECK (slot_no >= 1),                              -- PRIMARY only
    rank smallint CHECK (rank >= 1),                               -- STANDBY only
    at_srv bigint,                                                 -- STANDBY only
    dropped_rev int,                                               -- STANDBY only
    code_payload int NOT NULL CHECK (code_payload BETWEEN 0 AND 9999999),  -- INV-4
    hh_ref bytea NOT NULL CHECK (length(hh_ref) = 16),             -- INV-7 anonymized
    status smallint NOT NULL DEFAULT 0 CHECK (status IN (0, 1)),   -- 0 ISSUED, 1 VOID
    issued_srv bigint NOT NULL,
    void_srv bigint,
    void_reason_key text,
    CONSTRAINT chk_ticket_kind_primary CHECK ((kind = 0) = (slot_no IS NOT NULL)),
    CONSTRAINT chk_ticket_kind_standby CHECK ((kind = 1) = (rank IS NOT NULL AND at_srv IS NOT NULL)),
    CONSTRAINT chk_ticket_standby_drop CHECK (kind = 1 OR dropped_rev IS NULL),
    CONSTRAINT chk_ticket_standby_void CHECK (kind = 0 OR status = 0),     -- AM-16
    CONSTRAINT chk_ticket_void_timestamp CHECK ((status = 1) = (void_srv IS NOT NULL)),
    FOREIGN KEY (dp_id, day_no, win_idx, shard) REFERENCES win_shard(dp_id, day_no, win_idx, shard),
    CONSTRAINT uq_ticket_hh_day UNIQUE (hh_ref, day_no),                   -- INV-2 (global, incl. VOID)
    CONSTRAINT uq_ticket_slot UNIQUE (dp_id, day_no, win_idx, shard, slot_no),         -- INV-1
    CONSTRAINT uq_ticket_standby_rank UNIQUE (dp_id, day_no, win_idx, shard, rank),    -- AM-12
    CONSTRAINT ex_ticket_code_day_window EXCLUDE USING gist (
        dp_id WITH =, code_payload WITH =, int4range(day_no, day_no + 3) WITH &&       -- INV-4, AM-3
    )
);
```

Trigger contract:
- `trg_ticket_validation` (CONSTRAINT, DEFERRABLE INITIALLY IMMEDIATE): the window MUST exist (`INV22_WINDOW_NOT_FOUND`); PRIMARY ⇒ `slot_no ≤ win_shard.cap` (`INV1_SLOT_GT_CAP`); STANDBY ⇒ `at_srv = e + gl + 600` (`INV3_AT`) and `rank ≤ day_plan.standby_per_shard` (`INV3_RANK`).
- `trg_guard_ticket_immutability`: `DELETE` forbidden; only `status`, `void_*`, `dropped_rev`, `at_srv` are mutable; `VOID` is terminal (`AM16_VOID_TERMINAL`).
- Code format: 7-digit payload + Damm check digit (8 characters), drawn by CSPRNG rejection sampling; uniqueness over the 5-day span $[d-2,d+2]$ per `dp_id` via GiST exclusion.

### 4.8 `manifest_rev`

```sql
CREATE TABLE manifest_rev (
    dp_id text NOT NULL,
    day_no int NOT NULL,
    rev int NOT NULL CHECK (rev >= 1),
    gen bigint NOT NULL,
    exp bigint NOT NULL,
    kid text NOT NULL,                                             -- signing key id; NOT NULL, no default
    envelope bytea NOT NULL,                                       -- BYTEA: CBOR-D1 [1, kid, payload, sig]
    gz bytea NOT NULL,                                             -- BYTEA: gzip-9(envelope)
    sha256 bytea NOT NULL CHECK (length(sha256) = 32),             -- BYTEA(32): raw SHA-256 digest of envelope
    gz_len int NOT NULL CHECK (gz_len <= 40960),                   -- INV-20 / G6
    PRIMARY KEY (dp_id, day_no, rev),
    CONSTRAINT chk_manifest_lifetime CHECK (exp > gen AND exp - gen <= 129600)   -- INV-22 / §3.2
);
```

Row invariants (MUST hold at insert; the DB checks the SQL-expressible subset):
1. `kid = envelope[1]`, `kid` is present in the keyring, and `nbf ≤ gen ≤ exp` for that key.
2. `sha256 = SHA-256(envelope)`, stored as 32 raw bytes (never hex text).
3. `gz_len = octet_length(gz)` and `gunzip(gz) = envelope`.
4. `gen`, `exp` equal payload fields 3 and 4; `exp` obeys §3.1.
5. `rev = 1 + COALESCE(MAX(rev),0)` for the `(dp_id, day_no)` pair, computed under the `day_plan` row lock (§5.2).
6. Append-only (`trg_guard_manifest_rev_append_only`): no `UPDATE`/`DELETE`; superseded revisions are retained.

### 4.9 Supporting relations (reference)

| Relation | Key | Notes |
|---|---|---|
| `device` | `device_id bytea(16)` | `dp_id` FK, `credential_hash bytea(32)` = SHA-256, `enrolled_srv`, `revoked_srv` |
| `enroll_code` | `code_hash bytea(32)` | `exp_srv`; `(used_by IS NULL) = (used_srv IS NULL)` |
| `hh_profile` / `hh_history` / `hh_carry` | `hh_ref` / `(hh_ref, day_no)` / `hh_ref` | priority eligibility; 7-day band history (0..2); non-negative carry |
| `keyring_pub` | `seq int ≥ 1` | `envelope bytea`; append-only |
| `event` | `(device_id, seq ≥ 1)` | `event_id bytea(16)`, `type ∈ 0..3`, `body jsonb`, `quarantined`, `recv_srv`; partial unique index `event_id_uq (event_id) WHERE event_id IS NOT NULL AND NOT quarantined` (CCR-1); append-only |
| `event_reject` | `id bigserial` | rejected inputs; append-only |
| `incident` | `incident_id bytea(16)` | `UNIQUE (type, dp_id, day_no, subject)`; `(state = 2) = (resolution IS NOT NULL)`; arrays `tids`/`event_ids`/`device_ids` as `bytea[]` |
| `admin_user` / `admin_session` | `admin_id` / `token_hash bytea(32)` | scrypt `password_hash`; role 0..2; `expires_srv`, `revoked_srv` |
| `v_redeem_effective` | view | unquarantined REDEEM events not targeted by an unquarantined REVERSE |

---

## §5. Concurrency & Transactional Safety

### 5.1 General transaction discipline

1. Every multi-statement write path runs in exactly one explicit transaction on one checked-out `PoolClient`.
2. Control flow: `BEGIN` → statements → `COMMIT`. Any thrown error ⇒ `ROLLBACK`, then rethrow the **original** error; `finally { client.release() }` is unconditional. A failing `ROLLBACK` is logged and MUST NOT mask the root cause.
3. Retry classes: `40001`/`40P01` ⇒ bounded retry of the whole transaction (max 3 attempts); `23P01` (code exclusion) ⇒ retry the `SAVEPOINT` block only; `23505` on `uq_ticket_hh_day` ⇒ abort and re-enter idempotently (returns the existing ticket, `existing=true`); `23505` on `manifest_rev` PK ⇒ retry as a new attempt.
4. No network I/O (Redis, remote KMS) while a `win_shard` row lock is held. KMS signing is in-process.

### 5.2 Manifest publication — `REPEATABLE READ` with pessimistic lock on `day_plan`

Normative and implemented protocol for `publishManifest(dp, day)`:

```sql
BEGIN ISOLATION LEVEL REPEATABLE READ;
SELECT plan_version, shc, off_min, standby_per_shard
  FROM day_plan WHERE dp_id = $1 AND day_no = $2 FOR UPDATE;   -- 0 rows ⇒ DAY_PLAN_NOT_FOUND, ROLLBACK
SELECT win_idx, s, e, lane, ge, gl FROM win
  WHERE dp_id = $1 AND day_no = $2 ORDER BY win_idx ASC;
SELECT tid, kind, win_idx, shard, slot_no, rank, code_payload FROM ticket
  WHERE dp_id = $1 AND day_no = $2 AND status = 0
  ORDER BY win_idx, shard, kind, COALESCE(slot_no, rank), tid; -- total order
-- exp := max(e+gl)+3600 (§3.1); assert 0 < exp-gen <= 129600 (§3.2)
-- payload := CBOR-D1 map (§2.1); sig := sign('bread/manifest/v1', payload, kid)
-- envelope := CBOR-D1 [1, kid, payload, sig]; gz := gzip9(envelope); assert |gz| <= 40960 (INV-20)
-- sha256 := SHA-256(envelope) as 32 raw bytes
SELECT COALESCE(MAX(rev),0)+1 FROM manifest_rev WHERE dp_id = $1 AND day_no = $2;
INSERT INTO manifest_rev (dp_id, day_no, rev, gen, exp, kid, envelope, gz, sha256, gz_len)
  VALUES ($1,$2,$rev,$gen,$exp,$kid,$envelope,$gz,$sha256,$gz_len);        -- bytea parameters bound as Buffer
UPDATE day_plan SET published_rev = $rev WHERE dp_id = $1 AND day_no = $2;
COMMIT;
```

Guarantees:
- **Mutual exclusion per `(dp_id, day_no)`.** `FOR UPDATE` on the `day_plan` row serializes concurrent publishers, plan `PUT` (which also locks that row) and the allocation worker. Revision numbers are gap-free and strictly monotone; PK `(dp_id, day_no, rev)` is the final arbiter.
- **Snapshot consistency.** `REPEATABLE READ` fixes the snapshot at the first statement; `win` and `ticket` reads are mutually consistent and a manifest never mixes pre- and post-issuance state. A `40001` serialization failure triggers whole-transaction retry (§5.1).
- **Atomicity.** `manifest_rev` insert and `published_rev` update commit together or not at all. Failure at any step (`NO_ACTIVE_KEY`, `KEY_REVOKED`, `INV_20_VIOLATION`, lifetime predicate, constraint error) ⇒ `ROLLBACK`; no partial revision is observable and `published_rev` is unchanged.
- **Binary fidelity.** `envelope`, `gz` and `sha256` are bound as `Buffer`/`bytea` and read back as `Buffer`; hex or base64 text representations are never persisted. `kid` is always supplied (`NOT NULL`).
- **Idempotence.** BullMQ `jobId = manifest-{dp}-{day}` deduplicates enqueues. Re-execution creates a new immutable `rev`; prior revisions are never mutated.

### 5.3 Plan mutation (`PUT /v1/admin/dp/:dp/days/:day/plan`)

`BEGIN ISOLATION LEVEL READ COMMITTED` → `SELECT plan_version, published_rev … FOR UPDATE` → compare `If-Match` with `plan_version` (mismatch ⇒ `409 PLAN_CONFLICT`, `ROLLBACK`) → upsert `day_plan`, `win`, `win_shard`, `roster` via `ON CONFLICT` → `COMMIT`. Triggers reject post-publish capacity decreases (AM-13) and window-order violations inside the same transaction. When no `day_plan` row exists, the primary key arbitrates concurrent first inserts.

### 5.4 Ticket issuance (INV-1 / INV-2 / INV-4)

```sql
BEGIN;                                                     -- READ COMMITTED
SELECT tid, code_payload FROM ticket WHERE hh_ref = $1 AND day_no = $2;   -- idempotency (INV-2)
UPDATE win_shard SET issued = issued + 1
 WHERE dp_id=$1 AND day_no=$2 AND win_idx=$3 AND shard=$4 AND issued < cap
 RETURNING issued;                                         -- 0 rows ⇒ FULL, ROLLBACK
-- slot_no := RETURNING issued
SAVEPOINT code_draw;  INSERT INTO ticket (...);           -- ≤16 draws; 23P01 ⇒ ROLLBACK TO SAVEPOINT, redraw
COMMIT;
```

The conditional `UPDATE` takes the cell row lock and is the sole capacity arbiter: for every cell, $\#\{\text{PRIMARY slots}\}=\mathit{issued}\le\mathit{cap}$ under any interleaving; `uq_ticket_slot` and `chk_win_shard_cap` are independent backstops. Exhausting 16 draws ⇒ `ROLLBACK` + `INTERNAL_CODE_GENERATION_EXHAUSTED`. Deadlock/serialization failures (`40P01`/`40001`) retry up to 3 attempts. Bulk allocation (CCR-3) first executes `SELECT … FROM win_shard WHERE dp_id=$1 AND day_no=$2 FOR UPDATE`.

### 5.5 Event ingestion

Per batch: `BEGIN` (READ COMMITTED) → `pg_advisory_xact_lock(int4(device_id[0..3]), int4(device_id[4..7]))` serializing all writes of one device → per-event `INSERT … ON CONFLICT (device_id, seq) DO NOTHING` (idempotent replays) and incident upserts `ON CONFLICT (type, dp_id, day_no, subject) DO UPDATE` → `COMMIT`. Any error rolls back the whole batch. The advisory lock is transaction-scoped and released on commit or rollback.

### 5.6 Immutability guards (defense in depth)

`event`, `event_reject`, `manifest_rev`, `keyring_pub`, `roster`: `UPDATE`/`DELETE` raise `INV17_IMMUTABLE`. `ticket`: no `DELETE`; identity columns frozen; `VOID` terminal. Enforced by triggers; application defects cannot violate them.

---

## §6. Conformance Register

**Evidence basis.** Entries R-1…R-5 are recorded **RESOLVED & VERIFIED** on the strength of the maintainer's full E2E run: **8/8 PASS** (Publisher, Issuance, Ingestion, Incidents, CBOR, Clock, Code, Scenarios), including Gate G6 (`CT-BUDGET`) and deterministic publisher verification. Verification status below reflects that run; the source snapshot originally reviewed for v1.0 predates the fixes.

### 6.1 Resolved deviations

| ID | Subject | v1.0 deviation | Resolved state (normative as of v1.1) | Status |
|---|---|---|---|---|
| R-1 | AM-15 expiry / lifetime | `exp` derived from day geometry, independent of windows and `gen`; lifetime CHECK not guaranteed | $\mathrm{exp}=\max_w(e_w+gl_w)+3600$ (§3.1); predicate $0<\mathrm{exp}-\mathrm{gen}\le129600$ asserted pre-signing (§3.2); DB CHECK retained as backstop | **RESOLVED & VERIFIED** |
| R-2 | `kid`, `sha256` persistence | `INSERT` omitted `kid` and `sha256` (both `NOT NULL`) | Both persisted on every insert: `kid = envelope[1]`; `sha256` a 32-byte `bytea` (§4.8, §5.2) | **RESOLVED & VERIFIED** |
| R-3 | `sha256` coverage | digest computed over `gz` and handled as hex | `sha256 = SHA-256(envelope)`, raw 32 bytes; envelope/gz/sha256 bound and read as `Buffer` | **RESOLVED & VERIFIED** |
| R-4 | Isolation level | publisher ran at `READ COMMITTED`; `win`/`ticket` reads not snapshot-consistent | `BEGIN ISOLATION LEVEL REPEATABLE READ` + `FOR UPDATE` on `day_plan` (§5.2); `40001` ⇒ whole-transaction retry | **RESOLVED & VERIFIED** |
| R-5 | Byte reproducibility | ticket order not total; STANDBY ordinal encoded as `0` | Total order `(win_idx, shard, kind, COALESCE(slot_no, rank), tid)`; tuple `[tid, kind, win_idx, shard, ordinal, code_payload]` with `ordinal = slot_no` (kind 0) or `rank` (kind 1); `at_srv` derivable per §2.1 | **RESOLVED & VERIFIED** |

### 6.2 Open items (not covered by the 8/8 run)

| ID | Location | Deviation | Required remediation | Status |
|---|---|---|---|---|
| R-6 | `kms-signer.service.ts` | `initKeys()` loads keys only when `NODE_ENV≠production`; no production key-provisioning path ⇒ `NO_ACTIVE_KEY` in production. Fixture keys have fixed epoch validity windows. | KMS/HSM-backed provisioning for production; manage fixture validity windows against the test clock. | **OPEN (release blocker for production)** |
| R-7 | Publisher / services `catch` blocks | `ROLLBACK` may be unguarded, so a rollback failure can mask the root error (§5.1 item 2). | Guard `ROLLBACK` with `try/catch`, log, rethrow the original error. | **OPEN** |
| R-8 | `constants.ts` / `bootstrap.ts` / `README.MD` | Body limit constant is 524288 B (512 KiB); bootstrap comment and README state 256 KiB. | Single source of truth; align constant and documentation. | **OPEN** |
| R-9 | `sql/schema.sql` vs `sql/guards.sql` | Two overlapping guard sets (`guard_*`/`trg_guard_*` vs `g_*`/`ao_*`); `v_redeem_effective` defined twice with different match semantics (`encode(event_id,'hex')` vs `body->>'eventId'`); `docker-compose.yml` mounts only `schema.sql`. | Designate one guard set and one view definition; fold `TRUNCATE` guards and `g_win_order` into `schema.sql`. | **OPEN** |
| R-10 | `ManifestController` | `ETag` is `"<rev>"`, not content-bound; valid only while `(dp, day, rev)` is immutable (§4.8 item 6). | Retain; MUST NOT be reused for mutable resources. | **ACCEPTED (constraint documented)** |

### 6.3 Acceptance criteria

1. Gate G6 (`CT-BUDGET`) and all 8 E2E suites MUST pass on every change touching `publisher`, `crypto`, `primitives`, `sql/`.
2. Regression assertions guarding R-1…R-5 MUST remain in the suite: `exp` derivation and lifetime predicate (R-1); `kid` and 32-byte `sha256` persisted (R-2, R-3); snapshot-consistent publish under concurrent issuance (R-4); byte-identical rebuild of a payload from an identical snapshot, `gen` and `kid` (R-5).
3. This contract is declared **fully satisfied for production** only when R-6 through R-9 are closed. Until then, v1.1 is satisfied for the manifest publication, serialization and persistence scope (§2–§5) only.
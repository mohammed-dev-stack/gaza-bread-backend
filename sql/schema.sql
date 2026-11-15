-- schema.sql
-- Gaza Offline Bread Distribution System - Core Persistence Engine
-- Target: PostgreSQL 14+ with btree_gist extension

CREATE EXTENSION IF NOT EXISTS btree_gist;

-- ============================================================================
-- 1. DISTRIBUTION POINTS & DEVICES
-- ============================================================================

CREATE TABLE dp (
    dp_id text PRIMARY KEY CHECK (dp_id ~ '^[a-z0-9-]{3,12}$'),
    label text NOT NULL CHECK (char_length(label) <= 64)
);

CREATE TABLE device (
    device_id bytea PRIMARY KEY CHECK (length(device_id) = 16),
    dp_id text NOT NULL REFERENCES dp(dp_id),
    credential_hash bytea NOT NULL CHECK (length(credential_hash) = 32), -- SHA-256
    enrolled_srv bigint NOT NULL,
    revoked_srv bigint
);

CREATE TABLE enroll_code (
    code_hash bytea PRIMARY KEY CHECK (length(code_hash) = 32),
    dp_id text NOT NULL REFERENCES dp(dp_id),
    exp_srv bigint NOT NULL,
    used_by bytea REFERENCES device(device_id),
    used_srv bigint,
    CONSTRAINT chk_enroll_code_usage CHECK ((used_by IS NULL) = (used_srv IS NULL))
);

-- ============================================================================
-- 2. PLANNING & CAPACITY
-- ============================================================================

CREATE TABLE day_plan (
    dp_id text NOT NULL REFERENCES dp(dp_id),
    day_no int NOT NULL CHECK (day_no > 0),
    plan_version int NOT NULL DEFAULT 1,
    shc smallint NOT NULL CHECK (shc BETWEEN 1 AND 4), -- INV-14, S-M2
    standby_per_shard int NOT NULL CHECK (standby_per_shard BETWEEN 0 AND 25), -- AM-18
    off_min int NOT NULL CHECK (off_min IN (120, 180)), -- A7, AM-33
    published_rev int,
    PRIMARY KEY (dp_id, day_no)
);

CREATE TABLE win (
    dp_id text NOT NULL,
    day_no int NOT NULL,
    win_idx smallint NOT NULL CHECK (win_idx BETWEEN 0 AND 31), -- INV-22, S-M3
    s bigint NOT NULL,
    e bigint NOT NULL,
    lane smallint NOT NULL CHECK (lane IN (0, 1)), -- 0: STANDARD, 1: PRIORITY
    ge int NOT NULL CHECK (ge BETWEEN 0 AND 900), -- INV-22
    gl int NOT NULL CHECK (gl BETWEEN 0 AND 3600), -- INV-22
    CONSTRAINT chk_win_duration CHECK (e > s), -- INV-22
    PRIMARY KEY (dp_id, day_no, win_idx),
    FOREIGN KEY (dp_id, day_no) REFERENCES day_plan(dp_id, day_no)
);

CREATE TABLE win_shard (
    dp_id text NOT NULL,
    day_no int NOT NULL,
    win_idx smallint NOT NULL,
    shard smallint NOT NULL CHECK (shard BETWEEN 0 AND 3),
    cap int NOT NULL CHECK (cap >= 0),
    issued int NOT NULL DEFAULT 0 CHECK (issued >= 0),
    CONSTRAINT chk_win_shard_cap CHECK (issued <= cap), -- INV-1 Hard Check
    PRIMARY KEY (dp_id, day_no, win_idx, shard),
    FOREIGN KEY (dp_id, day_no, win_idx) REFERENCES win(dp_id, day_no, win_idx)
);

CREATE TABLE roster (
    dp_id text NOT NULL,
    day_no int NOT NULL,
    shard smallint NOT NULL CHECK (shard BETWEEN 0 AND 3),
    device_id bytea NOT NULL REFERENCES device(device_id),
    PRIMARY KEY (dp_id, day_no, shard),
    CONSTRAINT uq_roster_device_day UNIQUE (dp_id, day_no, device_id), -- AM-17: One device owns at most one shard
    FOREIGN KEY (dp_id, day_no) REFERENCES day_plan(dp_id, day_no)
);

-- ============================================================================
-- 3. TICKETS & ROTATION
-- ============================================================================

CREATE TABLE ticket (
    tid bytea PRIMARY KEY CHECK (length(tid) = 16),
    dp_id text NOT NULL,
    day_no int NOT NULL,
    kind smallint NOT NULL CHECK (kind IN (0, 1)), -- 0: PRIMARY, 1: STANDBY
    win_idx smallint NOT NULL,
    shard smallint NOT NULL,
    slot_no int CHECK (slot_no >= 1), -- PRIMARY only
    rank smallint CHECK (rank >= 1),  -- STANDBY only
    at_srv bigint,                    -- STANDBY only
    dropped_rev int,                  -- STANDBY only
    code_payload int NOT NULL CHECK (code_payload BETWEEN 0 AND 9999999), -- INV-4
    hh_ref bytea NOT NULL CHECK (length(hh_ref) = 16), -- INV-7 (Anonymized)
    status smallint NOT NULL DEFAULT 0 CHECK (status IN (0, 1)), -- 0: ISSUED, 1: VOID
    issued_srv bigint NOT NULL,
    void_srv bigint,
    void_reason_key text,

    CONSTRAINT chk_ticket_kind_primary CHECK ((kind = 0) = (slot_no IS NOT NULL)),
    CONSTRAINT chk_ticket_kind_standby CHECK ((kind = 1) = (rank IS NOT NULL AND at_srv IS NOT NULL)),
    CONSTRAINT chk_ticket_standby_drop CHECK (kind = 1 OR dropped_rev IS NULL),
    CONSTRAINT chk_ticket_standby_void CHECK (kind = 0 OR status = 0), -- AM-16: Standbys are never VOID
    CONSTRAINT chk_ticket_void_timestamp CHECK ((status = 1) = (void_srv IS NOT NULL)),

    FOREIGN KEY (dp_id, day_no, win_idx, shard) REFERENCES win_shard(dp_id, day_no, win_idx, shard),

    -- INV-2 & AM-16: Strict 1 ticket per household-day globally across all DP sites (including VOID)
    CONSTRAINT uq_ticket_hh_day UNIQUE (hh_ref, day_no),

    -- INV-1: Slot uniqueness guarantees slot-level issuance limit
    CONSTRAINT uq_ticket_slot UNIQUE (dp_id, day_no, win_idx, shard, slot_no),

    -- AM-12: Standby rank uniqueness per cell
    CONSTRAINT uq_ticket_standby_rank UNIQUE (dp_id, day_no, win_idx, shard, rank),

    -- INV-4 & AM-3: Code uniqueness within ±2 days (5-day window) across PRIMARY and STANDBY
    CONSTRAINT ex_ticket_code_day_window EXCLUDE USING gist (
        dp_id WITH =,
        code_payload WITH =,
        int4range(day_no, day_no + 3) WITH &&
    )
);

CREATE TABLE hh_profile (
    hh_ref bytea PRIMARY KEY CHECK (length(hh_ref) = 16),
    priority_eligible boolean NOT NULL
);

CREATE TABLE hh_history (
    hh_ref bytea CHECK (length(hh_ref) = 16),
    day_no int NOT NULL,
    band smallint CHECK (band BETWEEN 0 AND 2),
    PRIMARY KEY (hh_ref, day_no)
);

CREATE TABLE hh_carry (
    hh_ref bytea PRIMARY KEY CHECK (length(hh_ref) = 16),
    carry int NOT NULL DEFAULT 0 CHECK (carry >= 0)
);

-- ============================================================================
-- 4. MANIFESTS & KEYRING
-- ============================================================================

CREATE TABLE manifest_rev (
    dp_id text NOT NULL,
    day_no int NOT NULL,
    rev int NOT NULL CHECK (rev >= 1),
    gen bigint NOT NULL,
    exp bigint NOT NULL,
    kid text NOT NULL,
    envelope bytea NOT NULL,
    gz bytea NOT NULL,
    sha256 bytea NOT NULL CHECK (length(sha256) = 32), -- SHA-256 of envelope
    gz_len int NOT NULL CHECK (gz_len <= 40960),       -- INV-20: Gzip budget <= 40KB
    PRIMARY KEY (dp_id, day_no, rev),
    CONSTRAINT chk_manifest_lifetime CHECK (exp > gen AND exp - gen <= 129600) -- INV-22
);

CREATE TABLE keyring_pub (
    seq int PRIMARY KEY CHECK (seq >= 1),
    envelope bytea NOT NULL
);

-- ============================================================================
-- 5. EVENTS & INGESTION (INCORPORATING CCR-1)
-- ============================================================================

CREATE TABLE event (
    device_id bytea NOT NULL REFERENCES device(device_id),
    seq bigint NOT NULL CHECK (seq >= 1),
    event_id bytea CHECK (length(event_id) = 16), -- CCR-1 Adopted: 16-byte raw ULID
    type smallint CHECK (type BETWEEN 0 AND 3),   -- 0:REDEEM, 1:REVERSE, 2:LOCKOUT, 3:CLOCK_ANOMALY
    dp_id text,
    day_no int,
    tid bytea CHECK (tid IS NULL OR length(tid) = 16),
    mrev int,
    ovr smallint CHECK (ovr IS NULL OR ovr BETWEEN 0 AND 5),
    path smallint CHECK (path IS NULL OR path IN (0, 1)),
    sh smallint CHECK (sh IS NULL OR sh BETWEEN 0 AND 3),
    wall_ms bigint,
    t_lo bigint,
    t_hi bigint,
    body jsonb NOT NULL,
    quarantined boolean NOT NULL DEFAULT false,
    qcode text,
    recv_srv bigint NOT NULL,
    PRIMARY KEY (device_id, seq),
    CONSTRAINT chk_event_quarantine_integrity CHECK (
        quarantined OR (event_id IS NOT NULL AND type IS NOT NULL)
    )
);

-- CCR-1: Partial Unique index on 16-byte event_id for unquarantined rows
CREATE UNIQUE INDEX event_id_uq ON event (event_id) WHERE event_id IS NOT NULL AND NOT quarantined;

CREATE TABLE event_reject (
    id bigserial PRIMARY KEY,
    device_id bytea,
    seq bigint,
    body jsonb,
    code text NOT NULL,
    recv_srv bigint NOT NULL
);

-- ============================================================================
-- 6. INCIDENTS (INV-19, AM-6)
-- ============================================================================

CREATE TABLE incident (
    incident_id bytea PRIMARY KEY CHECK (length(incident_id) = 16),
    type smallint NOT NULL CHECK (type BETWEEN 0 AND 9),
    dp_id text NOT NULL,
    day_no int NOT NULL,
    subject text NOT NULL CHECK (char_length(subject) <= 64),
    state smallint NOT NULL DEFAULT 0 CHECK (state IN (0, 1, 2)), -- 0: OPEN, 1: ACKED, 2: RESOLVED
    resolution smallint CHECK (resolution BETWEEN 0 AND 3),
    detected_srv bigint NOT NULL,
    tids bytea[] NOT NULL DEFAULT '{}',
    event_ids bytea[] NOT NULL DEFAULT '{}', -- CCR-1: Array of 16-byte raw ULIDs
    device_ids bytea[] NOT NULL DEFAULT '{}',
    params jsonb NOT NULL DEFAULT '{}',
    late_evidence int NOT NULL DEFAULT 0 CHECK (late_evidence >= 0),
    CONSTRAINT uq_incident_identity UNIQUE (type, dp_id, day_no, subject),
    CONSTRAINT chk_incident_resolution_state CHECK ((state = 2) = (resolution IS NOT NULL))
);

-- ============================================================================
-- 7. VIEWS (INV-19 DETERMINISTIC INCIDENT DETECTION)
-- ============================================================================

CREATE OR REPLACE VIEW v_redeem_effective AS
SELECT e.* 
FROM event e
WHERE e.type = 0 
  AND NOT e.quarantined
  AND NOT EXISTS (
      SELECT 1 
      FROM event r
      WHERE r.type = 1 
        AND NOT r.quarantined 
        AND r.device_id = e.device_id
        AND r.tid = e.tid
        AND r.body->>'target' = encode(e.event_id, 'hex') -- Targets unquarantined REDEEM
  );

-- ============================================================================
-- 8. TRIGGERS & PROCEDURES (BUSINESS RULES & HARD INVARIANTS)
-- ============================================================================

-- Function 8.1: Check Ticket Constraints on Insert/Update (INV-1, INV-3, AM-25)
CREATE OR REPLACE FUNCTION chk_ticket() 
RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE 
    w RECORD; 
    c int; 
    sps int;
BEGIN
    SELECT * INTO w 
    FROM win 
    WHERE dp_id = NEW.dp_id AND day_no = NEW.day_no AND win_idx = NEW.win_idx;
    
    IF NOT FOUND THEN
        RAISE EXCEPTION 'INV22_WINDOW_NOT_FOUND: dp=% day=% win=%', NEW.dp_id, NEW.day_no, NEW.win_idx;
    END IF;

    IF NEW.kind = 0 THEN
        -- PRIMARY TICKET CHECK: slot_no must never exceed shard capacity
        SELECT cap INTO c 
        FROM win_shard 
        WHERE dp_id = NEW.dp_id AND day_no = NEW.day_no AND win_idx = NEW.win_idx AND shard = NEW.shard;
        
        IF NEW.slot_no > c THEN 
            RAISE EXCEPTION 'INV1_SLOT_GT_CAP: slot % exceeds cap %', NEW.slot_no, c; 
        END IF;
    ELSE
        -- STANDBY TICKET CHECK: rank limit and exact release timestamp
        SELECT standby_per_shard INTO sps 
        FROM day_plan 
        WHERE dp_id = NEW.dp_id AND day_no = NEW.day_no;
        
        -- AM-25 Equality Rule: at_srv must strictly equal e + gl + 600
        IF NEW.at_srv <> (w.e + w.gl + 600) THEN 
            RAISE EXCEPTION 'INV3_AT: at_srv % does not match required %', NEW.at_srv, (w.e + w.gl + 600); 
        END IF;
        
        IF NEW.rank > sps THEN 
            RAISE EXCEPTION 'INV3_RANK: rank % exceeds max per shard %', NEW.rank, sps; 
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE CONSTRAINT TRIGGER trg_ticket_validation
AFTER INSERT OR UPDATE ON ticket
DEFERRABLE INITIALLY IMMEDIATE 
FOR EACH ROW EXECUTE FUNCTION chk_ticket();

-- Function 8.2: Synchronize Standby Release Time on Window Boundary Shifts (AM-25)
CREATE OR REPLACE FUNCTION win_resync_at() 
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.e IS DISTINCT FROM OLD.e OR NEW.gl IS DISTINCT FROM OLD.gl THEN
        UPDATE ticket 
        SET at_srv = NEW.e + NEW.gl + 600
        WHERE dp_id = NEW.dp_id 
          AND day_no = NEW.day_no 
          AND win_idx = NEW.win_idx 
          AND kind = 1;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_win_resync_at
AFTER UPDATE OF e, gl ON win
FOR EACH ROW EXECUTE FUNCTION win_resync_at();

-- Function 8.3: Guard Ticket Columns Immutability (INV-17, AM-16)
CREATE OR REPLACE FUNCTION guard_ticket_immutability() 
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'INV17_IMMUTABLE: DELETE forbidden on ticket table';
    END IF;

    IF TG_OP = 'UPDATE' THEN
        -- Only status, void metadata, dropped_rev, and at_srv (via cascade) may mutate
        IF NEW.tid <> OLD.tid OR
           NEW.dp_id <> OLD.dp_id OR
           NEW.day_no <> OLD.day_no OR
           NEW.kind <> OLD.kind OR
           NEW.win_idx <> OLD.win_idx OR
           NEW.shard <> OLD.shard OR
           NEW.slot_no IS DISTINCT FROM OLD.slot_no OR
           NEW.rank IS DISTINCT FROM OLD.rank OR
           NEW.code_payload <> OLD.code_payload OR
           NEW.hh_ref <> OLD.hh_ref OR
           NEW.issued_srv <> OLD.issued_srv THEN
            RAISE EXCEPTION 'INV17_IMMUTABLE: Primary ticket fields cannot be updated';
        END IF;

        IF OLD.status = 1 AND NEW.status <> 1 THEN
            RAISE EXCEPTION 'AM16_VOID_TERMINAL: VOID status cannot be reverted';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_guard_ticket_immutability
BEFORE UPDATE OR DELETE ON ticket
FOR EACH ROW EXECUTE FUNCTION guard_ticket_immutability();

-- Function 8.4: Guard Capacity Decrease Post-Publish (AM-13)
CREATE OR REPLACE FUNCTION guard_capacity_post_publish() 
RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    is_published boolean;
BEGIN
    SELECT (published_rev IS NOT NULL) INTO is_published
    FROM day_plan
    WHERE dp_id = NEW.dp_id AND day_no = NEW.day_no;

    IF is_published AND NEW.cap < OLD.cap THEN
        RAISE EXCEPTION 'AM13_CAP_DECREASE: Capacity cannot be reduced post-publish';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_guard_capacity_post_publish
BEFORE UPDATE OF cap ON win_shard
FOR EACH ROW EXECUTE FUNCTION guard_capacity_post_publish();

-- Function 8.5: Enforce Strict Append-Only Ledger (INV-17, DB-8)
CREATE OR REPLACE FUNCTION guard_append_only_tables() 
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'INV17_IMMUTABLE: UPDATE or DELETE is strictly forbidden on %', TG_TABLE_NAME;
END;
$$;

CREATE TRIGGER trg_guard_event_append_only
BEFORE UPDATE OR DELETE ON event
FOR EACH ROW EXECUTE FUNCTION guard_append_only_tables();

CREATE TRIGGER trg_guard_manifest_rev_append_only
BEFORE UPDATE OR DELETE ON manifest_rev
FOR EACH ROW EXECUTE FUNCTION guard_append_only_tables();

CREATE TRIGGER trg_guard_keyring_pub_append_only
BEFORE UPDATE OR DELETE ON keyring_pub
FOR EACH ROW EXECUTE FUNCTION guard_append_only_tables();

CREATE TRIGGER trg_guard_roster_append_only
BEFORE UPDATE OR DELETE ON roster
FOR EACH ROW EXECUTE FUNCTION guard_append_only_tables();

CREATE TRIGGER trg_guard_event_reject_append_only
BEFORE UPDATE OR DELETE ON event_reject
FOR EACH ROW EXECUTE FUNCTION guard_append_only_tables();

-- ============================================================================
-- 9. ADMINISTRATIVE USERS & OPAQUE SESSIONS (Decision D13)
-- ============================================================================

CREATE TABLE admin_user (
    admin_id bytea PRIMARY KEY CHECK (length(admin_id) = 16),
    username text UNIQUE NOT NULL,
    password_hash bytea NOT NULL, -- scrypt derived binary hash
    role smallint NOT NULL CHECK (role BETWEEN 0 AND 2), -- 0: ADMIN, 1: DISPATCHER, 2: AUDITOR
    created_srv bigint NOT NULL
);

CREATE TABLE admin_session (
    token_hash bytea PRIMARY KEY CHECK (length(token_hash) = 32), -- SHA-256 hash of raw token
    admin_id bytea NOT NULL REFERENCES admin_user(admin_id),
    expires_srv bigint NOT NULL,
    revoked_srv bigint
);

CREATE INDEX idx_admin_session_admin ON admin_session(admin_id);
// backend/src/modules/ingestion/ingestion.service.ts
/**
 * One-line purpose: High-concurrency event ingestion engine with serial device locking, §D4.2 storage matrix adherence, and strict AM-30/31 schema validation.
 * Tag: [MVP]
 * Invariants Served: INV-16, INV-17, INV-18, INV-19, §B5, §D4.2, AM-24, AM-30, AM-31, CCR-1
 */

import { Injectable, Logger } from '@nestjs/common';
import { Pool, PoolClient } from 'pg';
import { MessagingQueueService } from '../messaging/messaging.queue';
import { id16FromText } from '../../primitives/id16';

export interface RawEventWire {
  eventId: string;
  type: string;
  deviceId: string;
  seq: number;
  dp: string;
  day: string | null;
  mrev: number | null;
  wallMs: number;
  tLo: number | null;
  tHi: number | null;
  clk: string;
  tid?: string;
  path?: string;
  sh?: number;
  verdict?: string;
  ovr?: string;
  sc?: { r: number; redeemedOwn: number };
  target?: string;
  streak?: number;
  lockS?: number;
  anomaly?: string;
  deltaMs?: number;
  sinceSeq?: number;
  [key: string]: unknown;
}

export interface IngestBatchResult {
  srv: number;
  ack: number;
  results: Array<{
    eventId: string | null;
    status: 'APPLIED' | 'ALREADY_APPLIED' | 'REJECTED';
    code?: 'EVENT_DEVICE_MISMATCH' | 'EVENT_INVALID' | 'REVERSE_INVALID' | 'EVENT_CONFLICT';
    params?: Record<string, string | number>;
  }>;
}

const TYPE_NAME_TO_INT: Record<string, number> = {
  REDEEM: 0,
  REVERSE: 1,
  LOCKOUT: 2,
  CLOCK_ANOMALY: 3,
};

const OVR_NAME_TO_INT: Record<string, number> = {
  NONE: 0,
  OUT_EARLY: 1,
  OUT_LATE: 2,
  FOREIGN_SHARD: 3,
  FOREIGN_SHARD_OUT_EARLY: 4,
  FOREIGN_SHARD_OUT_LATE: 5,
};

const ID16_RE = /^[0-7][0-9A-HJKMNP-TV-Z]{25}$/;
const DAY_RE = /^[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])$/;
const DP_RE = /^[a-z0-9-]{3,12}$/;

@Injectable()
export class IngestionService {
  private readonly logger = new Logger(IngestionService.name);

  constructor(
    private readonly pool: Pool,
    private readonly messagingQueue: MessagingQueueService
  ) {}

  /**
   * Processes a batch of events per Contract v1 §B5, §D4.2, and CCR-1.
   * Acquires a 64-bit transaction-scoped advisory lock per device to guarantee strict serial sequence processing.
   */
  async processEventBatch(
    authDeviceIdText: string,
    assignedDp: string,
    events: RawEventWire[],
    recvSrv: number
  ): Promise<IngestBatchResult> {
    const client: PoolClient = await this.pool.connect();
    const results: IngestBatchResult['results'] = [];
    const impactedDays = new Set<number>();

    try {
      await client.query('BEGIN TRANSACTION ISOLATION LEVEL READ COMMITTED;');

      const authDeviceIdBytes = Buffer.from(id16FromText(authDeviceIdText));

      // Concurrency Gate: 64-bit advisory lock using two signed 32-bit big-endian ints
      const classId = authDeviceIdBytes.readInt32BE(0);
      const objId = authDeviceIdBytes.readInt32BE(4);
      await client.query('SELECT pg_advisory_xact_lock($1, $2);', [classId, objId]);

      for (const ev of events) {
        const bodyJson = JSON.stringify(ev);

        // ── Step 1: Device Authentication Match Check ──
        if (ev.deviceId !== authDeviceIdText) {
          const hasValidSeq = Number.isInteger(ev.seq) && ev.seq >= 1;
          await client.query(
            `INSERT INTO event_reject (device_id, seq, body, code, recv_srv)
             VALUES ($1, $2, $3::jsonb, 'EVENT_DEVICE_MISMATCH', $4);`,
            [authDeviceIdBytes, hasValidSeq ? ev.seq : null, bodyJson, recvSrv]
          );

          await client.query(
            `INSERT INTO incident (
               incident_id, type, dp_id, day_no, subject, state, detected_srv, device_ids
             ) VALUES (
               gen_random_bytes(16), 8, $1, 0, $2, 0, $3, ARRAY[$4]::bytea[]
             ) ON CONFLICT (type, dp_id, day_no, subject) DO UPDATE SET
               device_ids = (
                 SELECT array_agg(DISTINCT d)
                 FROM unnest(incident.device_ids || EXCLUDED.device_ids) d
               );`,
            [assignedDp, `dev:${authDeviceIdText}`, recvSrv, authDeviceIdBytes]
          );

          results.push({
            eventId: typeof ev.eventId === 'string' ? ev.eventId : null,
            status: 'REJECTED',
            code: 'EVENT_DEVICE_MISMATCH',
          });
          continue;
        }

        // ── Step 2: Basic Sequence Number Validation (Pre-triage) ──
        const hasValidSeq = Number.isInteger(ev.seq) && ev.seq >= 1;
        if (!hasValidSeq) {
          await client.query(
            `INSERT INTO event_reject (device_id, seq, body, code, recv_srv)
             VALUES ($1, NULL, $2::jsonb, 'EVENT_INVALID', $3);`,
            [authDeviceIdBytes, bodyJson, recvSrv]
          );
          results.push({
            eventId: typeof ev.eventId === 'string' ? ev.eventId : null,
            status: 'REJECTED',
            code: 'EVENT_INVALID',
            params: { field: 'seq' },
          });
          continue;
        }

        // ── Step 3: Strict Schema & Invariant Validation (Quarantine on failure) ──
        const schemaErr = this.validateEventSchema(ev);
        if (schemaErr) {
          await client.query(
            `INSERT INTO event (
               device_id, seq, body, quarantined, qcode, recv_srv
             ) VALUES ($1, $2, $3::jsonb, true, 'EVENT_INVALID', $4)
             ON CONFLICT (device_id, seq) DO NOTHING;`,
            [authDeviceIdBytes, ev.seq, bodyJson, recvSrv]
          );
          results.push({
            eventId: typeof ev.eventId === 'string' ? ev.eventId : null,
            status: 'REJECTED',
            code: 'EVENT_INVALID',
            params: { field: schemaErr },
          });
          continue;
        }

        // Decode canonical binary identifiers (CCR-1)
        const eventIdBytes = Buffer.from(id16FromText(ev.eventId));
        const tidBytes: Buffer | null =
          ev.tid !== undefined ? Buffer.from(id16FromText(ev.tid)) : null;
        const dayNo: number | null =
          ev.day !== null ? this.parseDayToDayNo(ev.day) : null;
        if (dayNo !== null) impactedDays.add(dayNo);

        // ── Step 4: Idempotency & Conflict Check on (device_id, seq) ──
        const existingSeqRes = await client.query(
          `SELECT event_id, body, quarantined, (body = $3::jsonb) AS is_identical
           FROM event
           WHERE device_id = $1 AND seq = $2;`,
          [authDeviceIdBytes, ev.seq, bodyJson]
        );

        if (existingSeqRes.rows.length > 0) {
          const stored = existingSeqRes.rows[0];

          if (stored.is_identical === true) {
            results.push({ eventId: ev.eventId, status: 'ALREADY_APPLIED' });
            continue;
          }

          // Same (deviceId, seq), different content → EVENT_CONFLICT
          await client.query(
            `INSERT INTO event_reject (device_id, seq, body, code, recv_srv)
             VALUES ($1, $2, $3::jsonb, 'EVENT_CONFLICT', $4);`,
            [authDeviceIdBytes, ev.seq, bodyJson, recvSrv]
          );

          await this.raiseConflictIncident(
            client,
            assignedDp,
            dayNo ?? 0,
            ev.eventId,
            authDeviceIdBytes,
            recvSrv
          );

          results.push({
            eventId: ev.eventId,
            status: 'REJECTED',
            code: 'EVENT_CONFLICT',
          });
          continue;
        }

        // ── Step 5: Duplicate event_id with different seq Check ──
        const duplicateIdRes = await client.query(
          `SELECT seq FROM event WHERE event_id = $1 AND NOT quarantined;`,
          [eventIdBytes]
        );

        if (duplicateIdRes.rows.length > 0) {
          await client.query(
            `INSERT INTO event (
               device_id, seq, event_id, body, quarantined, qcode, recv_srv
             ) VALUES ($1, $2, $3, $4::jsonb, true, 'EVENT_CONFLICT', $5);`,
            [authDeviceIdBytes, ev.seq, eventIdBytes, bodyJson, recvSrv]
          );

          await this.raiseConflictIncident(
            client,
            assignedDp,
            dayNo ?? 0,
            ev.eventId,
            authDeviceIdBytes,
            recvSrv
          );

          results.push({
            eventId: ev.eventId,
            status: 'REJECTED',
            code: 'EVENT_CONFLICT',
          });
          continue;
        }

        // ── Step 6: REVERSE Semantic Validation (§B5 step 3) ──
        if (ev.type === 'REVERSE') {
          // Schema validation guarantees ev.target and ev.tid are non-null Id16 strings.
          const targetText = ev.target as string;
          const revTidBytes = Buffer.from(id16FromText(ev.tid as string));
          const targetEventIdBytes = Buffer.from(id16FromText(targetText));

          const targetRes = await client.query(
            `SELECT event_id, type, tid, device_id
             FROM event
             WHERE event_id = $1 AND NOT quarantined;`,
            [targetEventIdBytes]
          );

          const targetRow: Record<string, unknown> | undefined =
            targetRes.rows.length > 0 ? targetRes.rows[0] : undefined;

          const targetValid =
            targetRow !== undefined &&
            targetRow.type === TYPE_NAME_TO_INT.REDEEM &&
            targetRow.device_id !== null &&
            (targetRow.device_id as Buffer).equals(authDeviceIdBytes) &&
            targetRow.tid !== null &&
            (targetRow.tid as Buffer).equals(revTidBytes);

          const alreadyReversed = await client.query(
            `SELECT 1 FROM event
             WHERE type = $1 AND NOT quarantined AND body->>'target' = $2;`,
            [TYPE_NAME_TO_INT.REVERSE, targetText]
          );

          if (!targetValid || alreadyReversed.rows.length > 0) {
            await client.query(
              `INSERT INTO event (
                 device_id, seq, event_id, body, quarantined, qcode, recv_srv
               ) VALUES ($1, $2, $3, $4::jsonb, true, 'REVERSE_INVALID', $5);`,
              [authDeviceIdBytes, ev.seq, eventIdBytes, bodyJson, recvSrv]
            );
            results.push({
              eventId: ev.eventId,
              status: 'REJECTED',
              code: 'REVERSE_INVALID',
            });
            continue;
          }
        }

        // ── Step 7: Persist Authorized Valid Event ──
        await client.query(
          `INSERT INTO event (
             device_id, seq, event_id, type, dp_id, day_no, tid, mrev,
             ovr, path, sh, wall_ms, t_lo, t_hi, body, quarantined, recv_srv
           ) VALUES (
             $1, $2, $3, $4, $5, $6, $7, $8,
             $9, $10, $11, $12, $13, $14, $15::jsonb, false, $16
           );`,
          [
            authDeviceIdBytes,
            ev.seq,
            eventIdBytes,
            TYPE_NAME_TO_INT[ev.type],
            ev.dp,
            dayNo,
            tidBytes,
            ev.mrev ?? null,
            ev.ovr !== undefined ? OVR_NAME_TO_INT[ev.ovr] : null,
            ev.path === 'A' ? 0 : ev.path === 'B' ? 1 : null,
            ev.sh ?? null,
            ev.wallMs,
            ev.tLo,
            ev.tHi,
            bodyJson,
            recvSrv,
          ]
        );

        results.push({ eventId: ev.eventId, status: 'APPLIED' });
      }

      // ── Step 8: Compute Continuous Acknowledgment Sequence (INV-16 / §D4.2) ──
      // ack = max contiguous n ∈ ℕ such that every k ∈ [1..n] has a row in `event`
      // for this device (quarantined rows included).
      const ackRes = await client.query(
        `WITH ordered_seqs AS (
           SELECT seq, ROW_NUMBER() OVER (ORDER BY seq ASC) AS rn
           FROM event
           WHERE device_id = $1
         )
         SELECT COALESCE(MAX(seq), 0) AS ack
         FROM ordered_seqs
         WHERE seq = rn;`,
        [authDeviceIdBytes]
      );

      const ack = Number(ackRes.rows[0].ack);

      await client.query('COMMIT;');

      // Post-commit reconciliation (best-effort: failures must not roll back)
      for (const day of impactedDays) {
        try {
          await this.messagingQueue.dispatchIncidentDetection(assignedDp, day);
        } catch (dispatchErr: unknown) {
          const msg = dispatchErr instanceof Error ? dispatchErr.message : String(dispatchErr);
          const stack = dispatchErr instanceof Error ? dispatchErr.stack : undefined;
          this.logger.error(
            `Failed to dispatch incident detection for dp=${assignedDp}, day=${day}: ${msg}`,
            stack
          );
        }
      }

      return { srv: recvSrv, ack, results };
    } catch (error: unknown) {
      try {
        await client.query('ROLLBACK;');
      } catch (rbErr: unknown) {
        const msg = rbErr instanceof Error ? rbErr.message : String(rbErr);
        this.logger.error(`Rollback failed after ingestion error: ${msg}`);
      }
      const errMsg = error instanceof Error ? error.message : String(error);
      const errStack = error instanceof Error ? error.stack : undefined;
      this.logger.error(`Failed to ingest event batch: ${errMsg}`, errStack);
      throw error;
    } finally {
      client.release();
    }
  }

  /**
   * Evaluates JSON Schema & Contract Rules per §7.7, §D4.1, AM-30, and AM-31.
   * Returns the offending field name (or `null` on success).
   */
  private validateEventSchema(ev: RawEventWire): string | null {
    // ── Universal fields ──
    if (typeof ev.eventId !== 'string' || !ID16_RE.test(ev.eventId)) return 'eventId';
    if (typeof ev.type !== 'string' || !Object.prototype.hasOwnProperty.call(TYPE_NAME_TO_INT, ev.type))
      return 'type';
    if (typeof ev.deviceId !== 'string' || !ID16_RE.test(ev.deviceId)) return 'deviceId';
    if (!Number.isInteger(ev.seq) || ev.seq < 1 || ev.seq > 9007199254740991) return 'seq';
    if (typeof ev.dp !== 'string' || !DP_RE.test(ev.dp)) return 'dp';
    if (!Number.isSafeInteger(ev.wallMs) || ev.wallMs < 0) return 'wallMs';
    if (typeof ev.clk !== 'string' || !['TRUSTED', 'STALE', 'SUSPECT'].includes(ev.clk))
      return 'clk';

    // ── Day format rule per AM-28: null ONLY permitted on LOCKOUT and CLOCK_ANOMALY ──
    if (ev.day === null) {
      if (ev.type !== 'LOCKOUT' && ev.type !== 'CLOCK_ANOMALY') return 'day';
    } else if (typeof ev.day === 'string') {
      if (!DAY_RE.test(ev.day)) return 'day';
    } else {
      return 'day';
    }

    // ── Clock Bounds Consistency (AM-30) ──
    if (ev.tLo !== null && ev.tHi !== null) {
      if (!Number.isSafeInteger(ev.tLo) || !Number.isSafeInteger(ev.tHi) || ev.tLo > ev.tHi) {
        return 'tHi';
      }
    } else if (ev.tLo !== null && ev.tHi === null) {
      if (!Number.isSafeInteger(ev.tLo) || ev.clk !== 'SUSPECT') return 'clk';
    } else if (ev.tLo === null && ev.tHi !== null) {
      return 'tLo';
    }
    // Case tLo === null && tHi === null → valid unanchored state (no-op)

    // ── Per-Type Specific Constraints (§D4.1, AM-31) ──
    if (ev.type === 'REDEEM') {
      if (typeof ev.tid !== 'string' || !ID16_RE.test(ev.tid)) return 'tid';
      if (ev.path !== 'A' && ev.path !== 'B') return 'path';
      if (!Number.isInteger(ev.sh) || ev.sh! < 0 || ev.sh! > 3) return 'sh';
      if (
        typeof ev.verdict !== 'string' ||
        ![
          'IN_WINDOW',
          'EDGE',
          'OUT_EARLY',
          'OUT_LATE',
          'UNVERIFIABLE',
          'NOT_APPLICABLE',
        ].includes(ev.verdict)
      )
        return 'verdict';
      if (
        typeof ev.ovr !== 'string' ||
        !Object.prototype.hasOwnProperty.call(OVR_NAME_TO_INT, ev.ovr)
      )
        return 'ovr';
      if (ev.path === 'A' && (!Number.isInteger(ev.mrev) || ev.mrev! < 1)) return 'mrev';

      // Exhaustive whitelist — every extra property is a distinct error (AM-31)
      if (ev.target !== undefined) return 'target';
      if (ev.streak !== undefined) return 'streak';
      if (ev.lockS !== undefined) return 'lockS';
      if (ev.anomaly !== undefined) return 'anomaly';
      if (ev.deltaMs !== undefined) return 'deltaMs';
      if (ev.sinceSeq !== undefined) return 'sinceSeq';

      // `sc` present ⟺ ticket is STANDBY
      if (ev.sc !== undefined) {
        if (typeof ev.sc !== 'object' || ev.sc === null) return 'sc';
        if (!Number.isInteger(ev.sc.r) || ev.sc.r < 1 || ev.sc.r > 25) return 'sc.r';
        if (!Number.isSafeInteger(ev.sc.redeemedOwn) || ev.sc.redeemedOwn < 0)
          return 'sc.redeemedOwn';
        if (
          ev.verdict !== 'NOT_APPLICABLE' ||
          ev.ovr !== 'NONE' ||
          ev.path !== 'A' ||
          ev.clk !== 'TRUSTED'
        )
          return 'sc';
      }
      if (ev.verdict === 'NOT_APPLICABLE' && ev.sc === undefined) return 'sc';
      if (ev.clk === 'SUSPECT' && ev.verdict !== 'UNVERIFIABLE') return 'verdict';
      if (ev.verdict === 'UNVERIFIABLE' && ev.clk !== 'SUSPECT') return 'clk';
      if (
        ev.verdict === 'OUT_EARLY' &&
        ev.ovr !== 'OUT_EARLY' &&
        ev.ovr !== 'FOREIGN_SHARD_OUT_EARLY'
      )
        return 'ovr';
      if (
        ev.verdict === 'OUT_LATE' &&
        ev.ovr !== 'OUT_LATE' &&
        ev.ovr !== 'FOREIGN_SHARD_OUT_LATE'
      )
        return 'ovr';
    } else if (ev.type === 'REVERSE') {
      if (typeof ev.tid !== 'string' || !ID16_RE.test(ev.tid)) return 'tid';
      if (typeof ev.target !== 'string' || !ID16_RE.test(ev.target)) return 'target';

      // Exhaustive whitelist
      if (ev.path !== undefined) return 'path';
      if (ev.sh !== undefined) return 'sh';
      if (ev.verdict !== undefined) return 'verdict';
      if (ev.ovr !== undefined) return 'ovr';
      if (ev.sc !== undefined) return 'sc';
      if (ev.streak !== undefined) return 'streak';
      if (ev.lockS !== undefined) return 'lockS';
      if (ev.anomaly !== undefined) return 'anomaly';
      if (ev.deltaMs !== undefined) return 'deltaMs';
      if (ev.sinceSeq !== undefined) return 'sinceSeq';
    } else if (ev.type === 'LOCKOUT') {
      if (!Number.isInteger(ev.streak) || ev.streak! < 5) return 'streak';
      if (!Number.isInteger(ev.lockS) || ev.lockS! < 30 || ev.lockS! > 900) return 'lockS';

      // Exhaustive whitelist
      if (ev.tid !== undefined) return 'tid';
      if (ev.path !== undefined) return 'path';
      if (ev.sh !== undefined) return 'sh';
      if (ev.verdict !== undefined) return 'verdict';
      if (ev.ovr !== undefined) return 'ovr';
      if (ev.sc !== undefined) return 'sc';
      if (ev.target !== undefined) return 'target';
      if (ev.anomaly !== undefined) return 'anomaly';
      if (ev.deltaMs !== undefined) return 'deltaMs';
      if (ev.sinceSeq !== undefined) return 'sinceSeq';
    } else if (ev.type === 'CLOCK_ANOMALY') {
      const validAnomalies = [
        'BACKWARD_IN_SESSION',
        'BACKWARD_ACROSS_SESSIONS',
        'BEFORE_MANIFEST_GEN',
        'SHIFT_AT_SYNC',
      ] as const;
      if (
        typeof ev.anomaly !== 'string' ||
        !(validAnomalies as readonly string[]).includes(ev.anomaly)
      )
        return 'anomaly';
      if (!Number.isSafeInteger(ev.deltaMs)) return 'deltaMs';

      if (ev.anomaly === 'SHIFT_AT_SYNC') {
        if (!Number.isInteger(ev.sinceSeq) || ev.sinceSeq! < 0 || ev.sinceSeq! >= ev.seq) {
          return 'sinceSeq';
        }
      } else if (ev.sinceSeq !== undefined) {
        return 'sinceSeq';
      }

      // Exhaustive whitelist
      if (ev.tid !== undefined) return 'tid';
      if (ev.path !== undefined) return 'path';
      if (ev.sh !== undefined) return 'sh';
      if (ev.verdict !== undefined) return 'verdict';
      if (ev.ovr !== undefined) return 'ovr';
      if (ev.sc !== undefined) return 'sc';
      if (ev.target !== undefined) return 'target';
      if (ev.streak !== undefined) return 'streak';
      if (ev.lockS !== undefined) return 'lockS';
    }

    return null;
  }

  /**
   * Howard Hinnant `days_from_civil` (proleptic Gregorian, day 0 = 1970-01-01).
   *
   * Uses only integer-safe operations to avoid IEEE-754 artefacts
   * (FLAW-62 / AM-59 / CCR-1). Every intermediate division is wrapped in
   * `Math.floor`, and the era calc uses the `(y >= 0 ? y : y - 399)` shift so
   * truncation matches the algebraic floor for negative year-adjustment values.
   *
   * Guaranteed to return a pure mathematical integer for every date in the
   * proleptic Gregorian range [0000-01-01, 9999-12-31].
   */
  private parseDayToDayNo(dayStr: string): number {
    const parts = dayStr.split('-');
    const y = Number(parts[0]);
    const m = Number(parts[1]);
    const d = Number(parts[2]);

    const yAdj = m <= 2 ? y - 1 : y;
    const era = Math.floor((yAdj >= 0 ? yAdj : yAdj - 399) / 400);
    const yoe = yAdj - era * 400; // [0, 399]
    const mAdj = m > 2 ? m - 3 : m + 9; // [0, 11]
    const doy = Math.floor((153 * mAdj + 2) / 5) + d - 1; // [0, 365]
    const doe = yoe * 365 + Math.floor(yoe / 4) - Math.floor(yoe / 100) + doy;
    return era * 146097 + doe - 719468;
  }

  /**
   * Raise an EVENT_CONFLICT incident (`subject = evt:<eventId>`, type = 3).
   * Merges `device_ids` on conflict so concurrent conflicts accumulate.
   */
  private async raiseConflictIncident(
    client: PoolClient,
    dpId: string,
    dayNo: number,
    eventIdText: string,
    deviceIdBytes: Buffer,
    recvSrv: number
  ): Promise<void> {
    await client.query(
      `INSERT INTO incident (
         incident_id, type, dp_id, day_no, subject, state, detected_srv, device_ids
       ) VALUES (
         gen_random_bytes(16), 3, $1, $2, $3, 0, $4, ARRAY[$5]::bytea[]
       ) ON CONFLICT (type, dp_id, day_no, subject) DO UPDATE SET
         device_ids = (
           SELECT array_agg(DISTINCT d)
           FROM unnest(incident.device_ids || EXCLUDED.device_ids) d
         );`,
      [dpId, dayNo, `evt:${eventIdText}`, recvSrv, deviceIdBytes]
    );
  }
}
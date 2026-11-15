// src/modules/incidents/incident-detection.service.ts
/**
 * @file incident-detection.service.ts
 * @module GazaBread/Incidents
 * @description Asynchronous incident-detection engine scanning append-only event
 *              logs for §D4.3 violations and persisting them into the `incident`
 *              table under strict transaction isolation.
 *
 * Invariants Served: INV-17, §D4.3, CCR-2, §8
 */

import { Inject, Injectable, Logger } from '@nestjs/common';
import { Pool, PoolClient } from 'pg';
import { randomBytes } from 'crypto';

export interface IncidentScanReport {
  dpId: string;
  dayNo: number;
  detectedCount: number;
  typesDetected: number[];
}

/** Canonical numeric incident-type codes from Contract v1 §D4.3. */
const INCIDENT_TYPE = {
  DOUBLE_REDEEM: 0,
  STANDBY_OVERFLOW: 1,
  WINDOW_VIOLATION: 2,
  EVENT_CONFLICT: 3,
  CLOCK_TAMPER: 4,
  DEVICE_SCOPE: 8,
} as const;

@Injectable()
export class IncidentDetectionService {
  private readonly logger = new Logger(IncidentDetectionService.name);

  constructor(@Inject(Pool) private readonly pool: Pool) {}

  /**
   * Canonical entry point. Alias kept for backward compatibility with older
   * call-sites that referenced the short name `scanIncidents`.
   */
  async scanIncidents(
    dpId: string,
    dayNo: number,
    detectedSrv: number
  ): Promise<IncidentScanReport> {
    return this.scanIncidentsForDay(dpId, dayNo, detectedSrv);
  }

  /**
   * Scans events for a given distribution point and day to detect and persist
   * incidents. All detections run inside a single transaction; any failure
   * rolls back the entire scan so we never leave half-detected state.
   */
  async scanIncidentsForDay(
    dpId: string,
    dayNo: number,
    detectedSrv: number
  ): Promise<IncidentScanReport> {
    const client: PoolClient = await this.pool.connect();
    const typesDetected = new Set<number>();
    let detectedCount = 0;

    try {
      await client.query('BEGIN;');

      // ── 1. DOUBLE_REDEEM (type = 0) ───────────────────────────────────
      // Two or more active REDEEM events on the same ticket that have not
      // been reversed. Reverse events reference their target via `body.target`
      // in canonical Id16 form, while `event_id` is raw bytea — compare using
      // PostgreSQL's Id16 encode helper when available; the schema guarantees
      // `body->>'target'` is stored as Id16 text.
      const doubleRedeemRes = await client.query<{
        tid: Buffer;
        dev_ids: Buffer[];
        cnt: string;
      }>(
        `WITH active_redeems AS (
           SELECT e.tid, e.device_id, e.event_id
           FROM event e
           WHERE e.dp_id = $1
             AND e.day_no = $2
             AND e.type = 0
             AND NOT e.quarantined
             AND NOT EXISTS (
               SELECT 1
               FROM event rev
               WHERE rev.type = 1
                 AND NOT rev.quarantined
                 AND rev.body->>'target' = id16_to_text(e.event_id)
             )
         ),
         duplicates AS (
           SELECT tid,
                  array_agg(DISTINCT device_id) AS dev_ids,
                  count(*) AS cnt
           FROM active_redeems
           WHERE tid IS NOT NULL
           GROUP BY tid
           HAVING count(*) > 1
         )
         SELECT tid, dev_ids, cnt FROM duplicates;`,
        [dpId, dayNo]
      );

      for (const row of doubleRedeemRes.rows) {
        typesDetected.add(INCIDENT_TYPE.DOUBLE_REDEEM);
        detectedCount++;
        const subject = `tid:${(row.tid as Buffer).toString('hex')}`;
        await client.query(
          `INSERT INTO incident (
             incident_id, type, dp_id, day_no, subject, state, detected_srv, device_ids
           ) VALUES (
             $1, $2, $3, $4, $5, 0, $6, $7::bytea[]
           ) ON CONFLICT (type, dp_id, day_no, subject) DO UPDATE SET
             device_ids = (
               SELECT array_agg(DISTINCT d)
               FROM unnest(incident.device_ids || EXCLUDED.device_ids) d
             );`,
          [
            randomBytes(16),
            INCIDENT_TYPE.DOUBLE_REDEEM,
            dpId,
            dayNo,
            subject,
            detectedSrv,
            row.dev_ids,
          ]
        );
      }

      // ── 2. STANDBY_OVERFLOW (type = 1) ───────────────────────────────
      // Standby ticket redeems per shard exceeding `standby_per_shard`.
      const planRes = await client.query<{ standby_per_shard: number }>(
        `SELECT standby_per_shard FROM day_plan WHERE dp_id = $1 AND day_no = $2;`,
        [dpId, dayNo]
      );

      if (planRes.rows.length > 0) {
        const standbyLimit = Number(planRes.rows[0].standby_per_shard);
        const overflowRes = await client.query<{
          sh: number;
          dev_ids: Buffer[];
          cnt: string;
        }>(
          `WITH standby_redeems AS (
             SELECT e.sh,
                    array_agg(DISTINCT e.device_id) AS dev_ids,
                    count(*) AS cnt
             FROM event e
             JOIN ticket t ON e.tid = t.tid
             WHERE e.dp_id = $1
               AND e.day_no = $2
               AND e.type = 0
               AND t.kind = 1
               AND NOT e.quarantined
             GROUP BY e.sh
             HAVING count(*) > $3
           )
           SELECT sh, dev_ids, cnt FROM standby_redeems;`,
          [dpId, dayNo, standbyLimit]
        );

        for (const row of overflowRes.rows) {
          typesDetected.add(INCIDENT_TYPE.STANDBY_OVERFLOW);
          detectedCount++;
          const subject = `sh:${row.sh}`;
          await client.query(
            `INSERT INTO incident (
               incident_id, type, dp_id, day_no, subject, state, detected_srv, device_ids
             ) VALUES (
               $1, $2, $3, $4, $5, 0, $6, $7::bytea[]
             ) ON CONFLICT (type, dp_id, day_no, subject) DO UPDATE SET
               device_ids = (
                 SELECT array_agg(DISTINCT d)
                 FROM unnest(incident.device_ids || EXCLUDED.device_ids) d
               );`,
            [
              randomBytes(16),
              INCIDENT_TYPE.STANDBY_OVERFLOW,
              dpId,
              dayNo,
              subject,
              detectedSrv,
              row.dev_ids,
            ]
          );
        }
      }

      // ── 3. WINDOW_VIOLATION (type = 2) ───────────────────────────────
      // Out-of-window redeem with no legitimate override (ovr = NONE).
      const winViolationRes = await client.query<{
        event_id: Buffer;
        device_id: Buffer;
      }>(
        `SELECT e.event_id, e.device_id
         FROM event e
         WHERE e.dp_id = $1
           AND e.day_no = $2
           AND e.type = 0
           AND NOT e.quarantined
           AND (e.body->>'verdict' IN ('OUT_EARLY', 'OUT_LATE'))
           AND (e.ovr IS NULL OR e.ovr = 0);`,
        [dpId, dayNo]
      );

      for (const row of winViolationRes.rows) {
        typesDetected.add(INCIDENT_TYPE.WINDOW_VIOLATION);
        detectedCount++;
        const subject = `evt:${(row.event_id as Buffer).toString('hex')}`;
        await client.query(
          `INSERT INTO incident (
             incident_id, type, dp_id, day_no, subject, state, detected_srv, device_ids
           ) VALUES (
             $1, $2, $3, $4, $5, 0, $6, ARRAY[$7]::bytea[]
           ) ON CONFLICT (type, dp_id, day_no, subject) DO UPDATE SET
             device_ids = (
               SELECT array_agg(DISTINCT d)
               FROM unnest(incident.device_ids || EXCLUDED.device_ids) d
             );`,
          [
            randomBytes(16),
            INCIDENT_TYPE.WINDOW_VIOLATION,
            dpId,
            dayNo,
            subject,
            detectedSrv,
            row.device_id,
          ]
        );
      }

      // ── 4. CLOCK_TAMPER (type = 4) ───────────────────────────────────
      // Three or more clock anomalies from a single device across the day.
      const clockTamperRes = await client.query<{
        device_id: Buffer;
        cnt: string;
      }>(
        `SELECT e.device_id, count(*) AS cnt
         FROM event e
         WHERE e.dp_id = $1
           AND e.day_no = $2
           AND e.type = 3
           AND NOT e.quarantined
         GROUP BY e.device_id
         HAVING count(*) >= 3;`,
        [dpId, dayNo]
      );

      for (const row of clockTamperRes.rows) {
        typesDetected.add(INCIDENT_TYPE.CLOCK_TAMPER);
        detectedCount++;
        const subject = `dev:${(row.device_id as Buffer).toString('hex')}`;
        await client.query(
          `INSERT INTO incident (
             incident_id, type, dp_id, day_no, subject, state, detected_srv, device_ids
           ) VALUES (
             $1, $2, $3, $4, $5, 0, $6, ARRAY[$7]::bytea[]
           ) ON CONFLICT (type, dp_id, day_no, subject) DO UPDATE SET
             device_ids = (
               SELECT array_agg(DISTINCT d)
               FROM unnest(incident.device_ids || EXCLUDED.device_ids) d
             );`,
          [
            randomBytes(16),
            INCIDENT_TYPE.CLOCK_TAMPER,
            dpId,
            dayNo,
            subject,
            detectedSrv,
            row.device_id,
          ]
        );
      }

      await client.query('COMMIT;');

      return {
        dpId,
        dayNo,
        detectedCount,
        typesDetected: Array.from(typesDetected),
      };
    } catch (err: unknown) {
      try {
        await client.query('ROLLBACK;');
      } catch (rollbackErr: unknown) {
        const rbMsg =
          rollbackErr instanceof Error
            ? rollbackErr.message
            : String(rollbackErr);
        this.logger.error(
          `Rollback failed for dp=${dpId} day=${dayNo}: ${rbMsg}`
        );
      }
      const msg = err instanceof Error ? err.message : String(err);
      const stack = err instanceof Error ? err.stack : undefined;
      this.logger.error(
        `Incident scan failed for dp=${dpId}, day=${dayNo}: ${msg}`,
        stack
      );
      throw err;
    } finally {
      client.release();
    }
  }
}
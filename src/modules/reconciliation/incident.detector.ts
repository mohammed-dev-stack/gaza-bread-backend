import { Injectable, Logger } from '@nestjs/common';
import { Pool, PoolClient } from 'pg';
import { randomBytes } from 'crypto';

export interface DetectionResult {
  detectedCount: number;
}

@Injectable()
export class IncidentDetector {
  private readonly logger = new Logger(IncidentDetector.name);

  constructor(private readonly pool: Pool) {}

  /**
   * Deterministic incident scanning across all 10 IncidentTypes per §3, B5, C2, and AM-6.
   * Runs atomically and upserts into `incident` keyed by (type, dp_id, day_no, subject).
   */
  async scanIncidents(dpId: string, dayNo: number, srvNow: number): Promise<DetectionResult> {
    const client: PoolClient = await this.pool.connect();
    let detectedCount = 0;

    try {
      await client.query('BEGIN TRANSACTION ISOLATION LEVEL READ COMMITTED;');

      // 0. DUPLICATE_REDEMPTION (0): >1 effective REDEEM per (dp, day, tid)
      const dupRes = await client.query(
        `SELECT tid, 
                array_agg(event_id) as event_ids, 
                array_agg(device_id) as device_ids
         FROM v_redeem_effective
         WHERE dp_id = $1 AND day_no = $2 AND tid IS NOT NULL
         GROUP BY tid
         HAVING count(*) > 1;`,
        [dpId, dayNo]
      );
      for (const row of dupRes.rows) {
        const subject = `tid:${row.tid.toString('hex')}`;
        await this.upsertIncident(client, 0, dpId, dayNo, subject, srvNow, {
          tids: [row.tid],
          eventIds: row.event_ids,
          deviceIds: row.device_ids,
        });
        detectedCount++;
      }

      // 1. CAPACITY_EXCEEDED (1): Distinct effective redeemed tids in (dp, day, w) > sum(cap) of latest rev
      const capRes = await client.query(
        `SELECT t.win_idx, 
                array_agg(DISTINCT r.tid) as tids, 
                array_agg(DISTINCT r.event_id) as event_ids, 
                array_agg(DISTINCT r.device_id) as device_ids
         FROM v_redeem_effective r
         JOIN ticket t ON r.tid = t.tid
         WHERE t.dp_id = $1 AND t.day_no = $2
         GROUP BY t.win_idx
         HAVING count(DISTINCT r.tid) > (
           SELECT sum(cap) 
           FROM win_shard ws 
           WHERE ws.dp_id = $1 AND ws.day_no = $2 AND ws.win_idx = t.win_idx
         );`,
        [dpId, dayNo]
      );
      for (const row of capRes.rows) {
        const subject = `win:${row.win_idx}`;
        await this.upsertIncident(client, 1, dpId, dayNo, subject, srvNow, {
          tids: row.tids,
          eventIds: row.event_ids,
          deviceIds: row.device_ids,
        });
        detectedCount++;
      }

      // 2. SEQ_GAP (2): Unresolved sequence gaps at day closure (exp + 129600s)
      const closureRes = await client.query(
        `SELECT exp FROM manifest_rev 
         WHERE dp_id = $1 AND day_no = $2 
         ORDER BY rev DESC LIMIT 1;`,
        [dpId, dayNo]
      );

      if (closureRes.rows.length > 0) {
        const closureSrv = Number(closureRes.rows[0].exp) + 129600;
        if (srvNow >= closureSrv) {
          const gapRes = await client.query(
            `WITH device_bounds AS (
               SELECT device_id, MIN(seq) as min_seq, MAX(seq) as max_seq
               FROM event
               WHERE dp_id = $1 AND day_no = $2
               GROUP BY device_id
             ),
             expected_seqs AS (
               SELECT b.device_id, s.seq
               FROM device_bounds b,
               LATERAL generate_series(b.min_seq, b.max_seq) s(seq)
             )
             SELECT es.device_id, es.seq
             FROM expected_seqs es
             LEFT JOIN event e 
               ON es.device_id = e.device_id AND es.seq = e.seq
             WHERE e.seq IS NULL
             ORDER BY es.device_id, es.seq;`,
            [dpId, dayNo]
          );

          for (const row of gapRes.rows) {
            const subject = `dev:${row.device_id.toString('hex')}#${row.seq}`;
            await this.upsertIncident(client, 2, dpId, dayNo, subject, srvNow, {
              tids: [],
              eventIds: [],
              deviceIds: [row.device_id],
              params: { missingSeq: Number(row.seq) },
            });
            detectedCount++;
          }
        }
      }

      // 3. EVENT_CONFLICT (3): Conflicting duplicate payloads on event_id or (device_id, seq)
      const conflictRes = await client.query(
        `SELECT device_id, seq, body->>'eventId' as event_id_text
         FROM event_reject
         WHERE code = 'EVENT_CONFLICT' AND recv_srv >= $1 - 86400;`,
        [srvNow]
      );
      for (const row of conflictRes.rows) {
        const subject = row.event_id_text ? `evt:${row.event_id_text}` : `dev:${row.device_id.toString('hex')}#${row.seq}`;
        await this.upsertIncident(client, 3, dpId, dayNo, subject, srvNow, {
          tids: [],
          eventIds: [],
          deviceIds: [row.device_id],
          params: { seq: Number(row.seq) },
        });
        detectedCount++;
      }

      // 4. UNKNOWN_TICKET (4): REDEEM tid was never issued for (dp, day)
      const unkRes = await client.query(
        `SELECT r.tid, r.event_id, r.device_id 
         FROM v_redeem_effective r
         LEFT JOIN ticket t ON r.tid = t.tid AND t.dp_id = $1 AND t.day_no = $2
         WHERE r.dp_id = $1 AND r.day_no = $2 AND r.tid IS NOT NULL AND t.tid IS NULL;`,
        [dpId, dayNo]
      );
      for (const row of unkRes.rows) {
        const subject = `tid:${row.tid.toString('hex')}`;
        await this.upsertIncident(client, 4, dpId, dayNo, subject, srvNow, {
          tids: [row.tid],
          eventIds: [row.event_id],
          deviceIds: [row.device_id],
        });
        detectedCount++;
      }

      // 5. FAILOVER_USED (5): Events with ovr IN (3, 4, 5)
      const failoverRes = await client.query(
        `SELECT device_id, 
                array_agg(tid) as tids, 
                array_agg(event_id) as event_ids
         FROM v_redeem_effective
         WHERE dp_id = $1 AND day_no = $2 AND ovr IN (3, 4, 5)
         GROUP BY device_id;`,
        [dpId, dayNo]
      );
      for (const row of failoverRes.rows) {
        const subject = `dev:${row.device_id.toString('hex')}`;
        await this.upsertIncident(client, 5, dpId, dayNo, subject, srvNow, {
          tids: row.tids,
          eventIds: row.event_ids,
          deviceIds: [row.device_id],
        });
        detectedCount++;
      }

      // 6. CLOCK_SHIFT (6): Event tLo exceeds server receipt time by > 2s OR client SHIFT_AT_SYNC
      const shiftRes = await client.query(
        `SELECT device_id, 
                array_agg(event_id) as event_ids,
                MIN((body->>'sinceSeq')::bigint) as min_since_seq,
                MAX(seq) as max_seq
         FROM event
         WHERE dp_id = $1 AND day_no = $2 AND NOT quarantined
           AND (t_lo > recv_srv + 2 OR (type = 3 AND body->>'anomaly' = 'SHIFT_AT_SYNC'))
         GROUP BY device_id;`,
        [dpId, dayNo]
      );
      for (const row of shiftRes.rows) {
        const subject = `dev:${row.device_id.toString('hex')}`;
        const params: Record<string, any> = {};
        if (row.min_since_seq !== null) {
          params.fromSeq = Number(row.min_since_seq) + 1;
          params.toSeq = Number(row.max_seq) - 1;
        }
        await this.upsertIncident(client, 6, dpId, dayNo, subject, srvNow, {
          tids: [],
          eventIds: row.event_ids,
          deviceIds: [row.device_id],
          params,
        });
        detectedCount++;
      }

      // 7. VOID_REDEEMED (7): REDEEM of a ticket whose status is VOID
      const voidRes = await client.query(
        `SELECT r.tid, r.event_id, r.device_id
         FROM v_redeem_effective r
         JOIN ticket t ON r.tid = t.tid
         WHERE r.dp_id = $1 AND r.day_no = $2 AND t.status = 1;`,
        [dpId, dayNo]
      );
      for (const row of voidRes.rows) {
        const subject = `tid:${row.tid.toString('hex')}`;
        await this.upsertIncident(client, 7, dpId, dayNo, subject, srvNow, {
          tids: [row.tid],
          eventIds: [row.event_id],
          deviceIds: [row.device_id],
        });
        detectedCount++;
      }

      // 8. DEVICE_SCOPE (8): Event dp differs from device registered dp
      const scopeRes = await client.query(
        `SELECT e.device_id, e.event_id
         FROM event e
         JOIN device d ON e.device_id = d.device_id
         WHERE e.dp_id = $1 AND e.day_no = $2 AND e.dp_id <> d.dp_id;`,
        [dpId, dayNo]
      );
      for (const row of scopeRes.rows) {
        const subject = `dev:${row.device_id.toString('hex')}`;
        await this.upsertIncident(client, 8, dpId, dayNo, subject, srvNow, {
          tids: [],
          eventIds: [row.event_id],
          deviceIds: [row.device_id],
        });
        detectedCount++;
      }

      // 9. FIELD_MISMATCH (9): Event sh, dp, or day differs from ticket issuance record
      const mismatchRes = await client.query(
        `SELECT r.tid, r.event_id, r.device_id
         FROM v_redeem_effective r
         JOIN ticket t ON r.tid = t.tid
         WHERE r.dp_id = $1 AND r.day_no = $2 
           AND (r.sh <> t.shard OR r.dp_id <> t.dp_id OR r.day_no <> t.day_no);`,
        [dpId, dayNo]
      );
      for (const row of mismatchRes.rows) {
        const subject = `tid:${row.tid.toString('hex')}`;
        await this.upsertIncident(client, 9, dpId, dayNo, subject, srvNow, {
          tids: [row.tid],
          eventIds: [row.event_id],
          deviceIds: [row.device_id],
        });
        detectedCount++;
      }

      await client.query('COMMIT;');
      return { detectedCount };
    }catch (e: any) {
      await client.query('ROLLBACK;');
      this.logger.error(`Incident detection scan failed: ${e?.message ?? String(e)}`, e?.stack);
      throw e;
    }finally {
      client.release();
    }
  }

  /**
   * Idempotent Incident Upsert per Contract v1 §C2.
   * If OPEN (0) or ACKED (1): merges evidence arrays.
   * If RESOLVED (2): leaves evidence intact and increments late_evidence counter.
   */
  private async upsertIncident(
    client: PoolClient,
    type: number,
    dpId: string,
    dayNo: number,
    subject: string,
    srvNow: number,
    evidence: {
      tids: Buffer[];
      eventIds: Buffer[];
      deviceIds: Buffer[];
      params?: Record<string, any>;
    }
  ): Promise<void> {
    const incidentId = randomBytes(16);

    await client.query(
      `INSERT INTO incident (
         incident_id, type, dp_id, day_no, subject, state, 
         detected_srv, tids, event_ids, device_ids, params
       ) VALUES ($1, $2, $3, $4, $5, 0, $6, $7, $8, $9, $10)
       ON CONFLICT (type, dp_id, day_no, subject) DO UPDATE SET
         tids = CASE 
                  WHEN incident.state IN (0, 1) THEN (
                    SELECT array_agg(DISTINCT elem) 
                    FROM unnest(incident.tids || EXCLUDED.tids) AS elem
                  )
                  ELSE incident.tids 
                END,
         event_ids = CASE 
                       WHEN incident.state IN (0, 1) THEN (
                         SELECT array_agg(DISTINCT elem) 
                         FROM unnest(incident.event_ids || EXCLUDED.event_ids) AS elem
                       )
                       ELSE incident.event_ids 
                     END,
         device_ids = CASE 
                        WHEN incident.state IN (0, 1) THEN (
                          SELECT array_agg(DISTINCT elem) 
                          FROM unnest(incident.device_ids || EXCLUDED.device_ids) AS elem
                        )
                        ELSE incident.device_ids 
                      END,
         params = CASE
                    WHEN incident.state IN (0, 1) THEN incident.params || EXCLUDED.params
                    ELSE incident.params
                  END,
         late_evidence = CASE 
                           WHEN incident.state = 2 THEN incident.late_evidence + 1 
                           ELSE incident.late_evidence 
                         END;`,
      [
        incidentId,
        type,
        dpId,
        dayNo,
        subject,
        srvNow,
        evidence.tids,
        evidence.eventIds,
        evidence.deviceIds,
        JSON.stringify(evidence.params ?? {}),
      ]
    );
  }
}
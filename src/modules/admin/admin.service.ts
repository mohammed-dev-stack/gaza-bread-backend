/**
 * @file admin.service.ts
 * @module GazaBread/Admin
 * @description Comprehensive administrative core service managing day plans, capacity windows, 
 * incident triage, ticket voiding, and cryptographically secure enroll-code generation.
 */

import {
  Injectable,
  NotFoundException,
  ConflictException,
} from '@nestjs/common';
import { Pool, PoolClient } from 'pg';
import { randomBytes, createHash } from 'crypto';
import { SavePlanDto, ResolveIncidentDto } from './dto/admin.dto';
import { id16ToText, id16FromText } from '../../primitives/id16';

@Injectable()
export class AdminService {
  constructor(private readonly pool: Pool) {}

  async getPlan(dpId: string, dayNo: number) {
    const planRes = await this.pool.query(
      `SELECT plan_version, shc, off_min, standby_per_shard, published_rev 
       FROM day_plan 
       WHERE dp_id = $1 AND day_no = $2;`,
      [dpId, dayNo],
    );

    if (planRes.rows.length === 0) {
      return {
        planVersion: 0,
        publishedRev: null,
        shc: 1,
        offMin: 120,
        windows: [],
        standbyPerShard: 0,
        roster: [],
      };
    }

    const plan = planRes.rows[0];

    const winRes = await this.pool.query(
      `SELECT w.win_idx, w.s, w.e, w.lane, w.ge, w.gl,
              COALESCE(array_agg(ws.cap ORDER BY ws.shard), '{}') as caps
       FROM win w
       LEFT JOIN win_shard ws ON w.dp_id = ws.dp_id AND w.day_no = ws.day_no AND w.win_idx = ws.win_idx
       WHERE w.dp_id = $1 AND w.day_no = $2
       GROUP BY w.win_idx, w.s, w.e, w.lane, w.ge, w.gl
       ORDER BY w.win_idx ASC;`,
      [dpId, dayNo],
    );

    const rosterRes = await this.pool.query(
      `SELECT shard, device_id 
       FROM roster 
       WHERE dp_id = $1 AND day_no = $2 
       ORDER BY shard ASC;`,
      [dpId, dayNo],
    );

    return {
      planVersion: plan.plan_version,
      publishedRev: plan.published_rev,
      shc: plan.shc,
      offMin: plan.off_min,
      windows: winRes.rows.map((r) => ({
        s: Number(r.s),
        e: Number(r.e),
        lane: r.lane === 1 ? 'PRIORITY' : 'STANDARD',
        ge: r.ge,
        gl: r.gl,
        caps: r.caps.map(Number),
      })),
      standbyPerShard: plan.standby_per_shard,
      roster: rosterRes.rows.map((r) => ({
        deviceId: id16ToText(r.device_id),
        shard: r.shard,
      })),
    };
  }

  async savePlan(
    dpId: string,
    dayNo: number,
    ifMatchVersion: number,
    dto: SavePlanDto,
  ): Promise<{ planVersion: number }> {
    const client: PoolClient = await this.pool.connect();
    try {
      await client.query('BEGIN TRANSACTION ISOLATION LEVEL READ COMMITTED;');

      const existingPlan = await client.query(
        `SELECT plan_version, published_rev 
         FROM day_plan 
         WHERE dp_id = $1 AND day_no = $2 
         FOR UPDATE;`,
        [dpId, dayNo],
      );

      const currentVersion = existingPlan.rows.length > 0 ? existingPlan.rows[0].plan_version : 0;

      if (currentVersion !== ifMatchVersion) {
        throw new ConflictException({
          code: 'PLAN_CONFLICT',
          msgKey: 'err.plan_conflict',
          params: { expected: currentVersion, provided: ifMatchVersion },
        });
      }

      const nextVersion = currentVersion + 1;

      await client.query(
        `INSERT INTO day_plan (dp_id, day_no, plan_version, shc, off_min, standby_per_shard)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (dp_id, day_no) DO UPDATE SET
           plan_version = $3,
           shc = $4,
           off_min = $5,
           standby_per_shard = $6;`,
        [dpId, dayNo, nextVersion, dto.shc, dto.offMin, dto.standbyPerShard],
      );

      for (let i = 0; i < dto.windows.length; i++) {
        const w = dto.windows[i];
        const laneInt = w.lane === 'PRIORITY' ? 1 : 0;

        await client.query(
          `INSERT INTO win (dp_id, day_no, win_idx, s, e, lane, ge, gl)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
           ON CONFLICT (dp_id, day_no, win_idx) DO UPDATE SET
             s = $4, e = $5, lane = $6, ge = $7, gl = $8;`,
          [dpId, dayNo, i, w.s, w.e, laneInt, w.ge, w.gl],
        );

        for (let sh = 0; sh < w.caps.length; sh++) {
          await client.query(
            `INSERT INTO win_shard (dp_id, day_no, win_idx, shard, cap)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (dp_id, day_no, win_idx, shard) DO UPDATE SET
               cap = $5;`,
            [dpId, dayNo, i, sh, w.caps[sh]],
          );
        }
      }

      for (const r of dto.roster) {
        const deviceBytes = Buffer.from(id16FromText(r.deviceId));
        await client.query(
          `INSERT INTO roster (dp_id, day_no, shard, device_id)
           VALUES ($1, $2, $3, $4)
           ON CONFLICT (dp_id, day_no, shard) DO NOTHING;`,
          [dpId, dayNo, r.shard, deviceBytes],
        );
      }

      await client.query('COMMIT;');
      return { planVersion: nextVersion };
    } catch (e) {
      await client.query('ROLLBACK;');
      throw e;
    } finally {
      client.release();
    }
  }

  async voidTicket(tidText: string, reasonKey: string): Promise<{ pendingPublish: true }> {
    const tidBytes = Buffer.from(id16FromText(tidText));
    const srvNow = Math.floor(Date.now() / 1000);

    const res = await this.pool.query(
      `UPDATE ticket 
       SET status = 1, void_srv = $1, void_reason_key = $2 
       WHERE tid = $3 AND status = 0
       RETURNING tid;`,
      [srvNow, reasonKey, tidBytes],
    );

    if (res.rows.length === 0) {
      throw new NotFoundException({
        code: 'TICKET_NOT_FOUND',
        msgKey: 'err.ticket_not_found',
        params: { tid: tidText },
      });
    }

    return { pendingPublish: true };
  }

  async ackIncident(incidentIdText: string) {
    const idBytes = Buffer.from(id16FromText(incidentIdText));
    const res = await this.pool.query(
      `UPDATE incident 
       SET state = 1 
       WHERE incident_id = $1 AND state = 0
       RETURNING incident_id;`,
      [idBytes],
    );

    if (res.rows.length === 0) {
      throw new ConflictException({
        code: 'INCIDENT_STATE',
        msgKey: 'err.incident_state',
        params: { expected: 'OPEN' },
      });
    }

    return this.getIncidentById(idBytes);
  }

  async resolveIncident(incidentIdText: string, dto: ResolveIncidentDto) {
    const idBytes = Buffer.from(id16FromText(incidentIdText));
    const resolutionMap = {
      CONFIRMED_FRAUD: 0,
      CONFIRMED_BENIGN: 1,
      DATA_ERROR: 2,
      DUPLICATE_OF_OTHER: 3,
    };

    const res = await this.pool.query(
      `UPDATE incident 
       SET state = 2, resolution = $1 
       WHERE incident_id = $2 AND state = 1
       RETURNING incident_id;`,
      [resolutionMap[dto.resolution], idBytes],
    );

    if (res.rows.length === 0) {
      throw new ConflictException({
        code: 'INCIDENT_STATE',
        msgKey: 'err.incident_state',
        params: { expected: 'ACKED' },
      });
    }

    return this.getIncidentById(idBytes);
  }

  private async getIncidentById(idBytes: Buffer) {
    const res = await this.pool.query(
      `SELECT * FROM incident WHERE incident_id = $1;`,
      [idBytes],
    );
    if (res.rows.length === 0) throw new NotFoundException();
    const r = res.rows[0];
    return {
      incidentId: id16ToText(r.incident_id),
      type: r.type,
      dp: r.dp_id,
      day: r.day_no,
      subject: r.subject,
      state: ['OPEN', 'ACKED', 'RESOLVED'][r.state],
      resolution: r.resolution !== null ? ['CONFIRMED_FRAUD', 'CONFIRMED_BENIGN', 'DATA_ERROR', 'DUPLICATE_OF_OTHER'][r.resolution] : null,
      detectedSrv: Number(r.detected_srv),
      lateEvidence: Number(r.late_evidence),
    };
  }

  async createEnrollCode(dpId: string): Promise<{ enrollCode: string; expSrv: number }> {
    const rawChars = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
    const entropy = randomBytes(12);
    let enrollCode = '';
    for (let i = 0; i < 12; i++) {
      enrollCode += rawChars[entropy[i] % 32];
    }

    const codeHash = createHash('sha256').update(enrollCode).digest();
    const srvNow = Math.floor(Date.now() / 1000);
    const expSrv = srvNow + 86400;

    await this.pool.query(
      `INSERT INTO enroll_code (code_hash, dp_id, exp_srv)
       VALUES ($1, $2, $3);`,
      [codeHash, dpId, expSrv],
    );

    return { enrollCode, expSrv };
  }
}
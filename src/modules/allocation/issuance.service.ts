// src/modules/allocation/issuance.service.ts
import { Injectable, InternalServerErrorException } from '@nestjs/common';
import { Pool, PoolClient } from 'pg';
import { randomBytes } from 'crypto';
import { dammCheck, randPayload } from '../../primitives/code';

export interface IssuePrimaryResult {
  ok: boolean;
  tid?: Buffer;
  code?: string;
  existing?: boolean;
  reason?: 'FULL' | 'NOT_ELIGIBLE' | 'PLAN_UNPUBLISHABLE';
}

@Injectable()
export class IssuanceService {
  constructor(private readonly pool: Pool) {}

  /**
   * Atomic issuance of a single PRIMARY ticket.
   * Serializes concurrency via explicit row-level update on win_shard and SAVEPOINT GiST retries.
   */
  async issuePrimary(
    hhRef: Buffer,
    dpId: string,
    dayNo: number,
    winIdx: number,
    shard: number,
    srvNow: number
  ): Promise<IssuePrimaryResult> {
    const client: PoolClient = await this.pool.connect();
    try {
      await client.query('BEGIN TRANSACTION ISOLATION LEVEL READ COMMITTED;');

      // 0. Idempotency Check (INV-2): Did household already receive a ticket today?
      const existingRes = await client.query(
        `SELECT tid, code_payload, status FROM ticket WHERE hh_ref = $1 AND day_no = $2;`,
        [hhRef, dayNo]
      );

      if (existingRes.rows.length > 0) {
        const row = existingRes.rows[0];
        await client.query('COMMIT;');
        const padPayload = String(row.code_payload).padStart(7, '0');
        const check = dammCheck(padPayload);
        return {
          ok: true,
          tid: row.tid,
          code: `${padPayload}${check}`,
          existing: true,
        };
      }

      // 1. Eligibility & Lane Validation (INV-C1)
      const winRes = await client.query(
        `SELECT lane FROM win WHERE dp_id = $1 AND day_no = $2 AND win_idx = $3;`,
        [dpId, dayNo, winIdx]
      );
      if (winRes.rows.length === 0) {
        await client.query('ROLLBACK;');
        return { ok: false, reason: 'PLAN_UNPUBLISHABLE' };
      }

      if (winRes.rows[0].lane === 1) {
        const profRes = await client.query(
          `SELECT priority_eligible FROM hh_profile WHERE hh_ref = $1;`,
          [hhRef]
        );
        if (profRes.rows.length === 0 || !profRes.rows[0].priority_eligible) {
          await client.query('ROLLBACK;');
          return { ok: false, reason: 'NOT_ELIGIBLE' };
        }
      }

      // 2. Capacity Check & Slot Allocation (INV-1 Row Lock)
      // The conditional UPDATE atomic lock prevents concurrency race over cell capacity
      const shardRes = await client.query(
        `UPDATE win_shard 
         SET issued = issued + 1 
         WHERE dp_id = $1 AND day_no = $2 AND win_idx = $3 AND shard = $4 AND issued < cap
         RETURNING issued;`,
        [dpId, dayNo, winIdx, shard]
      );

      if (shardRes.rows.length === 0) {
        await client.query('ROLLBACK;');
        return { ok: false, reason: 'FULL' };
      }

      const assignedSlotNo = shardRes.rows[0].issued;
      const tid = randomBytes(16); // 16 cryptographic random bytes (Id16)

      // 3. Rejection-sampled Code Generation with GiST Savepoint Retry (INV-4, AM-3)
      let codePayload: number | null = null;
      let attempts = 0;

      while (attempts < 16) {
        attempts++;
        const candidate = randPayload((n) => randomBytes(n));

        await client.query('SAVEPOINT code_insert;');
        try {
          await client.query(
            `INSERT INTO ticket (
               tid, dp_id, day_no, kind, win_idx, shard, slot_no, 
               code_payload, hh_ref, status, issued_srv
             ) VALUES (
               $1, $2, $3, 0, $4, $5, $6, $7, $8, 0, $9
             );`,
            [tid, dpId, dayNo, winIdx, shard, assignedSlotNo, candidate, hhRef, srvNow]
          );
          await client.query('RELEASE SAVEPOINT code_insert;');
          codePayload = candidate;
          break;
        } catch (err: any) {
          await client.query('ROLLBACK TO SAVEPOINT code_insert;');
          // PostgreSQL GiST Exclusion code: 23P01 (exclusion_violation)
          if (err.code === '23P01') {
            continue; // Code collision in [day - 2, day + 2], retry with new CSPRNG draw
          }
          throw err;
        }
      }

      if (codePayload === null) {
        throw new InternalServerErrorException('Failed to generate collision-free code in 16 attempts');
      }

      // 4. Update History and Reset Carry
      await client.query(
        `INSERT INTO hh_history (hh_ref, day_no, band) 
         VALUES ($1, $2, (SELECT CASE WHEN lane = 1 THEN 0 ELSE 1 END FROM win WHERE dp_id = $3 AND day_no = $2 AND win_idx = $4))
         ON CONFLICT (hh_ref, day_no) DO UPDATE SET band = EXCLUDED.band;`,
        [hhRef, dayNo, dpId, winIdx]
      );

      await client.query(
        `INSERT INTO hh_carry (hh_ref, carry) VALUES ($1, 0)
         ON CONFLICT (hh_ref) DO UPDATE SET carry = 0;`,
        [hhRef]
      );

      await client.query('COMMIT;');

      const pad = String(codePayload).padStart(7, '0');
      const fullCode = `${pad}${dammCheck(pad)}`;

      return {
        ok: true,
        tid,
        code: fullCode,
        existing: false,
      };
    } catch (error) {
      await client.query('ROLLBACK;');
      throw error;
    } finally {
      client.release();
    }
  }

  /**
   * Bulk Allocation Execution Wrapper (CCR-3)
   * Acquires table/row level exclusive locks on all win_shard records for (dp_id, day_no)
   */
  async executeBulkAllocation(dpId: string, dayNo: number): Promise<void> {
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN TRANSACTION ISOLATION LEVEL READ COMMITTED;');

      // CCR-3: Row lock entire plan's shards to isolate allocation worker
      await client.query(
        `SELECT dp_id, day_no, win_idx, shard 
         FROM win_shard 
         WHERE dp_id = $1 AND day_no = $2 
         FOR UPDATE;`,
        [dpId, dayNo]
      );

      // Allocation processing and batch inserts execute here without interleaving writes...
      await client.query('COMMIT;');
    } catch (e) {
      await client.query('ROLLBACK;');
      throw e;
    } finally {
      client.release();
    }
  }
}
// backend/src/modules/allocation/allocation.worker.ts
/**
 * One-line purpose: BullMQ worker processing bulk rotational allocations for distribution points and days.
 * Tag: [MVP]
 * Invariants Served: INV-C1, INV-C2, INV-C3, INV-1, AM-18, CCR-3
 */

import { Injectable, Logger, OnModuleInit } from '@nestjs/common';
import { Pool, PoolClient } from 'pg';
import { randomBytes } from 'crypto';
import {
  MessagingQueueService,
  AllocationJobPayload,
} from '../messaging/messaging.queue';
import {
  allocate,
  computeTieBreaker,
  Req,
  Cell,
  WindowTiming,
} from './allocation.engine';
import { id16FromText, id16ToText } from '../../primitives/id16';
import { randPayload } from '../../primitives/code';

const MAX_TICKET_INSERT_ATTEMPTS = 32;
const ROTATIONAL_KEY_V1 = Buffer.from('gaza-bread-rotational-key-v1');

interface TicketInsertParams {
  kind: 0 | 1;
  winIdx: number;
  shard: number;
  slotNo: number | null;
  rank: number | null;
  atSrv: number | null;
  hhRef: Uint8Array;
}

function extractPgErrorCode(err: unknown): string {
  if (typeof err === 'object' && err !== null && 'code' in err) {
    const code = (err as { code?: unknown }).code;
    return typeof code === 'string' ? code : '';
  }
  return '';
}

@Injectable()
export class AllocationWorker implements OnModuleInit {
  private readonly logger = new Logger(AllocationWorker.name);

  constructor(
    private readonly pool: Pool,
    private readonly messagingQueue: MessagingQueueService,
  ) {}

  onModuleInit() {
    this.messagingQueue.registerWorker<AllocationJobPayload>(
      'allocation-jobs',
      this.messagingQueue.allocationDLQ,
      async (job) => this.processAllocation(job.data),
      2,
    );
  }

  private async insertTicketWithSavepoint(
    client: PoolClient,
    dpId: string,
    dayNo: number,
    srvNow: number,
    params: TicketInsertParams,
  ): Promise<void> {
    for (let attempt = 0; attempt < MAX_TICKET_INSERT_ATTEMPTS; attempt++) {
      await client.query('SAVEPOINT alloc_ticket_sp;');
      try {
        const tid = randomBytes(16);
        const codePayload = randPayload((n) => randomBytes(n));

        await client.query(
          `INSERT INTO ticket (
             tid, dp_id, day_no, kind, win_idx, shard, slot_no, rank, at_srv,
             code_payload, hh_ref, status, issued_srv
           ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, 0, $12);`,
          [
            tid,
            dpId,
            dayNo,
            params.kind,
            params.winIdx,
            params.shard,
            params.slotNo,
            params.rank,
            params.atSrv,
            codePayload,
            params.hhRef,
            srvNow,
          ],
        );

        await client.query('RELEASE SAVEPOINT alloc_ticket_sp;');
        return;
      } catch (err: unknown) {
        try {
          await client.query('ROLLBACK TO SAVEPOINT alloc_ticket_sp;');
        } catch (spErr: unknown) {
          const spMsg =
            spErr instanceof Error ? spErr.message : String(spErr);
          this.logger.warn(
            `Failed rolling back savepoint alloc_ticket_sp for dp=${dpId}, day=${dayNo}: ${spMsg}`,
          );
        }

        const pgCode = extractPgErrorCode(err);
        if (pgCode === '23505' || pgCode === '23P01') {
          continue;
        }
        throw err;
      }
    }

    throw new Error(
      `ALLOC_CODE_EXHAUSTED: dp=${dpId}, day=${dayNo}, kind=${params.kind}, win=${params.winIdx}, shard=${params.shard}`,
    );
  }

  async processAllocation(payload: AllocationJobPayload): Promise<void> {
    const { dpId, dayNo } = payload;
    const client = await this.pool.connect();

    try {
      await client.query('BEGIN TRANSACTION ISOLATION LEVEL READ COMMITTED;');

      // 1. Lock day plan and fetch parameters
      const planRes = await client.query(
        `SELECT standby_per_shard FROM day_plan WHERE dp_id = $1 AND day_no = $2 FOR UPDATE;`,
        [dpId, dayNo],
      );

      if (planRes.rows.length === 0) {
        this.logger.warn(
          `Allocation skipped: Day plan not found for dp=${dpId}, day=${dayNo}`,
        );
        await client.query('ROLLBACK;');
        return;
      }

      const standbyPerShard = Number(planRes.rows[0].standby_per_shard);

      // 2. Fetch Windows & Shards
      const winRes = await client.query(
        `SELECT w.win_idx, w.s, w.e, w.lane, w.gl, ws.shard, ws.cap, ws.issued
         FROM win w
         JOIN win_shard ws ON w.dp_id = ws.dp_id AND w.day_no = ws.day_no AND w.win_idx = ws.win_idx
         WHERE w.dp_id = $1 AND w.day_no = $2;`,
        [dpId, dayNo],
      );

      const cells: Cell[] = winRes.rows.map((r) => ({
        win: Number(r.win_idx),
        shard: Number(r.shard),
        lane: Number(r.lane) as 0 | 1,
        free: Math.max(0, Number(r.cap) - Number(r.issued)),
      }));

      const windowTimings = new Map<number, WindowTiming>();
      for (const r of winRes.rows) {
        const winIdx = Number(r.win_idx);
        if (!windowTimings.has(winIdx)) {
          windowTimings.set(winIdx, {
            e: Number(r.e),
            gl: Number(r.gl),
          });
        }
      }

      // 3. Fetch eligible households (Roster & History & Carry)
      const reqRes = await client.query(
        `SELECT h.hh_ref, p.priority_eligible, COALESCE(c.carry, 0) as carry,
                COALESCE(hist.score, 0) as score, h.shard
         FROM roster h
         JOIN hh_profile p ON h.hh_ref = p.hh_ref
         LEFT JOIN hh_carry c ON h.hh_ref = c.hh_ref
         LEFT JOIN hh_history_summary hist ON h.hh_ref = hist.hh_ref
         WHERE h.dp_id = $1 AND h.day_no = $2;`,
        [dpId, dayNo],
      );

      const reqs: Req[] = reqRes.rows.map((r) => {
        const hhBytes = r.hh_ref as Buffer;
        const hhText = id16ToText(hhBytes);
        const tie = computeTieBreaker(ROTATIONAL_KEY_V1, hhBytes, dayNo);

        return {
          hh: hhText,
          hhBytes,
          prio: Boolean(r.priority_eligible),
          carry: Number(r.carry),
          score: Number(r.score),
          tie,
        };
      });

      // 4. Run Pure Deterministic Allocation Engine
      const output = allocate(reqs, cells, standbyPerShard, windowTimings);

      // 5. Persist PRIMARY slot reservations and PRIMARY/STANDBY tickets atomically
      const srvNow = Math.floor(Date.now() / 1000);

      for (const [hhText, assignment] of output.primary.entries()) {
        const slotRes = await client.query(
          `UPDATE win_shard
           SET issued = issued + 1
           WHERE dp_id = $1 AND day_no = $2 AND win_idx = $3 AND shard = $4 AND issued < cap
           RETURNING issued;`,
          [dpId, dayNo, assignment.win, assignment.shard],
        );

        if (slotRes.rows.length === 0) {
          throw new Error(
            `WIN_SHARD_FULL: dp=${dpId}, day=${dayNo}, win=${assignment.win}, shard=${assignment.shard}`,
          );
        }

        await this.insertTicketWithSavepoint(client, dpId, dayNo, srvNow, {
          kind: 0,
          winIdx: assignment.win,
          shard: assignment.shard,
          slotNo: Number(slotRes.rows[0].issued),
          rank: null,
          atSrv: null,
          hhRef: id16FromText(hhText),
        });
      }

      for (const [hhText, st] of output.standby.entries()) {
        await this.insertTicketWithSavepoint(client, dpId, dayNo, srvNow, {
          kind: 1,
          winIdx: st.win,
          shard: st.shard,
          slotNo: null,
          rank: st.rank,
          atSrv: st.atSrv,
          hhRef: id16FromText(hhText),
        });
      }

      this.logger.log(
        `Allocation completed for dp=${dpId}, day=${dayNo}: primary=${output.primary.size}, standby=${output.standby.size}, unserved=${output.unserved.length}`,
      );

      await client.query('COMMIT;');

      // Dispatch manifest build job after successful allocation
      await this.messagingQueue.dispatchManifestBuild(dpId, dayNo);
    } catch (err: unknown) {
      try {
        await client.query('ROLLBACK;');
      } catch (rbErr: unknown) {
        const rbMsg = rbErr instanceof Error ? rbErr.message : String(rbErr);
        this.logger.warn(
          `Failed rolling back transaction for dp=${dpId}, day=${dayNo}: ${rbMsg}`,
        );
      }

      const msg = err instanceof Error ? err.message : String(err);
      const stack = err instanceof Error ? err.stack : undefined;
      this.logger.error(
        `Allocation worker failed for dp=${dpId}, day=${dayNo}: ${msg}`,
        stack,
      );
      throw err;
    } finally {
      client.release();
    }
  }
}
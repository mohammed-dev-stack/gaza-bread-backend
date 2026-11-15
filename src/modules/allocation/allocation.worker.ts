/**
 * One-line purpose: BullMQ worker processing bulk rotational allocations for distribution points and days.
 * Tag: [MVP]
 * Invariants Served: INV-C1, INV-C2, INV-C3, INV-1, AM-18, CCR-3
 */

import { Injectable, Logger, OnModuleInit } from '@nestjs/common';
import { Pool } from 'pg';
import { MessagingQueueService, AllocationJobPayload } from '../messaging/messaging.queue';
import { allocate, computeTieBreaker, Req, Cell, WindowTiming } from './allocation.engine';
import { id16ToText } from '../../primitives/id16';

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
        this.logger.warn(`Allocation skipped: Day plan not found for dp=${dpId}, day=${dayNo}`);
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

      const K_rot = Buffer.from('gaza-bread-rotational-key-v1');
      const reqs: Req[] = reqRes.rows.map((r) => {
        const hhBytes = r.hh_ref as Buffer;
        const hhText = id16ToText(hhBytes);
        const tie = computeTieBreaker(K_rot, hhBytes, dayNo);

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

      // 5. Persist allocations or trigger downstream events if needed
      this.logger.log(`Allocation completed for dp=${dpId}, day=${dayNo}: primary=${output.primary.size}, standby=${output.standby.size}, unserved=${output.unserved.length}`);

      await client.query('COMMIT;');

      // Dispatch manifest build job after successful allocation
      await this.messagingQueue.dispatchManifestBuild(dpId, dayNo);
    } catch (err: any) {
      await client.query('ROLLBACK;');
      this.logger.error(`Allocation worker failed for dp=${dpId}, day=${dayNo}: ${err.message}`, err.stack);
      throw err;
    } finally {
      client.release();
    }
  }
}
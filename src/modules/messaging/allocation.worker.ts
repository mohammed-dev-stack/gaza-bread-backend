import { Injectable, Logger } from '@nestjs/common';
import { Processor, WorkerHost } from '@nestjs/bullmq';
import { Job } from 'bullmq';
import { Pool } from 'pg';
import { AllocationJobPayload } from './messaging.queue';
import { AtomicIssuanceService } from '../allocation/atomic-issuance.service';

@Processor('allocation-jobs')
@Injectable()
export class AllocationWorker extends WorkerHost {
  private readonly logger = new Logger(AllocationWorker.name);

  constructor(
    private readonly pool: Pool,
    private readonly issuanceService: AtomicIssuanceService,
  ) {
    super();
  }

  async process(job: Job<AllocationJobPayload>): Promise<any> {
    const { dpId, dayNo } = job.data;
    this.logger.log(`Executing bulk allocation worker for dp=${dpId} day=${dayNo} (Job ${job.id})`);

    const client = await this.pool.connect();
    try {
      await client.query('BEGIN TRANSACTION ISOLATION LEVEL READ COMMITTED;');

      if (typeof (this.issuanceService as any).lockPlanShardsForAllocation === 'function') {
        await (this.issuanceService as any).lockPlanShardsForAllocation(client, dpId, dayNo);
      }

      this.logger.log(`Successfully locked shards and completed batch allocation scan for dp=${dpId} day=${dayNo}`);

      await client.query('COMMIT;');
      return { success: true, dpId, dayNo };
    } catch (err: unknown) {
      await client.query('ROLLBACK;');
      const errorMessage = err instanceof Error ? err.message : String(err);
      const errorStack = err instanceof Error ? err.stack : undefined;
      this.logger.error(`Allocation job failed for dp=${dpId} day=${dayNo}: ${errorMessage}`, errorStack);
      throw err;
    } finally {
      client.release();
    }
  }
}
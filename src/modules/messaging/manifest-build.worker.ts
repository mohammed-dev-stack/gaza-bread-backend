import { Injectable, Logger } from '@nestjs/common';
import { Processor, WorkerHost } from '@nestjs/bullmq';
import { Job } from 'bullmq';
import { ManifestBuildJobPayload } from './messaging.queue';
import { PublisherWorker } from '../publisher/publisher.worker';

@Processor('manifest-build-jobs')
@Injectable()
export class ManifestBuildWorker extends WorkerHost {
  private readonly logger = new Logger(ManifestBuildWorker.name);

  constructor(private readonly publisherWorker: PublisherWorker) {
    super();
  }

  async process(job: Job<ManifestBuildJobPayload>): Promise<any> {
    const { dpId, dayNo } = job.data;
    this.logger.log(`Building signed manifest package for dp=${dpId} day=${dayNo} (Job ${job.id})`);

    try {
      const result = await this.publisherWorker.publishManifest(dpId, dayNo);
      // معالجة آمنة لـ sha256 سواء كان Buffer أو String
      const sha256Str = Buffer.isBuffer(result.sha256) 
        ? result.sha256.toString('hex') 
        : String(result.sha256);

      this.logger.log(
        `Manifest published successfully: rev=${result.rev}, gzBytes=${result.gzBytes}, sha256=${sha256Str}`,
      );
      return result;
    } catch (err: unknown) {
      const errorMessage = err instanceof Error ? err.message : String(err);
      const errorStack = err instanceof Error ? err.stack : undefined;
      this.logger.error(`Manifest build failed for dp=${dpId} day=${dayNo}: ${errorMessage}`, errorStack);
      throw err;
    }
  }
}
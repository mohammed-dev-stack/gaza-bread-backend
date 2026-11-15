/**
 * One-line purpose: BullMQ worker coordinating manifest compilation and publishing via PublisherWorker.
 * Tag: [MVP]
 * Invariants Served: INV-20, §C6
 */

import { Injectable, Logger, OnModuleInit } from '@nestjs/common';
import { MessagingQueueService, ManifestBuildJobPayload } from '../messaging/messaging.queue';
import { PublisherWorker } from '../publisher/publisher.worker';

@Injectable()
export class ManifestBuildWorker implements OnModuleInit {
  private readonly logger = new Logger(ManifestBuildWorker.name);

  constructor(
    private readonly messagingQueue: MessagingQueueService,
    private readonly publisherWorker: PublisherWorker,
  ) {}

  onModuleInit() {
    this.messagingQueue.registerWorker<ManifestBuildJobPayload>(
      'manifest-build-jobs',
      this.messagingQueue.manifestBuildDLQ,
      async (job) => this.processManifestBuild(job.data),
      2,
    );
  }

  async processManifestBuild(payload: ManifestBuildJobPayload): Promise<void> {
    const { dpId, dayNo } = payload;
    this.logger.log(`Starting manifest build job for dp=${dpId}, day=${dayNo}`);
    await this.publisherWorker.publishManifest(dpId, dayNo);
    this.logger.log(`Successfully built and published manifest for dp=${dpId}, day=${dayNo}`);
  }
}
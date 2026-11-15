/**
 * One-line purpose: BullMQ worker processing incident detection scans asynchronously.
 * Tag: [MVP]
 * Invariants Served: §B5, CCR-3
 */

import { Injectable, Logger, OnModuleInit } from '@nestjs/common';
import { MessagingQueueService, IncidentDetectionJobPayload } from '../messaging/messaging.queue';
import { IncidentDetector } from './incident.detector';

@Injectable()
export class IncidentDetectionWorker implements OnModuleInit {
  private readonly logger = new Logger(IncidentDetectionWorker.name);

  constructor(
    private readonly messagingQueue: MessagingQueueService,
    private readonly incidentDetector: IncidentDetector,
  ) {}

  onModuleInit() {
    this.messagingQueue.registerWorker<IncidentDetectionJobPayload>(
      'incident-detection-jobs',
      this.messagingQueue.incidentDetectionDLQ,
      async (job) => this.processIncidentScan(job.data),
      2,
    );
  }

  async processIncidentScan(payload: IncidentDetectionJobPayload): Promise<void> {
    const { dpId, dayNo } = payload;
    this.logger.log(`Running incident detection scan for dp=${dpId}, day=${dayNo}`);
    await this.incidentDetector.scanAndReport(dpId, dayNo);
  }
}
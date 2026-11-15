// src/modules/messaging/incident-detection.worker.ts
/**
 * @file incident-detection.worker.ts
 * @module GazaBread/Messaging
 * @description BullMQ consumer that drives asynchronous incident detection.
 *
 * The worker is intentionally thin: it derives the current server timestamp,
 * delegates to `IncidentDetectionService`, and reports the resulting scan
 * report back through the BullMQ job lifecycle. It MUST NOT open its own
 * database transactions — atomicity belongs to the service layer.
 *
 * Invariants Served: INV-17, §D4.3, CCR-2, §8
 */

import { Injectable, Logger } from '@nestjs/common';
import { Processor, WorkerHost } from '@nestjs/bullmq';
import { Job } from 'bullmq';
import { IncidentDetectionJobPayload } from './messaging.queue';
import {
  IncidentDetectionService,
  IncidentScanReport,
} from '../incidents/incident-detection.service';

@Processor('incident-detection-jobs')
@Injectable()
export class IncidentDetectionWorker extends WorkerHost {
  private readonly logger = new Logger(IncidentDetectionWorker.name);

  constructor(
    private readonly incidentDetectionService: IncidentDetectionService
  ) {
    super();
  }

  /**
   * Executes one incident-detection scan for `(dpId, dayNo)`.
   *
   * The scan is fully idempotent: `ON CONFLICT (type, dp_id, day_no, subject)`
   * merges device_ids so re-runs are safe and BullMQ retries are harmless.
   */
  async process(
    job: Job<IncidentDetectionJobPayload>
  ): Promise<IncidentScanReport> {
    const { dpId, dayNo } = job.data;
    const srvNow = Math.floor(Date.now() / 1000);

    this.logger.log(
      `Running incident detection scan for dp=${dpId} day=${dayNo} (Job ${job.id ?? 'n/a'})`
    );

    const report: IncidentScanReport =
      await this.incidentDetectionService.scanIncidentsForDay(
        dpId,
        dayNo,
        srvNow
      );

    this.logger.log(
      `Incident scan completed for dp=${dpId} day=${dayNo}: ` +
        `detectedCount=${report.detectedCount} ` +
        `types=[${report.typesDetected.join(',')}]`
    );

    return report;
  }
}
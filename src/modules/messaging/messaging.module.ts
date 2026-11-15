/**
 * @file messaging.module.ts
 * @module GazaBread/Messaging
 */

import { Global, Module } from '@nestjs/common';
import { Redis } from 'ioredis';
import { MessagingQueueService, REDIS_INJECTION_TOKEN } from './messaging.queue';
import { AllocationWorker } from '../allocation/allocation.worker';
import { ManifestBuildWorker } from './manifest-build.worker';
import { IncidentDetectionWorker } from './incident-detection.worker';
import { PublisherWorker } from '../publisher/publisher.worker';
import { IncidentDetectionService } from '../incidents/incident-detection.service';
import { KmsSignerService } from '../crypto/kms-signer.service'; // <-- استيراد خدمة التشفير
import { DatabaseModule } from '../../database/database.module';

const redisClientProvider = {
  provide: REDIS_INJECTION_TOKEN,
  useFactory: (): Redis => {
const redisUrl = process.env.REDIS_URL || 'redis://localhost:6380';    return new Redis(redisUrl, {
      maxRetriesPerRequest: null,
      enableReadyCheck: false,
      retryStrategy: (times: number): number => Math.min(times * 50, 2000),
    });
  },
};

@Global()
@Module({
  imports: [DatabaseModule],
  providers: [
    redisClientProvider,
    MessagingQueueService,
    AllocationWorker,
    ManifestBuildWorker,
    IncidentDetectionWorker,
    PublisherWorker,
    IncidentDetectionService,
    KmsSignerService, // <-- تسجيل الخدمة هنا لكي يراها PublisherWorker
  ],
  exports: [
    redisClientProvider,
    MessagingQueueService,
    PublisherWorker,
    IncidentDetectionService,
    KmsSignerService, // <-- تصديرها لضمان إتاحتها بالكامل
  ],
})
export class MessagingModule {}
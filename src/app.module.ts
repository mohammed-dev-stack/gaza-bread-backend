/**
 * @file app.module.ts
 * @module GazaBread/App
 * @description Enterprise-grade Root Application Module orchestrating core database connection pools, 
 * Redis client instances, feature controllers, domain services, and importing MessagingModule 
 * to resolve all dependency injection context requirements.
 */

import { Module } from '@nestjs/common';
import { Pool } from 'pg';
import { DeviceController } from './modules/device/device.controller';
import { DeviceService } from './modules/device/device.service';
import { ManifestController } from './modules/manifest/manifest.controller';
import { ManifestService } from './modules/manifest/manifest.service';
import { IngestionController } from './modules/ingestion/ingestion.controller';
import { IngestionService } from './modules/ingestion/ingestion.service';
import { AdminController } from './modules/admin/admin.controller';
import { AdminService } from './modules/admin/admin.service';
import { MessagingQueueService } from './modules/messaging/messaging.queue';
import { MessagingModule } from './modules/messaging/messaging.module'; // <-- تم الاستيراد بنجاح
import { KmsSignerService } from './modules/crypto/kms-signer.service';
import { IncidentDetectionService } from './modules/incidents/incident-detection.service';
import { PublisherWorker } from './modules/publisher/publisher.worker';
import Redis from 'ioredis';

@Module({
  imports: [
    MessagingModule, // <-- إدراج الوحدة هنا يجعل سياق الـ REDIS_CLIENT متاحاً لكافة خدمات النظام
  ],
  controllers: [
    DeviceController,
    ManifestController,
    IngestionController,
    AdminController,
  ],
  providers: [
    {
      provide: Pool,
      useFactory: () => {
        return new Pool({
          connectionString: process.env.DATABASE_URL || 'postgresql://postgres:postgres@localhost:5432/gaza_bread',
          max: 20,
        });
      },
    },
    {
      provide: Redis,
      useFactory: () => {
        return new Redis(process.env.REDIS_URL || 'redis://localhost:6380', {
          maxRetriesPerRequest: null,
        });
      },
    },
    DeviceService,
    ManifestService,
    IngestionService,
    AdminService,
    MessagingQueueService,
    KmsSignerService,
    IncidentDetectionService,
    PublisherWorker,
  ],
})
export class AppModule {}
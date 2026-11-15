/**
 * @file manifest.module.ts
 * @module GazaBread/Manifest
 * @description NestJS feature module registering manifest controllers, streaming services, 
 * and build workers for secure daily manifest package delivery.
 */

import { Module } from '@nestjs/common';
import { DatabaseModule } from '../../database/database.module';
import { CryptoModule } from '../crypto/crypto.module';
import { PublisherModule } from '../publisher/publisher.module';
import { MessagingModule } from '../messaging/messaging.module';
import { ManifestController } from './manifest.controller';
import { ManifestService } from './manifest.service';
import { ManifestBuildWorker } from '../messaging/manifest-build.worker';

@Module({
  imports: [DatabaseModule, CryptoModule, PublisherModule, MessagingModule],
  controllers: [ManifestController],
  providers: [ManifestService, ManifestBuildWorker],
  exports: [ManifestService],
})
export class ManifestModule {}
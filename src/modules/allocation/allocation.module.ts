/**
 * @file allocation.module.ts
 * @module GazaBread/Allocation
 * @description NestJS feature module configuring pure allocation mathematical engines, 
 * atomic primary ticket issuance services, and rotational BullMQ queue workers.
 */

import { Module } from '@nestjs/common';
import { DatabaseModule } from '../../database/database.module';
import { MessagingModule } from '../messaging/messaging.module';
import { AtomicIssuanceService } from './atomic-issuance.service';
import { AllocationWorker } from './allocation.worker';

@Module({
  imports: [DatabaseModule, MessagingModule],
  providers: [AtomicIssuanceService, AllocationWorker],
  exports: [AtomicIssuanceService],
})
export class AllocationModule {}
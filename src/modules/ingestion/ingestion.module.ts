/**
 * @file ingestion.module.ts
 * @module GazaBread/Ingestion
 * @description NestJS feature module configuring event ingestion controllers and services 
 * for secure offline event submission, storage matrix compliance, and continuity ack generation.
 */

import { Module } from '@nestjs/common';
import { DatabaseModule } from '../../database/database.module';
import { MessagingModule } from '../messaging/messaging.module';
import { IngestionController } from './ingestion.controller';
import { IngestionService } from './ingestion.service';

@Module({
  imports: [DatabaseModule, MessagingModule],
  controllers: [IngestionController],
  providers: [IngestionService],
  exports: [IngestionService],
})
export class IngestionModule {}
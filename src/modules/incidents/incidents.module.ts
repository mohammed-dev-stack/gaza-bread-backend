/**
 * @file incidents.module.ts
 * @module GazaBread/Incidents
 * @description NestJS feature module providing incident detection engines and automated 
 * asynchronous reconciliation workers for anomaly tracking across event ledgers.
 */

import { Module } from '@nestjs/common';
import { DatabaseModule } from '../../database/database.module';
import { IncidentDetector } from '../reconciliation/incident.detector';
import { IncidentDetectionWorker } from '../messaging/incident-detection.worker';

@Module({
  imports: [DatabaseModule],
  providers: [IncidentDetector, IncidentDetectionWorker],
  exports: [IncidentDetector],
})
export class IncidentsModule {}
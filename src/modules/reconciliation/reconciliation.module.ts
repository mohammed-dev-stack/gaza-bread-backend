/**
 * @file reconciliation.module.ts
 * @module GazaBread/Reconciliation
 * @description NestJS feature module registering IncidentDetector and background ledger 
 * audit verification tools for anomaly detection and discrepancy resolution.
 */

import { Module } from '@nestjs/common';
import { DatabaseModule } from '../../database/database.module';
import { IncidentDetector } from './incident.detector';

@Module({
  imports: [DatabaseModule],
  providers: [IncidentDetector],
  exports: [IncidentDetector],
})
export class ReconciliationModule {}
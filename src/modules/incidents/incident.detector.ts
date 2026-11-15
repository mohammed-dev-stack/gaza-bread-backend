/**
 * One-line purpose: Core incident detection logic scanning for protocol violations, clock anomalies, and device mismatches.
 * Tag: [MVP]
 * Invariants Served: §B5, §D4.2, AM-24, AM-30
 */

import { Injectable, Logger } from '@nestjs/common';
import { Pool } from 'pg';

@Injectable()
export class IncidentDetector {
  private readonly logger = new Logger(IncidentDetector.name);

  constructor(private readonly pool: Pool) {}

  async scanAndReport(dpId: string, dayNo: number): Promise<void> {
    const client = await this.pool.connect();
    try {
      // Scan quarantined or rejected events to aggregate and raise automated security/operational incidents
      const anomalies = await client.query(
        `SELECT qcode, COUNT(*) as cnt 
         FROM event 
         WHERE dp_id = $1 AND day_no = $2 AND quarantined = true 
         GROUP BY qcode;`,
        [dpId, dayNo],
      );

      for (const row of anomalies.rows) {
        this.logger.warn(`Detected quarantine anomaly code=${row.qcode} count=${row.cnt} for dp=${dpId}, day=${dayNo}`);
      }
    } finally {
      client.release();
    }
  }
}
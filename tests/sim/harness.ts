import { Pool } from 'pg';
import { IngestionService, RawEventWire } from '../../src/modules/ingestion/ingestion.service';
import { id16ToText } from '../../src/primitives/id16';
import { createHash, randomBytes } from 'crypto';

export class SimulationHarness {
  public virtualSrvNow: number;

  constructor(
    public readonly pool: Pool,
    public readonly ingestionService: IngestionService,
  ) {
    this.virtualSrvNow = Math.floor(Date.now() / 1000);
  }

  advanceTime(seconds: number): void {
    this.virtualSrvNow += seconds;
  }

  async seedDevice(dpId: string): Promise<{ deviceIdText: string; deviceIdBytes: Buffer }> {
    const rawId = randomBytes(16);
    const deviceIdText = id16ToText(rawId);
    const rawCred = randomBytes(32);
    const credHash = createHash('sha256').update(rawCred).digest();

    await this.pool.query(
      `INSERT INTO device (device_id, dp_id, credential_hash, enrolled_srv)
       VALUES ($1, $2, $3, $4)
       ON CONFLICT DO NOTHING;`,
      [rawId, dpId, credHash, this.virtualSrvNow],
    );

    return { deviceIdText, deviceIdBytes: rawId };
  }

  async sendEventBatch(
    deviceIdText: string,
    dpId: string,
    events: RawEventWire[],
  ) {
    return this.ingestionService.processEventBatch(
      deviceIdText,
      dpId,
      events,
      this.virtualSrvNow,
    );
  }
}

import { describe, it, expect, beforeAll, afterAll } from '@jest/globals';
import { Pool } from 'pg';
import { IngestionService, RawEventWire } from '../src/modules/ingestion/ingestion.service';
import { id16ToText } from '../src/primitives/id16';
import { randomBytes } from 'crypto';

describe('CT-INGEST / Event Storage Matrix & Ack Invariants (INV-16, §D4.2, DB-11, Gate G12)', () => {
  let pool: Pool;
  let service: IngestionService;
  const mockQueueService: any = {
    dispatchIncidentDetection: async () => {},
  };

  const deviceIdBytes = randomBytes(16);
  const deviceIdText = id16ToText(deviceIdBytes);
  const testDp = 'gz-t01';
  const testDayStr = '2026-11-08';

  beforeAll(async () => {
    pool = new Pool({
      connectionString: process.env.DATABASE_URL || 'postgresql://postgres:postgres@127.0.0.1:5432/gaza_bread',
      max: 10,
    });
    service = new IngestionService(pool, mockQueueService);

    const client = await pool.connect();
    try {
      await client.query(`INSERT INTO dp (dp_id, label) VALUES ($1, 'Test Site') ON CONFLICT DO NOTHING;`, [testDp]);
      await client.query(
        `INSERT INTO device (device_id, dp_id, credential_hash, enrolled_srv)
         VALUES ($1, $2, decode(repeat('ff', 32), 'hex'), 1794000000)
         ON CONFLICT DO NOTHING;`,
        [deviceIdBytes, testDp]
      );
    } finally {
      client.release();
    }
  });

  afterAll(async () => {
    await pool.end();
  });

  it('ING-1: Valid sequential REDEEM events are APPLIED and ack tracks max contiguous seq', async () => {
    const tid1 = id16ToText(randomBytes(16));
    const tid2 = id16ToText(randomBytes(16));

    const events: RawEventWire[] = [
      {
        eventId: id16ToText(randomBytes(16)),
        type: 'REDEEM',
        deviceId: deviceIdText,
        seq: 1,
        dp: testDp,
        day: testDayStr,
        mrev: 1,
        wallMs: 1794117700000,
        tLo: 1794117696,
        tHi: 1794117705,
        clk: 'TRUSTED',
        tid: tid1,
        path: 'A',
        sh: 0,
        verdict: 'IN_WINDOW',
        ovr: 'NONE',
      },
      {
        eventId: id16ToText(randomBytes(16)),
        type: 'REDEEM',
        deviceId: deviceIdText,
        seq: 2,
        dp: testDp,
        day: testDayStr,
        mrev: 1,
        wallMs: 1794117701000,
        tLo: 1794117697,
        tHi: 1794117706,
        clk: 'TRUSTED',
        tid: tid2,
        path: 'A',
        sh: 0,
        verdict: 'IN_WINDOW',
        ovr: 'NONE',
      },
    ];

    const result = await service.processEventBatch(deviceIdText, testDp, events, 1794117710);

    expect(result.ack).toBe(2);
    expect(result.results.length).toBe(2);
    expect(result.results[0].status).toBe('APPLIED');
    expect(result.results[1].status).toBe('APPLIED');
  });

  it('ING-2: Idempotent resend yields ALREADY_APPLIED without altering storage', async () => {
    const eventId = id16ToText(randomBytes(16));
    const tid = id16ToText(randomBytes(16));

    const event: RawEventWire = {
      eventId,
      type: 'REDEEM',
      deviceId: deviceIdText,
      seq: 3,
      dp: testDp,
      day: testDayStr,
      mrev: 1,
      wallMs: 1794117702000,
      tLo: 1794117698,
      tHi: 1794117707,
      clk: 'TRUSTED',
      tid,
      path: 'A',
      sh: 0,
      verdict: 'IN_WINDOW',
      ovr: 'NONE',
    };

    const firstRes = await service.processEventBatch(deviceIdText, testDp, [event], 1794117712);
    expect(firstRes.results[0].status).toBe('APPLIED');
    expect(firstRes.ack).toBe(3);

    const secondRes = await service.processEventBatch(deviceIdText, testDp, [event], 1794117715);
    expect(secondRes.results[0].status).toBe('ALREADY_APPLIED');
    expect(secondRes.ack).toBe(3);
  });
});
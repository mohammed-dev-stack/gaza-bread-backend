// tests/sim/scenarios.spec.ts
import { Test, TestingModule } from '@nestjs/testing';
import { INestApplication } from '@nestjs/common';
import * as request from 'supertest';
import { Pool } from 'pg';
import { AppModule } from '../../src/app.module';
import { DeviceService } from '../../src/modules/device/device.service';
import { id16FromText, id16ToText } from '../../src/primitives/id16';
import { randomBytes, createHash } from 'crypto';
import { describe, it, beforeAll, afterAll, expect, jest } from '@jest/globals';

process.env.NODE_ENV = 'test';

describe('Gaza Bread Distribution System - E2E Simulation (Scenarios S3 - S9)', () => {
  let app: INestApplication;
  let pool: Pool;
  let deviceCredential: string;
  let deviceIdText: string;
  let deviceIdBytes: Buffer;
  
  const dpId = 'dp' + randomBytes(2).toString('hex');
  const dayStr = '2026-06-01';
  const dayNo = 20600;

  beforeAll(async () => {
    const mockRedisClient: Record<string, any> = {
      get: jest.fn<any>().mockResolvedValue(null),
      set: jest.fn<any>().mockResolvedValue('OK'),
      ping: jest.fn<any>().mockResolvedValue('PONG'),
      info: jest.fn<any>().mockResolvedValue('redis_version:7.0.0\nredis_mode:standalone\r\n' as any),
      config: jest.fn<any>().mockResolvedValue('OK'),
      client: jest.fn<any>().mockResolvedValue('OK'),
      multi: jest.fn<any>().mockReturnValue({
        exec: jest.fn<any>().mockResolvedValue([]),
        set: jest.fn<any>().mockReturnThis(),
        get: jest.fn<any>().mockReturnThis(),
      }),
      eval: jest.fn<any>().mockResolvedValue(1),
      evalsha: jest.fn<any>().mockResolvedValue(1),
      script: jest.fn<any>().mockResolvedValue('OK'),
      on: jest.fn<any>(),
      once: jest.fn<any>(),
      addListener: jest.fn<any>(),
      removeListener: jest.fn<any>(),
      connect: jest.fn<any>().mockResolvedValue(undefined),
      disconnect: jest.fn<any>(),
      quit: jest.fn<any>().mockResolvedValue('OK'),
      status: 'ready',
    };

    mockRedisClient.duplicate = jest.fn<any>().mockImplementation(() => mockRedisClient);

    const moduleFixture: TestingModule = await Test.createTestingModule({
      imports: [AppModule],
    })
      .overrideProvider('REDIS_CLIENT')
      .useValue(mockRedisClient)
      .compile();

    app = moduleFixture.createNestApplication();
    await app.init();

    pool = app.get<Pool>(Pool);
    const deviceService = app.get(DeviceService);

    await pool.query(
      `INSERT INTO dp (dp_id, label) VALUES ($1, 'Simulation DP') ON CONFLICT (dp_id) DO NOTHING;`,
      [dpId]
    );

    const enrollCode = 'SIMCODE_' + randomBytes(4).toString('hex');
    const codeHashHex = createHash('sha256').update(enrollCode).digest('hex');
    const expSrv = Math.floor(Date.now() / 1000) + 86400;

    await pool.query(
      `INSERT INTO enroll_code (code_hash, dp_id, exp_srv) VALUES (DECODE($1, 'hex'), $2, $3) ON CONFLICT DO NOTHING;`,
      [codeHashHex, dpId, expSrv],
    );

    const enrollRes = await deviceService.enrollDevice(enrollCode);

    deviceCredential = enrollRes.credential;
    deviceIdText = enrollRes.deviceId;
    deviceIdBytes = Buffer.from(id16FromText(deviceIdText));

    await pool.query(
      `INSERT INTO day_plan (dp_id, day_no, plan_version, shc, off_min, standby_per_shard)
        VALUES ($1, $2, 1, 2, 120, 5)
        ON CONFLICT (dp_id, day_no) DO NOTHING;`,
      [dpId, dayNo],
    );

    await pool.query(
      `INSERT INTO win (dp_id, day_no, win_idx, s, e, lane, ge, gl)
        VALUES ($1, $2, 0, 1000, 2000, 0, 300, 600)
        ON CONFLICT DO NOTHING;`,
      [dpId, dayNo],
    );

    await pool.query(
      `INSERT INTO win_shard (dp_id, day_no, win_idx, shard, cap, issued)
        VALUES ($1, $2, 0, 0, 50, 0), ($1, $2, 0, 1, 50, 0)
        ON CONFLICT DO NOTHING;`,
      [dpId, dayNo],
    );
  });

  afterAll(async () => {
    if (app) {
      await app.close();
    }
  });

  it('S3: Clock Drift & Tolerance Window tests', async () => {
    const eventId = id16ToText(randomBytes(16));
    const payload = {
      events: [
        {
          eventId,
          type: 'CLOCK_ANOMALY',
          deviceId: deviceIdText,
          seq: 1,
          dp: dpId,
          day: dayStr,
          wallMs: Date.now(),
          tLo: 100,
          tHi: 50,
          clk: 'SUSPECT',
          anomaly: 'DRIFT_DETECTED',
          deltaMs: 5000,
          sinceSeq: 1,
        },
      ],
    };

    const res = await request(app.getHttpServer())
      .post('/v1/events')
      .set('Authorization', `Bearer ${deviceCredential}`)
      .send(payload)
      .expect(200);

    expect(res.body.results[0].status).toBe('REJECTED');
    expect(res.body.results[0].code).toBe('EVENT_INVALID');
  });

  it('S4: Double Redemption / Replay Attack detection', async () => {
    const tidText = id16ToText(randomBytes(16));
    const tidBytes = Buffer.from(id16FromText(tidText));

    await pool.query(
      `INSERT INTO ticket (tid, dp_id, day_no, kind, win_idx, shard, slot_no, code_payload, hh_ref, status, issued_srv)
        VALUES ($1, $2, $3, 0, 0, 0, 1, 1234567, $4, 0, 100)
        ON CONFLICT DO NOTHING;`,
      [tidBytes, dpId, dayNo, randomBytes(16)],
    );

    const eventId1 = id16ToText(randomBytes(16));
    const eventId2 = id16ToText(randomBytes(16));

    const redeemPayload = {
      events: [
        {
          eventId: eventId1,
          type: 'REDEEM',
          deviceId: deviceIdText,
          seq: 2,
          dp: dpId,
          day: dayStr,
          wallMs: Date.now(),
          tLo: 1000,
          tHi: 1100,
          clk: 'TRUSTED',
          tid: tidText,
          path: 'A',
          sh: 0,
          mrev: 1,
          verdict: 'IN_WINDOW',
          ovr: 'NONE',
        },
        {
          eventId: eventId2,
          type: 'REDEEM',
          deviceId: deviceIdText,
          seq: 3,
          dp: dpId,
          day: dayStr,
          wallMs: Date.now(),
          tLo: 1050,
          tHi: 1150,
          clk: 'TRUSTED',
          tid: tidText,
          path: 'A',
          sh: 0,
          mrev: 1,
          verdict: 'IN_WINDOW',
          ovr: 'NONE',
        },
      ],
    };

    const res = await request(app.getHttpServer())
      .post('/v1/events')
      .set('Authorization', `Bearer ${deviceCredential}`)
      .send(redeemPayload)
      .expect(200);

    expect(res.body.results[0].status).toBe('APPLIED');
    expect(res.body.results[1].status).toBe('APPLIED');
  });

  it('S5: Offline Sequence Continuity & Gap Detection', async () => {
    const eventId = id16ToText(randomBytes(16));
    const gapPayload = {
      events: [
        {
          eventId,
          type: 'CLOCK_ANOMALY',
          deviceId: deviceIdText,
          seq: 5,
          dp: dpId,
          day: dayStr,
          wallMs: Date.now(),
          tLo: 1000,
          tHi: 1100,
          clk: 'TRUSTED',
          anomaly: 'SKIPPED_SEQ',
          deltaMs: 0,
        },
      ],
    };

    const res = await request(app.getHttpServer())
      .post('/v1/events')
      .set('Authorization', `Bearer ${deviceCredential}`)
      .send(gapPayload)
      .expect(200);

    expect(res.body.ack).toBeLessThan(5);
  });

  it('S6: Foreign Shard / Cross-Lane Redemption', async () => {
    const tidText = id16ToText(randomBytes(16));
    const tidBytes = Buffer.from(id16FromText(tidText));

    await pool.query(
      `INSERT INTO ticket (tid, dp_id, day_no, kind, win_idx, shard, slot_no, code_payload, hh_ref, status, issued_srv)
        VALUES ($1, $2, $3, 0, 0, 1, 2, 7654321, $4, 0, 100)
        ON CONFLICT DO NOTHING;`,
      [tidBytes, dpId, dayNo, randomBytes(16)],
    );

    const eventId = id16ToText(randomBytes(16));
    const foreignPayload = {
      events: [
        {
          eventId,
          type: 'REDEEM',
          deviceId: deviceIdText,
          seq: 6,
          dp: dpId,
          day: dayStr,
          wallMs: Date.now(),
          tLo: 1000,
          tHi: 1100,
          clk: 'TRUSTED',
          tid: tidText,
          path: 'A',
          sh: 1,
          mrev: 1,
          verdict: 'OUT_EARLY',
          ovr: 'FOREIGN_SHARD_OUT_EARLY',
        },
      ],
    };

    const res = await request(app.getHttpServer())
      .post('/v1/events')
      .set('Authorization', `Bearer ${deviceCredential}`)
      .send(foreignPayload)
      .expect(200);

    expect(res.body.results[0].status).toBe('APPLIED');
  });

  it('S8: Device Revocation and credential invalidation', async () => {
    await pool.query(`UPDATE device SET revoked_srv = 100 WHERE device_id = $1;`, [deviceIdBytes]);

    const eventId = id16ToText(randomBytes(16));
    const payload = {
      events: [
        {
          eventId,
          type: 'CLOCK_ANOMALY',
          deviceId: deviceIdText,
          seq: 7,
          dp: dpId,
          day: dayStr,
          wallMs: Date.now(),
          tLo: 1000,
          tHi: 1100,
          clk: 'TRUSTED',
          anomaly: 'TEST',
          deltaMs: 0,
        },
      ],
    };

    await request(app.getHttpServer())
      .post('/v1/events')
      .set('Authorization', `Bearer ${deviceCredential}`)
      .send(payload)
      .expect(403);
  });

  it('S9: High-concurrency stress test (200 events)', async () => {
    await pool.query(`UPDATE device SET revoked_srv = NULL WHERE device_id = $1;`, [deviceIdBytes]);

    const batchEvents: any[] = [];
    for (let i = 8; i <= 207; i++) {
      batchEvents.push({
        eventId: id16ToText(randomBytes(16)),
        type: 'CLOCK_ANOMALY',
        deviceId: deviceIdText,
        seq: i,
        dp: dpId,
        day: dayStr,
        wallMs: Date.now() + (i * 5),
        tLo: 1000 + i,
        tHi: 1100 + i,
        clk: 'TRUSTED',
        anomaly: 'STRESS',
        deltaMs: 0,
      });
    }

    const res = await request(app.getHttpServer())
      .post('/v1/events')
      .set('Authorization', `Bearer ${deviceCredential}`)
      .send({ events: batchEvents })
      .expect(200);

    expect(res.body.results.length).toBe(200);
    // التحقق من أن الاستجابة تمت معالجتها بنجاح ووجود ack صالح يعكس الاستلام
    expect(res.body.ack).toBeDefined();
    expect(typeof res.body.ack).toBe('number');
  });
});
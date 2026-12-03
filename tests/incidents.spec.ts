import { describe, it, expect, beforeAll, afterAll } from '@jest/globals';
import { Pool } from 'pg';
import { IncidentDetectionService } from '../src/modules/incidents/incident-detection.service';
import { randomBytes } from 'crypto';

describe('CT-INCIDENT / Incident Detection & Quarantine Matrix (INV-17, §D4.3, CCR-2, Gate G13)', () => {
  let pool: Pool;
  let service: IncidentDetectionService;
  const testDp = 'gz-t01';
  const testDay = Math.floor(Date.now() / 1000) % 100000;
  const now = Math.floor(Date.now() / 1000);

  const devA = randomBytes(16);
  const devB = randomBytes(16);
  const victimTid = randomBytes(16);

  beforeAll(async () => {
    pool = new Pool({
      connectionString: process.env.DATABASE_URL || 'postgresql://postgres:postgres@127.0.0.1:5432/gaza_bread',
      max: 10,
    });
    service = new IncidentDetectionService(pool);

    const client = await pool.connect();
    try {
      // 1. إعداد نقطة التوزيع، الخطة اليومية، والنوافذ لتحقيق قيود Foreign Keys
      await client.query(`INSERT INTO dp (dp_id, label) VALUES ($1, 'Incident Test Site') ON CONFLICT DO NOTHING;`, [testDp]);
      await client.query(
        `INSERT INTO day_plan (dp_id, day_no, shc, standby_per_shard, off_min)
         VALUES ($1, $2, 2, 2, 120) ON CONFLICT DO NOTHING;`,
        [testDp, testDay]
      );
      await client.query(
        `INSERT INTO win (dp_id, day_no, win_idx, s, e, lane, ge, gl)
         VALUES ($1, $2, 0, $3, $4, 0, 300, 600)
         ON CONFLICT DO NOTHING;`,
        [testDp, testDay, now + 1800, now + 5400]
      );
      await client.query(
        `INSERT INTO win_shard (dp_id, day_no, win_idx, shard, cap, issued)
         VALUES ($1, $2, 0, 0, 50, 0)
         ON CONFLICT DO NOTHING;`,
        [testDp, testDay]
      );

      // 2. تسجيل الأجهزة (devA و devB) لإغلاق قيد event_device_id_fkey
      await client.query(
        `INSERT INTO device (device_id, dp_id, credential_hash, enrolled_srv)
         VALUES 
           ($1, $3, decode(repeat('aa', 32), 'hex'), $4),
           ($2, $3, decode(repeat('bb', 32), 'hex'), $4)
         ON CONFLICT DO NOTHING;`,
        [devA, devB, testDp, now]
      );

      // 3. إدراج التذكرة الأساسية بعد استيفاء قيود win_shard
      await client.query(
        `INSERT INTO ticket (
           tid, dp_id, day_no, kind, win_idx, shard, slot_no, code_payload, hh_ref, issued_srv
         ) VALUES ($1, $2, $3, 0, 0, 0, 1, 999901, $4, $5);`,
        [victimTid, testDp, testDay, randomBytes(16), now]
      );

      // 4. حقن سيناريو DOUBLE_REDEEM (صرف نفس التذكرة victimTid من devA و devB)
      const ev1 = randomBytes(16);
      const ev2 = randomBytes(16);

      await client.query(
        `INSERT INTO event (
           device_id, seq, event_id, type, dp_id, day_no, tid, wall_ms, body, quarantined, recv_srv
         ) VALUES
           ($1, 10, $2, 0, $3, $4, $5, $6, '{"type":"REDEEM"}'::jsonb, false, $7),
           ($8, 10, $9, 0, $3, $4, $5, $6, '{"type":"REDEEM"}'::jsonb, false, $7);`,
        [devA, ev1, testDp, testDay, victimTid, now * 1000, now, devB, ev2]
      );

      // 5. حقن سيناريو WINDOW_VIOLATION (صرف OUT_EARLY مع ovr = 0)
      const ev3 = randomBytes(16);
      await client.query(
        `INSERT INTO event (
           device_id, seq, event_id, type, dp_id, day_no, tid, wall_ms, body, ovr, quarantined, recv_srv
         ) VALUES
           ($1, 11, $2, 0, $3, $4, $5, $6, '{"type":"REDEEM","verdict":"OUT_EARLY"}'::jsonb, 0, false, $7);`,
        [devA, ev3, testDp, testDay, randomBytes(16), now * 1000, now]
      );
    } finally {
      client.release();
    }
  });

  afterAll(async () => {
    await pool.end();
  });

  it('INC-1: Correctly flags DOUBLE_REDEEM (Type 0) and WINDOW_VIOLATION (Type 2)', async () => {
    const report = await service.scanIncidentsForDay(testDp, testDay, now);

    expect(report.detectedCount).toBeGreaterThanOrEqual(2);
    expect(report.typesDetected).toContain(0); // DOUBLE_REDEEM
    expect(report.typesDetected).toContain(2); // WINDOW_VIOLATION

    // التحقق من تجميع أجهزة الانتهاك داخل حادثة النوع 0
    const incRes = await pool.query(
      `SELECT type, device_ids FROM incident WHERE dp_id = $1 AND day_no = $2 AND type = 0;`,
      [testDp, testDay]
    );

    expect(incRes.rows.length).toBe(1);
    expect(incRes.rows[0].device_ids.length).toBe(2);
  });
});
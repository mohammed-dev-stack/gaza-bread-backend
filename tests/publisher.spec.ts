// tests/publisher.spec.ts
import { describe, it, expect, beforeAll, afterAll, jest } from '@jest/globals';
import { Pool } from 'pg';
import { PublisherWorker } from '../src/modules/publisher/publisher.worker';
import { KmsSignerService } from '../src/modules/crypto/kms-signer.service';
import { decode } from '../src/primitives/cbor-d1';
import { randomBytes } from 'crypto';

// ─────────────────────────────────────────────────────────────────────────────
// KMS test fixtures (per Contract v1 §C6 / KmsSignerService.initKeys):
//   t0: nbf = 1794000000, exp = 1794300000, ACTIVE
//   t2: nbf = 1794200000, exp = 1794500000, ACTIVE
//   t1: REVOKED
//
// Day 20765 = 2026-11-08 (UTC start = 1794096000).
// With off_min = 120:
//   dayEndS = 20765*86400 - 120*60 + 86400 = 1794163200
//   exp     = dayEndS + 86400             = 1794259200
//
// chk_manifest_lifetime (B4 / INV-22 / AM-15):  exp - gen <= 129600
//   => 1794259200 - gen <= 129600
//   => gen >= 1794133600
//
// FIXED_NOW_S = 1794153600 (2026-11-08 12:00:00 UTC):
//   - inside t0 ACTIVE window [1794000000, 1794300000]  ✓
//   - exp - gen = 86400 <= 129600                       ✓
//   - all windows fall inside day 20765                 ✓
// ─────────────────────────────────────────────────────────────────────────────
const FIXED_NOW_S = 1794153600;
const FIXED_NOW_MS = FIXED_NOW_S * 1000;

describe('CT-BUDGET & CT-GEN / Manifest Publisher (INV-20, INV-22, §C4, Gate G6)', () => {
  let pool: Pool;
  let kmsSigner: KmsSignerService;
  let publisher: PublisherWorker;
  const testDp = 'gz-t01';
  const testDay = 20765; // 2026-11-08 — matches KMS t0 window + exp budget

  let dateNowSpy: { mockRestore: () => void };

  beforeAll(async () => {
    // Freeze wall time so PublisherWorker.gen lands inside KMS t0's validity window.
    // This is the ONLY way to align the publisher's internal Date.now() with the
    // deterministic test fixtures of KmsSignerService (§C6).
    dateNowSpy = jest.spyOn(Date, 'now').mockReturnValue(FIXED_NOW_MS);

    pool = new Pool({
      connectionString:
        process.env.DATABASE_URL ||
        'postgresql://postgres:postgres@127.0.0.1:5432/gaza_bread',
      max: 10,
    });
    kmsSigner = new KmsSignerService();
    publisher = new PublisherWorker(pool, kmsSigner);

    const client = await pool.connect();
    try {
      // 1. Full cleanup (safe: guards.sql append-only triggers are NOT installed
      //    in this test DB; the only observed failure is NO_ACTIVE_KEY).
      await client.query(
        `TRUNCATE TABLE ticket, manifest_rev, win_shard, win, day_plan, dp CASCADE;`
      );

      // 2. Use the fixed frozen timestamp everywhere the row is created.
      const now = FIXED_NOW_S;
      const w0_s = now + 1800;
      const w0_e = now + 5400;
      const w1_s = now + 5400;
      const w1_e = now + 9000;
      // AM-25: at_srv = w.e + w.gl + 600, exactly.
      const standbyAtSrv = w0_e + 1200; // = w0_e + 600 + 600

      // 3. Site + plan + windows + shards
      await client.query(
        `INSERT INTO dp (dp_id, label) VALUES ($1, 'Budget Site') ON CONFLICT (dp_id) DO NOTHING;`,
        [testDp]
      );
      await client.query(
        `INSERT INTO day_plan (dp_id, day_no, shc, standby_per_shard, off_min)
         VALUES ($1, $2, 2, 25, 120) ON CONFLICT (dp_id, day_no) DO NOTHING;`,
        [testDp, testDay]
      );
      await client.query(
        `INSERT INTO win (dp_id, day_no, win_idx, s, e, lane, ge, gl)
         VALUES ($1, $2, 0, $3, $4, 0, 300, 600),
                ($1, $2, 1, $5, $6, 1, 300, 600)
         ON CONFLICT (dp_id, day_no, win_idx) DO NOTHING;`,
        [testDp, testDay, w0_s, w0_e, w1_s, w1_e]
      );
      await client.query(
        `INSERT INTO win_shard (dp_id, day_no, win_idx, shard, cap, issued)
         VALUES ($1, $2, 0, 0, 250, 0),
                ($1, $2, 0, 1, 250, 0),
                ($1, $2, 1, 0, 50, 0),
                ($1, $2, 1, 1, 50, 0)
         ON CONFLICT (dp_id, day_no, win_idx, shard) DO NOTHING;`,
        [testDp, testDay]
      );

      // 4. 500 PRIMARY tickets (kind=0, win_idx=0, 250 per shard)
      for (let i = 0; i < 500; i++) {
        const shard = i % 2;
        const slot = Math.floor(i / 2) + 1;
        await client.query(
          `INSERT INTO ticket (
             tid, dp_id, day_no, kind, win_idx, shard, slot_no,
             code_payload, hh_ref, issued_srv
           ) VALUES ($1, $2, $3, 0, 0, $4, $5, $6, $7, $8);`,
          [
            randomBytes(16),
            testDp,
            testDay,
            shard,
            slot,
            1000000 + i,
            randomBytes(16),
            now,
          ]
        );
      }

      // 5. 50 STANDBY tickets (kind=1, win_idx=0, 25 per shard, at_srv = w0.e + gl + 600)
      for (let i = 0; i < 50; i++) {
        const shard = i % 2;
        const rank = Math.floor(i / 2) + 1;
        await client.query(
          `INSERT INTO ticket (
             tid, dp_id, day_no, kind, win_idx, shard, rank, at_srv,
             code_payload, hh_ref, issued_srv
           ) VALUES ($1, $2, $3, 1, 0, $4, $5, $6, $7, $8, $9);`,
          [
            randomBytes(16),
            testDp,
            testDay,
            shard,
            rank,
            standbyAtSrv,
            2000000 + i,
            randomBytes(16),
            now,
          ]
        );
      }
    } finally {
      client.release();
    }
  });

  afterAll(async () => {
    dateNowSpy.mockRestore();
    await pool.end();
  });

  it(
    'CT-BUDGET: 500 primary + 50 standby manifest compresses to <= 40960 bytes (INV-20, Gate G6)',
    async () => {
      const result = await publisher.publishManifest(testDp, testDay);

      // Rev 1 on a freshly truncated DB
      expect(result.rev).toBe(1);

      // gen MUST equal the frozen wall clock used by KMS t0
      expect(result.gen).toBe(FIXED_NOW_S);

      // INV-20 / Gate G6: gzip-9 budget
      expect(result.gzBytes).toBeLessThanOrEqual(40960);
      expect(result.sha256).toMatch(/^[0-9a-f]{64}$/);

      const res = await pool.query(
        `SELECT gz_len, envelope FROM manifest_rev
         WHERE dp_id = $1 AND day_no = $2 AND rev = 1;`,
        [testDp, testDay]
      );

      expect(res.rows.length).toBe(1);
      expect(res.rows[0].gz_len).toBe(result.gzBytes);

      // §7.2 Signed envelope: [ver, kid, payload, sig]
      const decodedEnv = decode(res.rows[0].envelope) as unknown[];
      expect(decodedEnv[0]).toBe(1);

      // kid MUST be the ACTIVE key returned by KMS at result.gen
      const expectedKey = await kmsSigner.getActiveKey(result.gen);
      expect(expectedKey.kid).toBe('t0'); // sanity anchor: t0 is the only ACTIVE key in range
      expect(decodedEnv[1]).toBe(expectedKey.kid);

      // §7.3 Ed25519 signature: exactly 64 bytes
      const sig = decodedEnv[3];
      expect(sig instanceof Uint8Array || Buffer.isBuffer(sig)).toBe(true);
      expect((sig as Uint8Array).length).toBe(64);
    },
    35000
  );
});
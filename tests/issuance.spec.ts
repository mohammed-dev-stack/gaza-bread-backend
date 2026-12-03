import { describe, it, expect, beforeAll, afterAll } from '@jest/globals';
import { Pool } from 'pg';
import { AtomicIssuanceService } from '../src/modules/allocation/atomic-issuance.service';
import { id16ToText } from '../src/primitives/id16';
import { randomBytes } from 'crypto';

describe('CT-DB / Concurrency & Capacity Invariants (INV-1, INV-2, DB-1, DB-2, DB-3, DB-12)', () => {
  let pool: Pool;
  let service: AtomicIssuanceService;
  const testDay = 20790 + Math.floor(Math.random() * 500);

  beforeAll(async () => {
    pool = new Pool({
      connectionString: process.env.DATABASE_URL || 'postgresql://postgres:postgres@127.0.0.1:5432/gaza_bread',
      max: 50,
    });
    service = new AtomicIssuanceService(pool);

    const client = await pool.connect();
    try {
      await client.query(`INSERT INTO dp (dp_id, label) VALUES ('gz-t01', 'Test Site') ON CONFLICT DO NOTHING;`);
      await client.query(
        `INSERT INTO day_plan (dp_id, day_no, shc, standby_per_shard, off_min)
         VALUES ('gz-t01', $1, 2, 2, 120) ON CONFLICT DO NOTHING;`,
        [testDay]
      );
      await client.query(
        `INSERT INTO win (dp_id, day_no, win_idx, s, e, lane, ge, gl)
         VALUES ('gz-t01', $1, 0, 1794117600, 1794121200, 0, 300, 600) ON CONFLICT DO NOTHING;`,
        [testDay]
      );
      await client.query(
        `INSERT INTO win_shard (dp_id, day_no, win_idx, shard, cap, issued)
         VALUES ('gz-t01', $1, 0, 0, 50, 0)
         ON CONFLICT (dp_id, day_no, win_idx, shard) DO UPDATE SET cap = 50, issued = 0;`,
        [testDay]
      );
    } finally {
      client.release();
    }
  });

  afterAll(async () => {
    await pool.end();
  });

  it('DB-1: 100 concurrent requests on cap 50 yield exactly 50 successes and 50 FULL (INV-1)', async () => {
    const promises = Array.from({ length: 100 }).map(async () => {
      const hhRef = id16ToText(randomBytes(16));
      return service.issuePrimary(hhRef, 'gz-t01', testDay, 0, 0);
    });

    const results = await Promise.all(promises);
    const successes = results.filter((r) => r.ok && !r.existing);
    const fulls = results.filter((r) => !r.ok && r.reason === 'FULL');

    expect(successes.length).toBe(50);
    expect(fulls.length).toBe(50);

    const countRes = await pool.query(
      `SELECT issued FROM win_shard WHERE dp_id = 'gz-t01' AND day_no = $1 AND win_idx = 0 AND shard = 0;`,
      [testDay]
    );
    expect(countRes.rows[0].issued).toBe(50);
  }, 30000);

  it('DB-12: 25 concurrent issuance requests for the same household return identical tid (INV-2)', async () => {
    const singleHh = id16ToText(randomBytes(16));

    await pool.query(
      `INSERT INTO win_shard (dp_id, day_no, win_idx, shard, cap, issued)
       VALUES ('gz-t01', $1, 0, 1, 50, 0)
       ON CONFLICT (dp_id, day_no, win_idx, shard) DO UPDATE SET cap = 50, issued = 0;`,
      [testDay]
    );

    const promises = Array.from({ length: 25 }).map(() =>
      service.issuePrimary(singleHh, 'gz-t01', testDay, 0, 1)
    );

    const results = await Promise.all(promises);
    const successful = results.filter((r) => r.ok);
    expect(successful.length).toBe(25);

    const uniqueTids = new Set(results.map((r) => r.tid));
    expect(uniqueTids.size).toBe(1);

    const freshMint = results.filter((r) => r.existing === false);
    expect(freshMint.length).toBe(1);
  }, 20000);
});
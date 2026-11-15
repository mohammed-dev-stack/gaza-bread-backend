import { Pool } from 'pg';
import * as dotenv from 'dotenv';

dotenv.config();

async function seed() {
  const pool = new Pool({
    connectionString: process.env.DATABASE_URL || 'postgres://postgres:postgres@localhost:5432/gaza_bread',
  });

  try {
    console.log('Seeding manifest rev...');
    await pool.query(`
      INSERT INTO manifest_rev (dp_id, day_no, rev, gen, exp, kid, envelope, gz, sha256, gz_len)
      VALUES (
        'dp01', 
        20770, 
        7, 
        1794570000, 
        1794656400, 
        'kid-01', 
        '\\x01'::bytea, 
        E'\\x01'::bytea, 
        decode('0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef', 'hex'), 
        100
      )
      ON CONFLICT DO NOTHING;
    `);
    console.log('Manifest seeded successfully.');
  } catch (err) {
    console.error('Seeding error:', err);
  } finally {
    await pool.end();
  }
}

seed();
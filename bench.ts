import { Pool } from 'pg';
import * as zlib from 'zlib';
import { decode } from './src/primitives/cbor-d1';

async function run() {
  const p = new Pool({
    connectionString: process.env.DATABASE_URL || 'postgresql://postgres:postgres@127.0.0.1:5433/postgres'
  });
  
  try {
    const res = await p.query('SELECT envelope, gz_len FROM manifest_rev ORDER BY day_no DESC LIMIT 1;');
    if (!res.rows.length) {
      console.log('No manifest found in manifest_rev.');
      return;
    }

    const env: Buffer = res.rows[0].envelope;
    const gzLen: number = res.rows[0].gz_len;

    const decoded = decode(env);
    
    // تحويل البايتات إلى Hex لتمثيل JSON واقعي ونظيف
    const replacer = (_key: string, value: any) => {
      if (value && value.type === 'Buffer' && Array.isArray(value.data)) {
        return Buffer.from(value.data).toString('hex');
      }
      if (value instanceof Uint8Array || Buffer.isBuffer(value)) {
        return Buffer.from(value).toString('hex');
      }
      return value;
    };

    const jsonStr = JSON.stringify(decoded, replacer);
    const jsonBuf = Buffer.from(jsonStr);
    const jsonGz = zlib.gzipSync(jsonBuf, { level: 9 });

    console.log('\n================ MANIFEST BENCHMARK (INV-20 / GATE G6) ================');
    console.log(' FORMAT                 | RAW BYTES    | GZIP (L9)    | BUDGET USAGE');
    console.log('------------------------+--------------+--------------+-------------');
    console.log(' JSON Equivalent        | ' + String(jsonBuf.length).padEnd(12) + ' | ' + String(jsonGz.length).padEnd(12) + ' | ' + ((jsonGz.length / 40960) * 100).toFixed(1) + '%');
    console.log(' CBOR-D1 (Production)   | ' + String(env.length).padEnd(12) + ' | ' + String(gzLen).padEnd(12) + ' | ' + ((gzLen / 40960) * 100).toFixed(1) + '%');
    console.log('======================================================================');
    console.log(' * HARD BUDGET CEILING : 40,960 bytes (Enforced via CI integration tests)');
    console.log(' * SIGNATURE ALGORITHM : Ed25519 (Noble) [64 bytes]');
    console.log(' * DECOMPRESSION GUARD : Max 64KB uncompressed buffer on field POS\n');
  } catch (err) {
    console.error('Error running benchmark:', err);
  } finally {
    await p.end();
  }
}

run();

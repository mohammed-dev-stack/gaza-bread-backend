import {
  Injectable,
  ConflictException,
  BadRequestException,
} from '@nestjs/common';
import { Pool, PoolClient } from 'pg';
import { createHash, randomBytes } from 'crypto';
import { id16ToText } from '../../primitives/id16';
import { EnrollResponse } from './dto/device.dto';

@Injectable()
export class DeviceService {
  constructor(private readonly pool: Pool) {}

  getAuthoritativeTimeS(): number {
    return Math.floor(Date.now() / 1000);
  }

  async enrollDevice(enrollCode: string): Promise<EnrollResponse> {
    const client: PoolClient = await this.pool.connect();
    try {
      await client.query('BEGIN TRANSACTION ISOLATION LEVEL READ COMMITTED;');

      const codeHash = createHash('sha256').update(enrollCode).digest();
      const srvNow = this.getAuthoritativeTimeS();

      const codeRes = await client.query(
        `SELECT code_hash, dp_id, exp_srv, used_by, used_srv 
         FROM enroll_code 
         WHERE code_hash = $1 
         FOR UPDATE;`,
        [codeHash],
      );

      if (codeRes.rows.length === 0) {
        await client.query('ROLLBACK;');
        throw new BadRequestException({
          code: 'ENROLL_CODE_INVALID',
          msgKey: 'err.enroll_code_invalid',
          params: {},
        });
      }

      const row = codeRes.rows[0];
      if (row.used_by !== null) {
        await client.query('ROLLBACK;');
        throw new ConflictException({
          code: 'ENROLL_CODE_USED',
          msgKey: 'err.enroll_code_used',
          params: {},
        });
      }

      if (srvNow > Number(row.exp_srv)) {
        await client.query('ROLLBACK;');
        throw new BadRequestException({
          code: 'ENROLL_CODE_INVALID',
          msgKey: 'err.enroll_code_invalid',
          params: { reason: 'EXPIRED' },
        });
      }

      const deviceIdBytes = randomBytes(16);
      const rawCredential = randomBytes(32);
      const credentialBase64Url = rawCredential.toString('base64url');
      const credentialHash = createHash('sha256').update(rawCredential).digest();

      await client.query(
        `INSERT INTO device (device_id, dp_id, credential_hash, enrolled_srv)
         VALUES ($1, $2, $3, $4);`,
        [deviceIdBytes, row.dp_id, credentialHash, srvNow],
      );

      await client.query(
        `UPDATE enroll_code 
         SET used_by = $1, used_srv = $2 
         WHERE code_hash = $3;`,
        [deviceIdBytes, srvNow, codeHash],
      );

      await client.query('COMMIT;');

      return {
        deviceId: id16ToText(deviceIdBytes),
        dp: row.dp_id,
        credential: credentialBase64Url,
        srv: srvNow,
      };
    } catch (err) {
      await client.query('ROLLBACK;');
      throw err;
    } finally {
      client.release();
    }
  }

  async getLatestKeyring(): Promise<{ seq: number; envelope: Buffer } | null> {
    const res = await this.pool.query(
      `SELECT seq, envelope 
       FROM keyring_pub 
       ORDER BY seq DESC 
       LIMIT 1;`,
    );

    if (res.rows.length === 0) return null;

    return {
      seq: res.rows[0].seq,
      envelope: res.rows[0].envelope,
    };
  }
}

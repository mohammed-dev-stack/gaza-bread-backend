// backend/src/modules/allocation/atomic-issuance.service.ts
import { Injectable } from '@nestjs/common';
import { Pool, PoolClient } from 'pg';
import { randomBytes } from 'crypto';
import { randPayload, dammCheck } from '../../primitives/code';
import { id16FromText, id16ToText } from '../../primitives/id16';

export interface IssuePrimaryResult {
  ok: boolean;
  tid?: string;
  code?: string;
  existing?: boolean;
  reason?: 'FULL' | 'NOT_ELIGIBLE' | 'PLAN_UNPUBLISHABLE';
}

@Injectable()
export class AtomicIssuanceService {
  constructor(private readonly pool: Pool) {}

  async issuePrimary(
    hhRefText: string,
    dpId: string,
    dayNo: number,
    winIdx: number,
    shard: number
  ): Promise<IssuePrimaryResult> {
    const hhRefBytes = Buffer.from(id16FromText(hhRefText));

    for (let retry = 0; retry < 3; retry++) {
      const client: PoolClient = await this.pool.connect();
      try {
        await client.query('BEGIN;');

        // 0. فحص وجود تذكرة مسبقة لنفس الأسرة في نفس اليوم (INV-2 / AM-60)
        const existingRes = await client.query(
          `SELECT tid, code_payload FROM ticket WHERE hh_ref = $1 AND day_no = $2;`,
          [hhRefBytes, dayNo]
        );

        if (existingRes.rows.length > 0) {
          await client.query('COMMIT;');
          const row = existingRes.rows[0];
          const payloadStr = String(row.code_payload).padStart(7, '0');
          const code = `${payloadStr}${dammCheck(payloadStr)}`;
          return {
            ok: true,
            tid: id16ToText(row.tid),
            code,
            existing: true,
          };
        }

        // 1. حجز خانة بالصرف الذري مع القفل عبر FOR UPDATE (INV-1)
        const updateRes = await client.query(
          `UPDATE win_shard 
           SET issued = issued + 1
           WHERE dp_id = $1 AND day_no = $2 AND win_idx = $3 AND shard = $4 AND issued < cap
           RETURNING issued;`,
          [dpId, dayNo, winIdx, shard]
        );

        if (updateRes.rows.length === 0) {
          await client.query('ROLLBACK;');
          return { ok: false, reason: 'FULL' };
        }

        const slotNo = updateRes.rows[0].issued;
        const srvNow = Math.floor(Date.now() / 1000);

        // 2. توليد الكود مع SAVEPOINT loop لتفادي تصادمات الأكواد وقيد الـ GiST
        let inserted = false;
        let finalTid: Buffer = Buffer.alloc(16);
        let finalCode = '';

        for (let attempt = 0; attempt < 16; attempt++) {
          await client.query('SAVEPOINT code_draw;');
          try {
            finalTid = randomBytes(16);
            const payload = randPayload((n) => randomBytes(n));
            const payloadStr = String(payload).padStart(7, '0');
            finalCode = `${payloadStr}${dammCheck(payloadStr)}`;

            await client.query(
              `INSERT INTO ticket (
                 tid, dp_id, day_no, kind, win_idx, shard, slot_no, code_payload, hh_ref, issued_srv
               ) VALUES ($1, $2, $3, 0, $4, $5, $6, $7, $8, $9);`,
              [finalTid, dpId, dayNo, winIdx, shard, slotNo, payload, hhRefBytes, srvNow]
            );

            await client.query('RELEASE SAVEPOINT code_draw;');
            inserted = true;
            break;
          } catch (err: any) {
            await client.query('ROLLBACK TO SAVEPOINT code_draw;');

            // تصادم قيد استبعاد الأكواد GiST int4range
            if (err.code === '23P01') {
              continue;
            }

            // التقاط سباق تكرار الأسرة بالاسم الدقيق للقيد أو رمز الخطأ 23505
            if (err.code === '23505' && (err.constraint === 'uq_ticket_hh_day' || err.constraint === 'ticket_hh_ref_day_no_key' || (err.message && err.message.includes('hh_day')))) {
              await client.query('ROLLBACK;');
              return this.issuePrimary(hhRefText, dpId, dayNo, winIdx, shard);
            }

            throw err;
          }
        }

        if (!inserted) {
          await client.query('ROLLBACK;');
          throw new Error('INTERNAL_CODE_GENERATION_EXHAUSTED');
        }

        await client.query('COMMIT;');

        return {
          ok: true,
          tid: id16ToText(finalTid),
          code: finalCode,
          existing: false,
        };
      } catch (err: any) {
        await client.query('ROLLBACK;');

        // معالجة تصادم القيد 23505 في حال حدث أثناء المعاملة الرئيسية
        if (err.code === '23505' && (err.constraint === 'uq_ticket_hh_day' || err.constraint === 'ticket_hh_ref_day_no_key' || (err.message && err.message.includes('hh_day')))) {
          return this.issuePrimary(hhRefText, dpId, dayNo, winIdx, shard);
        }

        // معالجة Deadlock طبقاً لـ AM-60
        if ((err.code === '40P01' || err.code === '40001') && retry < 2) {
          continue;
        }
        throw err;
      } finally {
        client.release();
      }
    }

    throw new Error('ISSUANCE_TRANSACTION_FAILED');
  }
}

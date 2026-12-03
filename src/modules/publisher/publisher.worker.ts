// backend/src/modules/publisher/publisher.worker.ts
/**
 * One-line purpose: Deterministic manifest publisher per Contract v1 §C4.2,
 *                     AM-15, INV-20, INV-22, and Gate G6.
 *
 * Invariants Served:
 *   INV-8  (sign-the-bytes)         — KmsSignerService handles domain separation.
 *   INV-9  (CBOR-D1 determinism)    — encode() enforces shortest-form + sorted keys.
 *   INV-20 (payload budget)         — gzip-9 <= 40960 bytes, checked before INSERT.
 *   INV-22 (generator rules)        — tix sorted by code, sby by (win, shard, rank),
 *                                     all 12 keys present, exp derived, rev monotone.
 *   AM-15  (manifest semantics)     — exp = max_w(e+gl)+3600; sha256 over the
 *                                     UNCOMPRESSED envelope, stored as bytea.
 *   AM-21  (unknown-key rejection)  — encode() refuses keys outside 0..23.
 *   §C4.2  (build steps)            — lock, load, validate, encode, sign, gzip, INSERT.
 */

import { Injectable, Logger } from '@nestjs/common';
import { Pool, PoolClient } from 'pg';
import * as zlib from 'zlib';
import { createHash } from 'crypto';
import { KmsSignerService } from '../crypto/kms-signer.service';
import { encode, V } from '../../primitives/cbor-d1';

export interface PublishResult {
  dpId: string;
  dayNo: number;
  rev: number;
  gzBytes: number;
  rawBytes: number;
  kid: string;
  sha256: string; // hex — API shape; DB column is bytea(32)
  gen: number;
}

/** INV-20 / Gate G6 — gzip level 9 hard ceiling. */
const MANIFEST_GZ_MAX_BYTES = 40960;
/** B4 `chk_manifest_lifetime` — exp - gen must not exceed 36 hours. */
const MANIFEST_MAX_LIFETIME_S = 129600;
/** AM-15 — grace before expiry, seconds. */
const EXP_GRACE_S = 3600;
/** Bounded retries for PostgreSQL serialization_failure (SQLSTATE 40001). */
const MAX_SERIALIZATION_RETRIES = 3;

function extractPgErrorCode(err: unknown): string {
  if (typeof err === 'object' && err !== null && 'code' in err) {
    const rawCode = (err as { code?: unknown }).code;
    return typeof rawCode === 'string' ? rawCode : '';
  }
  return '';
}

function sleepWithJitter(attempt: number): Promise<void> {
  const jitteredDelayMs = 25 * attempt + Math.floor(Math.random() * 25);
  return new Promise((resolve) => setTimeout(resolve, jitteredDelayMs));
}

@Injectable()
export class PublisherWorker {
  private readonly logger = new Logger(PublisherWorker.name);

  constructor(
    private readonly pool: Pool,
    private readonly kmsSigner: KmsSignerService,
  ) {}

  async publishManifest(dpId: string, dayNo: number): Promise<PublishResult> {
    const client: PoolClient = await this.pool.connect();

    try {
      for (let attempt = 1; attempt <= MAX_SERIALIZATION_RETRIES; attempt++) {
        try {
          await client.query(
            'BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ;',
          );

          // ───────────────────────────────────────────────────────────────
          // Step 1 — Lock the day_plan row (B4 / C4.2 step 1).
          //           Serialises concurrent publishes for the same (dp, day).
          // ───────────────────────────────────────────────────────────────
          const planRes = await client.query(
            `SELECT plan_version, shc, off_min, standby_per_shard, published_rev
             FROM day_plan
             WHERE dp_id = $1 AND day_no = $2
             FOR UPDATE;`,
            [dpId, dayNo],
          );

          if (planRes.rows.length === 0) {
            throw new Error(`DAY_PLAN_NOT_FOUND: dp=${dpId}, day=${dayNo}`);
          }

          const plan = planRes.rows[0] as {
            plan_version: number;
            shc: number;
            off_min: number;
            standby_per_shard: number;
            published_rev: number | null;
          };

          const shc = Number(plan.shc);
          const genSrv = Math.floor(Date.now() / 1000);

          // ───────────────────────────────────────────────────────────────
          // Step 2 — Load windows (INV-22: win ordered by win_idx).
          // ───────────────────────────────────────────────────────────────
          const winRes = await client.query(
            `SELECT win_idx, s, e, lane, ge, gl
             FROM win
             WHERE dp_id = $1 AND day_no = $2
             ORDER BY win_idx ASC;`,
            [dpId, dayNo],
          );

          if (winRes.rows.length === 0) {
            // AM-65 / C4.1: WINDOWS_RANGE is a publish-time rule.
            throw new Error(
              `PLAN_INVALID: WINDOWS_RANGE — no windows for dp=${dpId}, day=${dayNo}`,
            );
          }

          // ───────────────────────────────────────────────────────────────
          // Step 3 — AM-15: exp = max_w(e_w + gl_w) + 3600.
          //           Replaces the pre-AM-15 `dayEndS + 86400` formula.
          // ───────────────────────────────────────────────────────────────
          let expSrv = 0;
          for (const w of winRes.rows) {
            const candidate = Number(w.e) + Number(w.gl) + EXP_GRACE_S;
            if (candidate > expSrv) expSrv = candidate;
          }

          if (expSrv <= genSrv) {
            throw new Error(
              `PLAN_INVALID: EXP_RANGE — exp=${expSrv} <= gen=${genSrv}`,
            );
          }
          if (expSrv - genSrv > MANIFEST_MAX_LIFETIME_S) {
            throw new Error(
              `PLAN_INVALID: EXP_RANGE — exp-gen=${expSrv - genSrv} > ${MANIFEST_MAX_LIFETIME_S}`,
            );
          }

          // ───────────────────────────────────────────────────────────────
          // Step 4 — Load shard caps (AM-15 key 9 → window.caps array).
          //           Initialise every cell to 0 so caps.length === shc even if
          //           some shards have no row (defensive against partial plans).
          // ───────────────────────────────────────────────────────────────
          const capsRes = await client.query(
            `SELECT win_idx, shard, cap
             FROM win_shard
             WHERE dp_id = $1 AND day_no = $2
             ORDER BY win_idx ASC, shard ASC;`,
            [dpId, dayNo],
          );

          const capsByWin = new Map<number, number[]>();
          for (const row of capsRes.rows) {
            const wi = Number(row.win_idx);
            const sh = Number(row.shard);
            if (!capsByWin.has(wi)) {
              capsByWin.set(wi, new Array<number>(shc).fill(0));
            }
            capsByWin.get(wi)![sh] = Number(row.cap);
          }

          // ───────────────────────────────────────────────────────────────
          // Step 5 — Load roster (AM-15 key 8 → dev array, sorted by shard).
          // ───────────────────────────────────────────────────────────────
          const rosterRes = await client.query(
            `SELECT device_id, shard
             FROM roster
             WHERE dp_id = $1 AND day_no = $2
             ORDER BY shard ASC;`,
            [dpId, dayNo],
          );

          // ───────────────────────────────────────────────────────────────
          // Step 6 — Load PRIMARY tickets (INV-22: sorted by code ascending).
          //           code = payload*10 + dammCheck, so payload order == code
          //           order. VOID tickets (status=1) are excluded (B4 "Void").
          // ───────────────────────────────────────────────────────────────
          const primaryRes = await client.query(
            `SELECT tid, win_idx, shard, code_payload
             FROM ticket
             WHERE dp_id = $1 AND day_no = $2
               AND kind = 0
               AND status = 0
             ORDER BY code_payload ASC;`,
            [dpId, dayNo],
          );

          // ───────────────────────────────────────────────────────────────
          // Step 7 — Load STANDBY tickets (INV-22: sorted by (win, shard, rank)).
          //           dropped_rev IS NULL is the authoritative "live" filter —
          //           status is always 0 for standbys per the schema CHECK.
          // ───────────────────────────────────────────────────────────────
          const standbyRes = await client.query(
            `SELECT tid, win_idx, shard, rank, at_srv, code_payload
             FROM ticket
             WHERE dp_id = $1 AND day_no = $2
               AND kind = 1
               AND dropped_rev IS NULL
             ORDER BY win_idx ASC, shard ASC, rank ASC;`,
            [dpId, dayNo],
          );

          // ───────────────────────────────────────────────────────────────
          // Step 8 — Compute next rev (C4.2 step 1: rev = rev₀ + 1).
          //           Must be known BEFORE building the payload (key 3).
          // ───────────────────────────────────────────────────────────────
          const maxRevRes = await client.query(
            `SELECT COALESCE(MAX(rev), 0) + 1 AS next_rev
             FROM manifest_rev
             WHERE dp_id = $1 AND day_no = $2;`,
            [dpId, dayNo],
          );
          const nextRev = Number(maxRevRes.rows[0].next_rev);

          // ───────────────────────────────────────────────────────────────
          // Step 9 — Build AM-15 manifest payload (keys 0..11, ALL present).
          //           Each entry is a Map<number, V> — never a plain array.
          // ───────────────────────────────────────────────────────────────
          const rosterEntries: V[] = rosterRes.rows.map(
            (r) =>
              new Map<number, V>([
                [0, new Uint8Array(r.device_id)], // deviceId (bstr16)
                [1, Number(r.shard)], // shard (uint)
              ]),
          );

          const windowEntries: V[] = winRes.rows.map((w) => {
            const wi = Number(w.win_idx);
            const caps =
              capsByWin.get(wi) ?? new Array<number>(shc).fill(0);
            return new Map<number, V>([
              [0, Number(w.s)], // s
              [1, Number(w.e)], // e
              [2, Number(w.lane)], // lane
              [3, Number(w.ge)], // ge
              [4, Number(w.gl)], // gl
              [5, caps], // caps (array of shc uints)
            ]);
          });

          const primaryEntries: V[] = primaryRes.rows.map(
            (t) =>
              new Map<number, V>([
                [0, new Uint8Array(t.tid)], // tid (bstr16)
                [1, Number(t.code_payload)], // payload (uint 0..9999999)
                [2, Number(t.win_idx)], // winIdx
                [3, Number(t.shard)], // shard
              ]),
          );

          const standbyEntries: V[] = standbyRes.rows.map(
            (t) =>
              new Map<number, V>([
                [0, new Uint8Array(t.tid)], // tid
                [1, Number(t.code_payload)], // payload
                [2, Number(t.win_idx)], // winIdx
                [3, Number(t.shard)], // shard
                [4, Number(t.rank)], // rank (uint 1..25)
                [5, Number(t.at_srv)], // at (uint)
              ]),
          );

          const payloadMap = new Map<number, V>([
            [0, 1], // v = 1
            [1, dpId], // dp (tstr)
            [2, dayNo], // day (uint)
            [3, nextRev], // rev (uint >= 1)
            [4, genSrv], // gen (uint)
            [5, expSrv], // exp (uint)
            [6, Number(plan.off_min)], // off (uint: 120 | 180)
            [7, shc], // shc (uint 1..4)
            [8, rosterEntries], // dev
            [9, windowEntries], // win
            [10, primaryEntries], // tix
            [11, standbyEntries], // sby
          ]);

          const payloadBytes = encode(payloadMap);

          // ───────────────────────────────────────────────────────────────
          // Step 10 — Sign with the active KMS key (§7.3).
          //            KMS enforces domain separation: UTF8(ctx) || 0x00 || payload.
          // ───────────────────────────────────────────────────────────────
          const activeKey = await this.kmsSigner.getActiveKey(genSrv);
          const sig = await this.kmsSigner.sign(
            'bread/manifest/v1',
            payloadBytes,
            activeKey.kid,
          );

          // ───────────────────────────────────────────────────────────────
          // Step 11 — Envelope [ver=1, kid, payload, sig] (§7.2).
          // ───────────────────────────────────────────────────────────────
          const envelopeArr: V[] = [1, activeKey.kid, payloadBytes, sig];
          const envelopeCbor = encode(envelopeArr);

          // ───────────────────────────────────────────────────────────────
          // Step 12 — Gzip level 9 (INV-20 / Gate G6). Computed once (C4.2 step 7).
          // ───────────────────────────────────────────────────────────────
          const gzBuf = zlib.gzipSync(envelopeCbor, { level: 9 });
          if (gzBuf.length > MANIFEST_GZ_MAX_BYTES) {
            throw new Error(
              `PLAN_INVALID: PAYLOAD_BUDGET — gz=${gzBuf.length}B > ${MANIFEST_GZ_MAX_BYTES}B`,
            );
          }

          // ───────────────────────────────────────────────────────────────
          // Step 13 — AM-15: sha256 over the UNCOMPRESSED envelope (bytea).
          //            `digest()` returns Buffer(32); `toString('hex')` only for
          //            the API response, never for the DB column.
          // ───────────────────────────────────────────────────────────────
          const sha256Buf = createHash('sha256')
            .update(envelopeCbor)
            .digest();

          // ───────────────────────────────────────────────────────────────
          // Step 14 — INSERT into manifest_rev with ALL §C2 NOT NULL columns.
          //            (dp_id, day_no, rev, gen, exp, kid, envelope, gz, sha256, gz_len)
          // ───────────────────────────────────────────────────────────────
          await client.query(
            `INSERT INTO manifest_rev (
               dp_id, day_no, rev, gen, exp, kid,
               envelope, gz, sha256, gz_len
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10);`,
            [
              dpId,
              dayNo,
              nextRev,
              genSrv,
              expSrv,
              activeKey.kid,
              envelopeCbor, // bytea
              gzBuf, // bytea (served verbatim)
              sha256Buf, // bytea(32) — NOT hex
              gzBuf.length, // int
            ],
          );

          // ───────────────────────────────────────────────────────────────
          // Step 15 — Update day_plan.published_rev (last, same tx).
          // ───────────────────────────────────────────────────────────────
          await client.query(
            `UPDATE day_plan
             SET published_rev = $1
             WHERE dp_id = $2 AND day_no = $3;`,
            [nextRev, dpId, dayNo],
          );

          await client.query('COMMIT;');

          this.logger.log(
            `Published manifest dp=${dpId} day=${dayNo} rev=${nextRev} ` +
              `kid=${activeKey.kid} gz=${gzBuf.length}B raw=${envelopeCbor.length}B ` +
              `gen=${genSrv} exp=${expSrv} planVersion=${plan.plan_version}`,
          );

          return {
            dpId,
            dayNo,
            rev: nextRev,
            gzBytes: gzBuf.length,
            rawBytes: envelopeCbor.length,
            kid: activeKey.kid,
            sha256: sha256Buf.toString('hex'), // API surface only
            gen: genSrv,
          };
        } catch (err: unknown) {
          try {
            await client.query('ROLLBACK;');
          } catch (rbErr: unknown) {
            const rbMsg =
              rbErr instanceof Error ? rbErr.message : String(rbErr);
            this.logger.error(
              `Rollback failed for dp=${dpId} day=${dayNo}: ${rbMsg}`,
            );
          }

          const pgCode = extractPgErrorCode(err);
          if (pgCode === '40001' && attempt < MAX_SERIALIZATION_RETRIES) {
            this.logger.warn(
              `Serialization failure (40001) on dp=${dpId} day=${dayNo} ` +
                `(attempt ${attempt}/${MAX_SERIALIZATION_RETRIES}); retrying transaction.`,
            );
            await sleepWithJitter(attempt);
            continue;
          }

          const msg = err instanceof Error ? err.message : String(err);
          const stack = err instanceof Error ? err.stack : undefined;
          this.logger.error(
            `Failed to publish manifest dp=${dpId} day=${dayNo}: ${msg}`,
            stack,
          );
          throw err;
        }
      }

      throw new Error(
        `Exceeded serialization retries (${MAX_SERIALIZATION_RETRIES}) for dp=${dpId} day=${dayNo}`,
      );
    } finally {
      client.release();
    }
  }
}
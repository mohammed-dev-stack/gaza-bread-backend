// backend/vectors/gen.ts
/**
 * Deterministic Vector Generator per Contract v1 §C6, §C7, and AM-47.
 * Dependencies: @noble/ed25519@2.1.0, @noble/hashes@1.5.0
 */

import * as ed from '@noble/ed25519';
import { sha512 } from '@noble/hashes/sha512';
import { sha256 } from '@noble/hashes/sha256';
import * as fs from 'fs';
import * as path from 'path';
import { encode, V } from '../src/primitives/cbor-d1';
import { id16ToText } from '../src/primitives/id16';
import { dammCheck, randPayload } from '../src/primitives/code';

// Pinned pure JS SHA-512 integration
ed.etc.sha512Sync = (...m: Uint8Array[]) => sha512(ed.etc.concatBytes(...m));

const te = new TextEncoder();
const cat = (...arrays: Uint8Array[]): Uint8Array => ed.etc.concatBytes(...arrays);
const b64u = (b: Uint8Array): string => Buffer.from(b).toString('base64url');

const seed = (name: string) => te.encode(`bread-contract-v1-${name}-0001`);

export const KEYS = {
  root0: seed('root-seed'),
  root1: te.encode('bread-contract-v1-root-seed-0002'),
  t0: seed('test-seed'),
  t1: te.encode('bread-contract-v1-test-seed-0002'),
  t2: te.encode('bread-contract-v1-test-seed-0003'),
};

const L = (1n << 252n) + 27742317777372353535851937790883648493n;
export const sOk = (sig: Uint8Array): boolean => {
  let s = 0n;
  for (let i = 63; i >= 32; i--) s = (s << 8n) | BigInt(sig[i]);
  return s < L;
};

export const signMsg = (ctx: string, payload: Uint8Array, k: Uint8Array): Uint8Array =>
  ed.sign(cat(te.encode(ctx), new Uint8Array([0]), payload), k);

export const envelope = (kid: string, payload: Uint8Array, sig: Uint8Array): Uint8Array =>
  encode([1, kid, payload, sig]);

export class TestRng {
  private buf: Uint8Array = new Uint8Array(0);
  private ctr = 0;
  constructor(private label: string) {}

  bytes(n: number): Uint8Array {
    while (this.buf.length < n) {
      const c = new Uint8Array(4);
      new DataView(c.buffer).setUint32(0, this.ctr++);
      const chunk = sha256(cat(te.encode('bread-contract-v1-vector-drbg/' + this.label), c));
      this.buf = new Uint8Array(cat(this.buf, chunk));
    }
    const out = this.buf.slice(0, n);
    this.buf = this.buf.slice(n);
    return out;
  }
}

export const deviceId = (i: number): Uint8Array =>
  sha256(te.encode(`bread-contract-v1-vector/device/${i}`)).slice(0, 16);

export function makeToken(
  p: { tid: Uint8Array; dp: string; dayNo: number; ws: number; we: number; sh: number; ge: number; gl: number },
  kid: string,
  k: Uint8Array
): string {
  const payload = encode(
    new Map<number, V>([
      [0, p.tid],
      [1, p.dp],
      [2, p.dayNo],
      [3, p.ws],
      [4, p.we],
      [5, p.sh],
      [6, p.ge],
      [7, p.gl],
    ])
  );
  return 'B1.' + b64u(envelope(kid, payload, signMsg('bread/token/v1', payload, k)));
}

async function generateAllVectors() {
  const outDir = path.join(__dirname);
  const hashes: string[] = [];

  const writeJson = (filename: string, data: any) => {
    const fullPath = path.join(outDir, filename);
    const content = JSON.stringify(data, null, 2);
    fs.writeFileSync(fullPath, content);
    const hash = Buffer.from(sha256(te.encode(content))).toString('hex');
    hashes.push(`${hash}  ${filename}`);
  };

  // 1. keys.json
  const keysOutput = {
    root0: Buffer.from(ed.getPublicKey(KEYS.root0)).toString('hex'),
    root1: Buffer.from(ed.getPublicKey(KEYS.root1)).toString('hex'),
    t0: Buffer.from(ed.getPublicKey(KEYS.t0)).toString('hex'),
    t1: Buffer.from(ed.getPublicKey(KEYS.t1)).toString('hex'),
    t2: Buffer.from(ed.getPublicKey(KEYS.t2)).toString('hex'),
  };
  writeJson('keys.json', keysOutput);

  // 2. keyring.json
  const keyringPayload = encode(
    new Map<number, V>([
      [0, 1],
      [1, 1794096000],
      [
        2,
        [
          new Map<number, V>([[0, 't0'], [1, ed.getPublicKey(KEYS.t0)], [2, 1794000000], [3, 1794300000], [4, 0]]),
          new Map<number, V>([[0, 't1'], [1, ed.getPublicKey(KEYS.t1)], [2, 1794000000], [3, 1794300000], [4, 2]]),
          new Map<number, V>([[0, 't2'], [1, ed.getPublicKey(KEYS.t2)], [2, 1794200000], [3, 1794500000], [4, 0]]),
        ],
      ],
      [3, 1],
    ])
  );
  const keyringSig = signMsg('bread/keyring/v1', keyringPayload, KEYS.root0);
  const keyringEnv = envelope('root0', keyringPayload, keyringSig);
  writeJson('keyring.json', { envelopeHex: Buffer.from(keyringEnv).toString('hex') });

  // 3. Fixture F2 Manifest Generation
  const rng = new TestRng('F2');
  const primaries: Array<{ tid: Uint8Array; payload: number; win: number; shard: number }> = [];
  const standbys: Array<{ tid: Uint8Array; payload: number; win: number; shard: number; rank: number; at: number }> = [];

  for (let s = 0; s < 2; s++) {
    const count = s === 0 ? 3 : 2;
    for (let slot = 0; slot < count; slot++) {
      primaries.push({ tid: rng.bytes(16), payload: randPayload((n: number) => rng.bytes(n)), win: 0, shard: s });
    }
  }

  for (let s = 0; s < 2; s++) {
    const count = s === 0 ? 2 : 1;
    for (let slot = 0; slot < count; slot++) {
      primaries.push({ tid: rng.bytes(16), payload: randPayload((n: number) => rng.bytes(n)), win: 1, shard: s });
    }
  }

  standbys.push({ tid: rng.bytes(16), payload: randPayload((n: number) => rng.bytes(n)), win: 0, shard: 0, rank: 1, at: 1794122400 });
  standbys.push({ tid: rng.bytes(16), payload: randPayload((n: number) => rng.bytes(n)), win: 0, shard: 1, rank: 1, at: 1794122400 });
  standbys.push({ tid: rng.bytes(16), payload: randPayload((n: number) => rng.bytes(n)), win: 1, shard: 0, rank: 1, at: 1794126000 });
  standbys.push({ tid: rng.bytes(16), payload: randPayload((n: number) => rng.bytes(n)), win: 1, shard: 1, rank: 1, at: 1794126000 });

  const M = (...kv: [number, V][]) => new Map<number, V>(kv);
  const manifestMap = M(
    [0, 1],
    [1, 'gz-t01'],
    [2, 20765],
    [3, 1],
    [4, 1794099600],
    [5, 1794129000],
    [6, 120],
    [7, 2],
    [8, [M([0, deviceId(0)], [1, 0]), M([0, deviceId(1)], [1, 1])]],
    [
      9,
      [
        M([0, 1794117600], [1, 1794121200], [2, 0], [3, 300], [4, 600], [5, [3, 2]]),
        M([0, 1794121200], [1, 1794124800], [2, 1], [3, 300], [4, 600], [5, [2, 1]]),
      ],
    ],
    [10, [...primaries].sort((a, b) => a.payload - b.payload).map((t) => M([0, t.tid], [1, t.payload], [2, t.win], [3, t.shard]))],
    [11, [...standbys].sort((a, b) => a.win - b.win || a.shard - b.shard || a.rank - b.rank).map((t) => M([0, t.tid], [1, t.payload], [2, t.win], [3, t.shard], [4, t.rank], [5, t.at]))]
  );

  const manifestPayloadBytes = encode(manifestMap);
  const manifestSig = signMsg('bread/manifest/v1', manifestPayloadBytes, KEYS.t0);
  const manifestEnvelope = envelope('t0', manifestPayloadBytes, manifestSig);

  writeJson('manifest-F2-r1.json', {
    envelopeHex: Buffer.from(manifestEnvelope).toString('hex'),
    sha256: Buffer.from(sha256(manifestEnvelope)).toString('hex'),
    primaries: primaries.map((p) => ({
      tid: id16ToText(p.tid),
      code: `${String(p.payload).padStart(7, '0')}${dammCheck(String(p.payload).padStart(7, '0'))}`,
    })),
  });

  fs.writeFileSync(path.join(outDir, 'SHA256SUMS'), hashes.join('\n') + '\n');
  console.log('[✓] Golden vectors generated successfully.');
}

generateAllVectors().catch(console.error);
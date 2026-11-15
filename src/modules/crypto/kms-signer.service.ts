// backend/src/modules/crypto/kms-signer.service.ts
import {
  Injectable,
  BadRequestException,
  ServiceUnavailableException,
  Logger,
  OnModuleDestroy,
} from '@nestjs/common';
import * as ed from '@noble/ed25519';
import { sha512 } from '@noble/hashes/sha512';
import { timingSafeEqual } from 'crypto';
import { IKmsSigner } from './kms-signer.interface';
import { encode, V } from '../../primitives/cbor-d1';

ed.etc.sha512Sync = (...m: Uint8Array[]) => sha512(ed.etc.concatBytes(...m));

const L = (1n << 252n) + 27742317777372353535851937790883648493n;

export type KeyStatus = 'ACTIVE' | 'RETIRED' | 'REVOKED';

export const VALID_SIGNING_CONTEXTS = [
  'bread/manifest/v1',
  'bread/token/v1',
  'bread/keyring/v1',
] as const;

export type SigningContext = (typeof VALID_SIGNING_CONTEXTS)[number];

export interface ManagedKey {
  readonly kid: string;
  readonly privKey?: Uint8Array;
  readonly pubKey: Uint8Array;
  readonly nbf: number;
  readonly exp: number;
  readonly status: KeyStatus;
}

@Injectable()
export class KmsSignerService implements IKmsSigner, OnModuleDestroy {
  private readonly logger = new Logger(KmsSignerService.name);
  private readonly textEncoder = new TextEncoder();
  private readonly keyStore = new Map<string, ManagedKey>();
  private readonly rootKeys = new Map<string, { privKey?: Uint8Array; pubKey: Uint8Array }>();

  constructor() {
    this.initKeys();
  }

  private initKeys(): void {
    const isProduction = process.env.NODE_ENV === 'production';

    if (!isProduction) {
      this.logger.warn('KmsSignerService: Loading deterministic test fixtures per Contract v1 §C6 (NON-PRODUCTION)');

      const seed = (name: string): Uint8Array =>
        this.textEncoder.encode(`bread-contract-v1-${name}-0001`);

      const root0Priv = seed('root-seed');
      const root1Priv = this.textEncoder.encode('bread-contract-v1-root-seed-0002');
      this.rootKeys.set('root0', { privKey: root0Priv, pubKey: ed.getPublicKey(root0Priv) });
      this.rootKeys.set('root1', { privKey: root1Priv, pubKey: ed.getPublicKey(root1Priv) });

      const t0Priv = seed('test-seed');
      const t1Priv = this.textEncoder.encode('bread-contract-v1-test-seed-0002');
      const t2Priv = this.textEncoder.encode('bread-contract-v1-test-seed-0003');

      this.registerKey('t0', t0Priv, 1794000000, 1794300000, 'ACTIVE');
      this.registerKey('t1', t1Priv, 1794000000, 1794300000, 'REVOKED');
      this.registerKey('t2', t2Priv, 1794200000, 1794500000, 'ACTIVE');
    }
  }

  public registerKey(
    kid: string,
    privKey: Uint8Array,
    nbf: number,
    exp: number,
    status: KeyStatus
  ): void {
    if (privKey.length !== 32) {
      throw new Error('KMS_INVALID_KEY_LENGTH: Ed25519 private seed must be exactly 32 bytes');
    }
    const pubKey = ed.getPublicKey(privKey);
    this.keyStore.set(kid, { kid, privKey: new Uint8Array(privKey), pubKey, nbf, exp, status });
  }

  async sign(ctx: string, payload: Uint8Array, kid: string): Promise<Uint8Array> {
    if (!VALID_SIGNING_CONTEXTS.includes(ctx as SigningContext)) {
      throw new BadRequestException({
        code: 'INTERNAL',
        msgKey: 'err.internal',
        params: { reason: 'INVALID_SIGNING_CONTEXT' },
      });
    }

    if (payload.length === 0) {
      throw new BadRequestException({
        code: 'INTERNAL',
        msgKey: 'err.internal',
        params: { reason: 'EMPTY_PAYLOAD' },
      });
    }

    const key = this.keyStore.get(kid);
    if (!key || !key.privKey) {
      throw new ServiceUnavailableException({
        code: 'KID_UNKNOWN',
        msgKey: 'err.kid_unknown',
        params: { kid },
      });
    }

    if (key.status === 'REVOKED') {
      throw new ServiceUnavailableException({
        code: 'KEY_REVOKED',
        msgKey: 'err.key_revoked',
        params: { kid },
      });
    }

    const ctxBytes = this.textEncoder.encode(ctx);
    const msg = new Uint8Array(ctxBytes.length + 1 + payload.length);
    msg.set(ctxBytes, 0);
    msg[ctxBytes.length] = 0x00;
    msg.set(payload, ctxBytes.length + 1);

    const sig = ed.sign(msg, key.privKey);

    if (!this.isScalarCanonical(sig)) {
      throw new BadRequestException({
        code: 'INTERNAL',
        msgKey: 'err.internal',
        params: { reason: 'NON_CANONICAL_SIGNATURE' },
      });
    }

    return sig;
  }

  async signWithRoot(ctx: string, payload: Uint8Array, rootKid: string): Promise<Uint8Array> {
    const root = this.rootKeys.get(rootKid);
    if (!root || !root.privKey) {
      throw new ServiceUnavailableException({
        code: 'KID_UNKNOWN',
        msgKey: 'err.kid_unknown',
        params: { kid: rootKid },
      });
    }

    const ctxBytes = this.textEncoder.encode(ctx);
    const msg = new Uint8Array(ctxBytes.length + 1 + payload.length);
    msg.set(ctxBytes, 0);
    msg[ctxBytes.length] = 0x00;
    msg.set(payload, ctxBytes.length + 1);

    const sig = ed.sign(msg, root.privKey);
    if (!this.isScalarCanonical(sig)) {
      throw new BadRequestException({
        code: 'INTERNAL',
        msgKey: 'err.internal',
        params: { reason: 'NON_CANONICAL_ROOT_SIGNATURE' },
      });
    }

    return sig;
  }

  verify(ctx: string, payload: Uint8Array, sig: Uint8Array, pubKey: Uint8Array): boolean {
    if (sig.length !== 64 || pubKey.length !== 32) {
      return false;
    }

    if (!this.isScalarCanonical(sig)) {
      return false;
    }

    const ctxBytes = this.textEncoder.encode(ctx);
    const msg = new Uint8Array(ctxBytes.length + 1 + payload.length);
    msg.set(ctxBytes, 0);
    msg[ctxBytes.length] = 0x00;
    msg.set(payload, ctxBytes.length + 1);

    return ed.verify(sig, msg, pubKey, { zip215: false });
  }

  async getActiveKey(genTimeS: number): Promise<{ kid: string; pubKey: Uint8Array }> {
    for (const key of this.keyStore.values()) {
      if (key.status === 'ACTIVE' && key.nbf <= genTimeS && genTimeS <= key.exp) {
        return { kid: key.kid, pubKey: key.pubKey };
      }
    }

    throw new ServiceUnavailableException({
      code: 'NO_ACTIVE_KEY',
      msgKey: 'err.no_active_key',
      params: { gen: genTimeS },
    });
  }

  public constantTimeKeyCompare(kid: string, expectedPubKey: Uint8Array): boolean {
    const key = this.keyStore.get(kid);
    if (!key || expectedPubKey.length !== 32) return false;
    return timingSafeEqual(Buffer.from(key.pubKey), Buffer.from(expectedPubKey));
  }

  public isScalarCanonical(sig: Uint8Array): boolean {
    if (sig.length !== 64) return false;
    let s = 0n;
    for (let i = 63; i >= 32; i--) {
      s = (s << 8n) | BigInt(sig[i]);
    }
    return s < L;
  }

  public async buildSignedKeyringEnvelope(seq: number, genTimeS: number): Promise<Uint8Array> {
    const keyEntries: V[] = [];

    const statusToInt: Record<KeyStatus, number> = {
      ACTIVE: 0,
      RETIRED: 1,
      REVOKED: 2,
    };

    for (const key of this.keyStore.values()) {
      const entry = new Map<number, V>([
        [0, key.kid],
        [1, key.pubKey],
        [2, key.nbf],
        [3, key.exp],
        [4, statusToInt[key.status]],
      ]);
      keyEntries.push(entry);
    }

    const payloadMap = new Map<number, V>([
      [0, 1],
      [1, genTimeS],
      [2, keyEntries],
      [3, seq],
    ]);

    const payloadBytes = encode(payloadMap);
    const rootKid = 'root0';
    const sig = await this.signWithRoot('bread/keyring/v1', payloadBytes, rootKid);

    return encode([1, rootKid, payloadBytes, sig]);
  }

  onModuleDestroy(): void {
    for (const key of this.keyStore.values()) {
      if (key.privKey) {
        key.privKey.fill(0);
      }
    }
    for (const root of this.rootKeys.values()) {
      if (root.privKey) {
        root.privKey.fill(0);
      }
    }
    this.keyStore.clear();
    this.rootKeys.clear();
    this.logger.log('KmsSignerService: In-memory private key material securely wiped.');
  }
}
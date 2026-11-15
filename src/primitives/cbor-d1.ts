// src/cbor-d1.ts
// Strict Deterministic CBOR-D1 Profile (RFC 8949 §4.2.1 subset / Contract v1 §7.1)
// Invariants enforced: INV-8, INV-9, AM-21.

export type V =
  | number
  | bigint
  | Uint8Array
  | string
  | boolean
  | null
  | V[]
  | Map<number, V>;

const te = new TextEncoder();
const td = new TextDecoder('utf-8', { fatal: true });

// ============================================================================
// 1. ENCODER
// ============================================================================

class BufferWriter {
  private buf: Uint8Array;
  private offset = 0;

  constructor(initialSize = 1024) {
    this.buf = new Uint8Array(initialSize);
  }

  private ensure(additional: number) {
    if (this.offset + additional > this.buf.length) {
      let newLen = this.buf.length * 2;
      while (newLen < this.offset + additional) newLen *= 2;
      const next = new Uint8Array(newLen);
      next.set(this.buf);
      this.buf = next;
    }
  }

  push(byte: number) {
    this.ensure(1);
    this.buf[this.offset++] = byte;
  }

  pushBytes(bytes: Uint8Array) {
    this.ensure(bytes.length);
    this.buf.set(bytes, this.offset);
    this.offset += bytes.length;
  }

  result(): Uint8Array {
    return this.buf.slice(0, this.offset);
  }
}

function writeHeader(w: BufferWriter, major: number, val: number | bigint) {
  const n = BigInt(val);
  const m = major << 5;

  if (n < 0n || n > 9007199254740991n) {
    throw new Error('CBOR_RANGE: Integer exceeds safe range 0..2^53-1');
  }

  if (n < 24n) {
    w.push(m | Number(n));
  } else if (n <= 0xffn) {
    w.push(m | 24);
    w.push(Number(n));
  } else if (n <= 0xffffn) {
    w.push(m | 25);
    w.push(Number(n >> 8n) & 0xff);
    w.push(Number(n) & 0xff);
  } else if (n <= 0xffffffffn) {
    w.push(m | 26);
    w.push(Number(n >> 24n) & 0xff);
    w.push(Number(n >> 16n) & 0xff);
    w.push(Number(n >> 8n) & 0xff);
    w.push(Number(n) & 0xff);
  } else {
    w.push(m | 27);
    for (let i = 7; i >= 0; i--) {
      w.push(Number((n >> BigInt(i * 8)) & 0xffn));
    }
  }
}

function encodeVal(w: BufferWriter, v: V) {
  if (v === false) {
    w.push(0xf4);
    return;
  }
  if (v === true) {
    w.push(0xf5);
    return;
  }
  if (v === null) {
    w.push(0xf6);
    return;
  }

  if (typeof v === 'number' || typeof v === 'bigint') {
    const n = BigInt(v);
    if (n < 0n) throw new Error('CBOR_UNSUPPORTED: Negative numbers forbidden');
    writeHeader(w, 0, n);
    return;
  }

  if (v instanceof Uint8Array) {
    writeHeader(w, 2, v.length);
    w.pushBytes(v);
    return;
  }

  if (typeof v === 'string') {
    const bytes = te.encode(v);
    writeHeader(w, 3, bytes.length);
    w.pushBytes(bytes);
    return;
  }

  if (Array.isArray(v)) {
    writeHeader(w, 4, v.length);
    for (const item of v) encodeVal(w, item);
    return;
  }

  if (v instanceof Map) {
    const keys = Array.from(v.keys());
    // Rule: Map keys must be uint 0..23, strictly ascending, no duplicates
    for (const k of keys) {
      if (!Number.isInteger(k) || k < 0 || k > 23) {
        throw new Error(`CBOR_MAP_KEY: Key ${k} outside valid 0..23 range`);
      }
    }
    keys.sort((a, b) => a - b);
    writeHeader(w, 5, keys.length);
    for (const k of keys) {
      encodeVal(w, k);
      encodeVal(w, v.get(k)!);
    }
    return;
  }

  throw new Error(`CBOR_UNSUPPORTED: Type ${typeof v} cannot be encoded`);
}

export function encode(v: V): Uint8Array {
  const w = new BufferWriter();
  encodeVal(w, v);
  return w.result();
}

// ============================================================================
// 2. DECODER
// ============================================================================

class BufferReader {
  private offset = 0;
  constructor(private buf: Uint8Array) {}

  get remaining(): number {
    return this.buf.length - this.offset;
  }

  readByte(): number {
    if (this.offset >= this.buf.length) throw new Error('CBOR_TRUNCATED');
    return this.buf[this.offset++];
  }

  readBytes(n: number): Uint8Array {
    if (this.offset + n > this.buf.length) throw new Error('CBOR_TRUNCATED');
    const s = this.buf.subarray(this.offset, this.offset + n);
    this.offset += n;
    return s;
  }

  readLength(info: number): number | bigint {
    if (info < 24) return info;
    if (info === 24) {
      const b = this.readByte();
      if (b < 24) throw new Error('CBOR_NON_SHORTEST: Value < 24 used 1-byte length');
      return b;
    }
    if (info === 25) {
      const b0 = this.readByte();
      const b1 = this.readByte();
      const val = (b0 << 8) | b1;
      if (val <= 0xff) throw new Error('CBOR_NON_SHORTEST: Value <= 0xFF used 2-byte length');
      return val;
    }
    if (info === 26) {
      const b0 = this.readByte();
      const b1 = this.readByte();
      const b2 = this.readByte();
      const b3 = this.readByte();
      const val = ((b0 << 24) | (b1 << 16) | (b2 << 8) | b3) >>> 0;
      if (val <= 0xffff) throw new Error('CBOR_NON_SHORTEST: Value <= 0xFFFF used 4-byte length');
      return val;
    }
    if (info === 27) {
      let n = 0n;
      for (let i = 0; i < 8; i++) {
        n = (n << 8n) | BigInt(this.readByte());
      }
      if (n <= 0xffffffffn) throw new Error('CBOR_NON_SHORTEST: Value <= 0xFFFFFFFF used 8-byte length');
      if (n > 9007199254740991n) throw new Error('CBOR_RANGE: Integer exceeds safe integer bound 2^53-1');
      return n;
    }
    throw new Error(`CBOR_FORBIDDEN: Indefinite length or reserved info ${info}`);
  }
}

function decodeVal(r: BufferReader): V {
  const initial = r.readByte();
  const major = initial >> 5;
  const info = initial & 0x1f;

  if (major === 0) {
    const len = r.readLength(info);
    return typeof len === 'bigint' ? Number(len) : len;
  }

  if (major === 2) {
    const len = Number(r.readLength(info));
    return r.readBytes(len);
  }

  if (major === 3) {
    const len = Number(r.readLength(info));
    const raw = r.readBytes(len);
    try {
      return td.decode(raw);
    } catch {
      throw new Error('CBOR_INVALID_UTF8');
    }
  }

  if (major === 4) {
    const len = Number(r.readLength(info));
    const arr: V[] = new Array(len);
    for (let i = 0; i < len; i++) {
      arr[i] = decodeVal(r);
    }
    return arr;
  }

  if (major === 5) {
    const len = Number(r.readLength(info));
    const map = new Map<number, V>();
    let prevKey = -1;

    for (let i = 0; i < len; i++) {
      const keyDecoded = decodeVal(r);
      if (typeof keyDecoded !== 'number' || !Number.isInteger(keyDecoded)) {
        throw new Error('CBOR_MAP_KEY: Non-integer map key encountered');
      }
      if (keyDecoded < 0 || keyDecoded > 23) {
        throw new Error(`CBOR_MAP_KEY: Key ${keyDecoded} outside valid 0..23 range`);
      }
      if (keyDecoded <= prevKey) {
        throw new Error('CBOR_MAP_ORDER: Map keys not strictly ascending or duplicate key');
      }
      prevKey = keyDecoded;
      const val = decodeVal(r);
      map.set(keyDecoded, val);
    }
    return map;
  }

  if (major === 7) {
    if (info === 20) return false;
    if (info === 21) return true;
    if (info === 22) return null;
    throw new Error(`CBOR_FORBIDDEN: Simple/float value info ${info}`);
  }

  throw new Error(`CBOR_FORBIDDEN: Major type ${major} is forbidden in CBOR-D1`);
}

export function decode(b: Uint8Array): V {
  if (b.length === 0) throw new Error('CBOR_EMPTY_INPUT');
  const r = new BufferReader(b);
  const out = decodeVal(r);
  if (r.remaining > 0) throw new Error('CBOR_TRAILING_BYTES');

  // INV-9 Determinism Invariant Check: encode(decode(b)) == b
  const reencoded = encode(out);
  if (reencoded.length !== b.length) {
    throw new Error('CBOR_DETERMINISM_FAIL: Re-encoded length differs');
  }
  for (let i = 0; i < b.length; i++) {
    if (reencoded[i] !== b[i]) {
      throw new Error('CBOR_DETERMINISM_FAIL: Re-encoded bytes differ from input');
    }
  }

  return out;
}
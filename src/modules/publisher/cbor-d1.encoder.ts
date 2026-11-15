// src/modules/publisher/cbor-d1.encoder.ts
/**
 * CBOR-D1 Strict Canonical Deterministic Encoder (RFC 8949 §4.2.1 Subset)
 * Enforces shortest-form integers, canonical key sorting (uint 0..23),
 * no indefinite lengths, and strict byte-identity rules.
 */
export type CBORValue =
  | number
  | string
  | Uint8Array
  | boolean
  | null
  | CBORValue[]
  | Map<number, CBORValue>;

export function encodeCBORD1(val: CBORValue): Uint8Array {
  if (val === null) return new Uint8Array([0xf6]);
  if (val === false) return new Uint8Array([0xf4]);
  if (val === true) return new Uint8Array([0xf5]);

  if (typeof val === 'number') {
    if (!Number.isSafeInteger(val) || val < 0) {
      throw new Error(`CBOR_D1_TYPE: Invalid safe uint ${val}`);
    }
    return encodeTypeAndNum(0, BigInt(val));
  }

  if (val instanceof Uint8Array) {
    const header = encodeTypeAndNum(2, BigInt(val.length));
    const out = new Uint8Array(header.length + val.length);
    out.set(header, 0);
    out.set(val, header.length);
    return out;
  }

  if (typeof val === 'string') {
    const encodedStr = new TextEncoder().encode(val);
    const header = encodeTypeAndNum(3, BigInt(encodedStr.length));
    const out = new Uint8Array(header.length + encodedStr.length);
    out.set(header, 0);
    out.set(encodedStr, header.length);
    return out;
  }

  if (Array.isArray(val)) {
    const header = encodeTypeAndNum(4, BigInt(val.length));
    const parts = val.map((v) => encodeCBORD1(v));
    const totalLen = parts.reduce((sum, p) => sum + p.length, header.length);
    const out = new Uint8Array(totalLen);
    out.set(header, 0);
    let offset = header.length;
    for (const p of parts) {
      out.set(p, offset);
      offset += p.length;
    }
    return out;
  }

  if (val instanceof Map) {
    // CBOR-D1 Map: Keys MUST be uint 0..23, sorted strictly ascending, no duplicates
    const keys = Array.from(val.keys());
    for (const k of keys) {
      if (!Number.isInteger(k) || k < 0 || k > 23) {
        throw new Error(`CBOR_D1_KEY: Map key ${k} out of bounds (0..23)`);
      }
    }
    keys.sort((a, b) => a - b);

    const header = encodeTypeAndNum(5, BigInt(keys.length));
    const parts: Uint8Array[] = [];
    for (const k of keys) {
      parts.push(encodeCBORD1(k));
      parts.push(encodeCBORD1(val.get(k)!));
    }

    const totalLen = parts.reduce((sum, p) => sum + p.length, header.length);
    const out = new Uint8Array(totalLen);
    out.set(header, 0);
    let offset = header.length;
    for (const p of parts) {
      out.set(p, offset);
      offset += p.length;
    }
    return out;
  }

  throw new Error('CBOR_D1_UNSUPPORTED_TYPE');
}

function encodeTypeAndNum(major: number, val: bigint): Uint8Array {
  const m = major << 5;
  if (val <= 23n) {
    return new Uint8Array([m | Number(val)]);
  } else if (val <= 0xffn) {
    return new Uint8Array([m | 24, Number(val)]);
  } else if (val <= 0xffffn) {
    const buf = new Uint8Array(3);
    buf[0] = m | 25;
    new DataView(buf.buffer).setUint16(1, Number(val), false);
    return buf;
  } else if (val <= 0xffffffffn) {
    const buf = new Uint8Array(5);
    buf[0] = m | 26;
    new DataView(buf.buffer).setUint32(1, Number(val), false);
    return buf;
  } else if (val <= 9007199254740991n) { // Safe integer bound (2^53 - 1)
    const buf = new Uint8Array(9);
    buf[0] = m | 27;
    new DataView(buf.buffer).setBigUint64(1, val, false);
    return buf;
  }
  throw new Error('CBOR_D1_INT_OVERFLOW');
}
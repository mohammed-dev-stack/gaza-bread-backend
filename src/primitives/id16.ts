// src/id16.ts
// Crockford Base32 <-> 16-byte raw buffer codec (Contract v1 §C1.2 / CCR-1)

const ALPHA = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';

export function id16ToText(b: Uint8Array): string {
  if (b.length !== 16) throw new Error('ID16_LEN: Expected exactly 16 bytes');
  let n = 0n;
  for (const x of b) n = (n << 8n) | BigInt(x);
  let s = '';
  for (let i = 0; i < 26; i++) {
    s = ALPHA[Number(n & 31n)] + s;
    n >>= 5n;
  }
  return s;
}

export function id16FromText(s: string): Uint8Array {
  if (!/^[0-7][0-9A-HJKMNP-TV-Z]{25}$/.test(s)) {
    throw new Error('ID16_FORMAT: Invalid Crockford Base32 Id16 text');
  }
  let n = 0n;
  for (const c of s) {
    const idx = ALPHA.indexOf(c);
    if (idx === -1) throw new Error('ID16_CHAR: Invalid character in string');
    n = (n << 5n) | BigInt(idx);
  }
  const out = new Uint8Array(16);
  for (let i = 15; i >= 0; i--) {
    out[i] = Number(n & 255n);
    n >>= 8n;
  }
  return out;
}
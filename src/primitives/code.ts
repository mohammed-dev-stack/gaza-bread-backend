// backend/src/primitives/code.ts
// Damm Check digit & multi-script digit normalizer (Contract v1 §7.8, §7.9, §C3.1, INV-4, INV-5)

const DAMM = [
  [0, 3, 1, 7, 5, 9, 8, 6, 4, 2],
  [7, 0, 9, 2, 1, 5, 4, 8, 6, 3],
  [4, 2, 0, 6, 8, 7, 1, 3, 5, 9],
  [1, 7, 5, 0, 9, 8, 3, 4, 2, 6],
  [6, 1, 2, 3, 0, 4, 5, 9, 7, 8],
  [3, 6, 7, 4, 2, 0, 9, 5, 8, 1],
  [5, 8, 6, 9, 7, 2, 0, 1, 3, 4],
  [8, 9, 4, 5, 3, 6, 2, 0, 1, 7],
  [9, 4, 3, 8, 6, 1, 7, 2, 0, 5],
  [2, 5, 8, 1, 4, 3, 6, 7, 9, 0],
];

export const dammCheck = (digits: string): number => {
  let i = 0;
  for (const c of digits) i = DAMM[i][+c];
  return i;
};

const ignorable = (cp: number): boolean =>
  cp === 0x20 ||
  cp === 0x2d ||
  cp === 0xa0 ||
  cp === 0x61c ||
  (cp >= 0x200b && cp <= 0x200f) ||
  (cp >= 0x202a && cp <= 0x202e) ||
  (cp >= 0x2066 && cp <= 0x2069);

export function normalizeCode(raw: string): string | null {
  let out = '';
  for (const ch of raw) {
    const cp = ch.codePointAt(0)!;
    if (cp >= 0x30 && cp <= 0x39) out += ch;
    else if (cp >= 0x660 && cp <= 0x669) out += String(cp - 0x660);
    else if (cp >= 0x6f0 && cp <= 0x6f9) out += String(cp - 0x6f0);
    else if (cp >= 0xff10 && cp <= 0xff19) out += String(cp - 0xff10);
    else if (!ignorable(cp)) return null;
  }
  return /^[0-9]{8}$/.test(out) ? out : null;
}

/**
 * Rejection-sampled 7-digit code payload generator per Contract v1 §C3.1.
 * Bound: 429 * 10^7 = 4,290,000,000 to eliminate modulo bias.
 */
export function randPayload(rb: (n: number) => Uint8Array): number {
  for (;;) {
    const b = rb(4);
    const v = (b[0] * 16777216) + (b[1] << 16) + (b[2] << 8) + b[3];
    if (v < 4_290_000_000) return v % 10_000_000;
  }
}
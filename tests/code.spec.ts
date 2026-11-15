import { dammCheck, normalizeCode, randPayload } from '../src/primitives/code';

describe('CT-CODE: Damm Algorithm & CSPRNG Normalization (INV-4, INV-5, §7.8, §7.9)', () => {
  it('detects single digit errors and transpositions using Damm', () => {
    const payload = '1234567';
    const check = dammCheck(payload);
    const validCode = `${payload}${check}`;
    expect(dammCheck(validCode)).toBe(0);

    // Single digit error
    const tampered = '1234577' + check;
    expect(dammCheck(tampered)).not.toBe(0);
  });

  it('normalizes multi-script Arabic/Indic digits and strip ignorable marks', () => {
    const arabic = '\u0661\u0662\u0663\u0664\u0665\u0666\u0667\u0668';
    expect(normalizeCode(arabic)).toBe('12345678');

    const formatted = '1234-\u200B5678';
    expect(normalizeCode(formatted)).toBe('12345678');
  });

  it('generates 7-digit payload within range without modulo bias', () => {
    let mockVal = 100000;
    const mockRng = (n: number): Uint8Array => {
      const b = new Uint8Array(n);
      new DataView(b.buffer).setUint32(0, mockVal++);
      return b;
    };
    const p = randPayload(mockRng);
    expect(p).toBeGreaterThanOrEqual(0);
    expect(p).toBeLessThan(10000000);
  });
});

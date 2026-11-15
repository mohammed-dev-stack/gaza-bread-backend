import { encode, decode } from '../src/primitives/cbor-d1';

describe('CT-CBOR: Canonical CBOR-D1 Conformance (RFC 8949 / INV-8, INV-9)', () => {
  it('enforces shortest-form integers (AM-21)', () => {
    expect(() => decode(new Uint8Array([0x18, 0x17]))).toThrow('CBOR_NON_SHORTEST');
    expect(() => decode(new Uint8Array([0x19, 0x00, 0xff]))).toThrow('CBOR_NON_SHORTEST');
    expect(() => decode(new Uint8Array([0x1a, 0x00, 0x00, 0xff, 0xff]))).toThrow('CBOR_NON_SHORTEST');
  });

  it('rejects forbidden CBOR types (floats, indefinite length)', () => {
    expect(() => decode(new Uint8Array([0xf9, 0x00, 0x00]))).toThrow('CBOR_FORBIDDEN');
    expect(() => decode(new Uint8Array([0x9f, 0xff]))).toThrow('CBOR_FORBIDDEN');
  });

  it('enforces map key sorting (0..23 strictly ascending)', () => {
    const map = new Map<number, any>([
      [5, 'five'],
      [1, 'one'],
    ]);
    const encoded = encode(map);
    const decoded = decode(encoded) as Map<number, any>;
    const keys = Array.from(decoded.keys());
    expect(keys).toEqual([1, 5]);
  });

  it('guarantees determinism invariant: encode(decode(b)) == b', () => {
    const original = encode(new Map<number, any>([[0, 'test'], [1, [10, 20, 30]]]));
    const decoded = decode(original);
    const reencoded = encode(decoded);
    expect(Buffer.from(reencoded)).toEqual(Buffer.from(original));
  });
});

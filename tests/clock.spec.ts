import { fdiv, cdiv, driftMs, anchorWindow, maxEarlyS, maxLateS } from '../src/primitives/clock';

describe('CT-CLK: Integer Clock Arithmetic & Drift Vectors (INV-10, AM-10, §C1.1)', () => {
  it('performs pure integer division without floating-point pollution', () => {
    expect(fdiv(7, 2)).toBe(3);
    expect(fdiv(-7, 2)).toBe(-4);
    expect(cdiv(7, 2)).toBe(4);
    expect(cdiv(-7, 2)).toBe(-3);
  });

  it('calculates deterministic drift bound correctly (200 ppm)', () => {
    // 1000s elapsed -> drift = cdiv(1000 * 200, 1000) = 200ms
    expect(driftMs(1000)).toBe(200);
  });

  it('anchors device window strictly within bounds', () => {
    const win = anchorWindow(1794000000, 100000, 0);
    expect(win.tLo).toBe(1794000100);
    expect(win.tHi).toBe(1794000100);
  });

  it('evaluates early and late skew invariants', () => {
    expect(maxEarlyS(0)).toBe(0);
    expect(maxEarlyS(300)).toBe(300);
    expect(maxLateS(600)).toBe(600);
  });
});

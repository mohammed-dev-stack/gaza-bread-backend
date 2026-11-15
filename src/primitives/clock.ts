// backend/src/primitives/clock.ts
/**
 * Integer-only clock arithmetic and drift bounds per Contract v1 §C1.1, INV-10, and AM-10.
 */

// Pure integer division flooring towards -infinity
export const fdiv = (a: number, b: number): number => Math.floor(a / b);

// Pure integer division ceiling towards +infinity
export const cdiv = (a: number, b: number): number => Math.ceil(a / b);

// Drift bound in ms given elapsed seconds: 200 ppm = 200 / 1,000,000
export const driftMs = (elapsedS: number): number => cdiv(elapsedS * 200, 1000);

// Anchored window calculation per Contract v1 §C1.1
export function anchorWindow(
  anchorSrv: number,
  deltaClientMs: number,
  elapsedS: number
): { tLo: number; tHi: number } {
  const drift = driftMs(elapsedS);
  const deltaS = fdiv(deltaClientMs, 1000);
  const driftS = cdiv(drift, 1000);
  return {
    tLo: anchorSrv + deltaS - driftS,
    tHi: anchorSrv + deltaS + driftS,
  };
}

export const maxEarlyS = (ge: number): number => ge;
export const maxLateS = (gl: number): number => gl;
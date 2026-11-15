// src/modules/allocation/allocation.engine.ts
/**
 * One-line purpose: Pure, deterministic household rotational allocator enforcing priority isolation, multi-factor sorting, and bounded-wait distribution.
 * Tag: [MVP]
 * Invariants Served: INV-C1, INV-C2, INV-C3, INV-1, INV-3, AM-18, AM-25
 */

import { createHmac } from 'crypto';

export interface Req {
  hh: string;          // Id16 canonical text representation (26-char Crockford Base32)
  hhBytes: Uint8Array; // Raw 16-byte buffer (Id16 binary)
  prio: boolean;       // hh_profile.priority_eligible
  carry: number;       // Accumulated consecutive unserved rounds (>= 0)
  score: number;       // Rotational penalty score (7-day historical window bands)
  tie: Uint8Array;     // Deterministic tie-breaker: HMAC-SHA256(K_rot, hh_ref || u32be(dayNo))
}

export interface Cell {
  win: number;         // win_idx (0..31)
  shard: number;       // shard index (0..3)
  lane: 0 | 1;         // 0: STANDARD, 1: PRIORITY
  free: number;        // cap - issued
}

export interface WindowTiming {
  e: number;           // Window end time in UTC epoch seconds
  gl: number;          // Grace late duration in seconds (0..3600)
}

export interface StandbyAssignment {
  win: number;
  shard: number;
  rank: number;        // 1..standbyPerShard (unique per win, shard)
  atSrv: number;       // Exact release instant: e + gl + 600
}

export interface AllocationOutput {
  primary: Map<string, { win: number; shard: number }>;
  standby: Map<string, StandbyAssignment>;
  unserved: string[];
}

/**
 * Lexicographical byte array comparator for deterministic tie-breaking.
 */
export function cmpBytes(a: Uint8Array, b: Uint8Array): number {
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i++) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return a.length - b.length;
}

/**
 * Computes deterministic tie-breaker hash per Contract v1 §C3.3:
 * tie = HMAC-SHA256(K_rot, hh_ref || u32be(dayNo))
 */
export function computeTieBreaker(kRot: Uint8Array, hhRef: Uint8Array, dayNo: number): Uint8Array {
  if (hhRef.length !== 16) {
    throw new Error('ID16_LEN: hhRef must be exactly 16 bytes');
  }
  const buf = new Uint8Array(20);
  buf.set(hhRef, 0);
  const view = new DataView(buf.buffer);
  view.setUint32(16, dayNo, false); // Big-Endian uint32
  return createHmac('sha256', kRot).update(buf).digest();
}

/**
 * Computes the 3-band position for a window per Contract v1 §C3.3:
 * - PRIORITY windows: band = 0
 * - STANDARD windows: floor(3 * r / nS) where r is 0-based rank among sorted STANDARD windows
 */
export function computeBand(winIdx: number, standardWinIndices: number[]): number {
  const r = standardWinIndices.indexOf(winIdx);
  if (r === -1) return 0; // PRIORITY window
  const nS = standardWinIndices.length;
  if (nS === 0) return 0;
  return Math.floor((3 * r) / nS);
}

/**
 * Pure allocation engine:
 * 1. Deterministic total order sort (carry DESC, score DESC, tie ASC).
 * 2. Phase P1: Priority households allocated to lowest available PRIORITY window (INV-C1).
 * 3. Phase P2: All unserved households compete for STANDARD windows.
 * 4. Phase P3: Residual unserved households allocated STANDBY slots up to standbyPerShard (INV-3, AM-18, AM-25).
 */
export function allocate(
  reqs: Req[],
  cells: Cell[],
  standbyPerShard: number,
  windowTimings: Map<number, WindowTiming>
): AllocationOutput {
  // 1. Sort requests by strict deterministic priority order
  const reqSortKey = (a: Req, b: Req): number =>
    b.carry - a.carry || b.score - a.score || cmpBytes(a.tie, b.tie);

  const sorted = [...reqs].sort(reqSortKey);
  const primary = new Map<string, { win: number; shard: number }>();

  // Helper pass for primary quota allocation
  const pass = (list: Req[], targetLane: 0 | 1): void => {
    for (const r of list) {
      const candidates = cells.filter((c) => c.lane === targetLane && c.free > 0);
      if (candidates.length === 0) continue;

      // Desirability: lowest win_idx first (Assumption A10)
      const minWin = Math.min(...candidates.map((c) => c.win));

      // Shard selection: fullest remaining capacity, tie-broken by lowest shard index
      const bestCell = candidates
        .filter((c) => c.win === minWin)
        .sort((a, b) => b.free - a.free || a.shard - b.shard)[0];

      bestCell.free--;
      primary.set(r.hh, { win: bestCell.win, shard: bestCell.shard });
    }
  };

  // Phase P1: Eligible households into PRIORITY windows (INV-C1)
  pass(sorted.filter((r) => r.prio), 1);

  // Phase P2: All unserved households (including unserved priority) into STANDARD windows
  pass(sorted.filter((r) => !primary.has(r.hh)), 0);

  // Phase P3: Standby allocation for unserved households (INV-3, §C3.4)
  const unservedAfterPrimary = sorted.filter((r) => !primary.has(r.hh));
  const standby = new Map<string, StandbyAssignment>();

  // Track next available rank per cell: Map key `${win}:${shard}` -> rank count
  const standbyRanks = new Map<string, number>();

  const assignStandby = (list: Req[], targetLane: 0 | 1): void => {
    for (const r of list) {
      const cellCandidates = cells.filter((c) => c.lane === targetLane);

      // Order cells: win_idx ASC, then shard ASC
      const orderedCells = [...cellCandidates].sort(
        (a, b) => a.win - b.win || a.shard - b.shard
      );

      for (const cell of orderedCells) {
        const key = `${cell.win}:${cell.shard}`;
        const currentRank = standbyRanks.get(key) ?? 0;

        if (currentRank < standbyPerShard) {
          const nextRank = currentRank + 1;
          standbyRanks.set(key, nextRank);

          const timing = windowTimings.get(cell.win);
          if (!timing) {
            throw new Error(`INV22_TIMING_NOT_FOUND: win ${cell.win}`);
          }

          // AM-25 / INV-3: at_srv strictly equals e + gl + 600
          const atSrv = timing.e + timing.gl + 600;

          standby.set(r.hh, {
            win: cell.win,
            shard: cell.shard,
            rank: nextRank,
            atSrv,
          });

          break; // Household received a standby slot, proceed to next household
        }
      }
    }
  };

  // Eligible households attempt standby in PRIORITY windows first
  assignStandby(unservedAfterPrimary.filter((r) => r.prio), 1);

  // Remaining unserved attempt standby in STANDARD windows
  assignStandby(unservedAfterPrimary.filter((r) => !standby.has(r.hh)), 0);

  // Final unserved: households that received neither Primary nor Standby
  const finalUnserved = unservedAfterPrimary
    .filter((r) => !standby.has(r.hh))
    .map((r) => r.hh);

  return {
    primary,
    standby,
    unserved: finalUnserved,
  };
}
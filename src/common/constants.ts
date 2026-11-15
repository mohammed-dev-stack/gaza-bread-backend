/**
 * @file constants.ts
 * @module GazaBread/Common/Constants
 * @description Centralized architectural hard limits, temporal tolerances, cryptographic budget constraints, 
 * and network envelope boundaries derived directly from Gaza Bread Distribution System Contract v1 §2.
 * 
 * @architectural_note All numerical thresholds defined here are immutable protocol invariants. 
 * Modifying these values without a formal Contract Change Request (CCR) violates offline integrity proofs, 
 * device synchronization logic, and security guardrails.
 */

// ============================================================================
// 1. TEMPORAL & CLOCK SYNCHRONIZATION INVARIANTS (Contract v1 §2.1)
// ============================================================================

/**
 * Maximum allowable device clock drift in parts-per-million (PPM).
 * Used to compute dynamic drift allowances between synchronization touchpoints.
 */
export const DRIFT_PPM = 200;

/**
 * Maximum single-step clock adjustment (in seconds) permitted during client-side time correction 
 * before classifying the event stream as a severe synchronization anomaly (SHIFT_AT_SYNC).
 */
export const MAX_DEV_STEP_S = 600;

/**
 * Maximum temporal span (in seconds, e.g., 2 hours) a device can operate offline 
 * while maintaining a TRUSTED clock state classification.
 */
export const TIME_TRUST_S = 7200;

/**
 * Maximum offline operational window (in seconds, e.g., 12 hours) before device clock trust 
 * degrades from STALE to SUSPECT, triggering mandatory re-synchronization flags.
 */
export const TIME_SUSPECT_S = 43200;

/**
 * Maximum allowable early skew boundary (in seconds, e.g., 30 minutes) for window redemption validation.
 * Events outside this tolerance are categorized with 'OUT_EARLY' verdict rules.
 */
export const MAX_SKEW_EARLY_S = 1800;

/**
 * Maximum allowable late skew boundary (in seconds, e.g., 36 hours) for window redemption validation.
 * Events outside this threshold are categorized with 'OUT_LATE' verdict rules.
 */
export const MAX_SKEW_LATE_S = 129600;

/**
 * Maximum allowable time delta (in seconds) a device clock is permitted to be ahead 
 * of authoritative server reference time (tLo > recv_srv + MAX_DEV_AHEAD_S).
 */
export const MAX_DEV_AHEAD_S = 2;


// ============================================================================
// 2. ANTI-BRUTE-FORCE & SECURITY LOCKOUT INVARIANTS (Contract v1 §2.2)
// ============================================================================

/**
 * Consecutive failed or anomalous authentication/redemption streak count 
 * required to automatically enforce a mandatory cryptographic device lockout.
 */
export const LOCK_STREAK = 5;

/**
 * Minimum mandatory lockout duration (in seconds) applied during initial penalty tiers.
 */
export const LOCK_MIN_S = 30;

/**
 * Maximum ceiling duration (in seconds, e.g., 15 minutes) for progressive device lockouts.
 */
export const LOCK_MAX_S = 900;


// ============================================================================
// 3. NETWORK, PAYLOAD, & MANIFEST BUDGET CONSTRAINTS (Contract v1 §2.3)
// ============================================================================

/**
 * Strict maximum size limit (in bytes, 40 KB) for compressed Gzip manifests (`manifest_rev.gz`).
 * Directly enforces INV-20 to ensure ultra-low bandwidth delivery over constrained cellular channels.
 */
export const MAX_MANIFEST_GZ_BYTES = 40960; // 40 KB (INV-20)

/**
 * Maximum number of offline event items permitted inside a single batch submission envelope (`POST /v1/events`).
 */
export const MAX_EVENT_BATCH = 200;

/**
 * Maximum HTTP request body payload size (in bytes, 512 KB) for ingestion gateways, 
 * providing robust padding against buffer overflow and memory exhaustion vectors.
 */
export const MAX_PAYLOAD_BODY_BYTES = 524288; // 512 KB

// أضف هذا التصدير المجمع في نهاية ملف constants.ts
export const CONSTANTS = {
  DRIFT_PPM,
  MAX_DEV_STEP_S,
  TIME_TRUST_S,
  TIME_SUSPECT_S,
  MAX_SKEW_EARLY_S,
  MAX_SKEW_LATE_S,
  MAX_DEV_AHEAD_S,
  LOCK_STREAK,
  LOCK_MIN_S,
  LOCK_MAX_S,
  MAX_MANIFEST_GZ_BYTES,
  MAX_EVENT_BATCH,
  MAX_PAYLOAD_BODY_BYTES,
};
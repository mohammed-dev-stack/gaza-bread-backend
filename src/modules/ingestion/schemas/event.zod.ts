/**
 * @file event.zod.ts
 * @module GazaBread/Ingestion/Schemas
 * @description Zod validation schemas for event batch envelopes and individual event types 
 * (REDEEM, REVERSE, LOCKOUT, CLOCK_ANOMALY), enforcing ULID formats, enum constraints, 
 * and cross-field temporal refinements (tLo <= tHi).
 */

import { z } from 'zod';

const ULID_REGEX = /^[0-7][0-9A-HJKMNP-TV-Z]{25}$/;
const DP_REGEX = /^[a-z0-9-]{3,12}$/;
const CIVIL_DATE_REGEX = /^\d{4}-\d{2}-\d{2}$/;

// Base event fields shared across types
const baseEventSchema = z.object({
  eventId: z.string().regex(ULID_REGEX, { message: 'Invalid ULID format for eventId' }),
  type: z.enum(['REDEEM', 'REVERSE', 'LOCKOUT', 'CLOCK_ANOMALY']),
  deviceId: z.string().regex(ULID_REGEX, { message: 'Invalid ULID format for deviceId' }),
  seq: z.number().int().min(1, { message: 'Sequence number must be a positive integer >= 1' }),
  dp: z.string().regex(DP_REGEX, { message: 'Invalid distribution point identifier' }),
  day: z.string().regex(CIVIL_DATE_REGEX).nullable().optional(),
  wallMs: z.number().int().nonnegative(),
  tLo: z.number().int().nonnegative().nullable().optional(),
  tHi: z.number().int().nonnegative().nullable().optional(),
  clk: z.enum(['TRUSTED', 'STALE', 'SUSPECT']),
});

// Type 0: REDEEM
const redeemEventSchema = baseEventSchema.extend({
  type: z.literal('REDEEM'),
  tid: z.string().regex(ULID_REGEX, { message: 'Invalid ticket ID (tid)' }),
  path: z.enum(['A', 'B']),
  sh: z.number().int().min(0).max(3),
  mrev: z.number().int().nonnegative().nullable().optional(),
  verdict: z.string(),
  ovr: z.enum([
    'NONE',
    'OUT_EARLY',
    'OUT_LATE',
    'FOREIGN_SHARD',
    'FOREIGN_SHARD_OUT_EARLY',
    'FOREIGN_SHARD_OUT_LATE',
  ]),
  sc: z
    .object({
      r: z.number().int().nonnegative(),
      redeemedOwn: z.number().int().nonnegative(),
    })
    .optional(),
});

// Type 1: REVERSE
const reverseEventSchema = baseEventSchema.extend({
  type: z.literal('REVERSE'),
  tid: z.string().regex(ULID_REGEX),
  target: z.string().regex(ULID_REGEX, { message: 'Target eventId required for reversal' }),
});

// Type 2: LOCKOUT
const lockoutEventSchema = baseEventSchema.extend({
  type: z.literal('LOCKOUT'),
  streak: z.number().int().min(5),
  lockS: z.number().int().min(30).max(900),
});

// Type 3: CLOCK_ANOMALY
const clockAnomalyEventSchema = baseEventSchema.extend({
  type: z.literal('CLOCK_ANOMALY'),
  anomaly: z.string(),
  deltaMs: z.number().int(),
  sinceSeq: z.number().int().min(1).optional(),
});

// Unified event schema with cross-field validation (tLo <= tHi)
export const SingleEventSchema = z
  .discriminatedUnion('type', [
    redeemEventSchema,
    reverseEventSchema,
    lockoutEventSchema,
    clockAnomalyEventSchema,
  ])
  .refine(
    (data) => {
      if (data.tLo !== null && data.tLo !== undefined && data.tHi !== null && data.tHi !== undefined) {
        return data.tLo <= data.tHi;
      }
      return true;
    },
    {
      message: 'EVENT_INVALID: tLo cannot exceed tHi',
      path: ['tLo'],
    },
  );

// Outer Batch Wrapper (1..200 events)
export const EventBatchEnvelopeSchema = z.object({
  events: z
    .array(SingleEventSchema)
    .min(1, { message: 'Event batch cannot be empty' })
    .max(200, { message: 'Event batch exceeds MAX_EVENTS_PER_BATCH limit of 200' }),
});

export type EventBatchDto = z.infer<typeof EventBatchEnvelopeSchema>;
export type SingleEventDto = z.infer<typeof SingleEventSchema>;
// backend/src/common/enums.ts
/**
 * Authoritative Enums per Contract v1 §D2
 */

export enum Lane {
  STANDARD = 0,
  PRIORITY = 1,
}

export enum TicketKind {
  PRIMARY = 0,
  STANDBY = 1,
}

export enum TicketStatus {
  ISSUED = 0,
  VOID = 1,
}

export enum EventType {
  REDEEM = 0,
  REVERSE = 1,
  LOCKOUT = 2,
  CLOCK_ANOMALY = 3,
}

export enum ClockStatus {
  TRUSTED = 'TRUSTED',
  STALE = 'STALE',
  SUSPECT = 'SUSPECT',
}

export enum OverrideReason {
  NONE = 0,
  OUT_EARLY = 1,
  OUT_LATE = 2,
  FOREIGN_SHARD = 3,
  FOREIGN_SHARD_OUT_EARLY = 4,
  FOREIGN_SHARD_OUT_LATE = 5,
}

export enum IncidentType {
  DUPLICATE_REDEMPTION = 0,
  CAPACITY_EXCEEDED = 1,
  SEQ_GAP = 2,
  EVENT_CONFLICT = 3,
  UNKNOWN_TICKET = 4,
  FAILOVER_USED = 5,
  CLOCK_SHIFT = 6,
  VOID_REDEEMED = 7,
  DEVICE_SCOPE = 8,
  FIELD_MISMATCH = 9,
}

export enum IncidentState {
  OPEN = 0,
  ACKED = 1,
  RESOLVED = 2,
}
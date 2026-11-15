import { z } from 'zod';

export const WindowSchema = z.object({
  s: z.number().int().nonnegative(),
  e: z.number().int().nonnegative(),
  lane: z.enum(['STANDARD', 'PRIORITY']),
  ge: z.number().int().min(0).max(900),
  gl: z.number().int().min(0).max(3600),
  caps: z.array(z.number().int().nonnegative().max(1000)).min(1).max(4),
});

export const RosterEntrySchema = z.object({
  deviceId: z.string().regex(/^[0-7][0-9A-HJKMNP-TV-Z]{25}$/),
  shard: z.number().int().min(0).max(3),
});

export const SavePlanSchema = z.object({
  shc: z.number().int().min(1).max(4),
  offMin: z.union([z.literal(120), z.literal(180)]),
  windows: z.array(WindowSchema).min(0).max(32),
  standbyPerShard: z.number().int().min(0).max(25),
  roster: z.array(RosterEntrySchema).max(4),
});

export type SavePlanDto = z.infer<typeof SavePlanSchema>;

export const VoidTicketSchema = z.object({
  reasonKey: z.string().regex(/^[a-z][a-z0-9_.]{2,63}$/),
});

export type VoidTicketDto = z.infer<typeof VoidTicketSchema>;

export const ResolveIncidentSchema = z.object({
  resolution: z.enum(['CONFIRMED_FRAUD', 'CONFIRMED_BENIGN', 'DATA_ERROR', 'DUPLICATE_OF_OTHER']),
});

export type ResolveIncidentDto = z.infer<typeof ResolveIncidentSchema>;

export const CreateEnrollCodeSchema = z.object({
  dp: z.string().regex(/^[a-z0-9-]{3,12}$/),
});

export type CreateEnrollCodeDto = z.infer<typeof CreateEnrollCodeSchema>;

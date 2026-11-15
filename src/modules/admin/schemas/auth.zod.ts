/**
 * @file auth.zod.ts
 * @module GazaBread/Admin/Schemas
 * @description Zod validation schema for administrative login credentials.
 */

import { z } from 'zod';

export const AdminLoginSchema = z.object({
  username: z
    .string()
    .min(3, { message: 'Username must be at least 3 characters long' })
    .max(64, { message: 'Username exceeds maximum length' })
    .regex(/^[a-zA-Z0-9_.-]+$/, { message: 'Username contains invalid characters' }),
  password: z
    .string()
    .min(8, { message: 'Password must be at least 8 characters long' })
    .max(128, { message: 'Password exceeds maximum length' }),
});

export type AdminLoginDto = z.infer<typeof AdminLoginSchema>;
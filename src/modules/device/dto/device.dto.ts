import { z } from 'zod';

export const EnrollDeviceSchema = z.object({
  enrollCode: z
    .string()
    .length(12)
    .regex(/^[0-9A-HJKMNP-TV-Z]{12}$/, { message: 'Invalid Crockford Base32 enroll code' }),
});

export type EnrollDeviceDto = z.infer<typeof EnrollDeviceSchema>;

export interface EnrollResponse {
  deviceId: string;
  dp: string;
  credential: string;
  srv: number;
}

export interface TimeResponse {
  srv: number;
}

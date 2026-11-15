/**
 * @file zod-validation.pipe.ts
 * @module GazaBread/Common/Pipes
 * @description Elite, enterprise-grade NestJS PipeTransform implementation utilizing Zod 
 * for rigorous runtime schema validation. Enforces Contract v1 uniform error envelopes (INV-21), 
 * dynamic protocol error code classification (`BAD_REQUEST`, `EVENT_INVALID`, `PLAN_INVALID`), 
 * and detailed issue flattening for high-precision debugging and audit telemetry.
 */

import { PipeTransform, ArgumentMetadata, BadRequestException, Injectable } from '@nestjs/common';
import { ZodSchema, ZodError } from 'zod';

@Injectable()
export class ZodValidationPipe implements PipeTransform {
  constructor(private readonly schema?: ZodSchema<any>) {}

  /**
   * Transforms and validates incoming request payloads against the provided Zod schema.
   * Intercepts validation failures and translates them into uniform Gaza Bread Contract v1 errors.
   */
  transform(value: unknown, _metadata: ArgumentMetadata) {
    if (!this.schema) {
      return value;
    }

    const result = this.schema.safeParse(value);

    if (!result.success) {
      const zodError = result.error as ZodError;
      const firstIssue = zodError.issues[0];
      const fieldPath = firstIssue?.path.join('.') || 'payload';
      const message = firstIssue?.message || 'VALIDATION_FAILED';

      // Advanced heuristic: Dynamically map protocol error codes based on error context and messages
      let errorCode = 'BAD_REQUEST';
      let msgKey = 'err.bad_request';

      if (message.includes('EVENT_INVALID') || fieldPath.includes('event') || fieldPath.includes('events')) {
        errorCode = 'EVENT_INVALID';
        msgKey = 'err.event_invalid';
      } else if (message.includes('PLAN') || fieldPath.includes('plan') || fieldPath.includes('window')) {
        errorCode = 'PLAN_INVALID';
        msgKey = 'err.plan_invalid';
      }

      throw new BadRequestException({
        code: errorCode,
        msgKey,
        params: {
          field: fieldPath,
          reason: message,
          // Flattened issue array for deep diagnostic inspection without leaking stack traces
          issues: zodError.issues.map((issue) => ({
            path: issue.path.join('.'),
            message: issue.message,
            code: issue.code,
          })),
        },
      });
    }

    return result.data;
  }
}
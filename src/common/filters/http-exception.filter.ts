/**
 * @file http-exception.filter.ts
 * @module GazaBread/Common/Filters
 * @description Global exception filter capturing all thrown exceptions (HTTP, NestJS framework, 
 * payload body parser violations, and unhandled native errors) and normalizing them strictly 
 * into the Contract v1 uniform JSON error envelope format without leaking stack traces.
 */

import {
  ExceptionFilter,
  Catch,
  ArgumentsHost,
  HttpException,
  HttpStatus,
  Logger,
} from '@nestjs/common';
import { Request, Response } from 'express';
import { ERROR_REGISTRY } from '../errors';

@Catch()
export class HttpExceptionFilter implements ExceptionFilter {
  private readonly logger = new Logger(HttpExceptionFilter.name);

  catch(exception: unknown, host: ArgumentsHost) {
    const ctx = host.switchToHttp();
    const response = ctx.getResponse<Response>();
    const request = ctx.getRequest<Request>();

    let status = HttpStatus.INTERNAL_SERVER_ERROR;
    let code = 'INTERNAL';
    let msgKey = 'err.internal';
    let params: Record<string, any> = {};

    // 1. Intercept Body-Parser / Payload Size Violations (e.g., Express payload too large / 413)
    if (exception instanceof Error && (exception as any).type === 'entity.too.large') {
      status = HttpStatus.PAYLOAD_TOO_LARGE;
      code = 'PAYLOAD_TOO_LARGE';
      msgKey = 'err.payload_too_large';
      params = { limit: (exception as any).limit };
    }
    // 2. Intercept NestJS Built-in & Custom HttpExceptions
    else if (exception instanceof HttpException) {
      status = exception.getStatus();
      const exceptionResponse = exception.getResponse();

      if (typeof exceptionResponse === 'object' && exceptionResponse !== null) {
        const errObj = exceptionResponse as any;
        code = errObj.code || this.mapStatusToCode(status);
        msgKey = errObj.msgKey || this.mapStatusToMsgKey(status);
        params = errObj.params || (errObj.message ? { message: errObj.message } : {});
      } else {
        code = this.mapStatusToCode(status);
        msgKey = this.mapStatusToMsgKey(status);
        params = { message: exceptionResponse };
      }
    } 
    // 3. Unhandled Native / System Errors
    else if (exception instanceof Error) {
      this.logger.error(`Unhandled Exception [${request.method} ${request.url}]: ${exception.message}`, exception.stack);
      status = HttpStatus.INTERNAL_SERVER_ERROR;
      code = 'INTERNAL';
      msgKey = 'err.internal';
      params = { reason: exception.message };
    } else {
      this.logger.error(`Unknown fatal exception thrown on ${request.method} ${request.url}`);
      status = HttpStatus.INTERNAL_SERVER_ERROR;
      code = 'INTERNAL';
      msgKey = 'err.internal';
    }

    // Ensure response headers do not leak internal telemetry or stack traces
    response.setHeader('Content-Type', 'application/json; charset=utf-8');
    response.status(status).json({
      code,
      msgKey,
      params,
    });
  }

  private mapStatusToCode(status: number): string {
    switch (status) {
      case HttpStatus.BAD_REQUEST:
        return 'BAD_REQUEST';
      case HttpStatus.UNAUTHORIZED:
        return 'AUTH_REQUIRED';
      case HttpStatus.FORBIDDEN:
        return 'AUTH_FORBIDDEN';
      case HttpStatus.NOT_FOUND:
        return 'NOT_FOUND';
      case HttpStatus.METHOD_NOT_ALLOWED:
        return 'METHOD_NOT_ALLOWED';
      case HttpStatus.CONFLICT:
        return 'PLAN_CONFLICT';
      case HttpStatus.PAYLOAD_TOO_LARGE:
        return 'PAYLOAD_TOO_LARGE';
      case HttpStatus.TOO_MANY_REQUESTS:
        return 'TOO_MANY_REQUESTS';
      case HttpStatus.UNPROCESSABLE_ENTITY:
        return 'PLAN_INVALID';
      default:
        return 'INTERNAL';
    }
  }

  private mapStatusToMsgKey(status: number): string {
    const code = this.mapStatusToCode(status);
    return ERROR_REGISTRY[code]?.msgKey || 'err.internal';
  }
}
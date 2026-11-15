/**
 * @file audit-logger.service.ts
 * @module GazaBread/Telemetry
 * @description Enterprise security audit logging service generating structured JSON audit trails 
 * for administrative actions, security transitions, and operational overrides.
 */

import { Injectable, Logger } from '@nestjs/common';

export type AuditSeverity = 'INFO' | 'WARN' | 'CRITICAL';

export interface AuditEventContext {
  actorId?: string;
  actorRole?: string;
  ipAddress?: string;
  resource?: string;
  action?: string;
  details?: Record<string, any>;
}

@Injectable()
export class AuditLoggerService {
  private readonly logger = new Logger('AuditLogger');

  logAudit(severity: AuditSeverity, message: string, context: AuditEventContext): void {
    const auditRecord = {
      timestamp: Math.floor(Date.now() / 1000),
      isoTime: new Date().toISOString(),
      severity,
      message,
      actorId: context.actorId || 'SYSTEM',
      actorRole: context.actorRole || 'INTERNAL',
      ipAddress: context.ipAddress || 'unknown',
      resource: context.resource || 'N/A',
      action: context.action || 'EXECUTE',
      details: context.details || {},
    };

    const formattedLog = JSON.stringify(auditRecord);

    switch (severity) {
      case 'CRITICAL':
        this.logger.error(`[AUDIT-CRITICAL] ${formattedLog}`);
        break;
      case 'WARN':
        this.logger.warn(`[AUDIT-WARN] ${formattedLog}`);
        break;
      case 'INFO':
      default:
        this.logger.log(`[AUDIT-INFO] ${formattedLog}`);
        break;
    }
  }
}
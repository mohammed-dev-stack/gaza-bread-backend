/**
 * @file admin-auth.guard.ts
 * @module GazaBread/Common/Guards
 * @description Zero-trust NestJS Guard validating opaque Bearer session tokens against 
 * SHA-256 token hashes in PostgreSQL with constant-time comparison and role hierarchy enforcement.
 */

import {
  Injectable,
  CanActivate,
  ExecutionContext,
  UnauthorizedException,
  ForbiddenException,
  SetMetadata,
} from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { Request } from 'express';
import { Pool } from 'pg';
import { createHash, timingSafeEqual } from 'crypto';
import { id16ToText } from '../../primitives/id16';

export type AdminRole = 'ADMIN' | 'DISPATCHER' | 'AUDITOR';

const ROLE_HIERARCHY: Record<AdminRole, number> = {
  AUDITOR: 0,
  DISPATCHER: 1,
  ADMIN: 2,
};

export const Roles = (...roles: AdminRole[]) => SetMetadata('roles', roles);

export interface AuthenticatedAdminRequest extends Request {
  admin: {
    adminId: string;
    username: string;
    role: AdminRole;
  };
}

@Injectable()
export class AdminAuthGuard implements CanActivate {
  constructor(
    private readonly pool: Pool,
    private readonly reflector: Reflector,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const requiredRoles = this.reflector.get<AdminRole[]>('roles', context.getHandler());
    const req = context.switchToHttp().getRequest<AuthenticatedAdminRequest>();
    const authHeader = req.headers['authorization'];

    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      throw new UnauthorizedException({
        code: 'AUTH_REQUIRED',
        msgKey: 'err.auth_required',
        params: { reason: 'MISSING_BEARER_TOKEN' },
      });
    }

    const rawToken = authHeader.slice(7).trim();
    if (!rawToken || rawToken.length < 32) {
      throw new UnauthorizedException({
        code: 'AUTH_REQUIRED',
        msgKey: 'err.auth_required',
        params: { reason: 'INVALID_TOKEN_FORMAT' },
      });
    }

    const tokenHash = createHash('sha256').update(rawToken).digest();
    const srvNow = Math.floor(Date.now() / 1000);

    const sessionRes = await this.pool.query(
      `SELECT s.token_hash, s.expires_srv, s.revoked_srv, u.admin_id, u.username, u.role
       FROM admin_session s
       JOIN admin_user u ON s.admin_id = u.admin_id
       WHERE s.token_hash = $1;`,
      [tokenHash],
    );

    if (sessionRes.rows.length === 0) {
      throw new UnauthorizedException({
        code: 'AUTH_REQUIRED',
        msgKey: 'err.auth_required',
        params: { reason: 'SESSION_NOT_FOUND' },
      });
    }

    const row = sessionRes.rows[0];

    // Timing-attack mitigation with strict length verification rule
    const storedHash = row.token_hash as Buffer;
    if (storedHash.length !== tokenHash.length || !timingSafeEqual(storedHash, tokenHash)) {
      throw new UnauthorizedException({
        code: 'AUTH_REQUIRED',
        msgKey: 'err.auth_required',
        params: { reason: 'TOKEN_HASH_MISMATCH' },
      });
    }

    if (row.revoked_srv !== null || Number(row.expires_srv) <= srvNow) {
      throw new UnauthorizedException({
        code: 'AUTH_REQUIRED',
        msgKey: 'err.auth_required',
        params: { reason: 'SESSION_EXPIRED_OR_REVOKED' },
      });
    }

    const roleMapping: AdminRole[] = ['ADMIN', 'DISPATCHER', 'AUDITOR'];
    const userRole = roleMapping[row.role] || 'AUDITOR';

    if (requiredRoles && requiredRoles.length > 0) {
      const userLevel = ROLE_HIERARCHY[userRole] ?? 0;
      const hasAllowedRole = requiredRoles.some((role) => userLevel >= (ROLE_HIERARCHY[role] ?? 99));

      if (!hasAllowedRole) {
        throw new ForbiddenException({
          code: 'AUTH_FORBIDDEN',
          msgKey: 'err.auth_forbidden',
          params: { required: requiredRoles.join(','), actual: userRole },
        });
      }
    }

    req.admin = {
      adminId: id16ToText(row.admin_id),
      username: row.username,
      role: userRole,
    };

    return true;
  }
}
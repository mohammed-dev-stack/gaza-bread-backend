/**
 * @file admin-auth.service.ts
 * @module GazaBread/Admin
 * @description Enterprise authentication service implementing Redis rate-limiting, 
 * scrypt password hashing, timing-safe comparison, and opaque session management.
 */

import {
  Injectable,
  UnauthorizedException,
  HttpException,
  HttpStatus,
} from '@nestjs/common';
import { Pool } from 'pg';
import { Redis } from 'ioredis';
import { randomBytes, createHash, scryptSync, timingSafeEqual } from 'crypto';
import { AdminLoginDto } from './schemas/auth.zod';
import { id16ToText } from '../../primitives/id16';

@Injectable()
export class AdminAuthService {
  constructor(
    private readonly pool: Pool,
    private readonly redis: Redis,
  ) {}

  async login(dto: AdminLoginDto, clientIp: string) {
    const rateLimitKey = `admin:login:fail:${dto.username}:${clientIp}`;

    // Redis Brute-Force Throttling (Max 5 failures in 15 minutes)
    const failCountStr = await this.redis.get(rateLimitKey);
    const failCount = failCountStr ? parseInt(failCountStr, 10) : 0;
    if (failCount >= 5) {
      throw new HttpException(
        {
          code: 'TOO_MANY_REQUESTS',
          msgKey: 'err.too_many_requests',
          params: { reason: 'BRUTE_FORCE_LOCKOUT', retryAfterSec: 900 },
        },
        HttpStatus.TOO_MANY_REQUESTS,
      );
    }

    const userRes = await this.pool.query(
      `SELECT admin_id, username, password_hash, role FROM admin_user WHERE username = $1;`,
      [dto.username],
    );

    const dummyHash = Buffer.alloc(64, 0);
    const passwordHashBuffer = userRes.rows.length > 0 ? (userRes.rows[0].password_hash as Buffer) : dummyHash;
    const candidateHash = scryptSync(dto.password, 'gaza-bread-salt-v1', 64);

    let isPasswordValid = false;
    if (
      userRes.rows.length > 0 &&
      passwordHashBuffer.length === candidateHash.length &&
      timingSafeEqual(passwordHashBuffer, candidateHash)
    ) {
      isPasswordValid = true;
    }

    if (!isPasswordValid) {
      await this.redis.multi().incr(rateLimitKey).expire(rateLimitKey, 900).exec();
      throw new UnauthorizedException({
        code: 'AUTH_REQUIRED',
        msgKey: 'err.auth_required',
        params: { reason: 'INVALID_CREDENTIALS' },
      });
    }

    await this.redis.del(rateLimitKey);

    const user = userRes.rows[0];
    const srvNow = Math.floor(Date.now() / 1000);
    const expiresSrv = srvNow + 28800; // 8 hours TTL

    const rawTokenBytes = randomBytes(32);
    const rawToken = rawTokenBytes.toString('base64url');
    const tokenHash = createHash('sha256').update(rawToken).digest();

    await this.pool.query(
      `INSERT INTO admin_session (token_hash, admin_id, expires_srv, revoked_srv)
        VALUES ($1, $2, $3, NULL);`,
      [tokenHash, user.admin_id, expiresSrv],
    );

    const roleMapping = ['ADMIN', 'DISPATCHER', 'AUDITOR'];
    const roleName = roleMapping[user.role] || 'AUDITOR';

    return {
      token: rawToken,
      expiresAt: expiresSrv,
      role: roleName,
    };
  }

  async logout(rawToken: string): Promise<{ success: boolean }> {
    const tokenHash = createHash('sha256').update(rawToken).digest();
    const srvNow = Math.floor(Date.now() / 1000);

    await this.pool.query(
      `UPDATE admin_session SET revoked_srv = $1 WHERE token_hash = $2 AND revoked_srv IS NULL;`,
      [srvNow, tokenHash],
    );

    return { success: true };
  }

  async getProfile(adminIdBytes: Buffer) {
    const res = await this.pool.query(
      `SELECT admin_id, username, role FROM admin_user WHERE admin_id = $1;`,
      [adminIdBytes],
    );

    if (res.rows.length === 0) {
      throw new UnauthorizedException({
        code: 'AUTH_REQUIRED',
        msgKey: 'err.auth_required',
        params: { reason: 'USER_NOT_FOUND' },
      });
    }

    const r = res.rows[0];
    const roleMapping = ['ADMIN', 'DISPATCHER', 'AUDITOR'];

    return {
      adminId: id16ToText(r.admin_id),
      username: r.username,
      role: roleMapping[r.role] || 'AUDITOR',
    };
  }
}
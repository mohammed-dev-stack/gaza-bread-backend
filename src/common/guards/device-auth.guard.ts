import {
  Injectable,
  CanActivate,
  ExecutionContext,
  UnauthorizedException,
  ForbiddenException,
} from '@nestjs/common';
import { Request } from 'express';
import { Pool } from 'pg';
import { createHash } from 'crypto';
import { id16ToText } from '../../primitives/id16';

export interface AuthenticatedDeviceRequest extends Request {
  device: {
    deviceIdBytes: Buffer;
    deviceIdText: string;
    dp: string;
  };
}

@Injectable()
export class DeviceAuthGuard implements CanActivate {
  constructor(private readonly pool: Pool) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const req = context.switchToHttp().getRequest<AuthenticatedDeviceRequest>();
    const authHeader = req.headers['authorization'];

    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      throw new UnauthorizedException({
        code: 'AUTH_REQUIRED',
        msgKey: 'err.auth_required',
        params: {},
      });
    }

    const token = authHeader.slice(7).trim();
    if (token.length !== 43) {
      throw new UnauthorizedException({
        code: 'AUTH_REQUIRED',
        msgKey: 'err.auth_required',
        params: { reason: 'CREDENTIAL_FORMAT' },
      });
    }

    const credBuffer = Buffer.from(token, 'base64url');
    const credHash = createHash('sha256').update(credBuffer).digest();

    const res = await this.pool.query(
      `SELECT device_id, dp_id, revoked_srv 
       FROM device 
       WHERE credential_hash = $1;`,
      [credHash],
    );

    if (res.rows.length === 0) {
      throw new ForbiddenException({
        code: 'AUTH_FORBIDDEN',
        msgKey: 'err.auth_forbidden',
        params: {},
      });
    }

    const row = res.rows[0];
    if (row.revoked_srv !== null) {
      throw new ForbiddenException({
        code: 'DEVICE_REVOKED',
        msgKey: 'err.device_revoked',
        params: {},
      });
    }

    req.device = {
      deviceIdBytes: row.device_id,
      deviceIdText: id16ToText(row.device_id),
      dp: row.dp_id,
    };

    return true;
  }
}

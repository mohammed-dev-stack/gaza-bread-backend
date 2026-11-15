import {
  Injectable,
  ForbiddenException,
} from '@nestjs/common';
import { Pool } from 'pg';

export interface ManifestListItem {
  day: string;
  rev: number;
  exp: number;
  bytes: number;
}

@Injectable()
export class ManifestService {
  constructor(private readonly pool: Pool) {}

  private dayNoToLabel(dayNo: number): string {
    const z = dayNo + 719468;
    const era = Math.floor((z >= 0 ? z : z - 146096) / 146097);
    const doe = z - era * 146097;
    const yoe = Math.floor((doe - Math.floor(doe / 1460) + Math.floor(doe / 36524) - Math.floor(doe / 146096)) / 365);
    const y = yoe + era * 400;
    const doy = doe - (365 * yoe + Math.floor(yoe / 4) - Math.floor(yoe / 100));
    const mp = Math.floor((5 * doy + 2) / 153);
    const d = doy - Math.floor((153 * mp + 2) / 5) + 1;
    const m = mp < 10 ? mp + 3 : mp - 9;
    const finalYear = m <= 2 ? y + 1 : y;

    const mm = String(m).padStart(2, '0');
    const dd = String(d).padStart(2, '0');
    return `${finalYear}-${mm}-${dd}`;
  }

  async listManifests(
    requestDp: string,
    deviceAssignedDp: string,
    srvNow: number,
  ): Promise<{ items: ManifestListItem[] }> {
    if (requestDp !== deviceAssignedDp) {
      throw new ForbiddenException({
        code: 'AUTH_FORBIDDEN',
        msgKey: 'err.auth_forbidden',
        params: {},
      });
    }

    const minExp = srvNow - 86400;
    const res = await this.pool.query(
      `SELECT m.day_no, m.rev, m.exp, m.gz_len 
       FROM manifest_rev m
       INNER JOIN (
         SELECT dp_id, day_no, MAX(rev) AS max_rev
         FROM manifest_rev
         WHERE dp_id = $1
         GROUP BY dp_id, day_no
       ) latest ON m.dp_id = latest.dp_id AND m.day_no = latest.day_no AND m.rev = latest.max_rev
       WHERE m.dp_id = $1 AND m.exp > $2
       ORDER BY m.day_no ASC;`,
      [requestDp, minExp],
    );

    const items: ManifestListItem[] = res.rows.map((r) => ({
      day: this.dayNoToLabel(Number(r.day_no)),
      rev: Number(r.rev),
      exp: Number(r.exp),
      bytes: Number(r.gz_len),
    }));

    return { items };
  }

  async getManifestPayload(
  requestDp: string,
  deviceAssignedDp: string,
  dayNo: number,
): Promise<{ rev: number; gz: Buffer } | null> {
  if (requestDp !== deviceAssignedDp) {
    throw new ForbiddenException({
      code: 'AUTH_FORBIDDEN',
      msgKey: 'err.auth_forbidden',
      params: {},
    });
  }

  const res = await this.pool.query(
    `SELECT rev, gz
     FROM manifest_rev
     WHERE dp_id = $1 AND day_no = $2
     ORDER BY rev DESC
     LIMIT 1;`,
    [requestDp, dayNo],
  );

  if (res.rows.length === 0) return null;

  const row = res.rows[0];
  let gzBuffer: Buffer;

  // التأكد الهندسي من تحويل الحقل إلى Buffer بغض النظر عن طريقة إرجاعه من الـ pg driver
  if (Buffer.isBuffer(row.gz)) {
    gzBuffer = row.gz;
  } else if (typeof row.gz === 'string') {
    // إذا كان مخزناً كنص Hex يبدأ بـ \x
    const hexStr = row.gz.startsWith('\\x') ? row.gz.slice(2) : row.gz;
    gzBuffer = Buffer.from(hexStr, 'hex');
  } else {
    gzBuffer = Buffer.from(row.gz);
  }

  return {
    rev: Number(row.rev),
    gz: gzBuffer,
  };
}
}

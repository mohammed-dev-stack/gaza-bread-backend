import {
  Controller,
  Get,
  Param,
  Headers,
  Res,
  UseGuards,
  Req,
  HttpStatus,
  NotFoundException,
  BadRequestException,
} from '@nestjs/common';
import { Response } from 'express';
import { DeviceAuthGuard, AuthenticatedDeviceRequest } from '../../common/guards/device-auth.guard';
import { ManifestService } from './manifest.service';

@Controller('v1/dp/:dp')
@UseGuards(DeviceAuthGuard)
export class ManifestController {
  constructor(private readonly manifestService: ManifestService) {}

  @Get('manifests')
  async listManifests(
    @Param('dp') dp: string,
    @Req() req: AuthenticatedDeviceRequest,
  ) {
    const srvNow = Math.floor(Date.now() / 1000);
    return this.manifestService.listManifests(
      dp,
      req.device.dp,
      srvNow,
    );
  }

  @Get('days/:day/manifest')
  async getManifest(
    @Param('dp') dp: string,
    @Param('day') day: string,
    @Headers('if-none-match') ifNoneMatch: string | undefined,
    @Req() req: AuthenticatedDeviceRequest,
    @Res() res: Response,
  ) {
    // 1. التحقق الصارم من صحة صيغة التاريخ (ISO Date Format: YYYY-MM-DD)
    if (!/^\d{4}-\d{2}-\d{2}$/.test(day)) {
      throw new BadRequestException({
        code: 'BAD_REQUEST',
        msgKey: 'err.bad_request',
        params: { field: 'day' },
      });
    }

    // 2. تحويل التاريخ المدني إلى رقم يوم (Day Number) صحيح 100% بدون أي كسور عشرية
    const dayNo = this.parseCivilDateToDayNo(day);
    
    // 3. جلب الـ Payload الخاص بالـ Manifest من طبقة الخدمة وقاعدة البيانات
    const result = await this.manifestService.getManifestPayload(dp, req.device.dp, dayNo);

    if (!result) {
      throw new NotFoundException({
        code: 'MANIFEST_NOT_FOUND',
        msgKey: 'err.manifest_not_found',
        params: { dp, day },
      });
    }

    // 4. إدارة التخزين المؤقت وتحسين الأداء عبر ETag (HTTP Caching)
    const etag = `"${result.rev}"`;
    if (ifNoneMatch === etag) {
      res.status(HttpStatus.NOT_MODIFIED).send();
      return;
    }

    // 5. ضبط الرؤوس (Headers) وإرسال البيانات الخام بصيغة application/cbor لمنع تعارض فك الضغط التلقائي
    res.setHeader('Content-Type', 'application/cbor');
    res.setHeader('ETag', etag);
    res.setHeader('Content-Length', result.gz.length);
    res.status(HttpStatus.OK).send(result.gz);
  }

  /**
   * خوارزمية هندسية دقيقة لتحويل التاريخ المدني (Civil Date) إلى Day Number (Rata Die).
   * مغلفة بالكامل بـ Math.floor لمنع توليد أي أعداد عشرية (Floats) لتجنب أخطاء قاعدة البيانات.
   */
  private parseCivilDateToDayNo(dayStr: string): number {
    const [y, m, d] = dayStr.split('-').map(Number);
    const yAdj = m <= 2 ? y - 1 : y;
    
    const era = Math.floor((yAdj >= 0 ? yAdj : yAdj - 399) / 400);
    const yoe = yAdj - era * 400;
    const mAdj = m > 2 ? m - 3 : m + 9;
    const doy = Math.floor((153 * mAdj + 2) / 5) + d - 1;
    const doe = yoe * 365 + Math.floor(yoe / 4) - Math.floor(yoe / 100) + doy;
    
    return Math.floor(era * 146097 + doe - 719468);
  }
}
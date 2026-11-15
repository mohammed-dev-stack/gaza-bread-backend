import {
  Controller,
  Post,
  Get,
  Body,
  Headers,
  Res,
  HttpStatus,
  HttpCode,
} from '@nestjs/common';
import { Response } from 'express';
import { DeviceService } from './device.service';
import { EnrollDeviceSchema, EnrollDeviceDto, EnrollResponse, TimeResponse } from './dto/device.dto';
import { ZodValidationPipe } from '../../common/pipes/zod-validation.pipe';

@Controller('v1')
export class DeviceController {
  constructor(private readonly deviceService: DeviceService) {}

  @Post('devices/enroll')
  @HttpCode(HttpStatus.CREATED)
  async enroll(
    @Body(new ZodValidationPipe(EnrollDeviceSchema)) body: EnrollDeviceDto,
  ): Promise<EnrollResponse> {
    return this.deviceService.enrollDevice(body.enrollCode);
  }

  @Get('time')
  getTime(@Res({ passthrough: true }) res: Response): TimeResponse {
    res.setHeader('Cache-Control', 'no-store');
    return { srv: this.deviceService.getAuthoritativeTimeS() };
  }

  @Get('keyring')
  async getKeyring(
    @Headers('if-none-match') ifNoneMatch: string | undefined,
    @Res() res: Response,
  ): Promise<void> {
    const keyring = await this.deviceService.getLatestKeyring();
    if (!keyring) {
      res.status(HttpStatus.SERVICE_UNAVAILABLE).json({
        code: 'UNAVAILABLE',
        msgKey: 'err.unavailable',
        params: { reason: 'KEYRING_NOT_INITIALIZED' },
      });
      return;
    }

    const etag = `"${keyring.seq}"`;
    if (ifNoneMatch === etag) {
      res.status(HttpStatus.NOT_MODIFIED).send();
      return;
    }

    res.setHeader('Content-Type', 'application/cbor');
    res.setHeader('ETag', etag);
    res.status(HttpStatus.OK).send(keyring.envelope);
  }
}

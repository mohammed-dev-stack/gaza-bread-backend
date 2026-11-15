import {
  Controller,
  Post,
  Body,
  UseGuards,
  Req,
  PayloadTooLargeException,
  BadRequestException,
  HttpStatus,
  HttpCode,
} from '@nestjs/common';
import { DeviceAuthGuard, AuthenticatedDeviceRequest } from '../../common/guards/device-auth.guard';
import { IngestionService, RawEventWire, IngestBatchResult } from './ingestion.service';
import { z } from 'zod';

const EventBatchEnvelopeSchema = z.object({
  events: z.array(z.record(z.any())).min(1).max(200),
});

@Controller('v1')
@UseGuards(DeviceAuthGuard)
export class IngestionController {
  constructor(private readonly ingestionService: IngestionService) {}

  @Post('events')
  @HttpCode(HttpStatus.OK)
  async ingestEvents(
    @Body() body: any,
    @Req() req: AuthenticatedDeviceRequest,
  ): Promise<IngestBatchResult> {
    const rawPayloadLength = req.headers['content-length']
      ? parseInt(req.headers['content-length'], 10)
      : JSON.stringify(body).length;

    if (rawPayloadLength > 262144) {
      throw new PayloadTooLargeException({
        code: 'PAYLOAD_TOO_LARGE',
        msgKey: 'err.payload_too_large',
        params: { limit: 262144 },
      });
    }

    const parseResult = EventBatchEnvelopeSchema.safeParse(body);
    if (!parseResult.success) {
      throw new BadRequestException({
        code: 'BAD_REQUEST',
        msgKey: 'err.bad_request',
        params: { field: 'events' },
      });
    }

    const srvNow = Math.floor(Date.now() / 1000);

    return this.ingestionService.processEventBatch(
      req.device.deviceIdText,
      req.device.dp,
      parseResult.data.events as RawEventWire[],
      srvNow,
    );
  }
}

/**
 * @file admin.controller.ts
 * @module GazaBread/Admin
 * @description Enterprise-grade, highly secure Admin Controller managing protected administrative endpoints 
 * for distribution plans, optimistic concurrency versioning (If-Match headers), ticket voiding, 
 * secure device enrollment-code provisioning, and incident resolution workflows under strict RBAC.
 */

import {
  Controller,
  Get,
  Put,
  Post,
  Param,
  Body,
  Headers,
  UseGuards,
  HttpStatus,
  HttpCode,
  BadRequestException,
} from '@nestjs/common';
import { AdminAuthGuard, Roles } from '../../common/guards/admin-auth.guard';
import { AdminService } from './admin.service';
import { PublisherWorker } from '../publisher/publisher.worker';
import {
  SavePlanSchema,
  SavePlanDto,
  VoidTicketSchema,
  VoidTicketDto,
  ResolveIncidentSchema,
  ResolveIncidentDto,
  CreateEnrollCodeSchema,
  CreateEnrollCodeDto,
} from './dto/admin.dto';
import { ZodValidationPipe } from '../../common/pipes/zod-validation.pipe';

@Controller('v1/admin')
@UseGuards(AdminAuthGuard)
export class AdminController {
  constructor(
    private readonly adminService: AdminService,
    private readonly publisherWorker: PublisherWorker,
  ) {}

  /**
   * GET /v1/admin/dp/:dp/days/:day/plan
   * Retrieves the day plan for a specific distribution point and date.
   * Access: ADMIN, DISPATCHER
   */
  @Get('dp/:dp/days/:day/plan')
  @Roles('ADMIN', 'DISPATCHER')
  async getPlan(@Param('dp') dp: string, @Param('day') day: string) {
    const dayNo = this.parseCivilDate(day);
    return this.adminService.getPlan(dp, dayNo);
  }

  /**
   * PUT /v1/admin/dp/:dp/days/:day/plan
   * Creates or updates a day plan enforcing optimistic concurrency control via If-Match header.
   * Access: ADMIN, DISPATCHER
   */
  @Put('dp/:dp/days/:day/plan')
  @Roles('ADMIN', 'DISPATCHER')
  async savePlan(
    @Param('dp') dp: string,
    @Param('day') day: string,
    @Headers('if-match') ifMatch: string | undefined,
    @Body(new ZodValidationPipe(SavePlanSchema)) body: SavePlanDto,
  ) {
    if (!ifMatch) {
      throw new BadRequestException({
        code: 'BAD_REQUEST',
        msgKey: 'err.bad_request',
        params: { header: 'If-Match' },
      });
    }

    const versionMatch = ifMatch.replace(/"/g, '').trim();
    const expectedVersion = parseInt(versionMatch, 10);

    if (isNaN(expectedVersion)) {
      throw new BadRequestException({
        code: 'BAD_REQUEST',
        msgKey: 'err.bad_request',
        params: { header: 'If-Match', reason: 'INVALID_VERSION_FORMAT' },
      });
    }

    const dayNo = this.parseCivilDate(day);
    return this.adminService.savePlan(dp, dayNo, expectedVersion, body);
  }

  /**
   * POST /v1/admin/dp/:dp/days/:day/publish
   * Triggers the publisher worker to assemble, compress, sign, and publish the daily manifest package.
   * Access: ADMIN only
   */
  @Post('dp/:dp/days/:day/publish')
  @Roles('ADMIN')
  @HttpCode(HttpStatus.CREATED)
  async publishManifest(@Param('dp') dp: string, @Param('day') day: string) {
    const dayNo = this.parseCivilDate(day);
    return this.publisherWorker.publishManifest(dp, dayNo);
  }

  /**
   * POST /v1/admin/tickets/:tid/void
   * Revokes and voids a specific primary ticket identifier.
   * Access: ADMIN only
   */
  @Post('tickets/:tid/void')
  @Roles('ADMIN')
  async voidTicket(
    @Param('tid') tid: string,
    @Body(new ZodValidationPipe(VoidTicketSchema)) body: VoidTicketDto,
  ) {
    return this.adminService.voidTicket(tid, body.reasonKey);
  }

  /**
   * POST /v1/admin/devices/enroll-codes
   * Mints a cryptographic 12-character enroll code for device provisioning.
   * Access: ADMIN only
   */
  @Post('devices/enroll-codes')
  @Roles('ADMIN')
  @HttpCode(HttpStatus.CREATED)
  async createEnrollCode(
    @Body(new ZodValidationPipe(CreateEnrollCodeSchema)) body: CreateEnrollCodeDto,
  ) {
    return this.adminService.createEnrollCode(body.dp);
  }

  /**
   * POST /v1/admin/incidents/:id/ack
   * Acknowledges an active incident state transition (OPEN -> ACKED).
   * Access: ADMIN, DISPATCHER
   */
  @Post('incidents/:id/ack')
  @Roles('ADMIN', 'DISPATCHER')
  async ackIncident(@Param('id') id: string) {
    return this.adminService.ackIncident(id);
  }

  /**
   * POST /v1/admin/incidents/:id/resolve
   * Resolves an acknowledged incident with a formal classification (ACKED -> RESOLVED).
   * Access: ADMIN, DISPATCHER
   */
  @Post('incidents/:id/resolve')
  @Roles('ADMIN', 'DISPATCHER')
  async resolveIncident(
    @Param('id') id: string,
    @Body(new ZodValidationPipe(ResolveIncidentSchema)) body: ResolveIncidentDto,
  ) {
    return this.adminService.resolveIncident(id, body);
  }

  /**
   * Converts a calendar civil date string (YYYY-MM-DD) into an integer day number
   * using Howard Hinnant's robust algorithm.
   */
  private parseCivilDate(dayStr: string): number {
    if (!/^\d{4}-\d{2}-\d{2}$/.test(dayStr)) {
      throw new BadRequestException({
        code: 'BAD_REQUEST',
        msgKey: 'err.bad_request',
        params: { field: 'day', reason: 'INVALID_DATE_FORMAT_YYYY_MM_DD' },
      });
    }

    const [y, m, d] = dayStr.split('-').map(Number);
    const yAdj = m <= 2 ? y - 1 : y;
    const era = Math.floor(yAdj >= 0 ? yAdj : yAdj - 399) / 400;
    const yoe = yAdj - era * 400;
    const mAdj = m > 2 ? m - 3 : m + 9;
    const doy = Math.floor((153 * mAdj + 2) / 5) + d - 1;
    const doe = yoe * 365 + Math.floor(yoe / 4) - Math.floor(yoe / 100) + doy;
    
    return era * 146097 + doe - 719468;
  }
}
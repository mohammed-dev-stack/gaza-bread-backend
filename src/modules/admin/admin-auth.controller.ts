/**
 * @file admin-auth.controller.ts
 * @module GazaBread/Admin
 * @description Controller handling administrative authentication endpoints (login, logout).
 */

import { Controller, Post, Body, Req, HttpCode, HttpStatus } from '@nestjs/common';
import { AdminAuthService } from './admin-auth.service';
import { AdminLoginDto } from './schemas/auth.zod';

@Controller('admin/auth')
export class AdminAuthController {
  constructor(private readonly adminAuthService: AdminAuthService) {}

  @Post('login')
  @HttpCode(HttpStatus.OK)
  async login(@Body() dto: AdminLoginDto, @Req() req: any) {
    const clientIp = req.ip || req.headers['x-forwarded-for'] || 'unknown';
    return this.adminAuthService.login(dto, String(clientIp));
  }

  @Post('logout')
  @HttpCode(HttpStatus.OK)
  async logout(@Req() req: any) {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.startsWith('Bearer ') ? authHeader.substring(7) : '';
    return this.adminAuthService.logout(token);
  }
}
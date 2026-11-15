/**
 * @file admin.module.ts
 * @module GazaBread/Admin
 * @description NestJS feature module registering admin controllers, authentication services, 
 * and database operations for distribution plan management and incident triage.
 */

import { Module } from '@nestjs/common';
import { DatabaseModule } from '../../database/database.module';
import { CryptoModule } from '../crypto/crypto.module';
import { PublisherModule } from '../publisher/publisher.module';
import { AdminController } from './admin.controller';
import { AdminAuthController } from './admin-auth.controller';
import { AdminService } from './admin.service';
import { AdminAuthService } from './admin-auth.service';

@Module({
  imports: [DatabaseModule, CryptoModule, PublisherModule],
  controllers: [AdminController, AdminAuthController],
  providers: [AdminService, AdminAuthService],
  exports: [AdminService, AdminAuthService],
})
export class AdminModule {}
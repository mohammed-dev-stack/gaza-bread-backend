/**
 * @file device.module.ts
 * @module GazaBread/Device
 * @description NestJS feature module registering device controllers and services 
 * for secure device onboarding, server time synchronization, and keyring verification.
 */

import { Module } from '@nestjs/common';
import { DatabaseModule } from '../../database/database.module';
import { CryptoModule } from '../crypto/crypto.module';
import { DeviceController } from './device.controller';
import { DeviceService } from './device.service';

@Module({
  imports: [DatabaseModule, CryptoModule],
  controllers: [DeviceController],
  providers: [DeviceService],
  exports: [DeviceService],
})
export class DeviceModule {}
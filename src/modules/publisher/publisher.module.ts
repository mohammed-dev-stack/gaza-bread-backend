/**
 * @file publisher.module.ts
 * @module GazaBread/Publisher
 * @description NestJS feature module bundling PublisherWorker and CBOR-D1 encoding engines 
 * for isolated cryptographic signing and manifest packaging.
 */

import { Module } from '@nestjs/common';
import { DatabaseModule } from '../../database/database.module';
import { CryptoModule } from '../crypto/crypto.module';
import { PublisherWorker } from './publisher.worker';
import { KmsSignerService } from '../crypto/kms-signer.service';

@Module({
  imports: [DatabaseModule, CryptoModule],
  providers: [
    PublisherWorker,
    {
      provide: 'IKmsSigner',
      useExisting: KmsSignerService,
    },
  ],
  exports: [PublisherWorker],
})
export class PublisherModule {}
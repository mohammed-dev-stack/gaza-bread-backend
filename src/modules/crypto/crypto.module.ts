/**
 * @file crypto.module.ts
 * @module GazaBread/Crypto
 * @description NestJS module bundling cryptographic services including KmsSignerService 
 * and TokenService for Ed25519 signing, key management, and secure token hashing.
 */

import { Module } from '@nestjs/common';
import { KmsSignerService } from './kms-signer.service';
import { TokenService } from './token.service';

@Module({
  providers: [KmsSignerService, TokenService],
  exports: [KmsSignerService, TokenService],
})
export class CryptoModule {}
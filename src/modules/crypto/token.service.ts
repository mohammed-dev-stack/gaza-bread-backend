/**
 * @file token.service.ts
 * @module GazaBread/Crypto
 * @description Secure cryptographic token handling service managing 32-byte random opaque tokens, 
 * SHA-256 hashing at rest, and strict timing-safe comparison to prevent side-channel timing attacks.
 */

import { Injectable } from '@nestjs/common';
import { randomBytes, createHash, timingSafeEqual } from 'crypto';

@Injectable()
export class TokenService {
  /**
   * Generates a cryptographically secure 32-byte opaque token encoded as URL-safe base64url.
   */
  generateOpaqueToken(): { rawToken: string; tokenHash: Buffer } {
    const rawBuffer = randomBytes(32);
    const rawToken = rawBuffer.toString('base64url');
    const tokenHash = createHash('sha256').update(rawToken).digest();

    return { rawToken, tokenHash };
  }

  /**
   * Computes the SHA-256 hash digest for an incoming raw token string.
   */
  hashToken(rawToken: string): Buffer {
    return createHash('sha256').update(rawToken).digest();
  }

  /**
   * Performs a side-channel resistant timing-safe comparison between two token hashes.
   * Enforces strict buffer length validation before invoking crypto.timingSafeEqual.
   */
  verifyTokenHash(candidateHash: Buffer, storedHash: Buffer): boolean {
    if (!candidateHash || !storedHash) {
      return false;
    }

    if (candidateHash.length !== storedHash.length) {
      return false;
    }

    return timingSafeEqual(candidateHash, storedHash);
  }
}
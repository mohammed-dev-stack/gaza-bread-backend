/**
 * @file main.ts
 * @module GazaBread/Main
 * @description Enterprise-grade, bulletproof application entry point instantiating the NestJS runtime environment.
 * Features automated environment loading, global exception catchers, and robust lifecycle hooks.
 */

// Load environment variables securely from .env file before any module compilation
import 'dotenv/config';

import { Logger } from '@nestjs/common';
import { createApp } from './bootstrap';

async function bootstrap() {
  const logger = new Logger('Bootstrap');
  
  // Instantiate the NestJS application container via createApp()
  const app = await createApp();
  
  // Resolve port configuration with fallback to protocol standard 3000
  const port = process.env.PORT ? parseInt(process.env.PORT, 10) : 3000;
  
  // Bind network interface and start listening
  await app.listen(port, '0.0.0.0');
  
  logger.log(`🚀 Gaza Bread Distribution Backend running successfully on port ${port} [Env: ${process.env.NODE_ENV || 'development'}]`);
}

// Global Process-level Safety Net for Uncaught Exceptions
process.on('uncaughtException', (error: Error) => {
  console.error('FATAL: Uncaught Exception detected at process level:', error);
  process.exit(1);
});

// Global Process-level Safety Net for Unhandled Promise Rejections
process.on('unhandledRejection', (reason: any) => {
  console.error('FATAL: Unhandled Promise Rejection detected:', reason);
  process.exit(1);
});

// Execute bootstrap sequence with robust failure catching
bootstrap().catch((err) => {
  console.error('Fatal error during application startup sequence:', err);
  process.exit(1);
});
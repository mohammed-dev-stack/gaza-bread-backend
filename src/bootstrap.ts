import { INestApplication, ValidationPipe } from '@nestjs/common';
import { NestFactory } from '@nestjs/core';
import { json, urlencoded } from 'express';
import { Pool } from 'pg';
import { Redis } from 'ioredis';
import { z } from 'zod';
import { AppModule } from './app.module';
import * as Constants from './common/constants';

// Strict Zod Environment Validation Schema (Failing fast on missing credentials)
const envSchema = z.object({
  DATABASE_URL: z.string().url(),
  REDIS_URL: z.string().url(),
  PORT: z.string().optional().default('3000'),
  CORS_ORIGINS: z.string().optional().default('*'),
});

export async function createApp(): Promise<INestApplication> {
  const envResult = envSchema.safeParse(process.env);
  if (!envResult.success) {
    console.error('CRITICAL: Invalid or missing environment variables:', envResult.error.format());
    process.exit(1);
  }
  const env = envResult.data;

  const app = await NestFactory.create(AppModule, { bufferLogs: true });

  // Enable Trust Proxy for correct IP and rate-limiting header forwarding behind reverse proxies
  const expressApp = app.getHttpAdapter().getInstance();
  expressApp.set('trust proxy', 1);

  // Strict CORS policy
  app.enableCors({
    origin: env.CORS_ORIGINS === '*' ? true : env.CORS_ORIGINS.split(','),
    methods: 'GET,POST,PUT,DELETE,OPTIONS',
    credentials: true,
  });

  // Body parser payload limits derived strictly from constants (256 KB)
  const maxPayload = (Constants as any).CONSTANTS?.MAX_PAYLOAD_BODY_BYTES || (Constants as any).MAX_PAYLOAD_BODY_BYTES || 262144;
  app.use(json({ limit: maxPayload }));
  app.use(urlencoded({ extended: true, limit: maxPayload }));

  // Global Validation Pipe
  app.useGlobalPipes(
    new ValidationPipe({
      whitelist: true,
      transform: true,
      forbidNonWhitelisted: true,
    }),
  );

  // Global prefix setup (Controllers with @Controller('devices') route cleanly to /v1/devices)
  app.setGlobalPrefix('v1');

  // Explicit health and readiness probe endpoints
  expressApp.get('/v1/health', (_req: any, res: any) => {
    res.status(200).json({ status: 'ok', srv: Math.floor(Date.now() / 1000) });
  });

  expressApp.get('/v1/ready', async (_req: any, res: any) => {
    try {
      const pool = app.get(Pool);
      const redis = app.get(Redis);

      await pool.query('SELECT 1');
      await redis.ping();

      res.status(200).json({ status: 'ready', srv: Math.floor(Date.now() / 1000) });
    } catch (err: any) {
      res.status(503).json({
        status: 'degraded',
        error: err.message,
        srv: Math.floor(Date.now() / 1000),
      });
    }
  });

  // Graceful shutdown hooks and resource cleanup
  app.enableShutdownHooks();

  return app;
}
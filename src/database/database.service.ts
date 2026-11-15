/**
 * @file database.service.ts
 * @module GazaBread/Database
 * @description Enterprise-grade NestJS service wrapping pg.Pool for PostgreSQL connection management, 
 * parameterized query execution, and lifecycle cleanup during application termination.
 */

import { Injectable, OnModuleDestroy, Logger } from '@nestjs/common';
import { Pool, PoolClient, QueryResult, QueryResultRow } from 'pg';

@Injectable()
export class DatabaseService implements OnModuleDestroy {
  private readonly logger = new Logger(DatabaseService.name);
  private readonly pool: Pool;

  constructor() {
    const connectionString =
      process.env.DATABASE_URL || 'postgres://postgres:postgres@localhost:5432/gaza_bread';

    this.pool = new Pool({
      connectionString,
      max: 20,
      idleTimeoutMillis: 30000,
      connectionTimeoutMillis: 5000,
    });

    this.pool.on('error', (err) => {
      this.logger.error('Unexpected error on idle PostgreSQL client pool', err.stack);
    });
  }

  /**
   * Executes a parameterized SQL query against the connection pool.
   */
  async query<R extends QueryResultRow = any, I extends any[] = any[]>(
    text: string,
    params?: I,
  ): Promise<QueryResult<R>> {
    const start = Date.now();
    try {
      const res = await this.pool.query<R, any>(text, params as any);
      const duration = Date.now() - start;
      if (duration > 500) {
        this.logger.warn(`Slow query executed (${duration}ms): ${text.substring(0, 100)}...`);
      }
      return res;
    } catch (error: unknown) {
      const err = error as Error;
      this.logger.error(`Database query failed: ${err.message} | SQL: ${text}`, err.stack);
      throw err;
    }
  }

  /**
   * Acquires a dedicated client from the pool for multi-statement transactions.
   */
  async getClient(): Promise<PoolClient> {
    return this.pool.connect();
  }

  /**
   * Gracefully drains and closes the PostgreSQL connection pool upon module destruction.
   */
  async onModuleDestroy() {
    this.logger.log('Closing PostgreSQL connection pool...');
    await this.pool.end();
    this.logger.log('PostgreSQL connection pool closed successfully.');
  }
}
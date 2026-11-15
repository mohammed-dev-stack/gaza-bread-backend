/**
 * @file database.module.ts
 * @module GazaBread/Database
 * @description Global NestJS module configuring and exporting DatabaseService 
 * and the underlying pg.Pool instance for database-backed operations across all modules.
 */

import { Global, Module } from '@nestjs/common';
import { Pool } from 'pg';
import { DatabaseService } from './database.service';

@Global()
@Module({
  providers: [
    DatabaseService,
    {
      provide: Pool,
      useFactory: (dbService: DatabaseService) => {
        // Expose underlying pool instance directly for DI injection where required
        return (dbService as any).pool;
      },
      inject: [DatabaseService],
    },
  ],
  exports: [DatabaseService, Pool],
})
export class DatabaseModule {}
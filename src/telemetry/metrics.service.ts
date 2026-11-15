/**
 * @file metrics.service.ts
 * @module GazaBread/Telemetry
 * @description Lightweight operational metrics collection service tracking event ingestion rates, 
 * HTTP request durations, database query latency, and background worker queue depth.
 */

import { Injectable } from '@nestjs/common';

@Injectable()
export class MetricsService {
  private counters: Map<string, number> = new Map();
  private histograms: Map<string, number[]> = new Map();

  incrementCounter(name: string, value: number = 1): void {
    const current = this.counters.get(name) || 0;
    this.counters.set(name, current + value);
  }

  observeHistogram(name: string, durationMs: number): void {
    let values = this.histograms.get(name);
    if (!values) {
      values = [];
      this.histograms.set(name, values);
    }
    values.push(durationMs);
    // Keep sliding buffer of last 1000 observations
    if (values.length > 1000) {
      values.shift();
    }
  }

  getMetricsSummary(): { counters: Record<string, number>; histograms: Record<string, { count: number; avgMs: number }> } {
    const countersObj: Record<string, number> = {};
    for (const [key, val] of this.counters.entries()) {
      countersObj[key] = val;
    }

    const histogramsObj: Record<string, { count: number; avgMs: number }> = {};
    for (const [key, vals] of this.histograms.entries()) {
      const count = vals.length;
      const sum = vals.reduce((a, b) => a + b, 0);
      histogramsObj[key] = {
        count,
        avgMs: count > 0 ? Math.round((sum / count) * 100) / 100 : 0,
      };
    }

    return {
      counters: countersObj,
      histograms: histogramsObj,
    };
  }
}
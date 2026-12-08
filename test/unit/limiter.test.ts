import assert from 'node:assert/strict';
import { test } from 'node:test';
import { RateLimitTransform } from '../../src/limiter.js';

test('large chunks are emitted in smooth slices instead of one long delay', async () => {
  // 10 KiB/s => quantum ≈ 1000 bytes ≈ 100ms per slice.
  const limiter = new RateLimitTransform(10_000);
  const chunks: number[] = [];
  const arrivals: number[] = [];
  const startedAt = Date.now();
  limiter.on('data', (chunk: Buffer) => {
    chunks.push(chunk.length);
    arrivals.push(Date.now() - startedAt);
  });
  const ended = new Promise<void>((resolve) => limiter.on('end', resolve));
  limiter.end(Buffer.alloc(5_000, 0x61));
  await ended;

  assert.ok(chunks.length >= 4, `expected multiple slices, got ${chunks.length}`);
  assert.equal(chunks.reduce((sum, size) => sum + size, 0), 5_000);
  assert.ok(arrivals[0]! < 400, `first slice should arrive early, got ${arrivals[0]}ms`);
  const elapsed = Date.now() - startedAt;
  assert.ok(elapsed >= 400, `rate should be enforced, elapsed=${elapsed}ms`);
  assert.ok(elapsed < 3_000, `rate should not be pathologically slow, elapsed=${elapsed}ms`);
});

test('destroy stops the pacing timer and does not emit the remainder', async () => {
  const limiter = new RateLimitTransform(1_000);
  const chunks: number[] = [];
  limiter.on('data', (chunk: Buffer) => chunks.push(chunk.length));
  limiter.write(Buffer.alloc(10_000, 0x62));
  await new Promise((resolve) => setTimeout(resolve, 50));
  limiter.destroy();
  await new Promise((resolve) => setTimeout(resolve, 50));
  assert.ok(chunks.reduce((sum, size) => sum + size, 0) < 10_000);
});

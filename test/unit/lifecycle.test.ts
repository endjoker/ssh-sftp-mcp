import assert from 'node:assert/strict';
import { test } from 'node:test';
import { loadConfig } from '../../src/config.js';
import { AppError } from '../../src/errors.js';
import { Semaphore } from '../../src/limiter.js';
import { createLogger } from '../../src/logger.js';
import { SharedOperations } from '../../src/shared-operation.js';
import { buildErrorResponse, resolveAuthCapabilities } from '../../src/tool-helpers.js';
import { TransferManager } from '../../src/transfer-manager.js';

test('同键共享请求可独立取消，最后一个请求退出释放资源，下次请求不继承旧结果', async () => {
  const group = new SharedOperations<number>();
  const a = new AbortController();
  const b = new AbortController();
  let started = 0;
  let aborted = 0;
  let finish!: (n: number) => void;
  const run = (signal: AbortSignal) => new Promise<number>((resolve, reject) => {
    started++;
    finish = resolve;
    signal.addEventListener('abort', () => {
      aborted++;
      reject(signal.reason);
    }, { once: true });
  });
  const first = group.run('same', run, a.signal);
  const second = group.run('same', run, b.signal);
  await Promise.resolve();
  assert.equal(started, 1);
  a.abort();
  await assert.rejects(first, { code: 'TRANSFER_CANCELLED' });
  assert.equal(aborted, 0);
  finish(42);
  assert.deepEqual(await second, { value: 42, joined: true });
  const last = group.run('same', run, b.signal);
  await Promise.resolve();
  b.abort();
  await assert.rejects(last, { code: 'TRANSFER_CANCELLED' });
  assert.equal(started, 2);
  assert.equal(aborted, 1);
  await assert.rejects(group.run('same', run, b.signal), { code: 'TRANSFER_CANCELLED' });
  assert.deepEqual(await group.run('same', async () => 43), { value: 43, joined: false });
  await assert.rejects(group.run('same', async () => { throw new Error('failed'); }), /failed/);
  assert.equal((await group.run('same', async () => 44)).value, 44);
});

test('等待传输名额可取消，唤醒时再次检查容量，立即抢占也不会超限', async () => {
  const slots = new Semaphore(1, 'test');
  const release = slots.tryAcquire()!;
  const cancelled = new AbortController();
  const wait = slots.waitForSlot(cancelled.signal);
  const queued = slots.acquire();
  assert.equal(slots.snapshot().waiting, 2);
  cancelled.abort();
  await assert.rejects(wait, { name: 'AbortError' });
  assert.equal(slots.snapshot().waiting, 1);
  release();
  const other = slots.tryAcquire()!;
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(slots.activeCount, 1);
  assert.equal(slots.snapshot().waiting, 1);
  other();
  const done = await queued;
  assert.equal(slots.tryAcquire(), null);
  done();
  done();
  assert.equal(slots.activeCount, 0);
  assert.equal(slots.snapshot().waiting, 0);
});

test('传输历史按完成顺序回收，前台和长轮询拿到原任务，成功与失败均有终态', async () => {
  const manager = new TransferManager(loadConfig({}), createLogger('silent'));
  const result = {
    localPath: 'local', remotePath: 'remote', bytes: 1, sha256: '0'.repeat(64), durationMs: 0,
    overwritten: false, atomicPublish: true, verified: true, expectedSha256Matched: null, tempCleaned: true,
  };
  for (const fail of [false, true]) {
    let finish!: () => void;
    const gate = new Promise<void>(resolve => { finish = resolve; });
    const first = manager.start('c_test', 'download', async () => {
      await gate;
      if (fail) throw new AppError('TRANSFER_FAILED', 'simulated');
      return result;
    });
    const id = first.status.transferId;
    const waiter = manager.statusAfterUpdate(id, 5000);
    for (let i = 0; i < 129; i++) {
      await manager.start('c_test', 'upload', async () => result).completion;
    }
    assert.equal(manager.stats().activeTransfers, 1);
    finish();
    if (fail) await assert.rejects(first.completion, { code: 'TRANSFER_FAILED' });
    else await first.completion;
    const final = await waiter;
    assert.equal(final.state, fail ? 'failed' : 'completed');
    assert.deepEqual(final, first.snapshot());
    assert.deepEqual(manager.status(id), final);
    assert.equal(manager.stats().retainedTransfers, 128);
  }
  await manager.shutdown();
});

test('网络、认证和主机变更不会自动换认证，首次信任提示保留跳板及兼容策略', () => {
  const caps = resolveAuthCapabilities(loadConfig({ SSH_MCP_ENABLE_PASSWORD_AUTH: 'true' }), true);
  for (const toolset of ['compact', 'full'] as const) {
    const ctx = { toolset, caps, host: 'target', username: 'tester', port: 1234, viaConnectionId: 'c_jump', allowLegacyAlgorithms: true };
    for (const code of ['CONNECTION_LOST', 'AUTH_FAILED', 'HOST_KEY_NOT_TRUSTED'] as const) {
      const response = buildErrorResponse(new AppError(code, 'key mismatch'), ctx);
      assert.doesNotMatch(JSON.stringify(response), /interactivePassword|plaintextPassword/);
    }
    const missing = buildErrorResponse(new AppError('INVALID_ARGUMENT', 'auth is required'), ctx);
    const unknown = buildErrorResponse(new AppError('HOST_KEY_NOT_TRUSTED', 'new host', { details: { verdict: 'unknown' } }), ctx);
    assert.match(JSON.stringify(unknown), /interactivePassword/);
    assert.match(JSON.stringify(unknown), /c_jump/);
    const revoked = buildErrorResponse(new AppError('HOST_KEY_NOT_TRUSTED', 'revoked', { details: { verdict: 'revoked' } }), ctx);
    assert.doesNotMatch(JSON.stringify(revoked), /interactivePassword/);
    const serialized = JSON.stringify(missing);
    assert.match(serialized, /interactivePassword/);
    assert.match(serialized, /c_jump/);
    assert.match(serialized, /allowLegacyAlgorithms/);
  }
});

test('同步传输在历史淘汰后仍可报告发布未知、清理结果和取消终态', async () => {
  const manager = new TransferManager(loadConfig({}), createLogger('silent'));
  const unknown = manager.start('c_test', 'upload', async progress => {
    progress.targetState = 'unknown';
    progress.tempCleaned = false;
    throw new AppError('CONNECTION_LOST', 'missing publish reply');
  });
  await assert.rejects(unknown.completion, { code: 'CONNECTION_LOST' });
  const cancelled = manager.start('c_test', 'download', async () => { throw new Error('should not be dispatched'); });
  cancelled.cancel();
  await assert.rejects(cancelled.completion, { code: 'TRANSFER_CANCELLED' });
  for (let i = 0; i < 129; i++) {
    const later = manager.start('c_test', 'upload', async () => { throw new AppError('TRANSFER_FAILED', 'simulated'); });
    await later.completion.catch(() => undefined);
  }
  assert.throws(() => manager.status(unknown.status.transferId), { code: 'TRANSFER_NOT_FOUND' });
  const retained = unknown.snapshot();
  assert.equal(retained.transferId, unknown.status.transferId);
  assert.equal(retained.targetState, 'unknown');
  assert.equal(retained.tempCleaned, false);
  assert.equal(cancelled.cancel().state, 'cancelled');
  assert.equal(cancelled.snapshot().transferId, cancelled.status.transferId);
  assert.equal(manager.stats().activeTransfers, 0);
  await manager.shutdown();
});

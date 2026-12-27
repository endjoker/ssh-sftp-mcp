import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { buffer as collect } from 'node:stream/consumers';
import { finished } from 'node:stream/promises';
import { test } from 'node:test';
import type { SFTPWrapper } from 'ssh2';
import { createRemoteReadStream, hashRemoteFile, resolveRemoteHashConcurrency } from '../../src/sftp.js';

function sha256Hex(data: Buffer): string {
  return crypto.createHash('sha256').update(data).digest('hex');
}

function createFakeSftp(
  data: Buffer,
  options: { maxBytesPerRead?: number; delayMs?: number; delayFirst?: boolean } = {},
) {
  let readCalls = 0;
  let currentInflight = 0;
  let maxInflightObserved = 0;
  let closed = false;

  const sftp = {
    open(_path: string, _flags: string, cb: (err: Error | null, handle: Buffer) => void) {
      queueMicrotask(() => cb(null, Buffer.from([1, 2, 3, 4])));
    },
    read(
      _handle: Buffer,
      buffer: Buffer,
      offset: number,
      length: number,
      position: number,
      cb: (err: Error | null, bytesRead: number) => void,
    ) {
      readCalls += 1;
      currentInflight += 1;
      if (currentInflight > maxInflightObserved) maxInflightObserved = currentInflight;

      const finish = () => {
        currentInflight -= 1;
        if (position >= data.length) {
          cb(null, 0);
          return;
        }
        const cap = options.maxBytesPerRead ?? length;
        const n = Math.min(length, cap, data.length - position);
        data.copy(buffer, offset, position, position + n);
        cb(null, n);
      };

      if (options.delayFirst && position === 0) {
        setTimeout(finish, 15);
      } else if (options.delayMs && options.delayMs > 0) {

        setTimeout(finish, options.delayMs);
      } else {
        setImmediate(finish);
      }
    },
    close(_handle: Buffer, cb: (err?: Error | null) => void) {
      closed = true;
      queueMicrotask(() => cb(null));
    },
  } as unknown as SFTPWrapper;

  return {
    sftp,
    stats: () => ({ readCalls, maxInflightObserved, closed }),
  };
}

test('resolveRemoteHashConcurrency：按文件大小动态分级计算初始并发', () => {
  assert.equal(resolveRemoteHashConcurrency(undefined).initialConcurrency, 1);
  assert.equal(resolveRemoteHashConcurrency(0).initialConcurrency, 1);
  assert.equal(resolveRemoteHashConcurrency(20).initialConcurrency, 1);
  assert.equal(resolveRemoteHashConcurrency(32 * 1024).initialConcurrency, 1);
  assert.equal(resolveRemoteHashConcurrency(64 * 1024).initialConcurrency, 2);
  assert.equal(resolveRemoteHashConcurrency(128 * 1024).initialConcurrency, 4);
  assert.equal(resolveRemoteHashConcurrency(512 * 1024).initialConcurrency, 16);
  assert.equal(resolveRemoteHashConcurrency(1024 * 1024).initialConcurrency, 16);
  assert.equal(resolveRemoteHashConcurrency(65 * 1024 * 1024).initialConcurrency, 32);
});

test('hashRemoteFile：小文件（0B / 20B / 64KiB）最小化无效 READ 次数且 SHA-256 精确', async () => {
  // 0 字节文件（有/无 sizeHint 均只需 1 次 READ 确认 EOF）
  for (const hint of [0, undefined]) {
    const empty = Buffer.alloc(0);
    const fake = createFakeSftp(empty);
    const actual = await hashRemoteFile(fake.sftp, '/empty', new AbortController().signal, hint);
    assert.equal(actual, sha256Hex(empty));
    assert.equal(fake.stats().readCalls, 1);
    assert.equal(fake.stats().maxInflightObserved, 1);
    assert.equal(fake.stats().closed, true);
  }

  // 20 字节小文件（有/无 sizeHint 均只需 2 次 READ：1 次读数据 + 1 次确认 EOF，不再发 32 路越界读）
  for (const hint of [20, undefined]) {
    const tiny = Buffer.from('0123456789abcdefghij', 'utf8');
    const fake = createFakeSftp(tiny);
    const actual = await hashRemoteFile(fake.sftp, '/tiny.txt', new AbortController().signal, hint);
    assert.equal(actual, sha256Hex(tiny));
    assert.equal(fake.stats().readCalls, 2);
    assert.equal(fake.stats().maxInflightObserved, 1);
    assert.equal(fake.stats().closed, true);
  }

  // 64 KiB 文件（sizeHint=65536 -> 2 路并发数据读 + 1 次尾部 EOF 确认 = 3 次 READ）
  const medium = crypto.randomBytes(64 * 1024);
  const fakeMed = createFakeSftp(medium, { delayMs: 5 });
  const medHash = await hashRemoteFile(fakeMed.sftp, '/med.bin', new AbortController().signal, medium.length);
  assert.equal(medHash, sha256Hex(medium));
  assert.equal(fakeMed.stats().readCalls, 3);
  assert.equal(fakeMed.stats().maxInflightObserved, 2);
  assert.equal(fakeMed.stats().closed, true);
});

test('hashRemoteFile：大文件保留 32 路流水线并发且不越界多发 READ', async () => {
  const big = crypto.randomBytes(2 * 1024 * 1024); // 64 个 32 KiB 块
  const fake = createFakeSftp(big, { delayMs: 5 });
  const actual = await hashRemoteFile(fake.sftp, '/big.bin', new AbortController().signal, big.length);
  assert.equal(actual, sha256Hex(big));
  assert.equal(fake.stats().maxInflightObserved, 32);
  assert.equal(fake.stats().readCalls, 65); // 64 数据块 + 1 尾部 EOF 探针
  assert.equal(fake.stats().closed, true);
});

test('hashRemoteFile：文件较 sizeHint 增大、缩小或服务端短读上限均能准确校验全部字节', async () => {
  // 1) 文件增长：stat 提示 20 字节，实际已增长至 256 KiB -> 解除上界并慢启动提速，校验全部 256 KiB
  const grown = crypto.randomBytes(256 * 1024);
  const fakeGrown = createFakeSftp(grown, { delayMs: 2 });
  const grownHash = await hashRemoteFile(fakeGrown.sftp, '/grown.bin', new AbortController().signal, 20);
  assert.equal(grownHash, sha256Hex(grown));
  assert.ok(fakeGrown.stats().maxInflightObserved >= 2, '文件增长后应动态提升并发窗口');
  assert.equal(fakeGrown.stats().closed, true);

  // 2) 文件缩小：stat 提示 256 KiB，实际已缩小至 40 KiB -> 精确校验 40 KiB
  const shrunk = crypto.randomBytes(40 * 1024);
  const fakeShrunk = createFakeSftp(shrunk);
  const shrunkHash = await hashRemoteFile(fakeShrunk.sftp, '/shrunk.bin', new AbortController().signal, 256 * 1024);
  assert.equal(shrunkHash, sha256Hex(shrunk));
  assert.equal(fakeShrunk.stats().closed, true);

  // 3) 服务端单次 READ 上限仅 10 KiB（短读补读）：100 KiB 文件校验准确且无死锁
  const shortReadData = crypto.randomBytes(100 * 1024);
  const fakeShort = createFakeSftp(shortReadData, { maxBytesPerRead: 10 * 1024 });
  const shortHash = await hashRemoteFile(fakeShort.sftp, '/short.bin', new AbortController().signal, shortReadData.length);
  assert.equal(shortHash, sha256Hex(shortReadData));
  assert.equal(fakeShort.stats().closed, true);
});

test('SFTP 顺序预读：乱序短读、断点、无大小提示和前缀边界', async () => {
  const data = crypto.randomBytes(4 * 1024 * 1024 + 113);
  const fake = createFakeSftp(data, { maxBytesPerRead: 31_951, delayFirst: true });
  const actual = await collect(createRemoteReadStream(fake.sftp, '/data', { size: data.length }));
  assert.equal(sha256Hex(actual), sha256Hex(data));
  assert.equal(fake.stats().maxInflightObserved, 8);
  assert.equal(fake.stats().closed, true);
  const resumed = createFakeSftp(data);
  assert.deepEqual(await collect(createRemoteReadStream(resumed.sftp, '/data', {
    size: data.length, start: 12345,
  })), data.subarray(12345));
  const prefix = createFakeSftp(data);
  assert.deepEqual(await collect(createRemoteReadStream(prefix.sftp, '/prefix', {
    size: 4096, prefixOnly: true,
  })), data.subarray(0, 4096));
  assert.equal(prefix.stats().readCalls, 1);
  const unknown = createFakeSftp(data);
  assert.deepEqual(await collect(createRemoteReadStream(unknown.sftp, '/data')), data);
  assert.equal(unknown.stats().maxInflightObserved, 1);
});

test('SFTP 顺序预读：背压限制在途数据，取消后迟到回调不能触发更多读取', async () => {
  const data = Buffer.alloc(8 * 1024 * 1024);
  const fake = createFakeSftp(data, { delayFirst: true });
  const stream = createRemoteReadStream(fake.sftp, '/paused', { size: data.length });
  const ready = new Promise<void>(resolve => stream.once('readable', resolve));
  stream.read(0);
  await ready;
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(fake.stats().readCalls, 8);
  stream.destroy();
  const late = createFakeSftp(data, { delayMs: 15 });
  const pending = createRemoteReadStream(late.sftp, '/cancel', { size: data.length });
  const stopped = finished(pending);
  pending.resume();
  await new Promise(resolve => setImmediate(resolve));
  pending.destroy(new Error('cancelled'));
  await assert.rejects(stopped, /cancelled/);
  await new Promise(resolve => setTimeout(resolve, 30));
  assert.equal(late.stats().closed, true);
  assert.equal(late.stats().readCalls, 8);
});

test('SFTP 顺序预读：空文件只探测一次，读取期增长和缩短均拒绝发布', async () => {
  const empty = createFakeSftp(Buffer.alloc(0));
  assert.equal((await collect(createRemoteReadStream(empty.sftp, '/empty', { size: 0 }))).length, 0);
  assert.equal(empty.stats().readCalls, 1);
  for (const size of [0, 9, 11]) {
    const fake = createFakeSftp(Buffer.alloc(10));
    await assert.rejects(collect(createRemoteReadStream(fake.sftp, '/changed', { size })), { code: 'TRANSFER_FAILED' });
    assert.equal(fake.stats().closed, true);
  }
});

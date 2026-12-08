import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import type { FileEntryWithStats, SFTPWrapper, Stats } from 'ssh2';
import { CommandBatches } from '../../src/command-batches.js';
import { loadConfig } from '../../src/config.js';
import type { ConnectionManager } from '../../src/connection-manager.js';
import { Diagnostics } from '../../src/diagnostics.js';
import { AppError } from '../../src/errors.js';
import { createLogger } from '../../src/logger.js';
import { SftpBatches } from '../../src/sftp-batches.js';
import { SftpService } from '../../src/sftp.js';
import { TransferManager } from '../../src/transfer-manager.js';

const silentLogger = createLogger('silent');

test('SftpService.list：超过 MAX_LIST_ENTRIES 时流式熔断并关闭目录句柄', async () => {
  let readdirCalls = 0;
  let closedHandle = false;
  const fakeSftp = {
    opendir(_path: string, cb: (err: Error | null, handle: Buffer) => void) {
      cb(null, Buffer.from([1, 2, 3, 4]));
    },
    readdir(_handle: Buffer, cb: (err: Error | null, list: FileEntryWithStats[]) => void) {
      readdirCalls += 1;
      const items: FileEntryWithStats[] = Array.from({ length: 5_000 }, (_unused, index) => ({
        filename: `f-${readdirCalls}-${index}.txt`,
        longname: `f-${readdirCalls}-${index}.txt`,
        attrs: {
          mode: 0o100644,
          size: 1,
          mtime: 1,
          atime: 1,
          uid: 0,
          gid: 0,
          isFile: () => true,
          isDirectory: () => false,
          isSymbolicLink: () => false,
          isBlockDevice: () => false,
          isCharacterDevice: () => false,
          isFIFO: () => false,
          isSocket: () => false,
        } as unknown as Stats,
      }));
      cb(null, items);
    },
    close(_handle: Buffer, cb: (err?: Error | null) => void) {
      closedHandle = true;
      cb(null);
    },
  } as unknown as SFTPWrapper;

  const fakeManager = {
    getSftp: async () => ({ entry: {}, sftp: fakeSftp }),
    touch: () => undefined,
    destroyUnresponsive: () => undefined,
  } as unknown as ConnectionManager;

  const sftp = new SftpService(loadConfig({}), fakeManager, silentLogger);
  await assert.rejects(
    sftp.list('c_test', '/huge', 100),
    { code: 'LIMIT_EXCEEDED' },
  );
  // 每次 5000 条，第 5 次累积到 20001 条即熔断，不再读取后续批次且关闭了句柄。
  assert.equal(readdirCalls, 5);
  assert.equal(closedHandle, true);
});

test('SftpService.list / stat：支持超时与 AbortSignal 取消', async () => {
  let destroyed = 0;
  const stallingSftp = {
    opendir(_path: string, cb: (err: Error | null, handle: Buffer) => void) {
      cb(null, Buffer.from([1]));
    },
    readdir() {
      // 模拟卡死
    },
    lstat() {
      // 模拟卡死
    },
    close(_handle: Buffer, cb: (err?: Error | null) => void) {
      cb(null);
    },
  } as unknown as SFTPWrapper;

  const fakeManager = {
    getSftp: async () => ({ entry: {}, sftp: stallingSftp }),
    touch: () => undefined,
    destroyUnresponsive: () => { destroyed += 1; },
  } as unknown as ConnectionManager;

  const sftp = new SftpService(loadConfig({ SSH_MCP_EXEC_TIMEOUT_MS: '1000' }), fakeManager, silentLogger);
  const controller = new AbortController();
  setTimeout(() => controller.abort(), 30);

  await assert.rejects(
    sftp.stat('c_test', '/hang', false, 'posix', controller.signal),
    { code: 'TRANSFER_CANCELLED' },
  );
  await assert.rejects(
    sftp.list('c_test', '/hang', 50),
    { code: 'TRANSFER_TIMEOUT' },
  );
  assert.equal(destroyed, 0);
});

test('SftpService.stat：readlink 普通失败省略 linkTarget，但超时和取消必须透传报错', async () => {
  const symlinkStats = {
    mode: 0o120777,
    size: 8,
    mtime: 1,
    atime: 1,
    uid: 0,
    gid: 0,
    isFile: () => false,
    isDirectory: () => false,
    isSymbolicLink: () => true,
    isBlockDevice: () => false,
    isCharacterDevice: () => false,
    isFIFO: () => false,
    isSocket: () => false,
  } as unknown as Stats;

  let mode: 'fail' | 'hang' = 'fail';
  const fakeSftp = {
    lstat(_target: string, cb: (err: Error | null, stats: Stats) => void) {
      cb(null, symlinkStats);
    },
    readlink(_target: string, cb: (err: Error | null, target: string) => void) {
      if (mode === 'fail') {
        cb(Object.assign(new Error('permission denied'), { code: 3 }), '');
      }
      // mode === 'hang' 时故意不回调
    },
  } as unknown as SFTPWrapper;

  const fakeManager = {
    getSftp: async () => ({ entry: {}, sftp: fakeSftp }),
    touch: () => undefined,
    destroyUnresponsive: () => undefined,
  } as unknown as ConnectionManager;

  const sftp = new SftpService(loadConfig({ SSH_MCP_EXEC_TIMEOUT_MS: '1000' }), fakeManager, silentLogger);

  // 1) 普通 readlink 失败：仍返回 stat 成功，仅省略 linkTarget
  const normal = await sftp.stat('c_test', '/sym', false);
  assert.equal(normal.type, 'symlink');
  assert.equal(normal.linkTarget, undefined);

  // 2) readlink 挂起 + 取消信号：必须返回 TRANSFER_CANCELLED
  mode = 'hang';
  const controller = new AbortController();
  setTimeout(() => controller.abort(), 30);
  await assert.rejects(
    sftp.stat('c_test', '/sym', false, 'posix', controller.signal),
    { code: 'TRANSFER_CANCELLED' },
  );

  // 3) readlink 挂起 + 超时：必须返回 TRANSFER_TIMEOUT
  await assert.rejects(
    sftp.stat('c_test', '/sym', false),
    { code: 'TRANSFER_TIMEOUT' },
  );
});

test('Diagnostics.recent：支持完整 ID、前缀、带省略号短 ID 及 transferId+connectionId 组合过滤', async () => {
  const diagnostics = new Diagnostics();
  const log = diagnostics.wrap(silentLogger);
  const fullConn = 'c_0123456789abcdef0123456789abcdef';
  const fullBatch = 'e_aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee';

  log.info('ssh.connected', { connection: 'c_01234567…' });
  log.info('ssh.batch.started', { batchId: fullBatch, connection: fullConn.slice(0, 10) });
  log.info('ssh.batch.started', { batchId: 'e_other', connection: 'c_other12345' });

  // 通过真实 TransferManager 产出 sftp.transfer.started / sftp.transfer.ended 事件
  const transfers = new TransferManager(loadConfig({}), log);
  const { status, completion } = transfers.start(fullConn, 'upload', async () => ({
    localPath: 'a',
    remotePath: '/tmp/a',
    bytes: 10,
    sha256: '0'.repeat(64),
    durationMs: 1,
    overwritten: false,
    atomicPublish: true,
    verified: true,
    expectedSha256Matched: null,
    tempCleaned: true,
  }));
  await completion;
  const fullTransfer = status.transferId;

  assert.equal(diagnostics.recent(10, { connectionId: fullConn }).length, 4);
  assert.equal(diagnostics.recent(10, { batchId: fullBatch }).length, 1);
  // 带 '…' 的短 batchId 也能匹配只记录完整 batchId 的事件
  assert.equal(diagnostics.recent(10, { batchId: `${fullBatch.slice(0, 10)}…` }).length, 1);
  assert.equal(diagnostics.recent(10, { batchId: fullBatch, connectionId: fullConn }).length, 1);
  // 完整 transferId、10 字符前缀、带 '…' 短 ID 均能命中 started + ended 两条事件
  assert.equal(diagnostics.recent(10, { transferId: fullTransfer }).length, 2);
  assert.equal(diagnostics.recent(10, fullTransfer.slice(0, 10)).length, 2);
  assert.equal(diagnostics.recent(10, { transferId: `${fullTransfer.slice(0, 10)}…` }).length, 2);
  // 少于 6 字符的前缀不匹配
  assert.equal(diagnostics.recent(10, { transferId: fullTransfer.slice(0, 5) }).length, 0);
  // transferId + connectionId 组合过滤命中 started + ended，错误 connectionId 返回空
  assert.equal(diagnostics.recent(10, { transferId: fullTransfer, connectionId: fullConn }).length, 2);
  assert.equal(
    diagnostics.recent(10, { transferId: fullTransfer.slice(0, 10), connectionId: `${fullConn.slice(0, 10)}…` }).length,
    2,
  );
  assert.equal(diagnostics.recent(10, { transferId: fullTransfer, connectionId: 'c_other12345' }).length, 0);
});

test('CommandBatches：无效连接直接报错；超出 retainCount 自动淘汰最早完成批次', async () => {
  const manager = {
    get: () => ({ id: 'c_ok' }),
  } as unknown as ConnectionManager;
  // 在未启动真实通道前用最小 stub 验证 prune 与前置校验
  const batches = new CommandBatches(loadConfig({}), manager, silentLogger, 2);

  const failingManager = {
    get: () => {
      throw new AppError('CONNECTION_NOT_FOUND', 'missing');
    },
  } as unknown as ConnectionManager;
  const strictBatches = new CommandBatches(loadConfig({}), failingManager, silentLogger);
  assert.throws(
    () => strictBatches.start({
      connectionId: 'c_missing',
      steps: [{ id: 's1', command: 'echo 1', timeoutMs: 1_000, retry: 'never' }],
      stopOnError: true,
      maxOutputBytesPerStream: 1024,
    }, new AbortController().signal),
    { code: 'CONNECTION_NOT_FOUND' },
  );

  // 直接注入 3 条未过期已完成批次，验证 RETAIN_COUNT=2 淘汰最旧一条
  const now = Date.now();
  const internal = (batches as unknown as {
    batches: Map<string, { id: string; endedAt: number | null; state: string }>;
    prune: () => void;
  });
  internal.batches.set('e_1', { id: 'e_1', endedAt: now - 300, state: 'completed' });
  internal.batches.set('e_2', { id: 'e_2', endedAt: now - 200, state: 'completed' });
  internal.batches.set('e_3', { id: 'e_3', endedAt: now - 100, state: 'completed' });
  internal.batches.set('e_running', { id: 'e_running', endedAt: null, state: 'running' });
  internal.prune();

  assert.equal(internal.batches.has('e_1'), false);
  assert.equal(internal.batches.has('e_2'), true);
  assert.equal(internal.batches.has('e_3'), true);
  assert.equal(internal.batches.has('e_running'), true);
});

test('SftpBatches.plan：Windows 远端目录索引按大小写折叠匹配既有目标', async () => {
  const localRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'sftp-win-fold-'));
  fs.writeFileSync(path.join(localRoot, 'readme.md'), 'local');
  const dirAttrs = {
    mode: 0o040755,
    size: 0,
    mtime: 100,
    atime: 100,
    uid: 0,
    gid: 0,
    isFile: () => false,
    isDirectory: () => true,
    isSymbolicLink: () => false,
  } as unknown as Stats;
  const fileAttrs = {
    mode: 0o100644,
    size: 6,
    mtime: 100,
    atime: 100,
    uid: 0,
    gid: 0,
    isFile: () => true,
    isDirectory: () => false,
    isSymbolicLink: () => false,
  } as unknown as Stats;

  let dirSent = false;
  let statCalls = 0;
  const fakeSftp = Object.assign(new EventEmitter(), {
    lstat(targetPath: string, cb: (err: Error | null, stats: Stats) => void) {
      if (targetPath === '/C:/remote') {
        cb(null, dirAttrs);
        return;
      }
      statCalls += 1;
      cb(Object.assign(new Error('unexpected lstat'), { code: 2 }), undefined as unknown as Stats);
    },
    opendir(_path: string, cb: (err: Error | null, handle: Buffer) => void) {
      dirSent = false;
      cb(null, Buffer.from([1]));
    },
    readdir(_handle: Buffer, cb: (err: Error | null, list: FileEntryWithStats[]) => void) {
      if (dirSent) {
        cb(Object.assign(new Error('EOF'), { code: 1 }), []);
        return;
      }
      dirSent = true;
      cb(null, [{ filename: 'README.MD', longname: 'README.MD', attrs: fileAttrs }]);
    },
    close(_handle: Buffer, cb: (err?: Error | null) => void) {
      cb(null);
    },
    end() {
      // ignore
    },
  }) as unknown as SFTPWrapper;

  const entry = {
    id: 'c_win',
    host: '127.0.0.1',
    port: 22,
    username: 'tester',
    serverFingerprint: 'SHA256:test',
  };
  const manager = {
    get: () => entry,
    openTransferSftp: async () => ({ sftp: fakeSftp, close: () => undefined }),
  } as unknown as ConnectionManager;
  const config = loadConfig({});
  const sftpService = new SftpService(config, manager, silentLogger);
  const transfers = new TransferManager(config, silentLogger);
  const batches = new SftpBatches(config, manager, sftpService, transfers);

  try {
    const plan = await batches.plan({
      connectionId: 'c_win',
      direction: 'upload',
      localRoot,
      remoteRoot: 'C:\\remote',
      remotePathStyle: 'windows',
      recursive: true,
      overwrite: false,
      verifyAfterWrite: false,
      allowNonAtomicNoOverwrite: false,
    }, new AbortController().signal);
    assert.equal(plan.counts.skipped, 1);
    assert.equal(plan.files[0]?.reason, 'TARGET_EXISTS');
    // 命中折叠索引，无需回退逐文件 lstat。
    assert.equal(statCalls, 0);
  } finally {
    await batches.shutdown();
    await transfers.shutdown();
    fs.rmSync(localRoot, { recursive: true, force: true });
  }
});

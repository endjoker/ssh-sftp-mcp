import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import type { SFTPWrapper, Stats } from 'ssh2';
import { loadConfig } from '../../src/config.js';
import { ConnectionManager } from '../../src/connection-manager.js';
import { AppError } from '../../src/errors.js';
import { createLogger } from '../../src/logger.js';
import { SftpService } from '../../src/sftp.js';

const logger = createLogger('silent');

test('openTransferSftp：建通道取消立即释放名额并关闭迟到 sftp；getSftp 断连及时失败', async () => {
  const manager = new ConnectionManager(loadConfig({ SSH_MCP_MAX_CHANNELS_PER_CONNECTION: '1' }), logger);
  const fakeClient = Object.assign(new EventEmitter(), {
    sftpCallback: undefined as ((error?: Error | null, sftp?: SFTPWrapper) => void) | undefined,
    sftp(callback: (error?: Error | null, sftp?: SFTPWrapper) => void) {
      this.sftpCallback = callback;
    },
    destroy() {
      // 测试无需真实 socket
    },
  });
  const connectionsMap = (manager as unknown as {
    connections: Map<string, Record<string, unknown>>;
  }).connections;
  connectionsMap.set('c_fake', {
    id: 'c_fake',
    host: '127.0.0.1',
    port: 22,
    username: 'tester',
    state: 'ready',
    authType: 'password',
    client: fakeClient,
    connectedAt: Date.now(),
    lastActivityAt: Date.now(),
    operationCount: 0,
    activeChannels: 0,
    serverFingerprint: 'SHA256:test',
  });

  const controller = new AbortController();
  const opening = manager.openTransferSftp('c_fake', controller.signal);
  assert.equal(manager.get('c_fake').activeChannels, 1);

  controller.abort(new AppError('TRANSFER_CANCELLED', 'cancelled during open'));
  await assert.rejects(opening, { code: 'TRANSFER_CANCELLED' });
  assert.equal(manager.get('c_fake').activeChannels, 0);

  let lateEnded = false;
  const lateSftp = Object.assign(new EventEmitter(), {
    end(this: EventEmitter) {
      lateEnded = true;
      this.emit('close');
    },
  }) as unknown as SFTPWrapper;
  fakeClient.sftpCallback?.(null, lateSftp);
  assert.equal(lateEnded, true);

  // getSftp 在等待子系统期间连接关闭时应立即拒绝并归还名额。
  const pendingSftp = manager.getSftp('c_fake');
  assert.equal(manager.get('c_fake').activeChannels, 1);
  fakeClient.emit('close');
  await assert.rejects(pendingSftp, { code: 'CONNECTION_LOST' });
  assert.equal(manager.get('c_fake').activeChannels, 0);
});

test('getSftp：共享打开超时后清理 pendingSftp 并回收槽位；底层无应答时隔离连接', async () => {
  const config = loadConfig({
    SSH_MCP_MAX_CHANNELS_PER_CONNECTION: '1',
    SSH_MCP_EXEC_TIMEOUT_MS: '1000',
  });
  const manager = new ConnectionManager(config, logger, {
    channelOpenWatchdogMs: 80,
    channelCloseGraceMs: 60,
  });
  let destroyed = 0;
  let sftpOpenCalls = 0;
  const okStats = {
    mode: 0o100644,
    size: 42,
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
  } as unknown as Stats;
  const okSftp = Object.assign(new EventEmitter(), {
    lstat(_target: string, cb: (err: Error | null, stats: Stats) => void) {
      cb(null, okStats);
    },
    end(this: EventEmitter) {
      this.emit('close');
    },
  }) as unknown as SFTPWrapper;
  const fakeClient = Object.assign(new EventEmitter(), {
    sftp(callback: (error?: Error | null, sftp?: SFTPWrapper) => void) {
      sftpOpenCalls += 1;
      if (sftpOpenCalls === 1) {
        // 首次故意不应答，模拟共享 SFTP 打开挂起
        return;
      }
      callback(null, okSftp);
    },
    destroy() {
      destroyed += 1;
    },
  });
  const connectionsMap = (manager as unknown as {
    connections: Map<string, Record<string, unknown>>;
  }).connections;
  connectionsMap.set('c_hang', {
    id: 'c_hang',
    host: '127.0.0.1',
    port: 22,
    username: 'tester',
    state: 'ready',
    authType: 'password',
    client: fakeClient,
    connectedAt: Date.now(),
    lastActivityAt: Date.now(),
    operationCount: 0,
    activeChannels: 0,
    serverFingerprint: 'SHA256:test',
  });

  // 1) 首次共享打开超时后应立刻释放唯一通道槽位并清理 pendingSftp
  await assert.rejects(manager.getSftp('c_hang', 40), { code: 'TRANSFER_TIMEOUT' });
  assert.equal(manager.get('c_hang').activeChannels, 0);

  // 2) 新请求不应再等待挂起的旧打开操作，可直接发起新打开并成功完成 stat
  const sftpService = new SftpService(config, manager, logger);
  const stat = await sftpService.stat('c_hang', '/file.txt', false);
  assert.equal(stat.size, 42);
  assert.equal(sftpOpenCalls, 2);

  // 3) 首次挂起的打开请求在看门狗届满后仍未确认回收，应隔离连接
  await delay(120);
  assert.equal(destroyed, 1);
  assert.equal(manager.stateOf('c_hang'), 'lost');
});

test('getSftp：短时限请求先到、长时限请求后到时前者超时不影响后者，且只打开一次 SFTP 通道', async () => {
  const config = loadConfig({
    SSH_MCP_MAX_CHANNELS_PER_CONNECTION: '1',
    SSH_MCP_READ_TEXT_TIMEOUT_MS: '1000',
    SSH_MCP_EXEC_TIMEOUT_MS: '5000',
  });
  const manager = new ConnectionManager(config, logger, {
    channelOpenWatchdogMs: 200,
    channelCloseGraceMs: 100,
  });
  let destroyed = 0;
  let sftpOpenCalls = 0;
  let openDelayTimer: NodeJS.Timeout | undefined;
  const okStats = {
    mode: 0o100644,
    size: 42,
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
  } as unknown as Stats;
  const okSftp = Object.assign(new EventEmitter(), {
    lstat(_target: string, cb: (err: Error | null, stats: Stats) => void) {
      cb(null, okStats);
    },
    end(this: EventEmitter) {
      this.emit('close');
    },
  }) as unknown as SFTPWrapper;
  const fakeClient = Object.assign(new EventEmitter(), {
    sftp(callback: (error?: Error | null, sftp?: SFTPWrapper) => void) {
      sftpOpenCalls += 1;
      // 模拟 SFTP 通道在 1.4 秒后正常打开
      openDelayTimer = setTimeout(() => callback(null, okSftp), 1_400);
    },
    destroy() {
      destroyed += 1;
    },
  });
  const connectionsMap = (manager as unknown as {
    connections: Map<string, Record<string, unknown>>;
  }).connections;
  connectionsMap.set('c_shared_race', {
    id: 'c_shared_race',
    host: '127.0.0.1',
    port: 22,
    username: 'tester',
    state: 'ready',
    authType: 'password',
    client: fakeClient,
    connectedAt: Date.now(),
    lastActivityAt: Date.now(),
    operationCount: 0,
    activeChannels: 0,
    serverFingerprint: 'SHA256:test',
  });

  const sftpService = new SftpService(config, manager, logger);
  try {
    // 1) 先发起超时为 1 秒的 sftp_read_text
    const readTextPromise = sftpService.readText('c_shared_race', {
      remotePath: '/app.log',
      mode: 'tail',
      offset: 0,
      length: 64,
    });
    // 2) 100 毫秒后发起超时为 5 秒的 sftp_stat
    await delay(100);
    const statPromise = sftpService.stat('c_shared_race', '/app.log', false);

    const [readOutcome, statOutcome] = await Promise.allSettled([readTextPromise, statPromise]);
    assert.equal(readOutcome.status, 'rejected');
    assert.equal((readOutcome.reason as AppError).code, 'TRANSFER_TIMEOUT');
    assert.equal(statOutcome.status, 'fulfilled');
    assert.equal(statOutcome.value.size, 42);
    assert.equal(sftpOpenCalls, 1);
    assert.equal(destroyed, 0);
    assert.equal(manager.stateOf('c_shared_race'), 'ready');
    assert.equal(manager.get('c_shared_race').activeChannels, 1);
  } finally {
    if (openDelayTimer) clearTimeout(openDelayTimer);
  }
});

test('getSftp：共享打开触达自身独立上限时拒绝在途等待者、释放槽位并处理迟到通道', async () => {
  const manager = new ConnectionManager(
    loadConfig({ SSH_MCP_MAX_CHANNELS_PER_CONNECTION: '1' }),
    logger,
    { sftpOpenTimeoutMs: 100, channelOpenWatchdogMs: 500, channelCloseGraceMs: 50 },
  );
  let destroyed = 0;
  let sftpOpenCalls = 0;
  let capturedCallback: ((error?: Error | null, sftp?: SFTPWrapper) => void) | undefined;
  const fakeClient = Object.assign(new EventEmitter(), {
    sftp(callback: (error?: Error | null, sftp?: SFTPWrapper) => void) {
      sftpOpenCalls += 1;
      capturedCallback = callback;
    },
    destroy() {
      destroyed += 1;
    },
  });
  const connectionsMap = (manager as unknown as {
    connections: Map<string, Record<string, unknown>>;
  }).connections;
  connectionsMap.set('c_shared_cap', {
    id: 'c_shared_cap',
    host: '127.0.0.1',
    port: 22,
    username: 'tester',
    state: 'ready',
    authType: 'password',
    client: fakeClient,
    connectedAt: Date.now(),
    lastActivityAt: Date.now(),
    operationCount: 0,
    activeChannels: 0,
    serverFingerprint: 'SHA256:test',
  });

  const first = manager.getSftp('c_shared_cap', 500);
  const second = manager.getSftp('c_shared_cap', 500);
  const results = await Promise.allSettled([first, second]);
  assert.equal(results[0].status, 'rejected');
  assert.equal((results[0].reason as AppError).code, 'TRANSFER_TIMEOUT');
  assert.equal(results[1].status, 'rejected');
  assert.equal((results[1].reason as AppError).code, 'TRANSFER_TIMEOUT');
  assert.equal(sftpOpenCalls, 1);
  assert.equal(manager.get('c_shared_cap').activeChannels, 0);

  // 迟到通道不确认关闭时，在宽限期满后隔离连接
  let lateEnded = false;
  const lateSftp = Object.assign(new EventEmitter(), {
    end() {
      lateEnded = true;
    },
  }) as unknown as SFTPWrapper;
  capturedCallback?.(null, lateSftp);
  assert.equal(lateEnded, true);
  await delay(90);
  assert.equal(destroyed, 1);
  assert.equal(manager.stateOf('c_shared_cap'), 'lost');
});

test('openTransferSftp：取消后迟到通道关闭未确认时，在宽限期满后隔离连接', async () => {
  const manager = new ConnectionManager(
    loadConfig({ SSH_MCP_MAX_CHANNELS_PER_CONNECTION: '1' }),
    logger,
    { channelOpenWatchdogMs: 500, channelCloseGraceMs: 50 },
  );
  let destroyed = 0;
  const fakeClient = Object.assign(new EventEmitter(), {
    sftpCallback: undefined as ((error?: Error | null, sftp?: SFTPWrapper) => void) | undefined,
    sftp(callback: (error?: Error | null, sftp?: SFTPWrapper) => void) {
      this.sftpCallback = callback;
    },
    destroy() {
      destroyed += 1;
    },
  });
  const connectionsMap = (manager as unknown as {
    connections: Map<string, Record<string, unknown>>;
  }).connections;
  connectionsMap.set('c_late_close', {
    id: 'c_late_close',
    host: '127.0.0.1',
    port: 22,
    username: 'tester',
    state: 'ready',
    authType: 'password',
    client: fakeClient,
    connectedAt: Date.now(),
    lastActivityAt: Date.now(),
    operationCount: 0,
    activeChannels: 0,
    serverFingerprint: 'SHA256:test',
  });

  const controller = new AbortController();
  const opening = manager.openTransferSftp('c_late_close', controller.signal);
  controller.abort(new AppError('TRANSFER_CANCELLED', 'cancelled'));
  await assert.rejects(opening, { code: 'TRANSFER_CANCELLED' });
  assert.equal(manager.get('c_late_close').activeChannels, 0);

  // 迟到 sftp 的 end() 不发 close 事件，模拟对端不确认关闭
  let endCalled = false;
  const unresponsiveSftp = Object.assign(new EventEmitter(), {
    end() {
      endCalled = true;
    },
  }) as unknown as SFTPWrapper;
  fakeClient.sftpCallback?.(null, unresponsiveSftp);
  assert.equal(endCalled, true);

  await delay(90);
  assert.equal(destroyed, 1);
  assert.equal(manager.stateOf('c_late_close'), 'lost');
});

test('connect：known_hosts 缺失时不加载私钥；私钥加载后任一退出路径均清零 Buffer', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ssh-key-zero-'));
  const keyPath = path.join(dir, 'id_test');
  const knownHosts = path.join(dir, 'known_hosts');
  const missingKnownHosts = path.join(dir, 'missing_known_hosts');
  fs.writeFileSync(keyPath, 'SECRET-PRIVATE-KEY-MATERIAL', 'utf8');
  fs.writeFileSync(knownHosts, '127.0.0.1 ssh-ed25519 AAAA\n', 'utf8');

  const capturedKeyBuffers: Buffer[] = [];
  const originalReadFileSync = fs.readFileSync;
  fs.readFileSync = ((filePath: fs.PathOrFileDescriptor, options?: unknown) => {
    const result = originalReadFileSync(filePath, options as never);
    if (typeof filePath === 'string' && path.resolve(filePath) === path.resolve(keyPath) && Buffer.isBuffer(result)) {
      capturedKeyBuffers.push(result);
    }
    return result;
  }) as typeof fs.readFileSync;

  try {
    // 1) known_hosts 缺失时先报错，根本不读取私钥文件
    const missingManager = new ConnectionManager(
      loadConfig({ SSH_MCP_KNOWN_HOSTS: missingKnownHosts }),
      logger,
    );
    await assert.rejects(
      missingManager.connect({
        host: '127.0.0.1',
        port: 22,
        username: 'tester',
        auth: { type: 'keyPath', keyPath },
      }),
      { code: 'HOST_KEY_NOT_TRUSTED' },
    );
    assert.equal(capturedKeyBuffers.length, 0);

    // 2) known_hosts 存在但建连阶段在 client.connect 同步失败时，已读入的私钥 Buffer 在 finally 中被清零
    const validManager = new ConnectionManager(
      loadConfig({ SSH_MCP_KNOWN_HOSTS: knownHosts }),
      logger,
    );
    await assert.rejects(
      validManager.connect({
        host: '127.0.0.1',
        port: 1,
        username: 'tester',
        auth: { type: 'keyPath', keyPath },
      }),
      { code: 'CONNECTION_LOST' },
    );
    assert.equal(capturedKeyBuffers.length, 1);
    assert.equal(capturedKeyBuffers[0]!.every((byte) => byte === 0), true);
  } finally {
    fs.readFileSync = originalReadFileSync;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('connect：收到 AbortSignal 取消时中止建连且不残留连接', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ssh-conn-abort-'));
  const knownHosts = path.join(dir, 'known_hosts');
  fs.writeFileSync(knownHosts, '127.0.0.1 ssh-ed25519 AAAA\n', 'utf8');

  // 接受 TCP 连接但不发送 SSH banner，模拟握手阶段卡住。
  const sockets = new Set<net.Socket>();
  const blackhole = net.createServer((socket) => {
    sockets.add(socket);
    socket.resume();
    socket.on('close', () => sockets.delete(socket));
  });
  await new Promise<void>((resolve) => blackhole.listen(0, '127.0.0.1', resolve));
  const address = blackhole.address() as net.AddressInfo;

  const previousPassword = process.env['SSH_MCP_PASSWORD_TEST'];
  process.env['SSH_MCP_PASSWORD_TEST'] = 'pw';

  const manager = new ConnectionManager(
    loadConfig({
      SSH_MCP_KNOWN_HOSTS: knownHosts,
    }),
    logger,
  );
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 50);

  try {
    await assert.rejects(
      manager.connect(
        {
          host: '127.0.0.1',
          port: address.port,
          username: 'tester',
          auth: { type: 'password', passwordEnv: 'SSH_MCP_PASSWORD_TEST' },
        },
        controller.signal,
      ),
      { code: 'TRANSFER_CANCELLED' },
    );
    assert.equal(manager.list().length, 0);
  } finally {
    clearTimeout(timer);
    if (previousPassword === undefined) delete process.env['SSH_MCP_PASSWORD_TEST'];
    else process.env['SSH_MCP_PASSWORD_TEST'] = previousPassword;
    await manager.shutdown();
    for (const socket of sockets) socket.destroy();
    await new Promise<void>((resolve) => blackhole.close(() => resolve()));
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('connect(viaConnectionId)：forwardOut 取消/无应答时归还跳板槽位、清零私钥并隔离无响应跳板', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ssh-jump-abort-'));
  const keyPath = path.join(dir, 'id_jump_test');
  const knownHosts = path.join(dir, 'known_hosts');
  fs.writeFileSync(keyPath, 'SECRET-JUMP-KEY-MATERIAL', 'utf8');
  fs.writeFileSync(knownHosts, '[10.0.1.20]:22 ssh-ed25519 AAAA\n', 'utf8');

  const capturedKeyBuffers: Buffer[] = [];
  const originalReadFileSync = fs.readFileSync;
  fs.readFileSync = ((filePath: fs.PathOrFileDescriptor, options?: unknown) => {
    const result = originalReadFileSync(filePath, options as never);
    if (typeof filePath === 'string' && path.resolve(filePath) === path.resolve(keyPath) && Buffer.isBuffer(result)) {
      capturedKeyBuffers.push(result);
    }
    return result;
  }) as typeof fs.readFileSync;

  try {
    const manager = new ConnectionManager(
      loadConfig({
        SSH_MCP_KNOWN_HOSTS: knownHosts,
        SSH_MCP_MAX_CHANNELS_PER_CONNECTION: '1',
      }),
      logger,
      { channelOpenWatchdogMs: 70, channelCloseGraceMs: 50 },
    );

    let jumpDestroyed = 0;
    const fakeJumpClient = Object.assign(new EventEmitter(), {
      forwardOutCallback: undefined as ((err?: Error | null, stream?: EventEmitter) => void) | undefined,
      forwardOut(
        _srcIp: string,
        _srcPort: number,
        _dstIp: string,
        _dstPort: number,
        cb: (err?: Error | null, stream?: EventEmitter) => void,
      ) {
        this.forwardOutCallback = cb;
      },
      destroy() {
        jumpDestroyed += 1;
      },
    });
    const connectionsMap = (manager as unknown as {
      connections: Map<string, Record<string, unknown>>;
    }).connections;
    connectionsMap.set('c_jump_hang', {
      id: 'c_jump_hang',
      host: '127.0.0.1',
      port: 22,
      username: 'jump',
      state: 'ready',
      authType: 'password',
      client: fakeJumpClient,
      connectedAt: Date.now(),
      lastActivityAt: Date.now(),
      operationCount: 0,
      activeChannels: 0,
      serverFingerprint: 'SHA256:jump',
    });

    // 1) forwardOut 期间取消：立即释放跳板槽位，且 privateKey 被清零
    const controller = new AbortController();
    const cancelTimer = setTimeout(() => controller.abort(), 30);
    await assert.rejects(
      manager.connect(
        {
          host: '10.0.1.20',
          port: 22,
          username: 'inner',
          viaConnectionId: 'c_jump_hang',
          auth: { type: 'keyPath', keyPath },
        },
        controller.signal,
      ),
      { code: 'TRANSFER_CANCELLED' },
    );
    clearTimeout(cancelTimer);
    assert.equal(manager.stateOf('c_jump_hang'), 'ready');
    assert.equal(connectionsMap.get('c_jump_hang')?.['activeChannels'], 0);
    assert.equal(capturedKeyBuffers.length, 1);
    assert.equal(capturedKeyBuffers[0]!.every((byte) => byte === 0), true);

    // 2) 看门狗届满仍未收到 forwardOut 回调，应隔离无响应的跳板连接
    await delay(100);
    assert.equal(jumpDestroyed, 1);
    assert.equal(manager.stateOf('c_jump_hang'), 'lost');

    // 3) 跳板链路超过 MAX_JUMP_DEPTH（最多 4 跳）时直接拒绝
    for (let i = 1; i <= 5; i += 1) {
      connectionsMap.set(`c_hop_${i}`, {
        id: `c_hop_${i}`,
        host: `10.0.0.${i}`,
        port: 22,
        username: 'u',
        state: 'ready',
        authType: 'password',
        client: new EventEmitter(),
        connectedAt: Date.now(),
        lastActivityAt: Date.now(),
        operationCount: 0,
        activeChannels: 0,
        serverFingerprint: 'SHA256:hop',
        ...(i > 1 ? { viaConnectionId: `c_hop_${i - 1}` } : {}),
      });
    }
    await assert.rejects(
      manager.connect({
        host: '10.0.1.20',
        port: 22,
        username: 'inner',
        viaConnectionId: 'c_hop_5',
        auth: { type: 'keyPath', keyPath },
      }),
      { code: 'LIMIT_EXCEEDED' },
    );
  } finally {
    fs.readFileSync = originalReadFileSync;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('connect(viaConnectionId)：并发建连在 forwardOut 等待期就受 maxConnections 限制，失败后立即归还名额', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ssh-jump-limit-'));
  const knownHosts = path.join(dir, 'known_hosts');
  fs.writeFileSync(knownHosts, '[10.0.1.20]:22 ssh-ed25519 AAAA\n', 'utf8');
  const previousPassword = process.env['SSH_MCP_PASSWORD_TEST'];
  process.env['SSH_MCP_PASSWORD_TEST'] = 'pw';

  try {
    const manager = new ConnectionManager(
      loadConfig({
        SSH_MCP_KNOWN_HOSTS: knownHosts,
        SSH_MCP_MAX_CONNECTIONS: '2',
        SSH_MCP_MAX_CHANNELS_PER_CONNECTION: '4',
      }),
      logger,
    );
    const pendingCallbacks: Array<(err?: Error | null, stream?: EventEmitter) => void> = [];
    const fakeJumpClient = Object.assign(new EventEmitter(), {
      forwardOut(
        _srcIp: string,
        _srcPort: number,
        _dstIp: string,
        _dstPort: number,
        cb: (err?: Error | null, stream?: EventEmitter) => void,
      ) {
        pendingCallbacks.push(cb);
      },
      destroy() {
        // ignore
      },
    });
    const connectionsMap = (manager as unknown as {
      connections: Map<string, Record<string, unknown>>;
    }).connections;
    connectionsMap.set('c_jump_cap', {
      id: 'c_jump_cap',
      host: '127.0.0.1',
      port: 22,
      username: 'jump',
      state: 'ready',
      authType: 'password',
      client: fakeJumpClient,
      connectedAt: Date.now(),
      lastActivityAt: Date.now(),
      operationCount: 0,
      activeChannels: 0,
      serverFingerprint: 'SHA256:jump',
    });

    const p1 = manager.connect({
      host: '10.0.1.20',
      port: 22,
      username: 'u1',
      viaConnectionId: 'c_jump_cap',
      auth: { type: 'password', passwordEnv: 'SSH_MCP_PASSWORD_TEST' },
    });
    const p2 = manager.connect({
      host: '10.0.1.20',
      port: 22,
      username: 'u2',
      viaConnectionId: 'c_jump_cap',
      auth: { type: 'password', passwordEnv: 'SSH_MCP_PASSWORD_TEST' },
    });

    // p1 在 forwardOut 挂起阶段已经占住唯一剩余名额，p2 必须立刻被 LIMIT_EXCEEDED 拒绝
    assert.equal(pendingCallbacks.length, 1);
    await assert.rejects(p2, { code: 'LIMIT_EXCEEDED' });

    // p1 的 forwardOut 失败后，预留名额必须立即归还并可供下一次建连复用
    pendingCallbacks[0]!(new Error('connect failed'));
    await assert.rejects(p1, { code: 'CONNECTION_LOST' });

    const p3 = manager.connect({
      host: '10.0.1.20',
      port: 22,
      username: 'u3',
      viaConnectionId: 'c_jump_cap',
      auth: { type: 'password', passwordEnv: 'SSH_MCP_PASSWORD_TEST' },
    });
    assert.equal(pendingCallbacks.length, 2);
    pendingCallbacks[1]!(new Error('connect failed'));
    await assert.rejects(p3, { code: 'CONNECTION_LOST' });
  } finally {
    if (previousPassword === undefined) delete process.env['SSH_MCP_PASSWORD_TEST'];
    else process.env['SSH_MCP_PASSWORD_TEST'] = previousPassword;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

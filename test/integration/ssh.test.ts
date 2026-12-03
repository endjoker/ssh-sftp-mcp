/**
 * 集成测试：真实 SSH 连接（ssh2 测试服务端）+ MCP 工具调用。
 *
 * 覆盖：密码/密钥认证、主机密钥 fail closed、exec 输出与退出码、超时与截断、
 * SFTP 列表/stat/双向流式传输、默认不覆盖与原子发布语义、长任务轮询与取消、断线状态。
 *
 * 限制：ssh2 服务端不声明 hardlink/posix-rename 扩展，因此“上传默认不覆盖”在这里
 * 必然得到 ATOMIC_NO_OVERWRITE_UNSUPPORTED —— 这正是设计要求的 fail closed 行为。
 * 真实 OpenSSH 的 hardlink 路径需在具备 sshd 的环境另行验证。
 */

import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, before, test } from 'node:test';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { loadConfig, type Config } from '../../src/config.js';
import { createLogger } from '../../src/logger.js';
import { buildServer, type BuiltServer } from '../../src/server.js';
import { createClientKeyPair, parsePublicBlob, startTestSshServer, type TestSshServer } from '../fixtures/ssh-test-server.js';

const PASSWORD_ENV = 'SSH_MCP_PASSWORD_TEST';
const PASSWORD = 'test-password';

let ssh: TestSshServer;
let tmp: string;
let knownHostsPath: string;
let wrongKnownHostsPath: string;
let clientKeyPath: string;
let built: BuiltServer;
let client: Client;

interface ToolCall {
  isError?: boolean;
  structuredContent?: Record<string, unknown>;
  content?: Array<{ type: string; text?: string }>;
}

async function call(name: string, args: Record<string, unknown>): Promise<ToolCall> {
  return (await client.callTool({ name, arguments: args })) as ToolCall;
}

function textOf(result: ToolCall): string {
  return result.content?.find((item) => item.type === 'text')?.text ?? '';
}

function expectOk(result: ToolCall): Record<string, unknown> {
  assert.notEqual(result.isError, true, `工具应成功，实际：${textOf(result)}`);
  assert.ok(result.structuredContent, '缺少 structuredContent');
  return result.structuredContent;
}

function expectError(result: ToolCall, code: string): void {
  assert.equal(result.isError, true, `应失败，实际成功：${JSON.stringify(result.structuredContent)}`);
  assert.match(textOf(result), new RegExp(code), `错误码应为 ${code}，实际：${textOf(result)}`);
}

async function connect(overrides: Record<string, unknown> = {}): Promise<string> {
  const payload = expectOk(
    await call('ssh_connect', {
      host: '127.0.0.1',
      port: ssh.port,
      username: 'tester',
      auth: { type: 'password', passwordEnv: PASSWORD_ENV },
      ...overrides,
    }),
  );
  assert.equal(payload['state'], 'ready');
  // 严格 outputSchema：多字段会被客户端的 additionalProperties:false 拒绝。
  assert.deepEqual(Object.keys(payload).sort(), [
    'authType',
    'connectionId',
    'host',
    'port',
    'reused',
    'serverFingerprint',
    'state',
    'username',
  ]);
  return String(payload['connectionId']);
}

before(async () => {
  process.env[PASSWORD_ENV] = PASSWORD;
  ssh = await startTestSshServer({
    readBehavior: (filename) => {
      if (/stall-(read|verify)\.bin/.test(filename)) return 'stall';
      if (/corrupt-verify\.bin/.test(filename)) return 'corrupt';
      return undefined;
    },
    renameWithoutReply: (filename) => filename.endsWith('lost-publish-ack.bin'),
  });
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ssh-mcp-it-'));

  knownHostsPath = path.join(tmp, 'known_hosts');
  fs.writeFileSync(knownHostsPath, `${ssh.knownHostsLine()}\n`, 'utf8');

  // 一条与服务器真实密钥不同的记录，用于验证“密钥变更”必须拒绝。
  const otherKey = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
    publicKeyEncoding: { type: 'spki', format: 'pem' },
  });
  const parsedOther = parsePublicBlob(otherKey.privateKey);
  wrongKnownHostsPath = path.join(tmp, 'known_hosts_wrong');
  fs.writeFileSync(
    wrongKnownHostsPath,
    `[127.0.0.1]:${ssh.port} ${parsedOther.type} ${parsedOther.blob.toString('base64')}\n`,
    'utf8',
  );

  const clientKey = createClientKeyPair();
  clientKeyPath = path.join(tmp, 'id_rsa_test');
  fs.writeFileSync(clientKeyPath, clientKey.privateKeyPem, { mode: 0o600 });

  const config: Config = loadConfig({
    ...process.env,
    SSH_MCP_KNOWN_HOSTS: knownHostsPath,
    SSH_MCP_LOG_LEVEL: 'silent',
    SSH_MCP_MAX_ACTIVE_TRANSFERS: '2',
    SSH_MCP_TRANSFER_TIMEOUT_MS: '60000',
  });
  built = buildServer({ config, logger: createLogger('silent') });

  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await built.server.connect(serverTransport);
  client = new Client({ name: 'ssh-sftp-mcp-it', version: '1.0.0' });
  await client.connect(clientTransport);
});

after(async () => {
  try {
    await client.close();
  } catch {
    // 忽略
  }
  await built.shutdown();
  await ssh.close();
  fs.rmSync(tmp, { recursive: true, force: true });
  delete process.env[PASSWORD_ENV];
});

test('密码认证、exec 输出与退出码、超时与截断、连接复用', async () => {
  const connectionId = await connect();

  const echo = expectOk(await call('ssh_exec', { connectionId, command: 'test:echo', outputFormat: 'both' }));
  assert.deepEqual(Object.keys(echo).sort(), [
    'durationMs',
    'exitCode',
    'outcome',
    'signal',
    'stderr',
    'stderrBytes',
    'stdout',
    'stdoutBytes',
    'timedOut',
    'truncated',
  ]);
  assert.equal(echo['stdout'], 'hello-from-remote\n');
  assert.equal(echo['exitCode'], 0);
  assert.equal(echo['timedOut'], false);
  assert.equal(echo['truncated'], false);

  const failing = expectOk(await call('ssh_exec', { connectionId, command: 'test:exit3', outputFormat: 'structured' }));
  assert.equal(failing['exitCode'], 3);
  assert.equal(failing['stdout'], 'about-to-fail\n');

  const stderr = expectOk(await call('ssh_exec', { connectionId, command: 'test:stderr', outputFormat: 'structured' }));
  assert.equal(stderr['stderr'], 'warn-line\n');
  assert.equal(stderr['exitCode'], 0);

  // 默认单次输出上限 1 MiB；2 MiB 输出必须被显式标记为截断。
  const floodReply = await call('ssh_exec', { connectionId, command: 'test:flood' });
  const flood = expectOk(floodReply);
  assert.equal(flood['stdout'], undefined);
  assert.equal(flood['stderr'], undefined);
  assert.ok(textOf(floodReply).length >= 1024 * 1024);
  assert.ok(JSON.stringify(floodReply).length < 1.1 * 1024 * 1024);
  assert.equal(flood['truncated'], true);
  assert.equal(flood['stdoutBytes'], 1024 * 1024);

  const timedOut = expectOk(
    await call('ssh_exec', { connectionId, command: 'test:slow', timeoutMs: 1200 }),
  );
  assert.equal(timedOut['timedOut'], true);
  assert.equal(timedOut['exitCode'], null);

  const listed = expectOk(await call('ssh_connection_list', {}));
  assert.equal(listed['count'], 1);
  const connections = listed['connections'] as Array<Record<string, unknown>>;
  assert.equal(connections[0]?.['connectionId'], connectionId);
  assert.ok(Number(connections[0]?.['operationCount']) >= 5);
  // 连接列表不得泄露认证材料
  assert.equal(JSON.stringify(listed).includes(PASSWORD), false);

  const disconnected = expectOk(await call('ssh_disconnect', { connectionId }));
  assert.equal(disconnected['closed'], true);

  expectError(await call('ssh_exec', { connectionId, command: 'test:echo', outputFormat: 'both' }), 'CONNECTION_NOT_FOUND');
  const again = expectOk(await call('ssh_disconnect', { connectionId }));
  assert.equal(again['alreadyClosed'], true);
});

test('keyPath 认证、主机密钥 fail closed、缺失密码变量', async () => {
  const viaKey = expectOk(
    await call('ssh_connect', {
      host: '127.0.0.1',
      port: ssh.port,
      username: 'tester',
      auth: { type: 'keyPath', keyPath: clientKeyPath },
    }),
  );
  assert.equal(viaKey['authType'], 'keyPath');
  await call('ssh_disconnect', { connectionId: String(viaKey['connectionId']) });

  // 密码环境变量未设置时必须明确失败，且不得回退到其它认证方式。
  expectError(
    await call('ssh_connect', {
      host: '127.0.0.1',
      port: ssh.port,
      username: 'tester',
      auth: { type: 'password', passwordEnv: 'SSH_MCP_PASSWORD_MISSING' },
    }),
    'AUTH_FAILED',
  );

  // 主机密钥与 known_hosts 不一致 → 必须拒绝（不能自动信任）
  const wrongConfig = loadConfig({
    ...process.env,
    SSH_MCP_KNOWN_HOSTS: wrongKnownHostsPath,
    SSH_MCP_LOG_LEVEL: 'silent',
  });
  const wrongBuilt = buildServer({ config: wrongConfig, logger: createLogger('silent') });
  const [wrongClientTransport, wrongServerTransport] = InMemoryTransport.createLinkedPair();
  await wrongBuilt.server.connect(wrongServerTransport);
  const wrongClient = new Client({ name: 'it-wrong-known-hosts', version: '1.0.0' });
  await wrongClient.connect(wrongClientTransport);
  try {
    const result = (await wrongClient.callTool({
      name: 'ssh_connect',
      arguments: {
        host: '127.0.0.1',
        port: ssh.port,
        username: 'tester',
        auth: { type: 'password', passwordEnv: PASSWORD_ENV },
      },
    })) as ToolCall;
    expectError(result, 'HOST_KEY_NOT_TRUSTED');
  } finally {
    await wrongClient.close();
    await wrongBuilt.shutdown();
  }

  // 主机名不在 known_hosts（只登记了 127.0.0.1）→ 同样 fail closed
  expectError(
    await call('ssh_connect', {
      host: 'localhost',
      port: ssh.port,
      username: 'tester',
      auth: { type: 'password', passwordEnv: PASSWORD_ENV },
    }),
    'HOST_KEY_NOT_TRUSTED',
  );
});

test('SFTP：列表、stat、下载与上传的覆盖语义', async () => {
  const remoteDir = path.join(tmp, 'remote');
  // 远端路径必须使用 POSIX 分隔符（Windows 本地路径不能直接当 remotePath）。
  const toRemote = (localPath: string): string => localPath.split(path.sep).join('/');
  fs.mkdirSync(remoteDir, { recursive: true });
  fs.mkdirSync(path.join(remoteDir, 'sub'), { recursive: true });
  const payload = crypto.randomBytes(300 * 1024);
  const remoteFile = path.join(remoteDir, 'data.bin');
  fs.writeFileSync(remoteFile, payload);
  const expectedSha256 = crypto.createHash('sha256').update(payload).digest('hex');

  const connectionId = await connect();

  const listed = expectOk(await call('sftp_list', { connectionId, remotePath: toRemote(remoteDir) }));
  const names = (listed['entries'] as Array<Record<string, unknown>>).map((entry) => entry['name']);
  assert.ok(names.includes('data.bin'));
  assert.ok(names.includes('sub'));
  assert.equal(listed['totalEntries'], 2);
  assert.equal(listed['nextCursor'], null);

  const stat = expectOk(await call('sftp_stat', { connectionId, remotePath: toRemote(remoteFile) }));
  assert.equal(stat['type'], 'file');
  assert.equal(stat['size'], payload.length);

  // 分页：每页 1 条，游标必须在同目录下可用
  const page1 = expectOk(
    await call('sftp_list', { connectionId, remotePath: toRemote(remoteDir), pageSize: 1 }),
  );
  assert.equal((page1['entries'] as unknown[]).length, 1);
  assert.equal(typeof page1['nextCursor'], 'string');
  const page2 = expectOk(
    await call('sftp_list', {
      connectionId,
      remotePath: toRemote(remoteDir),
      pageSize: 1,
      cursor: String(page1['nextCursor']),
    }),
  );
  assert.equal((page2['entries'] as unknown[]).length, 1);
  assert.notEqual(
    (page2['entries'] as Array<Record<string, unknown>>)[0]?.['name'],
    (page1['entries'] as Array<Record<string, unknown>>)[0]?.['name'],
  );
  // 游标与不同目录不匹配时必须拒绝
  expectError(
    await call('sftp_list', {
      connectionId,
      remotePath: toRemote(path.join(remoteDir, 'sub')),
      cursor: String(page1['nextCursor']),
    }),
    'INVALID_ARGUMENT',
  );

  const downloadPath = path.join(tmp, 'download.bin');
  const downloaded = expectOk(
    await call('sftp_download', { connectionId, remotePath: toRemote(remoteFile), localPath: downloadPath }),
  );
  assert.deepEqual(Object.keys(downloaded).sort(), [
    'atomicPublish',
    'bytes',
    'durationMs',
    'expectedSha256Matched',
    'localPath',
    'overwritten',
    'remotePath',
    'sha256',
    'tempCleaned',
    'verified',
  ]);
  assert.equal(downloaded['bytes'], payload.length);
  assert.equal(downloaded['sha256'], expectedSha256);
  assert.equal(downloaded['atomicPublish'], true);
  assert.deepEqual(fs.readFileSync(downloadPath), payload);

  // 默认不覆盖
  expectError(
    await call('sftp_download', { connectionId, remotePath: toRemote(remoteFile), localPath: downloadPath }),
    'FILE_EXISTS',
  );

  // 显式覆盖成功
  const overwritten = expectOk(
    await call('sftp_download', {
      connectionId,
      remotePath: toRemote(remoteFile),
      localPath: downloadPath,
      overwrite: true,
    }),
  );
  assert.equal(overwritten['overwritten'], true);

  // 上传：测试服务端不声明 hardlink 扩展 → 默认必须 fail closed
  const uploadSource = path.join(tmp, 'upload-src.txt');
  fs.writeFileSync(uploadSource, 'upload-payload-v1');
  const remoteUpload = path.join(remoteDir, 'up.txt');
  expectError(
    await call('sftp_upload', {
      connectionId,
      localPath: uploadSource,
      remotePath: toRemote(remoteUpload),
    }),
    'ATOMIC_NO_OVERWRITE_UNSUPPORTED',
  );
  assert.equal(fs.existsSync(remoteUpload), false);
  // 失败路径必须清理远端临时文件
  const leftovers = fs.readdirSync(remoteDir).filter((name) => name.endsWith('.part'));
  assert.deepEqual(leftovers, []);

  // 显式覆盖：服务器无 posix-rename，应退化为普通 rename 并如实报告非原子
  const uploaded = expectOk(
    await call('sftp_upload', {
      connectionId,
      localPath: uploadSource,
      remotePath: toRemote(remoteUpload),
      overwrite: true,
    }),
  );
  assert.equal(uploaded['bytes'], Buffer.byteLength('upload-payload-v1'));
  assert.equal(uploaded['atomicPublish'], false);
  assert.equal(fs.readFileSync(remoteUpload, 'utf8'), 'upload-payload-v1');

  fs.writeFileSync(uploadSource, 'upload-payload-v2');
  const replaced = expectOk(
    await call('sftp_upload', {
      connectionId,
      localPath: uploadSource,
      remotePath: toRemote(remoteUpload),
      overwrite: true,
      verifyAfterWrite: true,
    }),
  );
  assert.equal(replaced['verified'], true);
  assert.equal(fs.readFileSync(remoteUpload, 'utf8'), 'upload-payload-v2');

  // 目录下载与不存在的路径
  expectError(
    await call('sftp_download', { connectionId, remotePath: remoteDir, localPath: path.join(tmp, 'x.bin') }),
    'INVALID_ARGUMENT',
  );
  expectError(
    await call('sftp_list', { connectionId, remotePath: toRemote(path.join(tmp, 'no-such-dir')) }),
    'FILE_NOT_FOUND',
  );
});

test('空闲连接会被自动回收', async () => {
  const idleConfig = loadConfig({
    ...process.env,
    SSH_MCP_KNOWN_HOSTS: knownHostsPath,
    SSH_MCP_LOG_LEVEL: 'silent',
    SSH_MCP_IDLE_TIMEOUT_MS: '1000',
  });
  const idleBuilt = buildServer({ config: idleConfig, logger: createLogger('silent') });
  const [idleClientTransport, idleServerTransport] = InMemoryTransport.createLinkedPair();
  await idleBuilt.server.connect(idleServerTransport);
  const idleClient = new Client({ name: 'it-idle', version: '1.0.0' });
  await idleClient.connect(idleClientTransport);

  try {
    const connected = (await idleClient.callTool({
      name: 'ssh_connect',
      arguments: {
        host: '127.0.0.1',
        port: ssh.port,
        username: 'tester',
        auth: { type: 'password', passwordEnv: PASSWORD_ENV },
      },
    })) as ToolCall;
    assert.notEqual(connected.isError, true);

    let count = 1;
    const deadline = Date.now() + 15_000;
    while (Date.now() < deadline && count > 0) {
      await new Promise((resolve) => setTimeout(resolve, 500));
      const listed = (await idleClient.callTool({
        name: 'ssh_connection_list',
        arguments: {},
      })) as ToolCall;
      count = Number((listed.structuredContent as { count?: number } | undefined)?.count ?? 0);
    }
    assert.equal(count, 0, '空闲连接应被回收');
  } finally {
    await idleClient.close();
    await idleBuilt.shutdown();
  }
});

test('长任务：轮询增量、取消语义、断线状态', async () => {
  const connectionId = await connect();

  const started = expectOk(await call('ssh_exec_start', { connectionId, command: 'test:lines' }));
  const taskId = String(started['taskId']);
  assert.equal(started['state'], 'running');

  let stdoutOffset = 0;
  let stderrOffset = 0;
  let collected = '';
  let state = 'running';
  for (let attempt = 0; attempt < 200 && state !== 'completed'; attempt += 1) {
    const polled = expectOk(await call('ssh_task_poll', {
      taskId,
      stdoutAfterOffset: stdoutOffset,
      stderrAfterOffset: stderrOffset,
      maxBytes: 4096,
      outputFormat: 'structured',
    }));
    state = String(polled['state']);
    const stdout = polled['stdout'] as { text: string; nextOffset: number };
    const stderr = polled['stderr'] as { text: string; nextOffset: number };
    collected += stdout.text;
    assert.ok(stdout.nextOffset >= stdoutOffset, 'stdout 偏移必须单调不减');
    assert.ok(stderr.nextOffset >= stderrOffset, 'stderr 偏移必须单调不减');
    stdoutOffset = stdout.nextOffset;
    stderrOffset = stderr.nextOffset;
    if (state === 'running') await new Promise((resolve) => setTimeout(resolve, 10));
  }
  assert.equal(state, 'completed');
  assert.equal(collected.trimEnd().split('\n').length, 300);

  // stdout 已领先时，稍后到达的 stderr 仍须通过其独立游标完整读取。
  const splitStreams = expectOk(await call('ssh_exec_start', {
    connectionId,
    command: 'test:stdout-then-stderr',
  }));
  const splitTaskId = String(splitStreams['taskId']);
  let splitStdoutOffset = 0;
  let splitStderrOffset = 0;
  let splitStdout = '';
  let splitStderr = '';
  let splitState = 'running';
  for (let attempt = 0; attempt < 100 && splitStderr.length === 0; attempt += 1) {
    const polled = expectOk(await call('ssh_task_poll', {
      taskId: splitTaskId,
      stdoutAfterOffset: splitStdoutOffset,
      stderrAfterOffset: splitStderrOffset,
      outputFormat: 'structured',
      maxBytes: 4096,
    }));
    splitState = String(polled['state']);
    const stdout = polled['stdout'] as { text: string; nextOffset: number };
    const stderr = polled['stderr'] as { text: string; nextOffset: number };
    splitStdout += stdout.text;
    splitStderr += stderr.text;
    splitStdoutOffset = stdout.nextOffset;
    splitStderrOffset = stderr.nextOffset;
    if (!splitStderr) await new Promise((resolve) => setTimeout(resolve, 15));
  }
  assert.ok(splitStdout.length > splitStderr.length, '测试应先收到较多 stdout');
  assert.match(splitStderr, /late-stderr-output/);
  assert.ok(['completed', 'running'].includes(splitState));

  // 取消：只承诺通道关闭，不承诺远端进程终止
  const slow = expectOk(await call('ssh_exec_start', { connectionId, command: 'test:slow' }));
  const slowId = String(slow['taskId']);
  await new Promise((resolve) => setTimeout(resolve, 200));
  const cancelled = expectOk(await call('ssh_task_cancel', { taskId: slowId }));
  assert.equal(cancelled['cancelRequested'], true);
  assert.equal(cancelled['state'], 'channel_closed');
  assert.equal(cancelled['channelCloseConfirmed'], true);
  assert.match(String(cancelled['note']), /未确认/);

  // 断线后任务状态必须是 unknown_after_disconnect，且不会重放
  const running = expectOk(await call('ssh_exec_start', { connectionId, command: 'test:slow' }));
  const runningId = String(running['taskId']);
  await call('ssh_disconnect', { connectionId });
  const afterDisconnect = expectOk(await call('ssh_task_poll', { taskId: runningId }));
  assert.equal(afterDisconnect['state'], 'unknown_after_disconnect');

  expectError(await call('ssh_task_poll', { taskId: 't_missing' }), 'TASK_NOT_FOUND');
});
async function withTransferClient(
  body: (invoke: (name: string, args: Record<string, unknown>, timeout?: number) => Promise<ToolCall>, id: string) => Promise<void>,
  transferRateLimitBps = 0,
  transferTimeoutMs = 2200,
) {
  const localBuilt = buildServer({ config: loadConfig({
    SSH_MCP_KNOWN_HOSTS: knownHostsPath,
    SSH_MCP_MAX_ACTIVE_TRANSFERS: '1',
    SSH_MCP_TRANSFER_TIMEOUT_MS: String(transferTimeoutMs),
    SSH_MCP_TRANSFER_RATE_LIMIT_BPS: String(transferRateLimitBps),
  }), logger: createLogger('silent') });
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  const localClient = new Client({ name: 'transfer-it', version: '1.0.0' });
  await localBuilt.server.connect(serverTransport);
  await localClient.connect(clientTransport);
  const invoke = async (name: string, args: Record<string, unknown>, timeout = 2000) => (
    await localClient.callTool({ name, arguments: args }, undefined, { timeout })
  ) as ToolCall;
  try {
    const connection = expectOk(await invoke('ssh_connect', {
      host: '127.0.0.1', port: ssh.port, username: 'tester',
      auth: { type: 'password', passwordEnv: PASSWORD_ENV },
    }));
    await body(invoke, String(connection['connectionId']));
  } finally {
    await localBuilt.shutdown();
    await localClient.close();
  }
}

type Invoke = Parameters<Parameters<typeof withTransferClient>[0]>[0];

async function waitForTransfer(invoke: Invoke, transferId: string, predicate: (status: Record<string, unknown>) => boolean) {
  for (let attempt = 0; attempt < 200; attempt += 1) {
    const status = expectOk(await invoke('sftp_transfer_status', { transferId }));
    if (predicate(status)) return status;
    await new Promise<void>((resolve) => setTimeout(resolve, 25));
  }
  assert.fail(`Transfer ${transferId} did not reach the expected state`);
}

const terminal = (status: Record<string, unknown>) => status['endedAt'] !== null;
const testRemotePath = (filename: string) => filename.split(path.sep).join('/');

test('后台下载：立即返回、支持进度与取消，释放槽位且保留 SSH 连接', async () => {
  await withTransferClient(async (invoke, connectionId) => {
    const slow = path.join(tmp, 'stall-read.bin');
    const fast = path.join(tmp, 'fast-source.bin');
    const output = path.join(tmp, 'async-download.bin');
    fs.writeFileSync(slow, 'slow');
    fs.writeFileSync(fast, 'fast');
    const started = expectOk(await invoke('sftp_download_start', { connectionId, remotePath: testRemotePath(slow), localPath: output }));
    assert.equal(started['state'], 'running');
    const transferId = String(started['transferId']);
    const transferring = await waitForTransfer(invoke, transferId, (status) => status['phase'] === 'transferring');
    assert.equal(transferring['totalBytes'], 4);
    expectError(await invoke('sftp_download_start', { connectionId, remotePath: testRemotePath(fast), localPath: output }), 'LIMIT_EXCEEDED');
    assert.equal(expectOk(await invoke('sftp_transfer_cancel', { transferId }))['state'], 'cancelling');
    const cancelled = await waitForTransfer(invoke, transferId, terminal);
    assert.equal(cancelled['state'], 'cancelled');
    assert.equal(cancelled['targetState'], 'untouched');
    assert.equal(cancelled['tempCleaned'], true);
    assert.equal(fs.existsSync(output), false);
    assert.equal(expectOk(await invoke('sftp_transfer_cancel', { transferId }))['state'], 'cancelled');

    const next = expectOk(await invoke('sftp_download_start', { connectionId, remotePath: testRemotePath(fast), localPath: output }));
    const completed = await waitForTransfer(invoke, String(next['transferId']), terminal);
    assert.equal(completed['state'], 'completed', JSON.stringify(completed));
    assert.equal(completed['targetState'], 'published');
    assert.equal(completed['bytesTransferred'], 4);
    assert.equal(fs.readFileSync(output, 'utf8'), 'fast');
    const logs = expectOk(await invoke('diagnostics_recent', { transferId }));
    assert.match(JSON.stringify(logs), /TRANSFER_CANCELLED/);
    assert.doesNotMatch(JSON.stringify(logs), /stall-read\.bin|async-download\.bin/);
  });
});

test('同步下载：收到 MCP 超时取消后释放槽位，目标不发布', async () => {
  await withTransferClient(async (invoke, connectionId) => {
    const slow = path.join(tmp, 'stall-read.bin');
    const output = path.join(tmp, 'sync-timeout.bin');
    fs.writeFileSync(slow, 'stalled');
    await assert.rejects(invoke('sftp_download', { connectionId, remotePath: testRemotePath(slow), localPath: output }, 750), /Request timed out/);
    const jobList = expectOk(await invoke('sftp_transfer_list', {}))['transfers'] as Array<{ transferId: string }>;
    const cancelled = await waitForTransfer(invoke, jobList[0]!.transferId, terminal);
    assert.equal(cancelled['state'], 'cancelled');
    assert.equal(cancelled['targetState'], 'untouched');
    assert.equal(fs.existsSync(output), false);
    const fast = path.join(tmp, 'next-source.bin');
    fs.writeFileSync(fast, 'next');
    expectOk(await invoke('sftp_download', { connectionId, remotePath: testRemotePath(fast), localPath: output }));
  });
});

test('后台上传：单遍哈希、发布前回读和非原子排他创建', async () => {
  await withTransferClient(async (invoke, connectionId) => {
    const input = path.join(tmp, 'verified-source.bin');
    const target = path.join(tmp, 'corrupt-verify.bin');
    const exclusive = path.join(tmp, 'exclusive-upload.bin');
    fs.writeFileSync(input, 'new data');
    fs.writeFileSync(target, 'old data');
    const args = { connectionId, localPath: input, remotePath: testRemotePath(target), overwrite: true };
    const started = expectOk(await invoke('sftp_upload_start', { ...args, verifyAfterWrite: true }));
    const failed = await waitForTransfer(invoke, String(started['transferId']), terminal);
    assert.equal(failed['state'], 'failed');
    assert.equal(failed['bytesVerified'], 8);
    assert.equal(failed['targetState'], 'untouched');
    assert.equal(failed['tempCleaned'], true);
    assert.equal(fs.readFileSync(target, 'utf8'), 'old data');

    expectError(await invoke('sftp_upload', { ...args, expectedSha256: '0'.repeat(64) }), 'TRANSFER_FAILED');
    assert.equal(fs.readFileSync(target, 'utf8'), 'old data');
    const expectedSha256 = crypto.createHash('sha256').update('new data').digest('hex');
    const matched = expectOk(await invoke('sftp_upload_start', { ...args, expectedSha256 }));
    const completed = await waitForTransfer(invoke, String(matched['transferId']), terminal);
    assert.equal(completed['state'], 'completed', JSON.stringify(completed));
    assert.equal(completed['bytesVerified'], 0);
    const result = completed['result'] as Record<string, unknown>;
    assert.equal(result['expectedSha256Matched'], true);
    assert.equal(result['verified'], false);
    assert.equal(fs.readFileSync(target, 'utf8'), 'new data');

    const exclusiveArgs = { ...args, overwrite: false, remotePath: testRemotePath(exclusive), allowNonAtomicNoOverwrite: true };
    const created = expectOk(await invoke('sftp_upload', exclusiveArgs));
    assert.equal(created['atomicPublish'], false);
    assert.equal(fs.readFileSync(exclusive, 'utf8'), 'new data');
    fs.writeFileSync(input, 'changed');
    expectError(await invoke('sftp_upload', exclusiveArgs), 'FILE_EXISTS');
    assert.equal(fs.readFileSync(exclusive, 'utf8'), 'new data');
  });
});

test('传输时限覆盖回读与发布，发布应答丢失时标记结果未知', async () => {
  await withTransferClient(async (invoke, connectionId) => {
    const input = path.join(tmp, 'timeout-source.bin');
    const verifyTarget = path.join(tmp, 'stall-verify.bin');
    const publishTarget = path.join(tmp, 'lost-publish-ack.bin');
    fs.writeFileSync(input, 'ready');
    fs.writeFileSync(verifyTarget, 'previous');
    const args = { connectionId, localPath: input, overwrite: true };
    const verification = expectOk(await invoke('sftp_upload_start', { ...args, remotePath: testRemotePath(verifyTarget), verifyAfterWrite: true }));
    const verifyStatus = await waitForTransfer(invoke, String(verification['transferId']), terminal);
    assert.equal(verifyStatus['state'], 'timed_out');
    assert.equal(verifyStatus['targetState'], 'untouched');
    assert.equal(fs.readFileSync(verifyTarget, 'utf8'), 'previous');

    const publish = expectOk(await invoke('sftp_upload_start', { ...args, remotePath: testRemotePath(publishTarget) }));
    const id = String(publish['transferId']);
    await waitForTransfer(invoke, id, (status) => status['phase'] === 'publishing');
    assert.equal(expectOk(await invoke('sftp_transfer_cancel', { transferId: id }))['state'], 'running');
    const publishStatus = await waitForTransfer(invoke, id, terminal);
    assert.equal(publishStatus['state'], 'timed_out');
    assert.equal(publishStatus['targetState'], 'unknown');
    assert.equal(fs.readFileSync(publishTarget, 'utf8'), 'ready');
  });
});


test('清单模式：预览、嵌套下载、过滤、保留已有文件、重试续传与丢弃', async () => {
  await withTransferClient(async (invoke, connectionId) => {
    const localRoot = path.join(tmp, 'batch-local');
    const remoteRoot = path.join(tmp, 'batch-remote');
    fs.mkdirSync(path.join(localRoot, 'logs', 'nested'), { recursive: true });
    fs.mkdirSync(remoteRoot, { recursive: true });
    fs.writeFileSync(path.join(localRoot, 'logs', 'app.log'), 'app-log');
    fs.writeFileSync(path.join(localRoot, 'logs', 'nested', 'old.log'), 'old-log');
    fs.writeFileSync(path.join(localRoot, 'notes.txt'), 'ignore');
    fs.writeFileSync(path.join(remoteRoot, 'keep.log'), 'keep-me');
    const base = { connectionId, localRoot, remoteRoot: testRemotePath(remoteRoot), remotePathStyle: 'posix' };
    const plan = expectOk(await invoke('sftp_batch_plan', { ...base, direction: 'upload', include: '**/*.log', allowNonAtomicNoOverwrite: true }));
    const files = plan['files'] as Array<Record<string, unknown>>;
    assert.deepEqual(files.map((file) => file['relativePath']), ['logs/app.log', 'logs/nested/old.log']);
    assert.equal(plan['totalFiles'], 2);
    const started = expectOk(await invoke('sftp_batch_start', { batchId: plan['batchId'] }));
    assert.equal(started['state'], 'running');
    const completed = await waitForBatch(invoke, String(plan['batchId']), (status) => status['state'] !== 'running');
    assert.equal(completed['state'], 'completed', JSON.stringify(completed));
    assert.deepEqual(fs.readFileSync(path.join(remoteRoot, 'logs', 'app.log'), 'utf8'), 'app-log');
    assert.equal(fs.readFileSync(path.join(remoteRoot, 'logs', 'nested', 'old.log'), 'utf8'), 'old-log');
    assert.equal(fs.readFileSync(path.join(remoteRoot, 'keep.log'), 'utf8'), 'keep-me');

    const secondPlan = expectOk(await invoke('sftp_batch_plan', { ...base, direction: 'upload', include: '**/*.log' }));
    assert.equal(secondPlan['totalFiles'], 2);
    assert.equal((secondPlan['counts'] as any).skipped, 2);
    const filteredPlan = expectOk(await invoke('sftp_batch_plan', { ...base, direction: 'upload', include: '**/*.txt', allowNonAtomicNoOverwrite: true }));
    assert.equal(((filteredPlan['files'] as any[])[0] as any)['relativePath'], 'notes.txt');
    const discarded = expectOk(await invoke('sftp_batch_discard', { batchId: filteredPlan['batchId'] }));
    assert.equal(discarded['discarded'], true);
    assert.equal(fs.existsSync(path.join(remoteRoot, 'notes.txt')), false);

    const downloadRoot = path.join(tmp, 'batch-download');
    fs.mkdirSync(downloadRoot);
    const planDown = expectOk(await invoke('sftp_batch_plan', { ...base, direction: 'download', localRoot: downloadRoot, include: '**/*.log' }));
    const downloadStart = expectOk(await invoke('sftp_batch_start', { batchId: planDown['batchId'] }));
    assert.equal(downloadStart['state'], 'running');
    const downloadDone = await waitForBatch(invoke, String(planDown['batchId']), (status) => status['state'] !== 'running');
    assert.equal((downloadDone['counts'] as Record<string, number>).completed, 3);
    assert.equal(fs.readFileSync(path.join(downloadRoot, 'logs', 'nested', 'old.log'), 'utf8'), 'old-log');
    assert.equal(fs.readFileSync(path.join(downloadRoot, 'keep.log'), 'utf8'), 'keep-me');
    for (const id of [plan['batchId'], secondPlan['batchId'], planDown['batchId']]) {
      expectOk(await invoke('sftp_batch_discard', { batchId: id }));
    }
  }, 0, 30_000);
});

test('批量取消保留已完成文件并续传确认安全的临时文件', async () => {
  await withTransferClient(async (invoke, connectionId) => {
    const localRoot = path.join(tmp, 'batch-resume-local');
    const remoteRoot = path.join(tmp, 'batch-resume-remote');
    fs.mkdirSync(localRoot); fs.mkdirSync(remoteRoot);
    fs.writeFileSync(path.join(remoteRoot, '01.log'), 'first');
    fs.writeFileSync(path.join(remoteRoot, '02.log'), '2'.repeat(2_000_000));
    const args = { connectionId, direction: 'download', localRoot, remoteRoot: testRemotePath(remoteRoot), remotePathStyle: 'posix', include: '*.log' };
    const plan = expectOk(await invoke('sftp_batch_plan', args));
    const started = expectOk(await invoke('sftp_batch_start', { batchId: plan['batchId'] }));
    const active = await waitForBatch(invoke, String(plan['batchId']), async (status) => {
      const transferId = status['activeTransferId'];
      if (!transferId) return false;
      const transfer = expectOk(await invoke('sftp_transfer_status', { transferId }));
      return transfer['phase'] === 'transferring' && Number(transfer['bytesTransferred']) >= 64 * 1024;
    });
    assert.ok(active['activeTransferId']);
    expectOk(await invoke('sftp_batch_cancel', { batchId: plan['batchId'] }));
    const cancelled = await waitForBatch(invoke, String(plan['batchId']), (status) => status['state'] === 'cancelled');
    assert.equal((cancelled['counts'] as Record<string, number>).completed, 1);
    assert.equal((cancelled['counts'] as Record<string, number>).interrupted, 1);
    assert.equal(fs.readFileSync(path.join(localRoot, '01.log'), 'utf8'), 'first');
    const resume = expectOk(await invoke('sftp_batch_retry', { batchId: plan['batchId'] }));
    assert.equal(resume['state'], 'running');
    const done = await waitForBatch(invoke, String(plan['batchId']), (status) => status['state'] !== 'running');
    assert.equal(done['state'], 'completed', JSON.stringify(done));
    assert.equal((done['counts'] as Record<string, number>).completed, 2);
    const entry = (done['files'] as Array<Record<string, any>>).find((file) => file['relativePath'] === '02.log');
    assert.ok(entry);
    assert.ok(Number(entry['resumedBytes']) > 0);
    assert.equal(fs.readFileSync(path.join(localRoot, '02.log'), 'utf8'), '2'.repeat(2_000_000));
    expectOk(await invoke('sftp_batch_discard', { batchId: plan['batchId'] }));
  }, 256 * 1024, 30_000);
});

test('批量续传拒绝变更的源文件且不覆盖目标，并分页返回文件清单', async () => {
  await withTransferClient(async (invoke, connectionId) => {
    const localRoot = path.join(tmp, 'batch-change-local');
    const remoteRoot = path.join(tmp, 'batch-change-remote');
    fs.mkdirSync(localRoot); fs.mkdirSync(remoteRoot);
    fs.writeFileSync(path.join(localRoot, 'a.log'), 'planned');
    fs.writeFileSync(path.join(localRoot, 'b.log'), 'changed');
    fs.writeFileSync(path.join(remoteRoot, 'b.log'), 'preserve');
    const args = { connectionId, direction: 'upload', localRoot, remoteRoot: testRemotePath(remoteRoot), remotePathStyle: 'posix', include: '*.log' };
    const plan = expectOk(await invoke('sftp_batch_plan', args));
    assert.equal((plan['counts'] as Record<string, number>).skipped, 1);
    fs.writeFileSync(path.join(localRoot, 'a.log'), 'modified-after-preview');
    const start = expectOk(await invoke('sftp_batch_start', { batchId: plan['batchId'] }));
    const status = await waitForBatch(invoke, String(plan['batchId']), (snapshot) => snapshot['state'] !== 'running');
    assert.equal(status['state'], 'completed_with_errors');
    assert.equal((status['counts'] as Record<string, number>).failed, 1);
    assert.equal((((status['files'] as any[])[0] as Record<string, any>)['error'] as Record<string, any>)['code'], 'SOURCE_CHANGED');
    assert.equal(fs.readFileSync(path.join(remoteRoot, 'b.log'), 'utf8'), 'preserve');
    const page = expectOk(await invoke('sftp_batch_status', { batchId: plan['batchId'], pageSize: 1 }));
    assert.equal((page['files'] as unknown[]).length, 1);
    assert.equal(page['nextOffset'], 1);
    expectOk(await invoke('sftp_batch_discard', { batchId: plan['batchId'] }));
  });
});

async function waitForBatch(invoke: Invoke, batchId: string, predicate: (snapshot: Record<string, any>) => boolean | Promise<boolean>) {
  let last: Record<string, any> | undefined;
  for (let attempt = 0; attempt < 1_200; attempt += 1) {
    last = expectOk(await invoke('sftp_batch_status', { batchId, pageSize: 20 }));
    if (await predicate(last)) return last;
    await new Promise<void>((resolve) => setTimeout(resolve, 25));
  }
  const diagnostics = expectOk(await invoke('diagnostics_recent', {}));
  assert.fail(`Batch did not reach the expected state: ${JSON.stringify({ status: last, diagnostics })}`);
}

test('sftp_read_text：tail/range 偏移、eof 与快照校验', async () => {
  await withTransferClient(async (invoke, connectionId) => {
    const toRemote = (value: string): string => value.split(path.sep).join('/');
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-read-text-'));
    const file = path.join(dir, 'app.log');
    const content = Array.from({ length: 200 }, (_value, index) => `line-${index + 1}\n`).join('');
    fs.writeFileSync(file, content);
    const size = Buffer.byteLength(content);

    const tail = expectOk(await invoke('sftp_read_text', {
      connectionId, remotePath: toRemote(file), mode: 'tail', length: 256,
    }));
    assert.equal(tail['fileSize'], size);
    assert.equal(tail['snapshotSize'], size);
    assert.equal(tail['eof'], true);
    assert.ok(String(tail['content']).endsWith('line-200\n'));

    const range = expectOk(await invoke('sftp_read_text', {
      connectionId, remotePath: toRemote(file), mode: 'range', offset: 0, length: 256,
    }));
    assert.equal(range['startOffset'], 0);
    assert.match(String(range['content']), /^line-1\n/);
    assert.equal(range['truncated'], true);
    assert.equal(range['eof'], false);

    const next = expectOk(await invoke('sftp_read_text', {
      connectionId, remotePath: toRemote(file), mode: 'range', offset: 256, length: 256,
    }));
    assert.equal(next['startOffset'], 256);
    assert.equal(next['truncated'], true);

    expectError(await invoke('sftp_read_text', {
      connectionId, remotePath: toRemote(file), mode: 'range', offset: 0, length: 256, expectedSize: size + 10,
    }), 'SOURCE_CHANGED');
    expectError(await invoke('sftp_read_text', {
      connectionId, remotePath: toRemote(path.join(dir, 'missing.log')),
    }), 'FILE_NOT_FOUND');
    expectError(await invoke('sftp_read_text', {
      connectionId, remotePath: toRemote(dir),
    }), 'INVALID_ARGUMENT');
    fs.rmSync(dir, { recursive: true, force: true });
  });
});

async function waitCommandBatch(invoke: Invoke, batchId: string, predicate: (snapshot: Record<string, any>) => boolean) {
  let last: Record<string, any> | undefined;
  for (let attempt = 0; attempt < 400; attempt += 1) {
    last = expectOk(await invoke('ssh_exec_batch_status', { batchId }));
    if (predicate(last)) return last;
    await new Promise<void>((resolve) => setTimeout(resolve, 25));
  }
  assert.fail(`Command batch did not reach the expected state: ${JSON.stringify(last)}`);
}

test('ssh_exec_batch：顺序执行、退出码、stopOnError 与输出分页', async () => {
  await withTransferClient(async (invoke, connectionId) => {
    const started = expectOk(await invoke('ssh_exec_batch_start', {
      connectionId, name: 'diagnostics',
      steps: [
        { id: 'one', command: 'test:echo' },
        { id: 'two', command: 'test:exit3' },
        { id: 'three', command: 'test:echo' },
      ],
      stopOnError: true,
    }));
    assert.equal(started['totalSteps'], 3);
    const batchId = String(started['batchId']);
    const done = await waitCommandBatch(invoke, batchId, (snapshot) => snapshot['state'] !== 'running');
    assert.equal(done['state'], 'completed_with_errors');
    const steps = done['steps'] as Array<Record<string, any>>;
    assert.deepEqual(steps.map((step) => step['state']), ['succeeded', 'failed', 'blocked']);
    assert.equal(steps[0]!['exitCode'], 0);
    assert.equal(steps[1]!['exitCode'], 3);
    assert.equal(steps[2]!['exitCode'], null);

    const page = expectOk(await invoke('ssh_exec_batch_status', { batchId, stepId: 'one', maxBytes: 4096 }));
    const output = page['output'] as Record<string, any>;
    assert.match(String(output['stdout']['text']), /hello-from-remote/);
    assert.equal(output['stdout']['eof'], true);

    const continued = expectOk(await invoke('ssh_exec_batch_start', {
      connectionId,
      steps: [
        { id: 'a', command: 'test:exit3' },
        { id: 'b', command: 'test:echo' },
      ],
      stopOnError: false,
    }));
    const continuedDone = await waitCommandBatch(invoke, String(continued['batchId']), (snapshot) => snapshot['state'] !== 'running');
    assert.equal(continuedDone['state'], 'completed_with_errors');
    const continuedSteps = continuedDone['steps'] as Array<Record<string, any>>;
    assert.deepEqual(continuedSteps.map((step) => step['state']), ['failed', 'succeeded']);
  });
});

test('ssh_exec_batch：取消后不再启动后续步骤，断线记为 unknown', async () => {
  await withTransferClient(async (invoke, connectionId) => {
    const started = expectOk(await invoke('ssh_exec_batch_start', {
      connectionId,
      steps: [
        { id: 'slow', command: 'test:slow' },
        { id: 'after', command: 'test:echo' },
      ],
      stopOnError: false,
    }));
    const batchId = String(started['batchId']);
    await new Promise<void>((resolve) => setTimeout(resolve, 300));
    expectOk(await invoke('ssh_exec_batch_cancel', { batchId }));
    const cancelled = await waitCommandBatch(invoke, batchId, (snapshot) => ['cancelled', 'unknown_after_disconnect'].includes(String(snapshot['state'])));
    assert.equal(cancelled['state'], 'cancelled');
    const steps = cancelled['steps'] as Array<Record<string, any>>;
    assert.equal(steps[0]!['state'], 'cancelled');
    assert.equal(steps[1]!['state'], 'blocked');

    const lost = expectOk(await invoke('ssh_exec_batch_start', {
      connectionId,
      steps: [{ id: 'lost-slow', command: 'test:slow' }],
      stopOnError: true,
    }));
    const lostId = String(lost['batchId']);
    await new Promise<void>((resolve) => setTimeout(resolve, 200));
    await invoke('ssh_disconnect', { connectionId });
    const unknown = await waitCommandBatch(invoke, lostId, (snapshot) => snapshot['state'] !== 'running');
    assert.equal(unknown['state'], 'unknown_after_disconnect');
    assert.equal((unknown['steps'] as Array<Record<string, any>>)[0]!['state'], 'unknown');
    assert.equal((unknown['steps'] as Array<Record<string, any>>)[0]!['errorCode'], 'COMMAND_RESULT_UNKNOWN');
  });
});

import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, before, test } from 'node:test';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { loadConfig, type ToolsetMode } from '../../src/config.js';
import { createLogger } from '../../src/logger.js';
import type { CredentialPrompt } from '../../src/password-dialog.js';
import { buildServer, type BuiltServer } from '../../src/server.js';
import { createClientKeyPair, startTestSshServer, type TestSshServer } from '../fixtures/ssh-test-server.js';

const PASSWORD_ENV = 'SSH_MCP_PASSWORD_COMPACT_TEST';
const PASSWORD = 'compact-test-password';
const REMOTE_STYLE: 'posix' | 'windows' = process.platform === 'win32' ? 'windows' : 'posix';
const LINK_TYPE: 'junction' | 'dir' = process.platform === 'win32' ? 'junction' : 'dir';

function toRemotePath(localPath: string): string {
  let normalized = localPath.replaceAll('\\', '/');
  if (REMOTE_STYLE === 'windows' && /^[A-Za-z]:\//.test(normalized)) {
    normalized = `/${normalized}`;
  }
  return normalized;
}

let ssh: TestSshServer;
let tmp: string;
let knownHostsPath: string;
let sshConfigPath: string;
let clientKeyPath: string;
let built: BuiltServer;
let client: Client;

interface ToolCall {
  isError?: boolean;
  structuredContent?: Record<string, unknown>;
  content?: Array<{ type: string; text?: string }>;
}

async function call(name: string, args: Record<string, unknown>, targetClient: Client = client): Promise<ToolCall> {
  return (await targetClient.callTool({ name, arguments: args })) as ToolCall;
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

async function createClientForEnv(env: Record<string, string>, credentialPrompt?: CredentialPrompt) {
  const config = loadConfig({ SSH_MCP_LOG_LEVEL: 'silent', ...env });
  const srv = buildServer({
    config,
    logger: createLogger('silent', {}),
    ...(credentialPrompt ? { credentialPrompt } : {}),
  });
  const [ct, st] = InMemoryTransport.createLinkedPair();
  await srv.server.connect(st);
  const cli = new Client({ name: `test-${config.toolset}`, version: '1.0.0' });
  await cli.connect(ct);
  return {
    client: cli,
    close: async () => {
      await cli.close();
      await srv.shutdown();
    },
  };
}

async function connect(targetClient: Client = client): Promise<string> {
  const payload = expectOk(
    await call(
      'ssh_connection',
      {
        action: 'connect',
        host: '127.0.0.1',
        port: ssh.port,
        username: 'tester',
        auth: { type: 'password', passwordEnv: PASSWORD_ENV },
      },
      targetClient,
    ),
  );
  assert.equal(payload['state'], 'ready');
  return String(payload['connectionId']);
}

before(async () => {
  process.env[PASSWORD_ENV] = PASSWORD;
  ssh = await startTestSshServer({
    password: PASSWORD,
    readBehavior: (filename) => (filename.endsWith('stall-compact.bin') ? 'stall' : undefined),
  });
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ssh-mcp-compact-'));
  knownHostsPath = path.join(tmp, 'known_hosts');
  fs.writeFileSync(knownHostsPath, `${ssh.knownHostsLine()}\n`, 'utf8');

  const keyPair = createClientKeyPair();
  clientKeyPath = path.join(tmp, 'id_test');
  fs.writeFileSync(clientKeyPath, keyPair.privateKeyPem, { mode: 0o600 });

  sshConfigPath = path.join(tmp, 'ssh_config');
  fs.writeFileSync(
    sshConfigPath,
    [
      'Host local-alias',
      '  HostName 127.0.0.1',
      `  Port ${ssh.port}`,
      '  User tester',
      `  IdentityFile "${clientKeyPath}"`,
    ].join('\n'),
    'utf8',
  );

  const config = loadConfig({
    SSH_MCP_TOOLSET: 'compact',
    SSH_MCP_KNOWN_HOSTS: knownHostsPath,
    SSH_MCP_SSH_CONFIG: sshConfigPath,
    SSH_MCP_LOG_LEVEL: 'silent',
    SSH_MCP_EXEC_TIMEOUT_MS: '1000',
    SSH_MCP_BG_TASK_TIMEOUT_MS: '8000',
    SSH_MCP_TRANSFER_TIMEOUT_MS: '15000',
  });
  built = buildServer({ config, logger: createLogger('silent', {}) });
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await built.server.connect(serverTransport);
  client = new Client({ name: 'compact-test', version: '1.0.0' });
  await client.connect(clientTransport);
});

after(async () => {
  await client.close();
  await built.shutdown();
  await ssh.close();
  fs.rmSync(tmp, { recursive: true, force: true });
  delete process.env[PASSWORD_ENV];
});

test('四档工具集数量、名称与只读权限标记符合设计', async () => {
  const budgets = { compact: 17_000, core: 15_000, readonly: 8_500, full: 90_000 };
  const checkSize = (mode: ToolsetMode, tools: unknown[]) => {
    const chars = JSON.stringify(tools).length;
    assert.ok(chars <= budgets[mode], mode + ' tools/list schema grew to ' + chars + ' characters');
  };
  const expected: Record<Exclude<ToolsetMode, 'full'>, string[]> = {
    compact: ['job_cancel', 'job_inspect', 'sftp_batch', 'sftp_browse', 'sftp_read_text', 'sftp_transfer', 'ssh_connection', 'ssh_exec', 'ssh_shell'],
    core: ['job_cancel', 'job_inspect', 'sftp_browse', 'sftp_read_text', 'sftp_transfer', 'ssh_connection', 'ssh_exec', 'ssh_shell'],
    readonly: ['job_inspect', 'sftp_browse', 'sftp_read_text', 'ssh_connection'],
  };

  for (const mode of ['compact', 'core', 'readonly'] as const) {
    const harness = await createClientForEnv({ SSH_MCP_TOOLSET: mode });
    try {
      const listed = await harness.client.listTools();
      checkSize(mode, listed.tools);
      assert.deepEqual(listed.tools.map((t) => t.name).sort(), expected[mode]);
      for (const roName of ['job_inspect', 'sftp_browse', 'sftp_read_text']) {
        const tool = listed.tools.find((t) => t.name === roName);
        assert.ok(tool);
        assert.equal(tool.annotations?.readOnlyHint, true);
        assert.equal(tool.annotations?.destructiveHint, false);
      }
      if (mode !== 'readonly') {
        const cancelTool = listed.tools.find((t) => t.name === 'job_cancel');
        assert.ok(cancelTool);
        assert.equal(cancelTool.annotations?.destructiveHint, true);
      }
    } finally {
      await harness.close();
    }
  }

  const fullHarness = await createClientForEnv({ SSH_MCP_TOOLSET: 'full' });
  try {
    const listed = await fullHarness.client.listTools();
    checkSize('full', listed.tools);
    assert.equal(listed.tools.length, 34);
  } finally {
    await fullHarness.close();
  }

  // Include both optional password branches in the largest schema variant.
  for (const mode of ['compact', 'core', 'readonly', 'full'] as const) {
    const harness = await createClientForEnv({
      SSH_MCP_TOOLSET: mode, SSH_MCP_ENABLE_PASSWORD_AUTH: 'true', SSH_MCP_ALLOW_PLAINTEXT_PASSWORD: 'true',
    }, async () => { throw new Error('tools/list must never prompt'); });
    try {
      const { tools } = await harness.client.listTools();
      assert.ok(JSON.stringify(tools).includes('plaintextPassword'));
      checkSize(mode, tools);
    } finally { await harness.close(); }
  }
});

test('ssh_connection：ssh config 别名建连、ProxyJump 级联断连与隐私收敛', async () => {
  expectError(await call('ssh_connection', { action: 'connect', host: 'unknown-host' }), 'INVALID_ARGUMENT');
  const conn = expectOk(await call('ssh_connection', { action: 'connect', host: 'local-alias' }));
  assert.equal(conn['state'], 'ready');
  assert.equal(conn['resolvedFromAlias'], 'local-alias');
  assert.equal(conn['authType'], 'keyPath');
  const jumpId = String(conn['connectionId']);

  // 通过跳板建立子连接
  const child = expectOk(await call('ssh_connection', {
    action: 'connect',
    host: '127.0.0.1',
    port: ssh.port,
    username: 'tester',
    auth: { type: 'password', passwordEnv: PASSWORD_ENV },
    viaConnectionId: jumpId,
  }));
  assert.equal(child['state'], 'ready');
  assert.equal(child['viaConnectionId'], jumpId);

  const inspected = expectOk(await call('job_inspect', { action: 'connections' }));
  assert.equal(inspected['count'], 2);
  const aliases = inspected['aliases'] as Array<Record<string, unknown>>;
  assert.equal(aliases[0]?.['alias'], 'local-alias');
  assert.equal(aliases[0]?.['hasIdentityFile'], true);
  assert.equal('identityFile' in (aliases[0] ?? {}), false);
  const sessions = expectOk(await call('job_inspect', { action: 'connections', includeAliases: false }));
  assert.equal(sessions['count'], 2);
  assert.deepEqual(sessions['aliases'], []);

  // 断开跳板自动级联关闭子连接
  const disc = expectOk(await call('ssh_connection', { action: 'disconnect', connectionId: jumpId }));
  assert.equal(disc['closed'], true);
  assert.equal(disc['affectedChildConnections'], 1);
  assert.equal(expectOk(await call('ssh_connection', { action: 'disconnect', connectionId: jumpId }))['closed'], false);
});

test('ssh_connection：compact 模式下按次密码（interactivePassword 与 plaintextPassword）融合流程', async () => {
  const unknownKnownHosts = path.join(tmp, 'empty_known_hosts');
  fs.writeFileSync(unknownKnownHosts, '', 'utf8');

  let seenMode: string | undefined;
  const mockPrompt: CredentialPrompt = async (target, _signal, onHostVerified) => {
    seenMode = target.mode;
    onHostVerified(target.fingerprint);
    if (target.mode === 'host_confirm_only') {
      return { remember: true };
    }
    return { password: Buffer.from(PASSWORD, 'utf8'), remember: false };
  };

  const harness = await createClientForEnv({
    SSH_MCP_TOOLSET: 'compact',
    SSH_MCP_KNOWN_HOSTS: unknownKnownHosts,
    SSH_MCP_ALLOW_PLAINTEXT_PASSWORD: 'true',
  }, mockPrompt);

  try {
    // 1) plaintextPassword 首次未知主机 -> 触发 host_confirm_only 窗口并记住主机
    const first = expectOk(await call('ssh_connection', {
      action: 'connect',
      host: '127.0.0.1',
      port: ssh.port,
      username: 'tester',
      auth: { type: 'plaintextPassword', password: PASSWORD },
    }, harness.client));
    assert.ok(String(first['requestId']).startsWith('req_'));
    const reqId1 = String(first['requestId']);

    let status1 = first;
    for (let i = 0; i < 40 && status1['state'] !== 'ready' && status1['state'] !== 'failed'; i += 1) {
      await new Promise((r) => setTimeout(r, 40));
      status1 = expectOk(await call('job_inspect', { action: 'status', jobId: reqId1 }, harness.client));
    }
    assert.equal(status1['state'], 'ready');
    assert.equal(seenMode, 'host_confirm_only');
    assert.equal(status1['trustScope'], 'known_hosts');
    await call('ssh_connection', { action: 'disconnect', connectionId: String(status1['connectionId']) }, harness.client);

    // 2) 已记住主机 -> plaintextPassword 秒连，直接返回 connectionId（无弹窗）
    seenMode = undefined;
    const second = expectOk(await call('ssh_connection', {
      action: 'connect',
      host: '127.0.0.1',
      port: ssh.port,
      username: 'tester',
      auth: { type: 'plaintextPassword', password: PASSWORD },
    }, harness.client));
    assert.equal(second['state'], 'ready');
    assert.equal(seenMode, undefined);
    await call('ssh_connection', { action: 'disconnect', connectionId: String(second['connectionId']) }, harness.client);

    // 3) interactivePassword -> 弹出 password_and_host 窗口经 job_inspect 完成登录
    const third = expectOk(await call('ssh_connection', {
      action: 'connect',
      host: '127.0.0.1',
      port: ssh.port,
      username: 'tester',
      auth: { type: 'interactivePassword' },
    }, harness.client));
    const reqId3 = String(third['requestId']);
    let status3 = third;
    for (let i = 0; i < 40 && status3['state'] !== 'ready' && status3['state'] !== 'failed'; i += 1) {
      await new Promise((r) => setTimeout(r, 40));
      status3 = expectOk(await call('job_inspect', { action: 'status', jobId: reqId3 }, harness.client));
    }
    assert.equal(status3['state'], 'ready');
    assert.equal(seenMode, 'password_and_host');
    await call('ssh_connection', { action: 'disconnect', connectionId: String(status3['connectionId']) }, harness.client);
  } finally {
    await harness.close();
  }
});

test('ssh_exec 与 ssh_shell：短命降噪、stdin、大输出续读、后台解耦、PTY 堡垒机交互与 job_cancel', async () => {
  const cid = await connect();

  // 默认 text 格式下正文应直接出现在 content[0].text
  const stdinRes = await call('ssh_exec', {
    connectionId: cid,
    command: 'test:cat-stdin',
    stdin: 'hello-stdin-compact',
    waitMs: 5000,
  });
  const stdinData = expectOk(stdinRes);
  assert.equal(stdinData['state'], 'completed');
  assert.match(textOf(stdinRes), /hello-stdin-compact/);

  const shortRes = await call('ssh_exec', { connectionId: cid, command: 'test:stderr', waitMs: 5000, outputFormat: 'both' });
  const shortData = expectOk(shortRes);
  assert.equal(shortData['state'], 'completed');
  assert.equal(shortData['exitCode'], 0);
  const listAfterShort = expectOk(await call('job_inspect', { action: 'list', activeOnly: false }));
  assert.equal((listAfterShort['tasks'] as unknown[]).length, 0);

  const bigRes = await call('ssh_exec', { connectionId: cid, command: 'test:lines', waitMs: 5000, maxBytes: 256, outputFormat: 'both' });
  const bigData = expectOk(bigRes);
  assert.equal((bigData['stdout'] as { eof: boolean })['eof'], false);
  assert.match(textOf(bigRes), /continue: job_inspect/);
  assert.match(textOf(bigRes), /maxBytes=256, outputFormat="both"/);
  let nextOut = Number((bigData['stdout'] as { nextOffset: number })['nextOffset']);
  let eof = false;
  for (let i = 0; i < 40 && !eof; i += 1) {
    const page = expectOk(await call('job_inspect', {
      action: 'status',
      jobId: String(bigData['taskId']),
      stdoutAfterOffset: nextOut,
      maxBytes: 1024,
      outputFormat: 'both',
    }));
    nextOut = Number((page['stdout'] as { nextOffset: number })['nextOffset']);
    eof = Boolean((page['stdout'] as { eof: boolean })['eof']);
  }
  assert.equal(eof, true);

  const autoAsyncRes = expectOk(await call('ssh_exec', { connectionId: cid, command: 'test:stdout-then-stderr', waitMs: 50, outputFormat: 'both' }));
  const taskId1 = String(autoAsyncRes['taskId']);
  assert.equal(autoAsyncRes['state'], 'running');
  let finalState = 'running';
  let stderrCollected = String((autoAsyncRes['stderr'] as { text?: string })['text'] ?? '');
  let stdoutOffset = Number((autoAsyncRes['stdout'] as { nextOffset: number })['nextOffset']);
  let stderrOffset = Number((autoAsyncRes['stderr'] as { nextOffset: number })['nextOffset']);
  for (let i = 0; i < 20 && finalState === 'running'; i += 1) {
    await new Promise((r) => setTimeout(r, 80));
    const poll = expectOk(await call('job_inspect', {
      action: 'status',
      jobId: taskId1,
      stdoutAfterOffset: stdoutOffset,
      stderrAfterOffset: stderrOffset,
      outputFormat: 'both',
    }));
    finalState = String(poll['state']);
    stdoutOffset = Number((poll['stdout'] as { nextOffset: number })['nextOffset']);
    stderrOffset = Number((poll['stderr'] as { nextOffset: number })['nextOffset']);
    stderrCollected += String((poll['stderr'] as { text?: string })['text'] ?? '');
  }
  assert.equal(finalState, 'completed');
  assert.match(stderrCollected, /late-stderr-output/);

  const bg = expectOk(await call('ssh_exec', { connectionId: cid, command: 'test:slow', waitMs: 50 }));
  const taskId2 = String(bg['taskId']);
  assert.equal(bg['state'], 'running');
  await new Promise((r) => setTimeout(r, 1200));
  assert.equal(expectOk(await call('job_inspect', { action: 'status', jobId: taskId2 }))['state'], 'running');

  const cancelled = expectOk(await call('job_cancel', { jobId: taskId2 }));
  assert.equal(cancelled['cancelRequested'], true);
  assert.equal(cancelled['channelCloseConfirmed'], true);

  // compact 模式下的 PTY 交互式堡垒机全流程
  const opened = expectOk(await call('ssh_shell', {
    action: 'open',
    connectionId: cid,
    waitForRegex: 'Select host>',
    timeoutMs: 3000,
    outputFormat: 'both',
  }));
  const shellId = String(opened['shellId']);
  assert.ok(shellId.startsWith('sh_'));
  assert.match(String(opened['output']), /iFORT Bastion Menu/);
  const summary = await call('job_inspect', { action: 'status', jobId: shellId, summaryOnly: true });
  assert.equal(expectOk(summary)['nextOffset'], 0);
  assert.ok(!('output' in expectOk(summary)));
  assert.match(textOf(summary), /output not consumed/);
  const full = expectOk(await call('job_inspect', { action: 'status', jobId: shellId, outputFormat: 'structured' }));
  assert.match(String(full['output']), /iFORT Bastion Menu/);

  const step1 = expectOk(await call('ssh_shell', {
    action: 'send',
    shellId,
    input: '1',
    waitForRegex: 'Secondary Password:',
    timeoutMs: 3000,
    outputFormat: 'both',
  }));
  assert.equal(step1['matched'], true);

  const step2 = expectOk(await call('ssh_shell', {
    action: 'send',
    shellId,
    inputEnv: PASSWORD_ENV,
    waitForRegex: 'ops@prod-db-01',
    timeoutMs: 3000,
    outputFormat: 'both',
  }));
  assert.equal(step2['matched'], true);

  // 通过只读 job_inspect 读取 PTY 缓冲，并能在 list 中看到活跃 shell
  const readBuf = expectOk(await call('job_inspect', {
    action: 'status',
    jobId: shellId,
    afterOffset: 0,
    outputFormat: 'both',
  }));
  assert.match(String(readBuf['output']), /Connected to prod-db-01/);
  const listWithShell = expectOk(await call('job_inspect', { action: 'list', activeOnly: true }));
  assert.equal((listWithShell['shells'] as unknown[]).length, 1);

  // 通过 job_cancel 关闭 PTY
  const closedShell = expectOk(await call('job_cancel', { jobId: shellId }));
  assert.equal(closedShell['state'], 'closed');

  await call('ssh_connection', { action: 'disconnect', connectionId: cid });
});

test('取消前台 MCP 请求关闭命令通道，已交付的后台任务仍可独立取消', async (t) => {
  const connectionId = await connect();
  t.after(() => call('ssh_connection', { action: 'disconnect', connectionId }).then(() => {}));
  const controller = new AbortController();
  const pending = client.callTool({
    name: 'ssh_exec', arguments: { connectionId, command: 'test:slow', waitMs: 7000 },
  }, undefined, { signal: controller.signal });
  let taskId: string | undefined;
  for (let i = 0; i < 100 && !taskId; i++) {
    const list = expectOk(await call('job_inspect', { action: 'list' }));
    taskId = (list['tasks'] as Array<{ connectionId: string; taskId: string }>).find(task => task.connectionId === connectionId)?.taskId;
    if (!taskId) await new Promise(r => setTimeout(r, 20));
  }
  assert.ok(taskId);
  const cancelled = assert.rejects(pending);
  controller.abort();
  await cancelled;
  let status: Record<string, unknown>;
  for (let i = 0; ; i++) {
    status = expectOk(await call('job_inspect', { action: 'status', jobId: taskId }));
    if (status['endedAt'] !== null || i === 100) break;
    await new Promise(r => setTimeout(r, 20));
  }
  assert.equal(status['cancelRequested'], true);
  assert.notEqual(status['endedAt'], null);
  assert.equal(built.manager.get(connectionId).activeChannels, 0);

  const background = new AbortController();
  const started = expectOk(await client.callTool({
    name: 'ssh_exec', arguments: { connectionId, command: 'test:slow', waitMs: 0 },
  }, undefined, { signal: background.signal }) as ToolCall);
  background.abort();
  const active = expectOk(await call('job_inspect', { action: 'status', jobId: started['taskId'] }));
  assert.equal(active['state'], 'running');
  assert.equal(expectOk(await call('job_cancel', { jobId: started['taskId'] }))['channelCloseConfirmed'], true);
});

test('精简工具给出可用的登录恢复动作，已撤销的密钥保持拒绝', async (t) => {
  const trustFile = path.join(tmp, 'recovery_known_hosts');
  fs.writeFileSync(trustFile, '');
  const env = { SSH_MCP_TOOLSET: 'compact', SSH_MCP_KNOWN_HOSTS: trustFile, SSH_MCP_SSH_CONFIG: sshConfigPath };
  const harness = await createClientForEnv(env);
  t.after(harness.close);
  const args = { action: 'connect', host: '127.0.0.1', port: ssh.port, username: 'tester' };
  const auth = { type: 'password', passwordEnv: PASSWORD_ENV };
  const noAuth = await call('ssh_connection', args, harness.client);
  const unknown = await call('ssh_connection', { ...args, auth }, harness.client);
  expectError(noAuth, 'INVALID_ARGUMENT');
  expectError(unknown, 'HOST_KEY_NOT_TRUSTED');
  if (process.platform === 'win32') {
    for (const result of [noAuth, unknown]) assert.match(textOf(result), /ssh_connection\(action="connect", auth=\{"type":"interactivePassword"\}\)/);
  }
  fs.writeFileSync(trustFile, `@revoked ${ssh.knownHostsLine()}\n`);
  const revoked = await call('ssh_connection', { ...args, auth }, harness.client);
  expectError(revoked, 'HOST_KEY_NOT_TRUSTED');
  assert.doesNotMatch(textOf(revoked), /interactivePassword/);
  const disabled = await createClientForEnv({ ...env, SSH_MCP_ENABLE_PASSWORD_AUTH: 'false' });
  t.after(disabled.close);
  assert.doesNotMatch(textOf(await call('ssh_connection', args, disabled.client)), /interactivePassword/);
  const stale = await call('ssh_exec', { connectionId: 'c_missing', command: 'test:echo' }, harness.client);
  expectError(stale, 'CONNECTION_NOT_FOUND');
  assert.match(textOf(stale), /job_inspect\(action="connections"/);
});

test('diagnostics 先过滤级别再取最新记录', async () => {
  expectError(await call('ssh_connection', { action: 'connect' }), 'INVALID_ARGUMENT');
  const connectionId = await connect();
  try {
    expectOk(await call('ssh_exec', { connectionId, command: 'test:echo' }));
    const latest = expectOk(await call('job_inspect', { action: 'diagnostics', limit: 1, level: 'warn' }));
    assert.deepEqual((latest['events'] as Array<{ event: string }>).map(e => e.event), ['tool.ssh_connection.failed']);
  } finally {
    await call('ssh_connection', { action: 'disconnect', connectionId });
  }
});

test('积压输出按可用字节建议续读页长，显式页长优先', async () => {
  const connectionId = await connect();
  try {
    const initial = await call('ssh_exec', { connectionId, command: 'test:flood', outputFormat: 'structured' });
    const data = expectOk(initial);
    const stdout = data['stdout'] as { nextOffset: number; text: string };
    assert.equal(stdout.nextOffset, 65_536);
    assert.match(textOf(initial), /maxBytes=1048576, outputFormat="structured"/);
    const page = await call('job_inspect', { action: 'status', jobId: data['taskId'], stdoutAfterOffset: stdout.nextOffset, maxBytes: 4096 });
    assert.equal((expectOk(page)['stdout'] as { nextOffset: number }).nextOffset, stdout.nextOffset + 4096);
    assert.match(textOf(page), /maxBytes=4096/);
  } finally {
    await call('ssh_connection', { action: 'disconnect', connectionId });
  }
});

test('sftp 全链路（browse/read_text/transfer/batch+LRU）与双侧软链接逃逸防护集成', async () => {
  const cid = await connect();

  const remoteDir = path.join(tmp, 'remote');
  const localDir = path.join(tmp, 'local');
  const batchDst = path.join(tmp, 'batch-dst');
  fs.mkdirSync(path.join(remoteDir, 'sub'), { recursive: true });
  fs.mkdirSync(localDir, { recursive: true });
  fs.mkdirSync(batchDst, { recursive: true });

  const logPath = path.join(remoteDir, 'app.log');
  fs.writeFileSync(logPath, '第一行日志\n第二行日志\n第三行日志\n', 'utf8');
  const sampleFile = path.join(remoteDir, 'sub', 'data.txt');
  const sampleContent = 'hello compact v2';
  fs.writeFileSync(sampleFile, sampleContent, 'utf8');
  const expectedSha256 = crypto.createHash('sha256').update(sampleContent).digest('hex');
  const stallFile = path.join(remoteDir, 'stall-compact.bin');
  fs.writeFileSync(stallFile, Buffer.alloc(128 * 1024, 0x42));

  assert.equal(
    expectOk(await call('sftp_browse', { action: 'list', connectionId: cid, remotePath: toRemotePath(remoteDir), remotePathStyle: REMOTE_STYLE }))['totalEntries'],
    3,
  );
  assert.equal(
    expectOk(await call('sftp_browse', { action: 'stat', connectionId: cid, remotePath: toRemotePath(logPath), remotePathStyle: REMOTE_STYLE }))['type'],
    'file',
  );
  assert.match(
    String(expectOk(await call('sftp_read_text', { connectionId: cid, remotePath: toRemotePath(logPath), remotePathStyle: REMOTE_STYLE, mode: 'tail', length: 256, outputFormat: 'both' }))['content']),
    /第三行日志/,
  );

  const localFile = path.join(localDir, 'data.txt');
  const dlOk = expectOk(await call('sftp_transfer', {
    direction: 'download',
    connectionId: cid,
    remotePath: toRemotePath(sampleFile),
    remotePathStyle: REMOTE_STYLE,
    localPath: localFile,
    waitMs: 5000,
    expectedSha256,
  }));
  assert.equal(dlOk['state'], 'completed');
  assert.equal(dlOk['expectedSha256Matched'], true);

  const stallDst = path.join(localDir, 'stall.bin');
  const dlBg = expectOk(await call('sftp_transfer', {
    direction: 'download',
    connectionId: cid,
    remotePath: toRemotePath(stallFile),
    remotePathStyle: REMOTE_STYLE,
    localPath: stallDst,
    waitMs: 150,
  }));
  const transferId = String(dlBg['transferId']);
  let curPhase = String(dlBg['phase']);
  for (let i = 0; i < 40 && curPhase !== 'transferring'; i += 1) {
    await new Promise((r) => setTimeout(r, 50));
    curPhase = String(expectOk(await call('job_inspect', { action: 'status', jobId: transferId }))['phase']);
  }
  assert.equal(curPhase, 'transferring');
  expectOk(await call('job_cancel', { jobId: transferId }));
  let tState = 'cancelling';
  for (let i = 0; i < 40 && (tState === 'running' || tState === 'cancelling'); i += 1) {
    await new Promise((r) => setTimeout(r, 50));
    tState = String(expectOk(await call('job_inspect', { action: 'status', jobId: transferId }))['state']);
  }
  assert.equal(tState, 'cancelled');
  assert.equal(fs.existsSync(stallDst), false);

  const plan = expectOk(await call('sftp_batch', {
    action: 'plan',
    connectionId: cid,
    direction: 'download',
    localRoot: batchDst,
    remoteRoot: toRemotePath(remoteDir),
    remotePathStyle: REMOTE_STYLE,
    include: '**/*.{log,txt}',
  }));
  const batchId = String(plan['batchId']);
  expectOk(await call('sftp_batch', { action: 'run', batchId }));
  let bState = 'running';
  for (let i = 0; i < 40 && bState === 'running'; i += 1) {
    await new Promise((r) => setTimeout(r, 80));
    bState = String(expectOk(await call('job_inspect', { action: 'status', jobId: batchId }))['state']);
  }
  assert.equal(bState, 'completed');
  assert.equal(fs.readFileSync(path.join(batchDst, 'sub', 'data.txt'), 'utf8'), sampleContent);

  // 16 槽满时自动 LRU 淘汰已完成批次
  const extraIds: string[] = [];
  for (let i = 0; i < 16; i += 1) {
    const p = expectOk(await call('sftp_batch', {
      action: 'plan',
      connectionId: cid,
      direction: 'download',
      localRoot: batchDst,
      remoteRoot: toRemotePath(remoteDir),
      remotePathStyle: REMOTE_STYLE,
      include: '**/*.never-match',
    }));
    extraIds.push(String(p['batchId']));
  }
  expectError(await call('job_inspect', { action: 'status', jobId: batchId }), 'BATCH_NOT_FOUND');
  for (const id of extraIds) expectOk(await call('sftp_batch', { action: 'discard', batchId: id }));

  assert.equal((expectOk(await call('job_inspect', { action: 'list', activeOnly: true }))['transfers'] as unknown[]).length, 0);
  assert.ok((expectOk(await call('job_inspect', { action: 'list', activeOnly: false }))['transfers'] as unknown[]).length >= 2);
  assert.ok((expectOk(await call('job_inspect', { action: 'diagnostics', jobId: transferId, limit: 20 }))['events'] as unknown[]).length >= 1);
  await call('ssh_connection', { action: 'disconnect', connectionId: cid });

  // 安全护栏集成测试（主机/本地/远端白名单 + 本地与远端双侧软链接目录逃逸拦截）
  const allowedLocal = path.join(tmp, 'guard-local');
  const outsideLocal = path.join(tmp, 'guard-outside-local');
  const allowedRemote = path.join(tmp, 'guard-remote');
  const outsideRemote = path.join(tmp, 'guard-outside-remote');
  fs.mkdirSync(allowedLocal, { recursive: true });
  fs.mkdirSync(outsideLocal, { recursive: true });
  fs.mkdirSync(allowedRemote, { recursive: true });
  fs.mkdirSync(outsideRemote, { recursive: true });
  fs.writeFileSync(path.join(allowedRemote, 'ok.txt'), 'ok-data');
  fs.writeFileSync(path.join(outsideRemote, 'secret.txt'), 'remote-secret');

  const localSymlinkEscape = path.join(allowedLocal, 'link-out');
  fs.symlinkSync(outsideLocal, localSymlinkEscape, LINK_TYPE);
  const remoteSymlinkEscape = path.join(allowedRemote, 'remote-link-out');
  fs.symlinkSync(outsideRemote, remoteSymlinkEscape, LINK_TYPE);

  const guard = await createClientForEnv({
    SSH_MCP_TOOLSET: 'core',
    SSH_MCP_KNOWN_HOSTS: knownHostsPath,
    SSH_MCP_HOST_ALLOWLIST: '127.0.0.1',
    SSH_MCP_LOCAL_ROOTS: allowedLocal,
    SSH_MCP_REMOTE_ROOTS: allowedRemote,
  });
  try {
    expectError(await call('ssh_connection', { action: 'connect', host: '192.0.2.10', port: 22, username: 'tester', auth: { type: 'password', passwordEnv: PASSWORD_ENV } }, guard.client), 'POLICY_DENIED');
    const gCid = await connect(guard.client);
    expectError(await call('sftp_browse', { action: 'list', connectionId: gCid, remotePath: toRemotePath(outsideRemote), remotePathStyle: REMOTE_STYLE }, guard.client), 'POLICY_DENIED');
    expectError(await call('sftp_read_text', { connectionId: gCid, remotePath: `${toRemotePath(allowedRemote)}/../guard-outside-remote/secret.txt`, remotePathStyle: REMOTE_STYLE }, guard.client), 'POLICY_DENIED');
    // 远端目录软链接逃逸（realpath 拦截）
    expectError(await call('sftp_browse', { action: 'list', connectionId: gCid, remotePath: toRemotePath(remoteSymlinkEscape), remotePathStyle: REMOTE_STYLE }, guard.client), 'POLICY_DENIED');
    expectError(await call('sftp_read_text', { connectionId: gCid, remotePath: toRemotePath(path.join(remoteSymlinkEscape, 'secret.txt')), remotePathStyle: REMOTE_STYLE }, guard.client), 'POLICY_DENIED');
    expectError(await call('sftp_transfer', { direction: 'download', connectionId: gCid, remotePath: toRemotePath(path.join(remoteSymlinkEscape, 'secret.txt')), remotePathStyle: REMOTE_STYLE, localPath: path.join(allowedLocal, 'stolen.txt') }, guard.client), 'POLICY_DENIED');
    // 本地目录越权与软链接逃逸拦截
    expectError(await call('sftp_transfer', { direction: 'download', connectionId: gCid, remotePath: toRemotePath(path.join(allowedRemote, 'ok.txt')), remotePathStyle: REMOTE_STYLE, localPath: path.join(outsideLocal, 'out.txt') }, guard.client), 'POLICY_DENIED');
    expectError(await call('sftp_transfer', { direction: 'download', connectionId: gCid, remotePath: toRemotePath(path.join(allowedRemote, 'ok.txt')), remotePathStyle: REMOTE_STYLE, localPath: path.join(localSymlinkEscape, 'escaped.txt') }, guard.client), 'POLICY_DENIED');

    const okDst = path.join(allowedLocal, 'ok.txt');
    const okRes = expectOk(await call('sftp_transfer', { direction: 'download', connectionId: gCid, remotePath: toRemotePath(path.join(allowedRemote, 'ok.txt')), remotePathStyle: REMOTE_STYLE, localPath: okDst }, guard.client));
    assert.equal(okRes['state'], 'completed');
    assert.equal(fs.readFileSync(okDst, 'utf8'), 'ok-data');
    await call('ssh_connection', { action: 'disconnect', connectionId: gCid }, guard.client);
  } finally {
    await guard.close();
  }
});

test('ssh_connection：显式覆盖账号或端口后，IdentityFile 中的 %r/%p 按最终值展开并自动选钥登录', async () => {
  const dynKeyPath = path.join(tmp, `id_tester_${ssh.port}`);
  fs.copyFileSync(clientKeyPath, dynKeyPath);
  const dynCfgPath = path.join(tmp, 'ssh_config_override');
  fs.writeFileSync(
    dynCfgPath,
    [
      'Host dynamic-alias',
      '  HostName 127.0.0.1',
      '  Port 1',
      '  User wronguser',
      `  IdentityFile "${path.join(tmp, 'id_%r_%p')}"`,
    ].join('\n'),
    'utf8',
  );

  const harness = await createClientForEnv({
    SSH_MCP_TOOLSET: 'compact',
    SSH_MCP_KNOWN_HOSTS: knownHostsPath,
    SSH_MCP_SSH_CONFIG: dynCfgPath,
  });
  try {
    // 显式覆盖 username 与 port 且不传 auth：应按 tester 与 ssh.port 展开找到 dynKeyPath 并成功登录
    const conn = expectOk(await call('ssh_connection', {
      action: 'connect',
      host: 'dynamic-alias',
      username: 'tester',
      port: ssh.port,
    }, harness.client));
    assert.equal(conn['state'], 'ready');
    assert.equal(conn['authType'], 'keyPath');
    assert.equal(conn['resolvedFromAlias'], 'dynamic-alias');
    await call('ssh_connection', { action: 'disconnect', connectionId: String(conn['connectionId']) }, harness.client);
  } finally {
    await harness.close();
  }
});

test('sftp_batch：计划生成后路径漂移时，创建父目录与清理临时文件前必须重新校验真实路径', async () => {
  const allowedLocal = path.join(tmp, 'batch-toctou-local');
  const outsideLocal = path.join(tmp, 'batch-toctou-outside-local');
  const allowedRemote = path.join(tmp, 'batch-toctou-remote');
  const outsideRemote = path.join(tmp, 'batch-toctou-outside-remote');
  fs.mkdirSync(path.join(allowedRemote, 'nested', 'deep'), { recursive: true });
  fs.mkdirSync(allowedLocal, { recursive: true });
  fs.mkdirSync(outsideLocal, { recursive: true });
  fs.mkdirSync(outsideRemote, { recursive: true });
  fs.writeFileSync(path.join(allowedRemote, 'nested', 'deep', 'payload.txt'), 'secret-batch');
  fs.writeFileSync(path.join(allowedRemote, 'partial.bin'), Buffer.alloc(512 * 1024, 0x55));

  const harness = await createClientForEnv({
    SSH_MCP_TOOLSET: 'compact',
    SSH_MCP_KNOWN_HOSTS: knownHostsPath,
    SSH_MCP_LOCAL_ROOTS: allowedLocal,
    SSH_MCP_REMOTE_ROOTS: allowedRemote,
    SSH_MCP_TRANSFER_RATE_LIMIT_BPS: '131072',
  });
  try {
    const cid = await connect(harness.client);

    // 1) prepareParents TOCTOU：plan 成功后把本地目标目录替换为指向 outsideLocal 的软链接
    const dstDir = path.join(allowedLocal, 'dst-parents');
    fs.mkdirSync(dstDir, { recursive: true });
    const plan1 = expectOk(await call('sftp_batch', {
      action: 'plan',
      connectionId: cid,
      direction: 'download',
      localRoot: dstDir,
      remoteRoot: toRemotePath(allowedRemote),
      remotePathStyle: REMOTE_STYLE,
      include: 'nested/deep/payload.txt',
    }, harness.client));
    const batchId1 = String(plan1['batchId']);

    // 计划后把 dstDir/nested 替换为指向 outsideLocal 的软链接
    fs.symlinkSync(outsideLocal, path.join(dstDir, 'nested'), LINK_TYPE);
    expectOk(await call('sftp_batch', { action: 'run', batchId: batchId1 }, harness.client));
    let st1 = expectOk(await call('job_inspect', { action: 'status', jobId: batchId1 }, harness.client));
    for (let i = 0; i < 40 && st1['state'] === 'running'; i += 1) {
      await new Promise((r) => setTimeout(r, 50));
      st1 = expectOk(await call('job_inspect', { action: 'status', jobId: batchId1 }, harness.client));
    }
    assert.equal(st1['state'], 'completed_with_errors');
    const files1 = st1['files'] as Array<{ state: string; error?: { code: string } }>;
    assert.equal(files1[0]?.error?.code, 'POLICY_DENIED');
    // 关键断言：不得在白名单外部创建 deep 父目录
    assert.equal(fs.existsSync(path.join(outsideLocal, 'deep')), false);
    expectOk(await call('sftp_batch', { action: 'discard', batchId: batchId1 }, harness.client));

    // 2) removePartial TOCTOU：产生本地 .part 临时文件检查点并取消后，将 localRoot 替换为指向 outsideLocal 的软链接，
    //    在 outsideLocal 放置同名诱饵临时文件，验证 discard 在删除前拦截且不误删外部文件。
    const dstClean = path.join(allowedLocal, 'dst-cleanup');
    fs.mkdirSync(dstClean, { recursive: true });
    const plan2 = expectOk(await call('sftp_batch', {
      action: 'plan',
      connectionId: cid,
      direction: 'download',
      localRoot: dstClean,
      remoteRoot: toRemotePath(allowedRemote),
      remotePathStyle: REMOTE_STYLE,
      include: 'partial.bin',
    }, harness.client));
    const batchId2 = String(plan2['batchId']);
    expectOk(await call('sftp_batch', { action: 'run', batchId: batchId2 }, harness.client));

    // 等待写入部分字节并生成 .part 临时文件后再取消批次，确保保留 checkpoint.partial
    let tempName: string | undefined;
    for (let i = 0; i < 80; i += 1) {
      await new Promise((r) => setTimeout(r, 50));
      const statusNow = expectOk(await call('job_inspect', { action: 'status', jobId: batchId2 }, harness.client));
      const transferId = statusNow['activeTransferId'];
      if (typeof transferId === 'string') {
        const xfer = expectOk(await call('job_inspect', { action: 'status', jobId: transferId }, harness.client));
        if (Number(xfer['bytesTransferred']) >= 32 * 1024) {
          tempName = fs.readdirSync(dstClean).find((n) => n.endsWith('.part'));
          if (tempName) break;
        }
      }
    }
    assert.ok(tempName, '应已创建待清理的本地 .part 临时文件');
    expectOk(await call('job_cancel', { jobId: batchId2 }, harness.client));
    let st2 = expectOk(await call('job_inspect', { action: 'status', jobId: batchId2 }, harness.client));
    for (let i = 0; i < 40 && (st2['state'] === 'running' || st2['state'] === 'cancelling'); i += 1) {
      await new Promise((r) => setTimeout(r, 50));
      st2 = expectOk(await call('job_inspect', { action: 'status', jobId: batchId2 }, harness.client));
    }
    const files2 = st2['files'] as Array<{ partialRetained?: boolean }>;
    assert.equal(files2[0]?.partialRetained, true);

    // 把 dstClean 替换为指向 outsideLocal 的软链接，并在 outsideLocal 放置同名诱饵文件
    const decoyPath = path.join(outsideLocal, tempName);
    fs.writeFileSync(decoyPath, 'outside-decoy-do-not-delete');
    fs.rmSync(dstClean, { recursive: true, force: true });
    fs.symlinkSync(outsideLocal, dstClean, LINK_TYPE);

    expectError(await call('sftp_batch', { action: 'discard', batchId: batchId2 }, harness.client), 'POLICY_DENIED');
    // 关键断言：白名单外的诱饵文件必须完好无损
    assert.equal(fs.readFileSync(decoyPath, 'utf8'), 'outside-decoy-do-not-delete');
    expectOk(await call('sftp_batch', { action: 'discard', batchId: batchId2, force: true }, harness.client));
    assert.equal(fs.readFileSync(decoyPath, 'utf8'), 'outside-decoy-do-not-delete');

    await call('ssh_connection', { action: 'disconnect', connectionId: cid }, harness.client);
  } finally {
    await harness.close();
  }
});

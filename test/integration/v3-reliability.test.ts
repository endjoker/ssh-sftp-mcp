import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { loadConfig } from '../../src/config.js';
import { createLogger } from '../../src/logger.js';
import { OffsetBuffer } from '../../src/offset-buffer.js';
import type { CredentialPrompt } from '../../src/password-dialog.js';
import { buildServer } from '../../src/server.js';
import { startTestSshServer } from '../fixtures/ssh-test-server.js';

const PASSWORD_ENV = 'SSH_MCP_PASSWORD_V3_TEST';
const PASSWORD = 'v3-test-password';
const REMOTE_STYLE: 'posix' | 'windows' = process.platform === 'win32' ? 'windows' : 'posix';

function toRemotePath(localPath: string): string {
  let normalized = localPath.replaceAll('\\', '/');
  if (REMOTE_STYLE === 'windows' && /^[A-Za-z]:\//.test(normalized)) {
    normalized = `/${normalized}`;
  }
  return normalized;
}

interface ToolCall {
  isError?: boolean;
  structuredContent?: Record<string, unknown>;
  content?: Array<{ type: string; text?: string }>;
}

function textOf(result: ToolCall): string {
  return result.content?.find((item) => item.type === 'text')?.text ?? '';
}

function expectOk(result: ToolCall): Record<string, unknown> {
  assert.notEqual(result.isError, true, `Expected ok, got error: ${textOf(result)}`);
  assert.ok(result.structuredContent, 'Missing structuredContent');
  return result.structuredContent;
}

function expectErr(result: ToolCall, code: string): Record<string, unknown> {
  assert.equal(result.isError, true, `Expected error ${code}, got ok: ${JSON.stringify(result.structuredContent)}`);
  assert.match(textOf(result), new RegExp(code));
  return (result.structuredContent ?? {}) as Record<string, unknown>;
}

async function createApp(
  env: Record<string, string>,
  options: { credentialPrompt?: CredentialPrompt; desktopPromptAvailable?: boolean } = {},
) {
  const config = loadConfig({ SSH_MCP_LOG_LEVEL: 'silent', ...env });
  const built = buildServer({
    config,
    logger: createLogger('silent', {}),
    ...(options.credentialPrompt ? { credentialPrompt: options.credentialPrompt } : {}),
    ...(options.desktopPromptAvailable !== undefined ? { desktopPromptAvailable: options.desktopPromptAvailable } : {}),
  });
  const [ct, st] = InMemoryTransport.createLinkedPair();
  await built.server.connect(st);
  const client = new Client({ name: `v3-${config.toolset}`, version: '1.0.0' });
  await client.connect(ct);
  const call = (name: string, args: Record<string, unknown>, opts?: { signal?: AbortSignal }) =>
    client.callTool({ name, arguments: args }, undefined, opts) as Promise<ToolCall>;
  return {
    client,
    built,
    call,
    close: async () => {
      await client.close();
      await built.shutdown();
    },
  };
}

test('P1-01: 并发提交 20 个长任务严格受 SSH_MCP_MAX_TASKS=1 限制且释放无泄漏', async (t) => {
  process.env[PASSWORD_ENV] = PASSWORD;
  const ssh = await startTestSshServer({ password: PASSWORD });
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ssh-mcp-v3-p101-'));
  const knownHosts = path.join(tmp, 'known_hosts');
  fs.writeFileSync(knownHosts, `${ssh.knownHostsLine()}\n`, 'utf8');
  t.after(async () => {
    await ssh.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  });

  for (const toolset of ['compact', 'core', 'full'] as const) {
    const app = await createApp({
      SSH_MCP_TOOLSET: toolset,
      SSH_MCP_KNOWN_HOSTS: knownHosts,
      SSH_MCP_MAX_TASKS: '1',
      SSH_MCP_MAX_CHANNELS_PER_CONNECTION: '32',
    });
    try {
      const conn = toolset === 'full'
        ? expectOk(await app.call('ssh_connect', {
            host: '127.0.0.1', port: ssh.port, username: 'tester',
            auth: { type: 'password', passwordEnv: PASSWORD_ENV },
          }))
        : expectOk(await app.call('ssh_connection', {
            action: 'connect', host: '127.0.0.1', port: ssh.port, username: 'tester',
            auth: { type: 'password', passwordEnv: PASSWORD_ENV },
          }));
      const connectionId = String(conn['connectionId']);

      // 并发发起 20 个持续运行任务
      const results = await Promise.all(
        Array.from({ length: 20 }, () =>
          toolset === 'full'
            ? app.call('ssh_exec_start', { connectionId, command: 'test:slow', timeoutMs: 30_000 })
            : app.call('ssh_exec', { connectionId, command: 'test:slow', waitMs: 0, timeoutMs: 30_000 }),
        ),
      );
      const succeeded = results.filter((r) => !r.isError);
      const failed = results.filter((r) => r.isError);
      assert.equal(succeeded.length, 1, `${toolset} 应仅允许 1 个任务进入运行态`);
      assert.equal(failed.length, 19);
      for (const errRes of failed) {
        assert.match(textOf(errRes), /LIMIT_EXCEEDED/);
      }

      const taskId = String(succeeded[0]!.structuredContent!['taskId']);
      // 取消后名额应立即恢复
      if (toolset === 'full') {
        expectOk(await app.call('ssh_task_cancel', { taskId }));
      } else {
        expectOk(await app.call('job_cancel', { jobId: taskId }));
      }

      // 再次启动应成功
      const next = toolset === 'full'
        ? expectOk(await app.call('ssh_exec_start', { connectionId, command: 'test:echo', timeoutMs: 5_000 }))
        : expectOk(await app.call('ssh_exec', { connectionId, command: 'test:echo', waitMs: 5_000 }));
      assert.ok(next['taskId']);
    } finally {
      await app.close();
    }
  }
});

test('P1-02: 命令批次禁止跨主机/端口/账号/指纹/跳板链重试，同目标重连允许重试', async (t) => {
  process.env[PASSWORD_ENV] = PASSWORD;
  const sshA = await startTestSshServer({ password: PASSWORD });
  const sshB = await startTestSshServer({ password: PASSWORD });
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ssh-mcp-v3-p102-'));
  const knownHosts = path.join(tmp, 'known_hosts');
  fs.writeFileSync(knownHosts, `${sshA.knownHostsLine()}\n${sshB.knownHostsLine()}\n`, 'utf8');
  t.after(async () => {
    await sshA.close();
    await sshB.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  });

  const app = await createApp({ SSH_MCP_TOOLSET: 'full', SSH_MCP_KNOWN_HOSTS: knownHosts });
  try {
    const connA1 = String(expectOk(await app.call('ssh_connect', {
      host: '127.0.0.1', port: sshA.port, username: 'tester',
      auth: { type: 'password', passwordEnv: PASSWORD_ENV },
    }))['connectionId']);
    const connB = String(expectOk(await app.call('ssh_connect', {
      host: '127.0.0.1', port: sshB.port, username: 'tester',
      auth: { type: 'password', passwordEnv: PASSWORD_ENV },
    }))['connectionId']);
    const connJump = String(expectOk(await app.call('ssh_connect', {
      host: '127.0.0.1', port: sshA.port, username: 'tester',
      auth: { type: 'password', passwordEnv: PASSWORD_ENV },
      viaConnectionId: connB,
    }))['connectionId']);

    const started = expectOk(await app.call('ssh_exec_batch_start', {
      connectionId: connA1,
      steps: [
        { id: 's1', command: 'test:exit3', timeoutMs: 5_000, retry: 'never' },
        { id: 's2', command: 'test:echo', timeoutMs: 5_000, retry: 'never' },
      ],
    }));
    const batchId = String(started['batchId']);
    let status: Record<string, unknown>;
    do {
      await new Promise((r) => setTimeout(r, 30));
      status = expectOk(await app.call('ssh_exec_batch_status', { batchId }));
    } while (status['state'] === 'running');
    assert.equal(status['state'], 'completed_with_errors');

    // 断开原连接
    expectOk(await app.call('ssh_disconnect', { connectionId: connA1 }));

    // 跨主机/端口/指纹重试应被拒绝（POLICY_DENIED）
    expectErr(await app.call('ssh_exec_batch_retry', {
      batchId, stepIds: ['s2'], connectionId: connB,
    }), 'POLICY_DENIED');

    // 跳板链不同（通过 connB 跳到 sshA）也必须被拒绝
    expectErr(await app.call('ssh_exec_batch_retry', {
      batchId, stepIds: ['s2'], connectionId: connJump,
    }), 'POLICY_DENIED');

    // 确认 s2 仍保持 blocked，未派发任何命令
    const afterDenied = expectOk(await app.call('ssh_exec_batch_status', { batchId }));
    const stepsAfterDenied = afterDenied['steps'] as Array<Record<string, unknown>>;
    assert.equal(stepsAfterDenied[1]?.['state'], 'blocked');
    assert.equal(stepsAfterDenied[1]?.['attempt'], 0);

    // 相同目标重新建立直连后允许合法重试
    const connA2 = String(expectOk(await app.call('ssh_connect', {
      host: '127.0.0.1', port: sshA.port, username: 'tester',
      auth: { type: 'password', passwordEnv: PASSWORD_ENV },
    }))['connectionId']);
    expectOk(await app.call('ssh_exec_batch_retry', {
      batchId, stepIds: ['s2'], connectionId: connA2,
    }));
    do {
      await new Promise((r) => setTimeout(r, 30));
      status = expectOk(await app.call('ssh_exec_batch_status', { batchId }));
    } while (status['state'] === 'running');
    const finalSteps = status['steps'] as Array<Record<string, unknown>>;
    assert.equal(finalSteps[1]?.['state'], 'succeeded');
  } finally {
    await app.close();
  }
});

test('P1-03 & P1-04: 发布回执丢失保护 unknown 文件不默认覆写，且同步传输失败保留 transferId 与状态', async (t) => {
  process.env[PASSWORD_ENV] = PASSWORD;
  let dropRenameOnce = true;
  const ssh = await startTestSshServer({
    password: PASSWORD,
    renameWithoutReply: () => {
      if (dropRenameOnce) {
        dropRenameOnce = false;
        return true;
      }
      return false;
    },
  });
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ssh-mcp-v3-p103-'));
  const knownHosts = path.join(tmp, 'known_hosts');
  fs.writeFileSync(knownHosts, `${ssh.knownHostsLine()}\n`, 'utf8');
  const srcDir = path.join(tmp, 'src');
  const dstDir = path.join(tmp, 'dst');
  fs.mkdirSync(srcDir);
  fs.mkdirSync(dstDir);
  const srcFile = path.join(srcDir, 'app.log');
  fs.writeFileSync(srcFile, 'original-content-12345', 'utf8');
  const syncSrc = path.join(tmp, 'sync.bin');
  const syncDst = path.join(tmp, 'sync-out.bin');
  fs.writeFileSync(syncSrc, 'sync-payload', 'utf8');
  t.after(async () => {
    await ssh.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  });

  const app = await createApp({
    SSH_MCP_TOOLSET: 'compact',
    SSH_MCP_KNOWN_HOSTS: knownHosts,
    SSH_MCP_TRANSFER_TIMEOUT_MS: '2000',
  });
  try {
    const connId = String(expectOk(await app.call('ssh_connection', {
      action: 'connect', host: '127.0.0.1', port: ssh.port, username: 'tester',
      auth: { type: 'password', passwordEnv: PASSWORD_ENV },
    }))['connectionId']);

    // P1-04: 同步上传触发发布回执丢失超时，必须返回 transferId / targetState=unknown / nextAction
    const syncErr = expectErr(await app.call('sftp_transfer', {
      direction: 'upload',
      connectionId: connId,
      localPath: syncSrc,
      remotePath: toRemotePath(syncDst),
      remotePathStyle: REMOTE_STYLE,
      overwrite: true,
      waitMs: 5_000,
    }), 'TRANSFER_TIMEOUT');
    assert.equal(syncErr['ok'], false);
    assert.equal(syncErr['state'], 'timed_out');
    assert.equal(syncErr['targetState'], 'unknown');
    assert.equal(syncErr['retryable'], false);
    assert.ok(String(syncErr['transferId']).startsWith('x_'));
    const nextAction = syncErr['nextAction'] as { tool: string; arguments: Record<string, unknown> };
    assert.equal(nextAction.tool, 'job_inspect');
    assert.equal(nextAction.arguments['jobId'], syncErr['transferId']);

    // 仍可通过 job_inspect 查到该传输状态，且 retryable 与同步错误响应完全一致
    const inspectedTransfer = expectOk(await app.call('job_inspect', {
      action: 'status', jobId: String(syncErr['transferId']),
    }));
    assert.equal(inspectedTransfer['targetState'], 'unknown');
    assert.equal(inspectedTransfer['retryable'], syncErr['retryable']);

    // 同步传输因非重试类错误（FILE_EXISTS）失败时，同步错误与 status 查询的 retryable 必须一致为 false
    const existErr = expectErr(await app.call('sftp_transfer', {
      direction: 'upload',
      connectionId: connId,
      localPath: syncSrc,
      remotePath: toRemotePath(syncDst),
      remotePathStyle: REMOTE_STYLE,
      overwrite: false,
      waitMs: 5_000,
    }), 'FILE_EXISTS');
    assert.equal(existErr['retryable'], false);
    const existStatus = expectOk(await app.call('job_inspect', {
      action: 'status', jobId: String(existErr['transferId']),
    }));
    assert.equal(existStatus['retryable'], false);

    // P1-03: 目录批量上传发布回执丢失 -> unknown -> 远端被修改 -> 普通 run 与 restart=true 均不得覆盖
    dropRenameOnce = true;
    const planRes = await app.call('sftp_batch', {
      action: 'plan',
      direction: 'upload',
      connectionId: connId,
      localRoot: srcDir,
      remoteRoot: toRemotePath(dstDir),
      remotePathStyle: REMOTE_STYLE,
      overwrite: true,
    });
    const plan = expectOk(planRes);
    // P2-09: plan 文本摘要应包含具体文件清单
    assert.match(textOf(planRes), /app\.log/);
    const batchId = String(plan['batchId']);

    expectOk(await app.call('sftp_batch', { action: 'run', batchId }));
    let batchStatus: Record<string, unknown>;
    do {
      await new Promise((r) => setTimeout(r, 50));
      batchStatus = expectOk(await app.call('job_inspect', { action: 'status', jobId: batchId }));
    } while (batchStatus['state'] === 'running');
    const files1 = batchStatus['files'] as Array<Record<string, unknown>>;
    assert.equal(files1[0]?.['state'], 'unknown');

    // 目标文件已被服务端发布，现在模拟外部程序修改目标内容（v1）
    const dstFile = path.join(dstDir, 'app.log');
    assert.equal(fs.readFileSync(dstFile, 'utf8'), 'original-content-12345');
    fs.writeFileSync(dstFile, 'modified-by-other-service-v1', 'utf8');

    // 普通 run（以及 restart=true）不得覆盖已变化的目标文件
    expectOk(await app.call('sftp_batch', { action: 'run', batchId, restart: true }));
    do {
      await new Promise((r) => setTimeout(r, 50));
      batchStatus = expectOk(await app.call('job_inspect', { action: 'status', jobId: batchId }));
    } while (batchStatus['state'] === 'running');
    assert.equal(fs.readFileSync(dstFile, 'utf8'), 'modified-by-other-service-v1');
    const files2 = batchStatus['files'] as Array<Record<string, unknown>>;
    assert.equal(files2[0]?.['state'], 'unknown');
    // P3-01: 含 unknown 项的 SFTP 批次统一终态字段
    assert.equal(batchStatus['terminal'], true);
    assert.equal(batchStatus['success'], null);
    assert.equal(batchStatus['outcome'], 'unknown');
    assert.equal(batchStatus['retryable'], false);
    assert.equal(typeof batchStatus['durationMs'], 'number');
    assert.ok((batchStatus['durationMs'] as number) >= 0);

    const v1Token = String((files2[0]?.['unknownVerification'] as Record<string, unknown>)?.['verificationToken']);
    assert.ok(v1Token.startsWith('vt_'), `服务端核验令牌应为随机 vt_ 前缀，实际：${v1Token}`);

    // 禁止仅凭裸文件名确认覆盖
    expectErr(
      await app.call('sftp_batch', { action: 'run', batchId, confirmUnknownFiles: ['app.log'] }),
      'RETRY_NOT_ALLOWED',
    );
    assert.equal(fs.readFileSync(dstFile, 'utf8'), 'modified-by-other-service-v1');

    // 在调用方准备确认前，外部程序再次修改目标文件为 v2
    fs.writeFileSync(dstFile, 'modified-again-v2-must-not-overwrite', 'utf8');

    // 提交 v1Token 确认：运行时复核检测到内容变化，必须拒绝覆盖并签发新的 v2Token
    expectOk(await app.call('sftp_batch', {
      action: 'run', batchId, confirmUnknownFiles: [{ relativePath: 'app.log', verificationToken: v1Token }],
    }));
    do {
      await new Promise((r) => setTimeout(r, 50));
      batchStatus = expectOk(await app.call('job_inspect', { action: 'status', jobId: batchId }));
    } while (batchStatus['state'] === 'running');
    assert.equal(fs.readFileSync(dstFile, 'utf8'), 'modified-again-v2-must-not-overwrite');
    const files3 = batchStatus['files'] as Array<Record<string, unknown>>;
    assert.equal((files3[0]?.['error'] as Record<string, unknown>)?.['code'], 'SOURCE_CHANGED');

    // 重复提交旧令牌 v1Token（以及裸文件名），即使在普通 run / restart=true + 查询状态之后，也绝不能覆盖 v2！
    expectErr(
      await app.call('sftp_batch', { action: 'run', batchId, confirmUnknownFiles: [`app.log@${v1Token}`] }),
      'RETRY_NOT_ALLOWED',
    );
    assert.equal(fs.readFileSync(dstFile, 'utf8'), 'modified-again-v2-must-not-overwrite');

    // 普通重试 + restart=true + 查询状态：不得解除令牌校验，且会签发新令牌使旧令牌失效
    const preRetryToken = String((files3[0]?.['unknownVerification'] as Record<string, unknown>)?.['verificationToken']);
    expectOk(await app.call('sftp_batch', { action: 'run', batchId, restart: false }));
    do {
      await new Promise((r) => setTimeout(r, 50));
      batchStatus = expectOk(await app.call('job_inspect', { action: 'status', jobId: batchId }));
    } while (batchStatus['state'] === 'running');
    assert.equal(fs.readFileSync(dstFile, 'utf8'), 'modified-again-v2-must-not-overwrite');
    expectErr(
      await app.call('sftp_batch', { action: 'run', batchId, confirmUnknownFiles: ['app.log'] }),
      'RETRY_NOT_ALLOWED',
    );
    expectErr(
      await app.call('sftp_batch', { action: 'run', batchId, confirmUnknownFiles: [{ relativePath: 'app.log', verificationToken: preRetryToken }] }),
      'RETRY_NOT_ALLOWED',
    );

    expectOk(await app.call('sftp_batch', { action: 'run', batchId, restart: true }));
    do {
      await new Promise((r) => setTimeout(r, 50));
      batchStatus = expectOk(await app.call('job_inspect', { action: 'status', jobId: batchId }));
    } while (batchStatus['state'] === 'running');
    assert.equal(fs.readFileSync(dstFile, 'utf8'), 'modified-again-v2-must-not-overwrite');
    const v2Token = String(((batchStatus['files'] as Array<Record<string, unknown>>)[0]?.['unknownVerification'] as Record<string, unknown>)?.['verificationToken']);
    assert.ok(v2Token.startsWith('vt_'));
    assert.notEqual(v2Token, v1Token);
    assert.notEqual(v2Token, preRetryToken);

    // 显式携带最新核验令牌确认后允许重传
    expectOk(await app.call('sftp_batch', {
      action: 'run',
      batchId,
      confirmUnknownFiles: [{ relativePath: 'app.log', verificationToken: v2Token }],
    }));
    do {
      await new Promise((r) => setTimeout(r, 50));
      batchStatus = expectOk(await app.call('job_inspect', { action: 'status', jobId: batchId }));
    } while (batchStatus['state'] === 'running');
    assert.equal(batchStatus['state'], 'completed');
    assert.equal(batchStatus['terminal'], true);
    assert.equal(batchStatus['success'], true);
    assert.equal(batchStatus['outcome'], 'succeeded');
    assert.equal(batchStatus['retryable'], false);
    assert.equal(fs.readFileSync(dstFile, 'utf8'), 'original-content-12345');
  } finally {
    await app.close();
  }
});

test('P1-05: 大输出环形缓冲淘汰产生醒目数据丢失告警，已读历史与普通分页不误报', async (t) => {
  // 单元测试层面校验已读历史与中文多字节
  const buf = new OffsetBuffer(12);
  buf.push('你好世界'); // 12 bytes
  const p1 = buf.slice(0, 6);
  assert.equal(p1.text, '你好');
  assert.equal(p1.dataLost, false);
  assert.equal(p1.droppedBytes, 0);
  buf.push('再见'); // 淘汰前段，保留范围推进
  const alreadyRead = buf.slice(12, 64);
  assert.equal(alreadyRead.dataLost, false);
  assert.equal(alreadyRead.droppedBytes, 0);
  const unreadLost = buf.slice(0, 64);
  assert.equal(unreadLost.dataLost, true);
  assert.ok(unreadLost.droppedBytes > 0);

  // 集成层面：5 MiB 输出配 4 MiB 缓冲
  process.env[PASSWORD_ENV] = PASSWORD;
  const ssh = await startTestSshServer({ password: PASSWORD, floodBytes: 5 * 1024 * 1024 });
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ssh-mcp-v3-p105-'));
  const knownHosts = path.join(tmp, 'known_hosts');
  fs.writeFileSync(knownHosts, `${ssh.knownHostsLine()}\n`, 'utf8');
  t.after(async () => {
    await ssh.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  });

  const app = await createApp({
    SSH_MCP_TOOLSET: 'compact',
    SSH_MCP_KNOWN_HOSTS: knownHosts,
    SSH_MCP_TASK_OUTPUT_BUFFER_BYTES: String(4 * 1024 * 1024),
  });
  try {
    const connId = String(expectOk(await app.call('ssh_connection', {
      action: 'connect', host: '127.0.0.1', port: ssh.port, username: 'tester',
      auth: { type: 'password', passwordEnv: PASSWORD_ENV },
    }))['connectionId']);

    const execRes = await app.call('ssh_exec', {
      connectionId: connId, command: 'test:flood', waitMs: 15_000, maxBytes: 65_536,
    });
    const payload = expectOk(execRes);
    const stdout = payload['stdout'] as Record<string, unknown>;
    assert.equal(payload['outputComplete'], false);
    assert.equal(stdout['dataLost'], true);
    assert.equal(stdout['droppedBytes'], 1024 * 1024);
    assert.match(textOf(execRes), /\[WARNING: Earlier stdout is unavailable\./);
    assert.match(textOf(execRes), /1048576 bytes were dropped\./);
  } finally {
    await app.close();
  }
});

test('P2-01 & P2-02: 单通道连接交替执行 SFTP 与 SSH、目录分页快照防重复且支持 refresh 与跨目录隔离', async (t) => {
  process.env[PASSWORD_ENV] = PASSWORD;
  const ssh = await startTestSshServer({ password: PASSWORD });
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ssh-mcp-v3-p201-'));
  const knownHosts = path.join(tmp, 'known_hosts');
  fs.writeFileSync(knownHosts, `${ssh.knownHostsLine()}\n`, 'utf8');
  const dirA = path.join(tmp, 'dirA');
  const dirB = path.join(tmp, 'dirB');
  fs.mkdirSync(dirA);
  fs.mkdirSync(dirB);
  for (let i = 1; i <= 6; i += 1) {
    fs.writeFileSync(path.join(dirA, `f${i}.txt`), `v${i}`, 'utf8');
  }
  t.after(async () => {
    await ssh.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  });

  const app = await createApp({
    SSH_MCP_TOOLSET: 'compact',
    SSH_MCP_KNOWN_HOSTS: knownHosts,
    SSH_MCP_MAX_CHANNELS_PER_CONNECTION: '1',
    SSH_MCP_DIR_CACHE_TTL_MS: '30000',
  });
  try {
    const connId = String(expectOk(await app.call('ssh_connection', {
      action: 'connect', host: '127.0.0.1', port: ssh.port, username: 'tester',
      auth: { type: 'password', passwordEnv: PASSWORD_ENV },
    }))['connectionId']);

    // P2-01: SSH -> SFTP -> SSH 在 MAX_CHANNELS=1 下交替执行不报 LIMIT_EXCEEDED
    expectOk(await app.call('ssh_exec', { connectionId: connId, command: 'test:echo' }));
    const p1 = expectOk(await app.call('sftp_browse', {
      action: 'list', connectionId: connId, remotePath: toRemotePath(dirA), remotePathStyle: REMOTE_STYLE, pageSize: 3,
    }));
    const cursor = String(p1['nextCursor']);
    assert.ok(cursor);
    const readdirBeforePage2 = ssh.requests.filter((r) => r === 'opendir').length;
    expectOk(await app.call('ssh_exec', { connectionId: connId, command: 'test:echo' }));

    // P2-02: 翻页期间在 dirA 头部插入新文件 f0.txt，快照内翻页不重复也不重新 opendir
    fs.writeFileSync(path.join(dirA, 'f0.txt'), 'new', 'utf8');
    const p2 = expectOk(await app.call('sftp_browse', {
      action: 'list', connectionId: connId, remotePath: toRemotePath(dirA), remotePathStyle: REMOTE_STYLE, pageSize: 3, cursor,
    }));
    const readdirAfterPage2 = ssh.requests.filter((r) => r === 'opendir').length;
    assert.equal(readdirAfterPage2, readdirBeforePage2, '分页应命中目录快照缓存，不重新扫描');
    const names1 = (p1['entries'] as Array<{ name: string }>).map((e) => e.name);
    const names2 = (p2['entries'] as Array<{ name: string }>).map((e) => e.name);
    assert.deepEqual([...names1, ...names2], ['f1.txt', 'f2.txt', 'f3.txt', 'f4.txt', 'f5.txt', 'f6.txt']);

    // cursor 不可跨目录使用
    expectErr(await app.call('sftp_browse', {
      action: 'list', connectionId: connId, remotePath: toRemotePath(dirB), remotePathStyle: REMOTE_STYLE, pageSize: 3, cursor,
    }), 'INVALID_ARGUMENT');

    // refresh=true 应重新扫描并看到新文件 f0.txt
    const refreshed = expectOk(await app.call('sftp_browse', {
      action: 'list', connectionId: connId, remotePath: toRemotePath(dirA), remotePathStyle: REMOTE_STYLE, pageSize: 10, refresh: true,
    }));
    assert.equal(refreshed['totalEntries'], 7);
  } finally {
    await app.close();
  }
});

test('P2-04, P2-05, P2-06, P2-08, P2-09 & P3-04: 级联统计/dryRun、长轮询、动态认证裁剪、连接复用、过滤分页与诊断摘要', async (t) => {
  process.env[PASSWORD_ENV] = PASSWORD;
  let handshakes = 0;
  const ssh = await startTestSshServer({ password: PASSWORD, onConnection: () => { handshakes += 1; } });
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ssh-mcp-v3-p2all-'));
  const knownHosts = path.join(tmp, 'known_hosts');
  fs.writeFileSync(knownHosts, `${ssh.knownHostsLine()}\n`, 'utf8');
  t.after(async () => {
    await ssh.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  });

  // P2-06: 禁用密码认证时，tools/list 不暴露 password / interactivePassword / plaintextPassword
  const noPwApp = await createApp({
    SSH_MCP_TOOLSET: 'compact',
    SSH_MCP_KNOWN_HOSTS: knownHosts,
    SSH_MCP_ENABLE_PASSWORD_AUTH: 'false',
  }, { desktopPromptAvailable: false });
  try {
    const listed = await noPwApp.client.listTools();
    const connTool = listed.tools.find((tool) => tool.name === 'ssh_connection');
    assert.ok(connTool);
    const serialized = JSON.stringify(connTool.inputSchema);
    assert.ok(!serialized.includes('interactivePassword'));
    assert.ok(!serialized.includes('plaintextPassword'));
    assert.ok(!serialized.includes('"const":"password"'));
    // 历史客户端仍强行传 password 时，服务端仍校验并返回 AUTH_FAILED
    expectErr(await noPwApp.call('ssh_connection', {
      action: 'connect', host: '127.0.0.1', port: ssh.port, username: 'tester',
      auth: { type: 'password', passwordEnv: PASSWORD_ENV },
    }), 'AUTH_FAILED');
  } finally {
    await noPwApp.close();
  }

  // 主集成验证：reuseExisting + 级联断开 dryRun & 统计 + 长轮询 + list 过滤分页 + summaryOnly + diagnostics summaryOnly
  const app = await createApp({
    SSH_MCP_TOOLSET: 'compact',
    SSH_MCP_KNOWN_HOSTS: knownHosts,
  }, { desktopPromptAvailable: false });
  try {
    // P2-08: 连接复用不产生新握手；不同参数/撤销后禁止复用
    const c1 = expectOk(await app.call('ssh_connection', {
      action: 'connect', host: '127.0.0.1', port: ssh.port, username: 'tester',
      auth: { type: 'password', passwordEnv: PASSWORD_ENV },
    }));
    assert.equal(c1['reused'], false);
    const parentId = String(c1['connectionId']);
    const afterFirst = handshakes;

    const c1Reused = expectOk(await app.call('ssh_connection', {
      action: 'connect', host: '127.0.0.1', port: ssh.port, username: 'tester',
      auth: { type: 'password', passwordEnv: PASSWORD_ENV },
      reuseExisting: true,
    }));
    assert.equal(c1Reused['connectionId'], parentId);
    assert.equal(c1Reused['reused'], true);
    assert.equal(handshakes, afterFirst, 'reuseExisting=true 不应触发新 SSH 握手');

    // 建立跳板子连接并在子连接上运行慢任务
    const child = expectOk(await app.call('ssh_connection', {
      action: 'connect', host: '127.0.0.1', port: ssh.port, username: 'tester',
      auth: { type: 'password', passwordEnv: PASSWORD_ENV },
      viaConnectionId: parentId,
    }));
    const childId = String(child['connectionId']);

    const slowTask = expectOk(await app.call('ssh_exec', {
      connectionId: childId, command: 'test:slow', waitMs: 0, timeoutMs: 30_000,
    }));
    const taskId = String(slowTask['taskId']);

    // P2-05: job_inspect 长轮询在有新数据时立即返回；客户端取消仅解除等待不取消后台任务
    const lpStart = Date.now();
    const lp = expectOk(await app.call('job_inspect', {
      action: 'status', jobId: taskId, waitMs: 5_000, stdoutAfterOffset: 0,
    }));
    assert.ok(Date.now() - lpStart < 4_500);
    assert.equal(lp['terminal'], false);

    // P2-09: summaryOnly 不返回输出正文；list 支持 jobType / connectionId / limit / offset
    const summaryRes = expectOk(await app.call('job_inspect', {
      action: 'status', jobId: taskId, summaryOnly: true,
    }));
    assert.equal((summaryRes['stdout'] as Record<string, unknown>)['text'], undefined);

    const listChild = expectOk(await app.call('job_inspect', {
      action: 'list', jobType: 'task', connectionId: childId, activeOnly: true, limit: 1, offset: 0,
    }));
    assert.equal((listChild['tasks'] as unknown[]).length, 1);
    const listParent = expectOk(await app.call('job_inspect', {
      action: 'list', jobType: 'task', connectionId: parentId, activeOnly: true,
    }));
    assert.equal((listParent['tasks'] as unknown[]).length, 0);

    // P3-04: diagnostics summaryOnly 返回运行时指标且不泄露密码
    const diagRes = expectOk(await app.call('job_inspect', {
      action: 'diagnostics', summaryOnly: true,
    }));
    assert.equal(diagRes['toolset'], 'compact');
    assert.equal((diagRes['connections'] as Record<string, number>)['active'], 2);
    assert.equal((diagRes['tasks'] as Record<string, number>)['active'], 1);
    assert.ok(!JSON.stringify(diagRes).includes(PASSWORD));

    // P2-04: dryRun 预览父连接级联断开应包含子连接及其活动任务且不实际断开
    const dry = expectOk(await app.call('ssh_connection', {
      action: 'disconnect', connectionId: parentId, dryRun: true,
    }));
    assert.equal(dry['closed'], false);
    assert.equal(dry['affectedChildConnections'], 1);
    assert.equal(dry['affectedConnections'], 2);
    assert.equal(dry['affectedTasks'], 1);

    // 实际断开父连接，统计准确包含子连接活动任务
    const realDisconnect = expectOk(await app.call('ssh_connection', {
      action: 'disconnect', connectionId: parentId,
    }));
    assert.equal(realDisconnect['closed'], true);
    assert.equal(realDisconnect['affectedChildConnections'], 1);
    assert.equal(realDisconnect['affectedTasks'], 1);

    // 重复断开幂等
    const again = expectOk(await app.call('ssh_connection', {
      action: 'disconnect', connectionId: parentId,
    }));
    assert.equal(again['closed'], false);
    assert.equal(again['alreadyClosed'], true);

    // P2-08 撤销主机密钥后禁止复用
    const c2 = expectOk(await app.call('ssh_connection', {
      action: 'connect', host: '127.0.0.1', port: ssh.port, username: 'tester',
      auth: { type: 'password', passwordEnv: PASSWORD_ENV },
    }));
    assert.equal(c2['state'], 'ready');
    fs.writeFileSync(knownHosts, `@revoked ${ssh.knownHostsLine()}\n`, 'utf8');
    expectErr(await app.call('ssh_connection', {
      action: 'connect', host: '127.0.0.1', port: ssh.port, username: 'tester',
      auth: { type: 'password', passwordEnv: PASSWORD_ENV },
      reuseExisting: true,
    }), 'HOST_KEY_NOT_TRUSTED');
  } finally {
    await app.close();
  }
});

test('验收回归：跳板密钥撤销拒复、主机密钥不匹配不推交互登录、活跃SFTP防回收、目录缓存超限游标可用、全局输出预算与传输长轮询唤醒', async (t) => {
  process.env[PASSWORD_ENV] = PASSWORD;
  const sshJump = await startTestSshServer({ password: PASSWORD });
  const sshTarget = await startTestSshServer({
    password: PASSWORD,
    floodBytes: 128 * 1024,
    readBehavior: (filename) => (filename.endsWith('slow-read.log') ? 'stall' : undefined),
  });
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ssh-mcp-v3-fix9-'));
  const knownHosts = path.join(tmp, 'known_hosts');
  fs.writeFileSync(knownHosts, `${sshJump.knownHostsLine()}\n${sshTarget.knownHostsLine()}\n`, 'utf8');
  const overCapDir = path.join(tmp, 'overcap');
  fs.mkdirSync(overCapDir);
  for (let i = 0; i < 400; i += 1) {
    fs.writeFileSync(path.join(overCapDir, `very-long-directory-entry-filename-for-cache-cap-${String(i).padStart(4, '0')}.log`), 'x', 'utf8');
  }
  const rateSrc = path.join(tmp, 'rate-src.bin');
  const rateDst = path.join(tmp, 'rate-dst.bin');
  fs.writeFileSync(rateSrc, Buffer.alloc(256 * 1024, 0x42));
  const slowLog = path.join(tmp, 'slow-read.log');
  fs.writeFileSync(slowLog, 'hello-slow-log\n', 'utf8');
  t.after(async () => {
    await sshJump.close();
    await sshTarget.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  });

  // 1) 主机密钥不匹配时，即使 desktopPromptAvailable=true，也绝不提示使用 interactivePassword
  const mismatchKh = path.join(tmp, 'mismatch_kh');
  const fakeKeyLine = sshJump.knownHostsLine().replace(String(sshJump.port), String(sshTarget.port));
  fs.writeFileSync(mismatchKh, `${fakeKeyLine}\n`, 'utf8');
  const mismatchApp = await createApp(
    { SSH_MCP_TOOLSET: 'compact', SSH_MCP_KNOWN_HOSTS: mismatchKh },
    { desktopPromptAvailable: true },
  );
  try {
    const mismatchErr = expectErr(await mismatchApp.call('ssh_connection', {
      action: 'connect', host: '127.0.0.1', port: sshTarget.port, username: 'tester',
      auth: { type: 'password', passwordEnv: PASSWORD_ENV },
    }), 'HOST_KEY_NOT_TRUSTED');
    assert.equal(mismatchErr['nextAction'], undefined, '密钥不匹配时绝不能给出 interactivePassword 的 nextAction');

    // 对比：首次未知主机（unknown）在 desktopPromptAvailable=true 时正常给出 interactivePassword 指引
    fs.writeFileSync(mismatchKh, '', 'utf8');
    const unknownErr = expectErr(await mismatchApp.call('ssh_connection', {
      action: 'connect', host: '127.0.0.1', port: sshTarget.port, username: 'tester',
      auth: { type: 'password', passwordEnv: PASSWORD_ENV },
    }), 'HOST_KEY_NOT_TRUSTED');
    const unknownNext = unknownErr['nextAction'] as { tool: string; arguments: Record<string, unknown> } | undefined;
    assert.equal(unknownNext?.tool, 'ssh_connection');
    assert.deepEqual(unknownNext?.arguments?.['auth'], { type: 'interactivePassword' });
  } finally {
    await mismatchApp.close();
  }

  // 2) 跳板密钥撤销拒复 + 目录缓存超限游标可用 + 全局输出预算 64KiB（Task+Shell 共享）+ 传输长轮询唤醒
  const app = await createApp({
    SSH_MCP_TOOLSET: 'compact',
    SSH_MCP_KNOWN_HOSTS: knownHosts,
    SSH_MCP_DIR_CACHE_MAX_BYTES: '65536',
    SSH_MCP_TOTAL_OUTPUT_BUFFER_BYTES: '65536',
    SSH_MCP_TRANSFER_RATE_LIMIT_BPS: '65536',
  }, { desktopPromptAvailable: false });
  try {
    const jumpId = String(expectOk(await app.call('ssh_connection', {
      action: 'connect', host: '127.0.0.1', port: sshJump.port, username: 'tester',
      auth: { type: 'password', passwordEnv: PASSWORD_ENV },
    }))['connectionId']);
    const targetViaJump = String(expectOk(await app.call('ssh_connection', {
      action: 'connect', host: '127.0.0.1', port: sshTarget.port, username: 'tester',
      auth: { type: 'password', passwordEnv: PASSWORD_ENV },
      viaConnectionId: jumpId,
    }))['connectionId']);

    // 仅撤销跳板主机密钥（目标主机密钥仍受信任），尝试 reuseExisting 复用子连接必须拒绝！
    fs.writeFileSync(knownHosts, `@revoked ${sshJump.knownHostsLine()}\n${sshTarget.knownHostsLine()}\n`, 'utf8');
    expectErr(await app.call('ssh_connection', {
      action: 'connect', host: '127.0.0.1', port: sshTarget.port, username: 'tester',
      auth: { type: 'password', passwordEnv: PASSWORD_ENV },
      viaConnectionId: jumpId,
      reuseExisting: true,
    }), 'HOST_KEY_NOT_TRUSTED');
    // 恢复 known_hosts 以继续后续测试
    fs.writeFileSync(knownHosts, `${sshJump.knownHostsLine()}\n${sshTarget.knownHostsLine()}\n`, 'utf8');

    // 目录缓存超限（64 KiB）：需要分页时直接返回 LIMIT_EXCEEDED，绝不静默降级为不稳定 offset 分页，也不返回不可用 cursor
    expectErr(await app.call('sftp_browse', {
      action: 'list', connectionId: targetViaJump, remotePath: toRemotePath(overCapDir),
      remotePathStyle: REMOTE_STYLE, pageSize: 50,
    }), 'LIMIT_EXCEEDED');
    // 若 pageSize 覆盖全部条目（无需分页游标），仍可单页直接返回且 nextCursor=null
    const singlePage = expectOk(await app.call('sftp_browse', {
      action: 'list', connectionId: targetViaJump, remotePath: toRemotePath(overCapDir),
      remotePathStyle: REMOTE_STYLE, pageSize: 500,
    }));
    assert.equal(singlePage['totalEntries'], 400);
    assert.equal(singlePage['nextCursor'], null);
    const diagAfterDir = expectOk(await app.call('job_inspect', { action: 'diagnostics', summaryOnly: true }));
    assert.ok((diagAfterDir['dirCache'] as Record<string, number>)['estimatedBytes']! <= 65_536);

    // 全局输出内存预算 64 KiB：连续执行两个 128 KiB 输出任务 + 打开 PTY Shell，总占用严守 <= 65536
    expectOk(await app.call('ssh_exec', { connectionId: targetViaJump, command: 'test:flood', waitMs: 5_000, maxBytes: 4096 }));
    expectOk(await app.call('ssh_exec', { connectionId: targetViaJump, command: 'test:flood', waitMs: 5_000, maxBytes: 4096 }));
    const sh = expectOk(await app.call('ssh_shell', { action: 'open', connectionId: targetViaJump, quietMs: 150, timeoutMs: 3_000 }));
    const diagMem = expectOk(await app.call('job_inspect', { action: 'diagnostics', summaryOnly: true }));
    const outBytes = (diagMem['outputBuffers'] as Record<string, number>)['bytes']!;
    assert.ok(outBytes <= 65_536, `全局输出缓冲占用应 <= 65536，实际为 ${outBytes}`);
    expectOk(await app.call('ssh_shell', { action: 'close', shellId: String(sh['shellId']) }));

    // 传输长轮询：限速 64 KiB/s 上传 256 KiB（需 ~4s），waitMs=4000 应在进度变化后远早于 4000ms 被及时唤醒
    const started = expectOk(await app.call('sftp_transfer', {
      direction: 'upload',
      connectionId: targetViaJump,
      localPath: rateSrc,
      remotePath: toRemotePath(rateDst),
      remotePathStyle: REMOTE_STYLE,
      overwrite: true,
      waitMs: 0,
    }));
    const xId = String(started['transferId']);
    const t0 = Date.now();
    const polled = expectOk(await app.call('job_inspect', {
      action: 'status', jobId: xId, waitMs: 4_000,
    }));
    const elapsed = Date.now() - t0;
    assert.ok(elapsed < 2_500, `传输进度变化应及时唤醒长轮询，实际耗时 ${elapsed}ms`);
    assert.ok(polled['phase'] !== 'preparing' || (polled['bytesTransferred'] as number) > 0 || polled['state'] === 'completed');
    // 取消避免等待剩余传输
    await app.call('job_cancel', { jobId: xId });
  } finally {
    await app.close();
  }

  // 3) 活跃 SFTP 操作进行中，即使超过 SSH_MCP_IDLE_TIMEOUT_MS 也不得被 sweepIdle 提前断开连接
  const idleApp = await createApp({
    SSH_MCP_TOOLSET: 'compact',
    SSH_MCP_KNOWN_HOSTS: knownHosts,
    SSH_MCP_IDLE_TIMEOUT_MS: '1000',
    SSH_MCP_SFTP_IDLE_TIMEOUT_MS: '1000',
    SSH_MCP_READ_TEXT_TIMEOUT_MS: '2500',
  }, { desktopPromptAvailable: false });
  try {
    const connId = String(expectOk(await idleApp.call('ssh_connection', {
      action: 'connect', host: '127.0.0.1', port: sshTarget.port, username: 'tester',
      auth: { type: 'password', passwordEnv: PASSWORD_ENV },
    }))['connectionId']);
    // 发起一个持续 2.5s 的挂起 SFTP 读操作（远超 1s 的 idleTimeoutMs）
    const readRes = await idleApp.call('sftp_read_text', {
      connectionId: connId,
      remotePath: toRemotePath(slowLog),
      remotePathStyle: REMOTE_STYLE,
      mode: 'tail',
    });
    // 应按读取超时（TRANSFER_TIMEOUT）返回，而不是被空闲回收提前断开（CONNECTION_LOST）
    expectErr(readRes, 'TRANSFER_TIMEOUT');
    assert.equal(idleApp.built.manager.stateOf(connId), 'ready', '活跃 SFTP 操作期间连接不应被空闲回收断开');
  } finally {
    await idleApp.close();
  }
});

test('二轮回归 P1-01：跨批次/跨文件令牌拒绝、65MiB 同大小同mtime大文件内容变更拒绝、未核验直接确认拒绝与SHA-256一致自动恢复', async (t) => {
  process.env[PASSWORD_ENV] = PASSWORD;
  const dropFiles = new Set<string>();
  const ssh = await startTestSshServer({
    password: PASSWORD,
    renameWithoutReply: (newPath) => {
      const base = path.posix.basename(newPath.replaceAll('\\', '/'));
      if (dropFiles.has(base)) {
        dropFiles.delete(base);
        return true;
      }
      return false;
    },
  });
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ssh-mcp-r2-p101-'));
  const knownHosts = path.join(tmp, 'known_hosts');
  fs.writeFileSync(knownHosts, `${ssh.knownHostsLine()}\n`, 'utf8');

  const srcA = path.join(tmp, 'srcA');
  const dstA = path.join(tmp, 'dstA');
  const srcB = path.join(tmp, 'srcB');
  const dstB = path.join(tmp, 'dstB');
  const srcBig = path.join(tmp, 'srcBig');
  const dstBig = path.join(tmp, 'dstBig');
  for (const dir of [srcA, dstA, srcB, dstB, srcBig, dstBig]) fs.mkdirSync(dir);

  // 同批两文件 a.txt / b.txt + 跨批同内容文件，以及自动恢复测试文件 same.txt
  fs.writeFileSync(path.join(srcA, 'a.txt'), 'identical-source-content', 'utf8');
  fs.writeFileSync(path.join(srcA, 'b.txt'), 'identical-source-content', 'utf8');
  fs.writeFileSync(path.join(srcA, 'same.txt'), 'auto-recover-content', 'utf8');
  fs.writeFileSync(path.join(srcB, 'b.txt'), 'identical-source-content', 'utf8');

  // 65 MiB 大文件测试：源文件 16 字节，目标被外部修改为 65 MiB 后再原位改写 1 字节但保持相同大小与 mtime
  fs.writeFileSync(path.join(srcBig, 'huge.bin'), 'small-new-source', 'utf8');
  t.after(async () => {
    await ssh.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  });

  const app = await createApp({
    SSH_MCP_TOOLSET: 'full',
    SSH_MCP_KNOWN_HOSTS: knownHosts,
    SSH_MCP_TRANSFER_TIMEOUT_MS: '2000',
  });
  const waitBatch = async (batchId: string) => {
    let st: Record<string, unknown>;
    do {
      await new Promise((r) => setTimeout(r, 40));
      st = expectOk(await app.call('sftp_batch_status', { batchId, pageSize: 20 }));
    } while (st['state'] === 'running');
    return st;
  };
  try {
    const connId = String(expectOk(await app.call('ssh_connect', {
      host: '127.0.0.1', port: ssh.port, username: 'tester',
      auth: { type: 'password', passwordEnv: PASSWORD_ENV },
    }))['connectionId']);

    // 1) 批次 A：a.txt / b.txt / same.txt 全部触发发布回执丢失 -> unknown
    dropFiles.add('a.txt');
    dropFiles.add('b.txt');
    dropFiles.add('same.txt');
    const planA = expectOk(await app.call('sftp_batch_plan', {
      connectionId: connId, direction: 'upload', localRoot: srcA,
      remoteRoot: toRemotePath(dstA), remotePathStyle: REMOTE_STYLE, overwrite: true,
    }));
    const batchA = String(planA['batchId']);
    expectOk(await app.call('sftp_batch_start', { batchId: batchA }));
    await waitBatch(batchA);

    // 首次未核验直接提交伪造或裸确认 -> 必须拒绝
    expectErr(await app.call('sftp_batch_retry', {
      batchId: batchA, confirmUnknownFiles: ['a.txt'],
    }), 'RETRY_NOT_ALLOWED');
    expectErr(await app.call('sftp_batch_retry', {
      batchId: batchA, confirmUnknownFiles: [{ relativePath: 'a.txt', verificationToken: 'vt_forged' }],
    }), 'RETRY_NOT_ALLOWED');

    // 修改 dstA 的 a.txt 和 b.txt 为相同外部内容，保留 same.txt 与源文件一致
    fs.writeFileSync(path.join(dstA, 'a.txt'), 'external-same-payload', 'utf8');
    fs.writeFileSync(path.join(dstA, 'b.txt'), 'external-same-payload', 'utf8');

    // 普通重试：same.txt 自动恢复为 completed，a.txt / b.txt 保持 unknown 并签发各自独立 token
    expectOk(await app.call('sftp_batch_retry', { batchId: batchA }));
    const stA = await waitBatch(batchA);
    const filesA = new Map((stA['files'] as Array<Record<string, unknown>>).map((f) => [String(f['relativePath']), f]));
    assert.equal(filesA.get('same.txt')?.['state'], 'completed', '内容与预期 SHA-256 一致应自动恢复为 completed');
    assert.equal(filesA.get('a.txt')?.['state'], 'unknown');
    assert.equal(filesA.get('b.txt')?.['state'], 'unknown');
    const tokenAForA = String((filesA.get('a.txt')?.['unknownVerification'] as Record<string, unknown>)?.['verificationToken']);
    const tokenAForB = String((filesA.get('b.txt')?.['unknownVerification'] as Record<string, unknown>)?.['verificationToken']);
    assert.notEqual(tokenAForA, tokenAForB, '同内容不同文件必须签发不同 token');

    // 跨文件使用令牌（用 a.txt 的 token 确认 b.txt）必须拒绝
    expectErr(await app.call('sftp_batch_retry', {
      batchId: batchA, confirmUnknownFiles: [{ relativePath: 'b.txt', verificationToken: tokenAForA }],
    }), 'RETRY_NOT_ALLOWED');
    assert.equal(fs.readFileSync(path.join(dstA, 'b.txt'), 'utf8'), 'external-same-payload');

    // 2) 批次 B：同内容文件 b.txt，用批次 A 的令牌确认批次 B 必须拒绝
    dropFiles.add('b.txt');
    const planB = expectOk(await app.call('sftp_batch_plan', {
      connectionId: connId, direction: 'upload', localRoot: srcB,
      remoteRoot: toRemotePath(dstB), remotePathStyle: REMOTE_STYLE, overwrite: true,
    }));
    const batchB = String(planB['batchId']);
    expectOk(await app.call('sftp_batch_start', { batchId: batchB }));
    await waitBatch(batchB);
    fs.writeFileSync(path.join(dstB, 'b.txt'), 'external-same-payload', 'utf8');
    expectOk(await app.call('sftp_batch_retry', { batchId: batchB }));
    await waitBatch(batchB);

    expectErr(await app.call('sftp_batch_retry', {
      batchId: batchB, confirmUnknownFiles: [{ relativePath: 'b.txt', verificationToken: tokenAForB }],
    }), 'RETRY_NOT_ALLOWED');
    assert.equal(fs.readFileSync(path.join(dstB, 'b.txt'), 'utf8'), 'external-same-payload');
  } finally {
    await app.close();
  }

  // 3) 65 MiB 大文件（独立大超时预算，通过发布后立即断连模拟回执丢失）：同大小、同 mtime 原位改写 1 字节，旧令牌必须被拒绝（SOURCE_CHANGED）
  const bigApp = await createApp({
    SSH_MCP_TOOLSET: 'full',
    SSH_MCP_KNOWN_HOSTS: knownHosts,
    SSH_MCP_TRANSFER_TIMEOUT_MS: '30000',
  });
  const waitBigBatch = async (batchId: string) => {
    let st: Record<string, unknown>;
    do {
      await new Promise((r) => setTimeout(r, 50));
      st = expectOk(await bigApp.call('sftp_batch_status', { batchId, pageSize: 20 }));
    } while (st['state'] === 'running');
    return st;
  };
  try {
    const bigConn1 = String(expectOk(await bigApp.call('ssh_connect', {
      host: '127.0.0.1', port: ssh.port, username: 'tester',
      auth: { type: 'password', passwordEnv: PASSWORD_ENV },
    }))['connectionId']);

    dropFiles.add('huge.bin');
    const planBig = expectOk(await bigApp.call('sftp_batch_plan', {
      connectionId: bigConn1, direction: 'upload', localRoot: srcBig,
      remoteRoot: toRemotePath(dstBig), remotePathStyle: REMOTE_STYLE, overwrite: true,
    }));
    const batchBig = String(planBig['batchId']);
    const hugeTarget = path.join(dstBig, 'huge.bin');
    expectOk(await bigApp.call('sftp_batch_start', { batchId: batchBig }));
    // 等待远端 rename 实际落盘后立即断开连接，快速模拟发布回执丢失进入 unknown 状态
    const waitPublishedDeadline = Date.now() + 5_000;
    while (!fs.existsSync(hugeTarget) && Date.now() < waitPublishedDeadline) {
      await new Promise((r) => setTimeout(r, 20));
    }
    assert.equal(fs.existsSync(hugeTarget), true);
    expectOk(await bigApp.call('ssh_disconnect', { connectionId: bigConn1 }));
    const afterDrop = await waitBigBatch(batchBig);
    assert.equal(((afterDrop['files'] as Array<Record<string, unknown>>)[0])?.['state'], 'unknown');

    // 同目标重新建立连接
    const bigConn2 = String(expectOk(await bigApp.call('ssh_connect', {
      host: '127.0.0.1', port: ssh.port, username: 'tester',
      auth: { type: 'password', passwordEnv: PASSWORD_ENV },
    }))['connectionId']);

    const hugeSize = 65 * 1024 * 1024;
    // 用稀疏截断 + 末尾写入快速构造 65 MiB 文件
    const fd = fs.openSync(hugeTarget, 'w');
    fs.ftruncateSync(fd, hugeSize);
    fs.writeSync(fd, Buffer.from('V1'), 0, 2, hugeSize - 2);
    fs.closeSync(fd);
    const fixedTime = new Date('2026-12-12T00:00:00.000Z');
    fs.utimesSync(hugeTarget, fixedTime, fixedTime);

    // 核验 65 MiB 目标获取令牌
    expectOk(await bigApp.call('sftp_batch_retry', { batchId: batchBig, connectionId: bigConn2 }));
    const stBig1 = await waitBigBatch(batchBig);
    const bigFile1 = (stBig1['files'] as Array<Record<string, unknown>>)[0]!;
    const bigTokenV1 = String((bigFile1['unknownVerification'] as Record<string, unknown>)?.['verificationToken']);
    assert.ok(bigTokenV1.startsWith('vt_'));
    assert.equal(typeof (bigFile1['unknownVerification'] as Record<string, unknown>)?.['targetSha256'], 'string');

    // 原位改写 65 MiB 文件内容但保持大小和 mtime 完全不变！
    const fd2 = fs.openSync(hugeTarget, 'r+');
    fs.writeSync(fd2, Buffer.from('V2'), 0, 2, hugeSize - 2);
    fs.closeSync(fd2);
    fs.utimesSync(hugeTarget, fixedTime, fixedTime);

    // 使用旧令牌重传：必须检测到 SHA-256 变化并拒绝覆盖（SOURCE_CHANGED）
    expectOk(await bigApp.call('sftp_batch_retry', {
      batchId: batchBig, confirmUnknownFiles: [{ relativePath: 'huge.bin', verificationToken: bigTokenV1 }],
    }));
    const stBig2 = await waitBigBatch(batchBig);
    const bigFile2 = (stBig2['files'] as Array<Record<string, unknown>>)[0]!;
    assert.equal(bigFile2['state'], 'unknown');
    assert.equal((bigFile2['error'] as Record<string, unknown>)?.['code'], 'SOURCE_CHANGED');
    // 确认 65 MiB 文件未被覆盖
    assert.equal(fs.statSync(hugeTarget).size, hugeSize);
    const verifyBuf = Buffer.alloc(2);
    const fdCheck = fs.openSync(hugeTarget, 'r');
    fs.readSync(fdCheck, verifyBuf, 0, 2, hugeSize - 2);
    fs.closeSync(fdCheck);
    assert.equal(verifyBuf.toString('utf8'), 'V2');

    // 使用最新令牌则允许正常覆盖完成
    const bigTokenV2 = String((bigFile2['unknownVerification'] as Record<string, unknown>)?.['verificationToken']);
    assert.notEqual(bigTokenV2, bigTokenV1);
    expectOk(await bigApp.call('sftp_batch_retry', {
      batchId: batchBig, confirmUnknownFiles: [{ relativePath: 'huge.bin', verificationToken: bigTokenV2 }],
    }));
    const stBig3 = await waitBigBatch(batchBig);
    assert.equal(stBig3['state'], 'completed');
    assert.equal(stBig3['terminal'], true);
    assert.equal(stBig3['success'], true);
    assert.equal(stBig3['outcome'], 'succeeded');
    assert.equal(fs.readFileSync(hugeTarget, 'utf8'), 'small-new-source');
  } finally {
    await bigApp.close();
  }
});

test('二轮回归 P2-02 & P3-01：命令批次纳入全局输出内存预算（64KiB）并具备完整统一终态字段', async (t) => {
  process.env[PASSWORD_ENV] = PASSWORD;
  const ssh = await startTestSshServer({ password: PASSWORD, floodBytes: 128 * 1024 });
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ssh-mcp-r2-p202-'));
  const knownHosts = path.join(tmp, 'known_hosts');
  fs.writeFileSync(knownHosts, `${ssh.knownHostsLine()}\n`, 'utf8');
  t.after(async () => {
    await ssh.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  });

  const app = await createApp({
    SSH_MCP_TOOLSET: 'full',
    SSH_MCP_KNOWN_HOSTS: knownHosts,
    SSH_MCP_TOTAL_OUTPUT_BUFFER_BYTES: '65536',
  });
  try {
    const connId = String(expectOk(await app.call('ssh_connect', {
      host: '127.0.0.1', port: ssh.port, username: 'tester',
      auth: { type: 'password', passwordEnv: PASSWORD_ENV },
    }))['connectionId']);

    // 启动单命令批次，maxOutputBytesPerStream=262144，输出 128 KiB，预算 64 KiB
    const started = expectOk(await app.call('ssh_exec_batch_start', {
      connectionId: connId,
      maxOutputBytesPerStream: 262_144,
      steps: [{ id: 's1', command: 'test:flood', timeoutMs: 10_000, retry: 'never' }],
    }));
    // 运行中终态语义
    assert.equal(started['terminal'], false);
    assert.equal(started['success'], null);
    assert.equal(started['outcome'], 'unknown');
    assert.equal(started['retryable'], false);
    assert.equal(typeof started['durationMs'], 'number');

    const batchId = String(started['batchId']);
    let st: Record<string, unknown>;
    do {
      await new Promise((r) => setTimeout(r, 40));
      st = expectOk(await app.call('ssh_exec_batch_status', { batchId }));
    } while (st['state'] === 'running');

    // 完成后统一终态字段（全部成功）
    assert.equal(st['state'], 'completed');
    assert.equal(st['terminal'], true);
    assert.equal(st['success'], true);
    assert.equal(st['outcome'], 'succeeded');
    assert.equal(st['retryable'], false);
    assert.ok((st['durationMs'] as number) >= 0);

    // 验证实际保留输出严格 <= 65536 字节且报告 dataLost / droppedBytes / outputComplete=false
    const withOutputRes = await app.call('ssh_exec_batch_status', {
      batchId, stepId: 's1', stdoutAfterOffset: 0, maxBytes: 262_144, outputFormat: 'both',
    });
    const withOutput = expectOk(withOutputRes);
    const out = withOutput['output'] as {
      outputComplete: boolean;
      stdout: { text: string; fromOffset: number; nextOffset: number; droppedBytes: number; dataLost: boolean };
    };
    const retained = out.stdout.nextOffset - out.stdout.fromOffset;
    assert.ok(retained <= 65_536, `命令批次实际保留字节应 <= 65536，实际为 ${retained}`);
    assert.equal(out.stdout.dataLost, true);
    assert.ok(out.stdout.droppedBytes >= 65_536);
    assert.equal(out.outputComplete, false);
    assert.match(textOf(withOutputRes), /\[WARNING: Earlier stdout is unavailable\./);

    // 并发再启动第二个命令批次 + 长任务 + PTY，验证全局输出总保留字节始终 <= 65536
    const b2 = expectOk(await app.call('ssh_exec_batch_start', {
      connectionId: connId,
      maxOutputBytesPerStream: 262_144,
      steps: [
        { id: 's1', command: 'test:flood', timeoutMs: 10_000, retry: 'never' },
        { id: 's2', command: 'test:exit3', timeoutMs: 10_000, retry: 'never' },
      ],
    }));
    const b2Id = String(b2['batchId']);
    const t1 = expectOk(await app.call('ssh_exec_start', { connectionId: connId, command: 'test:flood', timeoutMs: 10_000 }));
    const sh1 = expectOk(await app.call('ssh_shell_open', { connectionId: connId, quietMs: 150, timeoutMs: 3_000 }));

    let st2: Record<string, unknown>;
    do {
      await new Promise((r) => setTimeout(r, 40));
      st2 = expectOk(await app.call('ssh_exec_batch_status', { batchId: b2Id }));
    } while (st2['state'] === 'running');
    // 部分失败批次统一语义：terminal=true, success=false, outcome='failed'
    assert.equal(st2['state'], 'completed_with_errors');
    assert.equal(st2['terminal'], true);
    assert.equal(st2['success'], false);
    assert.equal(st2['outcome'], 'failed');

    // 等待 t1 结束，再检查三者合计保留字节 <= 65536
    let tp: Record<string, unknown>;
    do {
      await new Promise((r) => setTimeout(r, 40));
      tp = expectOk(await app.call('ssh_task_poll', { taskId: String(t1['taskId']) }));
    } while (tp['state'] === 'running');

    const totalRetained =
      app.built.tasks.retainedOutputBytes() +
      app.built.shells.retainedOutputBytes() +
      (app.built.server ? 0 : 0);
    assert.ok(totalRetained <= 65_536, `Task+Shell 保留量应 <= 65536，实际 ${totalRetained}`);
    // 同时检查 b1 旧批次已被预算回收（保留量趋近 0）
    const st1After = expectOk(await app.call('ssh_exec_batch_status', {
      batchId, stepId: 's1', stdoutAfterOffset: 0, maxBytes: 262_144,
    }));
    const b1Out = (st1After['output'] as { stdout: { fromOffset: number; nextOffset: number } }).stdout;
    const b2OutRes = expectOk(await app.call('ssh_exec_batch_status', {
      batchId: b2Id, stepId: 's1', stdoutAfterOffset: 0, maxBytes: 262_144,
    }));
    const b2Out = (b2OutRes['output'] as { stdout: { fromOffset: number; nextOffset: number } }).stdout;
    const grandTotal = totalRetained + (b1Out.nextOffset - b1Out.fromOffset) + (b2Out.nextOffset - b2Out.fromOffset);
    assert.ok(grandTotal <= 65_536, `Task+Shell+CommandBatches 全局总保留量应 <= 65536，实际 ${grandTotal}`);

    await app.call('ssh_shell_close', { shellId: String(sh1['shellId']) });
  } finally {
    await app.close();
  }
});

test('收口回归：输出预算回收保留历史任务元信息且目录快照翻页刷新连接活跃时间', async (t) => {
  process.env[PASSWORD_ENV] = PASSWORD;
  const ssh = await startTestSshServer({ password: PASSWORD, floodBytes: 64 * 1024 });
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ssh-mcp-v3-polish-'));
  const knownHosts = path.join(tmp, 'known_hosts');
  fs.writeFileSync(knownHosts, `${ssh.knownHostsLine()}\n`, 'utf8');
  const dir = path.join(tmp, 'paged');
  fs.mkdirSync(dir);
  for (let i = 1; i <= 6; i += 1) {
    fs.writeFileSync(path.join(dir, `item-${i}.txt`), `v${i}`, 'utf8');
  }
  t.after(async () => {
    await ssh.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  });

  const app = await createApp({
    SSH_MCP_TOOLSET: 'compact',
    SSH_MCP_KNOWN_HOSTS: knownHosts,
    SSH_MCP_TOTAL_OUTPUT_BUFFER_BYTES: '65536',
    SSH_MCP_DIR_CACHE_TTL_MS: '30000',
  }, { desktopPromptAvailable: false });
  try {
    const connId = String(expectOk(await app.call('ssh_connection', {
      action: 'connect', host: '127.0.0.1', port: ssh.port, username: 'tester',
      auth: { type: 'password', passwordEnv: PASSWORD_ENV },
    }))['connectionId']);

    // 1) 执行两次 64 KiB 输出任务（全局预算 64 KiB）：第一个任务的输出缓冲被淘汰，但元数据仍可查询且明确报告 dataLost
    const first = expectOk(await app.call('ssh_exec', {
      connectionId: connId, command: 'test:flood', waitMs: 5_000, maxBytes: 1024,
    }));
    const firstId = String(first['taskId']);
    expectOk(await app.call('ssh_exec', {
      connectionId: connId, command: 'test:flood', waitMs: 5_000, maxBytes: 1024,
    }));
    assert.ok(app.built.tasks.retainedOutputBytes() <= 65_536);

    const evicted = expectOk(await app.call('job_inspect', {
      action: 'status', jobId: firstId, stdoutAfterOffset: 0, maxBytes: 1024,
    }));
    assert.equal(evicted['state'], 'completed');
    assert.equal(evicted['exitCode'], 0);
    assert.equal((evicted['stdout'] as Record<string, unknown>)['dataLost'], true);

    // 2) 目录快照缓存翻页应刷新连接活跃时间（避免长翻页被空闲回收）
    const p1 = expectOk(await app.call('sftp_browse', {
      action: 'list', connectionId: connId, remotePath: toRemotePath(dir), remotePathStyle: REMOTE_STYLE, pageSize: 2,
    }));
    const cursor = String(p1['nextCursor']);
    const beforeTouch = app.built.manager.get(connId).lastActivityAt;
    await new Promise((r) => setTimeout(r, 25));
    expectOk(await app.call('sftp_browse', {
      action: 'list', connectionId: connId, remotePath: toRemotePath(dir), remotePathStyle: REMOTE_STYLE, pageSize: 2, cursor,
    }));
    const afterTouch = app.built.manager.get(connId).lastActivityAt;
    assert.ok(afterTouch > beforeTouch, `目录缓存翻页应刷新 lastActivityAt（before=${beforeTouch}, after=${afterTouch}）`);
  } finally {
    await app.close();
  }
});

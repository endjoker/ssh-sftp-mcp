// 手动验证脚本：对真实 OpenSSH（例如 WSL 里的临时 sshd）跑完整链路。
//
// 用法（先 npm run build）：
//   E2E_HOST_KEY="ssh-ed25519 AAAA..." \
//   E2E_CLIENT_KEY_B64="$(base64 -w0 clientkey)" \
//   E2E_USERNAME=test E2E_PORT=2222 \
//   node scripts/e2e-real-openssh.mjs
//
// 验证点：真实 shell 执行、hardlink@openssh.com 原子不覆盖上传、posix-rename 覆盖、
// 本地硬链接发布、默认不覆盖、长任务取消语义、断开后拒绝操作。
import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { loadConfig } from '../dist/src/config.js';
import { createLogger } from '../dist/src/logger.js';
import { buildServer } from '../dist/src/server.js';

const HOST_KEY = process.env.E2E_HOST_KEY ?? '';
const CLIENT_KEY_B64 = process.env.E2E_CLIENT_KEY_B64 ?? '';
const USERNAME = process.env.E2E_USERNAME ?? 'test';
const PORT = Number(process.env.E2E_PORT ?? 2222);
const TEST_MIB = Number(process.env.E2E_FILE_MIB ?? 1);
let remoteDir;
let connectionId;

if (!HOST_KEY || !CLIENT_KEY_B64) {
  console.error('缺少 E2E_HOST_KEY / E2E_CLIENT_KEY_B64');
  process.exit(2);
}

if (!Number.isInteger(TEST_MIB) || TEST_MIB < 1 || TEST_MIB > 100) {
  throw new Error('E2E_FILE_MIB 必须是 1 到 100 之间的整数');
}

const work = fs.mkdtempSync(path.join(os.tmpdir(), 'ssh-mcp-e2e-'));
const knownHosts = path.join(work, 'known_hosts');
fs.writeFileSync(knownHosts, `[127.0.0.1]:${PORT} ${HOST_KEY}\n`, 'utf8');
const clientKeyPath = path.join(work, 'id_client');
fs.writeFileSync(clientKeyPath, Buffer.from(CLIENT_KEY_B64, 'base64'), { mode: 0o600 });

const config = loadConfig({
  ...process.env,
  SSH_MCP_TOOLSET: 'full',
  SSH_MCP_KNOWN_HOSTS: knownHosts,
  SSH_MCP_LOG_LEVEL: 'silent',
  SSH_MCP_TRANSFER_TIMEOUT_MS: '60000',
});
const built = buildServer({ config, logger: createLogger('silent') });
const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
await built.server.connect(serverTransport);
const client = new Client({ name: 'e2e', version: '1.0.0' });
await client.connect(clientTransport);

const call = (name, args, timeout = 5000) => client.callTool({ name, arguments: args }, undefined, { timeout });
const ok = (result, label) => {
  if (result.isError) throw new Error(`${label} 失败：${result.content?.[0]?.text}`);
  return result.structuredContent;
};
const fail = (result, label, code) => {
  if (!result.isError) throw new Error(`${label} 本应失败但成功了`);
  const text = result.content?.[0]?.text ?? '';
  if (!text.includes(code)) throw new Error(`${label} 期望 ${code}，实际：${text}`);
};

const delay = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
async function waitTransfer(transferId, predicate = (status) => status.endedAt !== null) {
  const deadline = Date.now() + 65_000;
  while (Date.now() < deadline) {
    const status = ok(await call('sftp_transfer_status', { transferId }), '查询传输');
    if (predicate(status)) return status;
    await delay(50);
  }
  throw new Error('等待传输状态超时');
}

async function removeRemoteDir() {
  if (!remoteDir) return;
  const cleanup = ok(await call('ssh_exec', { connectionId, command: "rm -f '" + remoteDir + "/payload.bin' && rmdir '" + remoteDir + "'" }), '清理测试目录');
  assert.equal(cleanup.exitCode, 0, '远端测试目录未清理');
  remoteDir = undefined;
}

const passed = [];
const check = (label) => {
  passed.push(label);
  console.log(`PASS ${label}`);
};

try {
  const conn = ok(
    await call('ssh_connect', {
      host: '127.0.0.1',
      port: PORT,
      username: USERNAME,
      auth: { type: 'keyPath', keyPath: clientKeyPath },
    }),
    'ssh_connect',
  );
  connectionId = conn.connectionId;
  check(`连接真实 OpenSSH（${conn.serverFingerprint}）`);

  const exec = ok(
    await call('ssh_exec', { connectionId, command: 'uname -s && echo REAL-OPENSSH-OK', outputFormat: 'structured' }),
    'ssh_exec',
  );
  if (!String(exec.stdout).includes('REAL-OPENSSH-OK')) throw new Error('未收到预期输出');
  if (exec.exitCode !== 0) throw new Error(`exitCode=${exec.exitCode}`);
  check('真实 shell 执行与退出码');

  const createdDir = ok(await call('ssh_exec', {
    connectionId, command: 'mktemp -d /tmp/ssh-mcp-e2e.XXXXXXXX', outputFormat: 'structured',
  }), '创建临时测试目录');
  if (createdDir.exitCode !== 0 || !/^\/tmp\/ssh-mcp-e2e\.[a-zA-Z0-9]{8}\n?$/.test(createdDir.stdout)) {
    throw new Error('创建远端临时目录失败');
  }
  remoteDir = createdDir.stdout.trim();
  const src = path.join(work, 'payload.bin');
  const payload = randomBytes(TEST_MIB * 1024 * 1024);
  const expectedSha256 = createHash('sha256').update(payload).digest('hex');
  fs.writeFileSync(src, payload);
  const remotePath = remoteDir + '/payload.bin';

  const startedUpload = ok(await call('sftp_upload_start', {
    connectionId, localPath: src, remotePath, expectedSha256, verifyAfterWrite: true,
  }, 2000), '启动后台上传');
  const uploadStatus = await waitTransfer(startedUpload.transferId);
  assert.equal(uploadStatus.state, 'completed', JSON.stringify(uploadStatus));
  assert.equal(uploadStatus.result.atomicPublish, true);
  assert.equal(uploadStatus.result.verified, true);
  assert.equal(uploadStatus.result.expectedSha256Matched, true);
  assert.equal(uploadStatus.result.tempCleaned, true);
  check('后台上传 ' + TEST_MIB + ' MiB，原子不覆盖与发布前回读（' + uploadStatus.result.durationMs + ' ms）');

  fail(await call('sftp_upload', { connectionId, localPath: src, remotePath }), '重复上传', 'FILE_EXISTS');
  check('默认上传：目标已存在返回 FILE_EXISTS');

  const localDownload = path.join(work, 'downloaded.bin');
  const startedDownload = ok(await call('sftp_download_start', {
    connectionId, remotePath, localPath: localDownload, expectedSha256,
  }, 2000), '启动后台下载');
  const downloadStatus = await waitTransfer(startedDownload.transferId);
  assert.equal(downloadStatus.state, 'completed', JSON.stringify(downloadStatus));
  const downloaded = downloadStatus.result;
  assert.equal(downloaded.expectedSha256Matched, true);
  if (downloaded.atomicPublish !== true) throw new Error('本地发布应使用硬链接原子不覆盖');
  if (!fs.readFileSync(localDownload).equals(payload)) throw new Error('下载内容不一致');
  check('后台下载 ' + TEST_MIB + ' MiB，单遍 SHA-256 与本地原子发布（' + downloaded.durationMs + ' ms）');

  fail(
    await call('sftp_download', { connectionId, remotePath, localPath: localDownload }),
    '重复下载',
    'FILE_EXISTS',
  );
  check('默认下载：目标已存在返回 FILE_EXISTS');

  const listed = ok(await call('sftp_list', { connectionId, remotePath: remoteDir }), 'sftp_list');
  if (!listed.entries.some((entry) => entry.name === 'payload.bin')) throw new Error('列表缺文件');
  check('远端目录列举');

  const started = ok(await call('ssh_exec_start', { connectionId, command: 'sleep 3; echo done' }), '任务启动');
  await new Promise((resolve) => setTimeout(resolve, 300));
  const cancelled = ok(await call('ssh_task_cancel', { taskId: started.taskId }), '任务取消');
  if (cancelled.cancelRequested !== true) throw new Error('cancelRequested 应为 true');
  check(`长任务取消（channelCloseConfirmed=${cancelled.channelCloseConfirmed}, state=${cancelled.state}）`);

  // 取消不保证远端进程终止；等到远端命令自行结束，任务应落到终态且不悬挂。
  let finalState = cancelled.state;
  const deadline = Date.now() + 15_000;
  while (Date.now() < deadline && ['running', 'cancel_requested'].includes(finalState)) {
    await new Promise((resolve) => setTimeout(resolve, 500));
    finalState = ok(await call('ssh_task_poll', { taskId: started.taskId }), '任务轮询').state;
  }
  if (['running', 'cancel_requested'].includes(finalState)) {
    throw new Error(`任务未在预期时间内进入终态：${finalState}`);
  }
  check(`取消后任务最终状态：${finalState}`);

  if (config.transferRateLimitBps > 0 && payload.length / config.transferRateLimitBps >= 2) {
    const cancelPath = path.join(work, 'cancelled-download.bin');
    const downloadArgs = { connectionId, remotePath, localPath: cancelPath };
    const pending = ok(await call('sftp_download_start', downloadArgs), '启动待取消下载');
    await waitTransfer(pending.transferId, (status) => status.bytesTransferred > 0);
    ok(await call('sftp_transfer_cancel', { transferId: pending.transferId }), '取消后台下载');
    assert.equal((await waitTransfer(pending.transferId)).state, 'cancelled');
    assert.equal(fs.existsSync(cancelPath), false);
    await assert.rejects(call('sftp_download', downloadArgs, 100), /Request timed out/);
    const recent = ok(await call('sftp_transfer_list', {}), '查询同步下载状态');
    assert.equal((await waitTransfer(recent.transfers[0].transferId)).state, 'cancelled');
    assert.equal(fs.existsSync(cancelPath), false);
    check('后台传输取消和同步请求超时均清理临时文件');
  }

  // 覆盖语义用小文件验证，保持单次同步调用短小。
  const replacement = path.join(work, 'replacement.bin');
  fs.writeFileSync(replacement, payload.subarray(0, 4096));
  const replaced = ok(await call('sftp_upload', { connectionId, localPath: replacement, remotePath, overwrite: true }), '覆盖上传');
  assert.equal(replaced.atomicPublish, true);
  if (replaced.overwritten !== true) throw new Error('overwrite=true 未替换');
  check(`显式覆盖上传（atomicPublish=${replaced.atomicPublish}）`);

  await removeRemoteDir();
  await call('ssh_disconnect', { connectionId });
  fail(await call('ssh_exec', { connectionId, command: 'true' }), '断开后执行', 'CONNECTION_NOT_FOUND');
  check('断开后拒绝新操作');

  console.log(`\n全部通过：${passed.length} 项`);
} finally {
  await removeRemoteDir().catch((error) => console.error(error.message));
  await client.close();
  await built.shutdown();
  fs.rmSync(work, { recursive: true, force: true });
}
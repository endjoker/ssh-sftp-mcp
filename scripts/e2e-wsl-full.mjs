// 全量功能验收：通过 MCP stdio 启动本服务，以 WSL Ubuntu 的 sshd 为目标。
//
// 运行（先 npm run build）：
//   E2E_KEY_PATH="$HOME/.ssh/id_ed25519" \
//   E2E_USERNAME=test E2E_HOST=127.0.0.1 E2E_PORT=22 \
//   node scripts/e2e-wsl-full.mjs
//
// 验证工具发现（34 个工具），并覆盖连接/交互登录查询取消/命令/长任务/PTY 交互式 Shell/命令批次、
// SFTP 列表/stat/读日志、同步与后台传输、目录批量预览/执行/重试/取消/丢弃、诊断与断连统计，
// 以及 known_hosts 拒连、输入校验和 UTF-8 字节游标。
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

const ROOT = path.resolve(new URL('..', import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1'));
const ENTRY = process.env.E2E_ENTRY ?? path.join(ROOT, 'dist', 'src', 'index.js');
const KEY_PATH = process.env.E2E_KEY_PATH ?? path.join(os.homedir(), '.ssh', 'id_ed25519');
const KNOWN_HOSTS = process.env.E2E_KNOWN_HOSTS ?? path.join(os.homedir(), '.ssh', 'known_hosts');
const HOST = process.env.E2E_HOST ?? '127.0.0.1';
const PORT = Number(process.env.E2E_PORT ?? 22);
const USERNAME = process.env.E2E_USERNAME ?? 'test';
const EXPECTED_FINGERPRINT = process.env.E2E_FINGERPRINT ?? '';
const RATE_LIMIT_BPS = Number(process.env.E2E_RATE_LIMIT_BPS ?? 524_288);

const delay = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const envOf = (overrides = {}) => Object.fromEntries(
  Object.entries({ ...process.env, ...overrides }).filter(([, value]) => typeof value === 'string'),
);

async function withClient(envOverrides, body) {
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [ENTRY],
    env: envOf({
      SSH_MCP_TOOLSET: 'full',
      SSH_MCP_KNOWN_HOSTS: KNOWN_HOSTS,
      SSH_MCP_LOG_LEVEL: 'silent',
      SSH_MCP_TRANSFER_RATE_LIMIT_BPS: String(RATE_LIMIT_BPS),
      ...envOverrides,
    }),
    stderr: 'pipe',
  });
  let stderr = '';
  transport.stderr?.on('data', (chunk) => { stderr += String(chunk); });
  const client = new Client({ name: 'ssh-sftp-mcp-wsl-e2e', version: '1.0.0' });
  try {
    await client.connect(transport);
    const call = (name, args = {}, timeout = 20_000) =>
      client.callTool({ name, arguments: args }, undefined, { timeout });
    return await body(client, call);
  } catch (error) {
    if (stderr.trim() !== '') process.stderr.write(`\n[server stderr]\n${stderr}\n`);
    throw error;
  } finally {
    await client.close().catch(() => undefined);
  }
}

function textOf(result) {
  return result.content?.find((item) => item.type === 'text')?.text ?? '';
}
function ok(result, label) {
  if (result.isError) throw new Error(`${label} 失败：${textOf(result)}`);
  assert.ok(result.structuredContent, `${label} 缺少 structuredContent`);
  return result.structuredContent;
}
function expectError(result, label, code) {
  assert.equal(result.isError, true, `${label} 本应失败：${JSON.stringify(result.structuredContent)}`);
  assert.match(textOf(result), new RegExp(code), `${label} 期望 ${code}，实际：${textOf(result)}`);
}
const check = (label) => console.log(`PASS ${label}`);

async function pollTask(call, taskId, predicate = (summary) => summary.state !== 'running' && summary.state !== 'cancel_requested') {
  const deadline = Date.now() + 30_000;
  let last;
  while (Date.now() < deadline) {
    last = ok(await call('ssh_task_poll', { taskId, outputFormat: 'structured', maxBytes: 65_536 }), 'ssh_task_poll');
    if (await predicate(last)) return last;
    await delay(50);
  }
  throw new Error(`任务未进入预期状态：${JSON.stringify(last)}`);
}

async function pollTransfer(call, transferId, predicate = (status) => status.endedAt !== null) {
  const deadline = Date.now() + 40_000;
  let last;
  while (Date.now() < deadline) {
    last = ok(await call('sftp_transfer_status', { transferId }), 'sftp_transfer_status');
    if (await predicate(last)) return last;
    await delay(50);
  }
  throw new Error(`传输未进入预期状态：${JSON.stringify(last)}`);
}

async function pollBatch(call, batchId, predicate) {
  const deadline = Date.now() + 60_000;
  let last;
  while (Date.now() < deadline) {
    last = ok(await call('sftp_batch_status', { batchId, pageSize: 100 }), 'sftp_batch_status');
    if (await predicate(last)) return last;
    await delay(50);
  }
  throw new Error(`批量任务未进入预期状态：${JSON.stringify(last)}`);
}

async function pollCommandBatch(call, batchId, predicate) {
  const deadline = Date.now() + 30_000;
  let last;
  while (Date.now() < deadline) {
    last = ok(await call('ssh_exec_batch_status', { batchId }), 'ssh_exec_batch_status');
    if (await predicate(last)) return last;
    await delay(50);
  }
  throw new Error(`命令批次未进入预期状态：${JSON.stringify(last)}`);
}

const toRemote = (value) => value.split(path.sep).join('/');

async function main() {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ssh-mcp-wsl-e2e-'));
  const remoteRoots = [];
  let connectionId;
  let clientRef;

  try {
    await withClient({}, async (client, call) => {
      clientRef = client;

      // ---- 服务元数据 ----
      const info = client.getServerVersion();
      assert.equal(info?.name, 'ssh-sftp-mcp');
      assert.match(client.getInstructions() ?? '', /ssh_exec_start/);
      const listedTools = await client.listTools();
      const toolNames = listedTools.tools.map((tool) => tool.name);
      assert.equal(toolNames.length, 34, `工具数量应为 34，实际 ${toolNames.length}`);
      for (const required of ['ssh_shell_open', 'ssh_shell_send', 'ssh_shell_read', 'ssh_shell_close', 'ssh_connect_status', 'ssh_connect_cancel']) {
        assert.ok(toolNames.includes(required), `缺少工具 ${required}`);
      }
      assert.ok(listedTools.tools.every((tool) => typeof tool.title === 'string' && tool.title.length > 0),
        '每个工具都应有标题');
      assert.ok(listedTools.tools.every((tool) => tool.description && tool.description.length > 20));
      check('服务器初始化、instructions、34 个工具与标题');

      const missingRequest = { requestId: 'req_' + '0'.repeat(32) };
      expectError(await call('ssh_connect_status', missingRequest), '未知交互请求查询', 'CONNECT_REQUEST_NOT_FOUND');
      expectError(await call('ssh_connect_cancel', missingRequest), '未知交互请求取消', 'CONNECT_REQUEST_NOT_FOUND');
      check('交互式连接状态查询与取消工具');

      // ---- 连接与校验 ----
      const connected = ok(await call('ssh_connect', {
        host: HOST, port: PORT, username: USERNAME,
        auth: { type: 'keyPath', keyPath: KEY_PATH },
      }), 'ssh_connect');
      connectionId = connected.connectionId;
      assert.equal(connected.state, 'ready');
      assert.equal(connected.authType, 'keyPath');
      if (EXPECTED_FINGERPRINT) assert.equal(connected.serverFingerprint, EXPECTED_FINGERPRINT);
      else assert.match(connected.serverFingerprint, /^SHA256:/);
      check(`keyPath 连接 WSL OpenSSH（${connected.serverFingerprint}）`);

      const connectionList = ok(await call('ssh_connection_list', {}), 'ssh_connection_list');
      assert.ok(connectionList.connections.some((item) => item.connectionId === connectionId));
      assert.equal(JSON.stringify(connectionList).includes('PRIVATE KEY'), false);
      check('连接列表与凭据不泄露');

      expectError(await call('ssh_connect', {
        host: HOST, port: PORT, username: USERNAME,
        auth: { type: 'keyPath', keyPath: path.join(tmp, 'missing-key') },
      }), '缺失私钥', 'AUTH_FAILED');
      check('缺失私钥明确失败');

      // ---- 短命令 ----
      const structured = ok(await call('ssh_exec', {
        connectionId, command: "printf 'out-line\\n'; printf 'err-line\\n' >&2", outputFormat: 'structured',
      }), 'ssh_exec structured');
      assert.equal(structured.stdout, 'out-line\n');
      assert.equal(structured.stderr, 'err-line\n');
      assert.equal(structured.exitCode, 0);
      assert.equal(structured.outcome, 'succeeded');

      const failed = ok(await call('ssh_exec', {
        connectionId, command: 'exit 7', outputFormat: 'structured',
      }), 'ssh_exec exit 7');
      assert.equal(failed.exitCode, 7);
      assert.equal(failed.outcome, 'failed');

      const unicode = ok(await call('ssh_exec', {
        connectionId, command: "printf '你好😀\\n'", outputFormat: 'both',
      }), 'ssh_exec UTF-8');
      assert.equal(unicode.stdout, '你好😀\n');

      const timedOut = ok(await call('ssh_exec', {
        connectionId, command: 'sleep 2', timeoutMs: 1000, outputFormat: 'structured',
      }), 'ssh_exec timeout');
      assert.equal(timedOut.timedOut, true);
      // 关闭请求后远端可能恰好结束并回传 exit-status；保留可靠结果，但仍报告超时。
      assert.ok(timedOut.exitCode === null || timedOut.exitCode === 0);
      assert.ok(Number(timedOut.durationMs) < 5000);

      const flood = ok(await call('ssh_exec', {
        connectionId, command: "yes A | head -c 1200000", outputFormat: 'structured',
      }, 30_000), 'ssh_exec truncation');
      assert.equal(flood.truncated, true);
      assert.equal(flood.stdoutBytes, 1_048_576);

      const textMode = await call('ssh_exec', {
        connectionId, command: 'echo text-mode', outputFormat: 'text',
      });
      assert.equal(ok(textMode, 'ssh_exec text')['stdout'], undefined);
      assert.match(textOf(textMode), /text-mode/);

      expectError(await call('ssh_exec', {
        connectionId, command: 'true', retryPolicy: 'idempotent-once',
      }), '旧 retryPolicy', 'Input validation error.*retryPolicy');
      check('ssh_exec：stdout/stderr/退出码/UTF-8/超时/截断/text 模式/旧参数拒绝');

      // ---- 长任务 ----
      const task = ok(await call('ssh_exec_start', {
        connectionId, command: 'for i in 1 2 3 4 5; do echo line-$i; sleep 0.1; done',
      }), 'ssh_exec_start');
      let stdoutOffset = 0;
      let stderrOffset = 0;
      let collected = '';
      let taskState = 'running';
      for (let attempt = 0; attempt < 200 && taskState !== 'completed'; attempt += 1) {
        const polled = ok(await call('ssh_task_poll', {
          taskId: task.taskId, stdoutAfterOffset: stdoutOffset, stderrAfterOffset: stderrOffset,
          maxBytes: 1024, outputFormat: 'structured',
        }), 'ssh_task_poll');
        taskState = polled.state;
        assert.ok(polled.stdout.nextOffset >= stdoutOffset, 'stdout 游标必须单调');
        stdoutOffset = polled.stdout.nextOffset;
        stderrOffset = polled.stderr.nextOffset;
        collected += polled.stdout.text;
        if (taskState === 'running') await delay(20);
      }
      assert.equal(taskState, 'completed');
      assert.equal(collected.trimEnd().split('\n').length, 5);
      assert.deepEqual(collected.trimEnd().split('\n'), ['line-1', 'line-2', 'line-3', 'line-4', 'line-5']);

      const longTask = ok(await call('ssh_exec_start', { connectionId, command: 'sleep 30' }), 'ssh_exec_start slow');
      await delay(200);
      const cancelResult = ok(await call('ssh_task_cancel', { taskId: longTask.taskId }), 'ssh_task_cancel');
      assert.equal(cancelResult.cancelRequested, true);
      const cancelledTask = await pollTask(call, longTask.taskId);
      assert.ok(['channel_closed', 'completed', 'cancel_requested'].includes(cancelledTask.state));
      assert.match(String(cancelledTask.note ?? ''), /未确认|无法确认|关闭/);
      check('长任务：增量轮询、UTF-8 输出、取消与终态');

      // ---- PTY 交互式 Shell ----
      const ptyOpened = ok(await call('ssh_shell_open', {
        connectionId,
        cols: 120,
        rows: 40,
        stripAnsi: true,
        quietMs: 300,
        timeoutMs: 5_000,
      }), 'ssh_shell_open');
      const shellId = ptyOpened.shellId;
      assert.equal(ptyOpened.state, 'running');
      assert.ok(Number(ptyOpened.nextOffset) >= 0);

      const ptyFirst = ok(await call('ssh_shell_send', {
        shellId,
        input: 'E2E_PTY_VAL=ok34; printf "__PTY_SUM=%s__\\n" "$((19+15))"',
        waitForRegex: '__PTY_SUM=34__',
        timeoutMs: 5_000,
        outputFormat: 'structured',
      }), 'ssh_shell_send first');
      assert.equal(ptyFirst.matched, true);
      assert.match(ptyFirst.output, /__PTY_SUM=34__/);

      const ptySecond = ok(await call('ssh_shell_send', {
        shellId,
        input: 'printf "__PTY_VAR=%s__\\n" "$E2E_PTY_VAL"',
        waitForRegex: '__PTY_VAR=ok34__',
        timeoutMs: 5_000,
        outputFormat: 'structured',
      }), 'ssh_shell_send second');
      assert.equal(ptySecond.matched, true);
      assert.match(ptySecond.output, /__PTY_VAR=ok34__/);

      const ptyRead = ok(await call('ssh_shell_read', {
        shellId,
        afterOffset: Number(ptyOpened.nextOffset),
        maxBytes: 65_536,
        outputFormat: 'structured',
      }), 'ssh_shell_read');
      assert.match(ptyRead.output, /__PTY_SUM=34__/);
      assert.match(ptyRead.output, /__PTY_VAR=ok34__/);
      assert.equal(ptyRead.output.includes('\x1b['), false);

      const ptyClosed = ok(await call('ssh_shell_close', { shellId }), 'ssh_shell_close');
      assert.equal(ptyClosed.state, 'closed');
      assert.equal(ptyClosed.channelCloseConfirmed, true);
      check('PTY 交互式 Shell：打开/会话上下文发送/偏移读取/关闭释放');

      // ---- 命令批次 ----
      const commandBatch = ok(await call('ssh_exec_batch_start', {
        connectionId,
        steps: [
          { id: 'one', command: 'echo batch-one' },
          { id: 'two', command: 'exit 9' },
          { id: 'three', command: 'echo never' },
        ],
        stopOnError: true,
      }), 'ssh_exec_batch_start');
      const batchDone = await pollCommandBatch(call, commandBatch.batchId,
        (snapshot) => snapshot.state !== 'running');
      assert.equal(batchDone.state, 'completed_with_errors');
      assert.deepEqual(batchDone.steps.map((step) => step.state), ['succeeded', 'failed', 'blocked']);
      assert.equal(batchDone.steps[1].exitCode, 9);

      const batchText = await call('ssh_exec_batch_status', {
        batchId: commandBatch.batchId, stepId: 'one', outputFormat: 'text', maxBytes: 4096,
      });
      const batchTextOutput = ok(batchText, 'ssh_exec_batch_status text').output;
      assert.equal(batchTextOutput.stdout.text, undefined);
      assert.match(textOf(batchText), /batch-one/);

      const retryBatch = ok(await call('ssh_exec_batch_start', {
        connectionId,
        steps: [
          { id: 'first', command: 'false' },
          { id: 'second', command: 'echo retried-step' },
        ],
        stopOnError: true,
      }), 'ssh_exec_batch_start retry');
      const blocked = await pollCommandBatch(call, retryBatch.batchId, (snapshot) => snapshot.state !== 'running');
      assert.deepEqual(blocked.steps.map((step) => step.state), ['failed', 'blocked']);
      expectError(await call('ssh_exec_batch_retry', {
        batchId: retryBatch.batchId, stepIds: ['first'],
      }), '重放已退出步骤', 'RETRY_NOT_ALLOWED');
      const resumed = ok(await call('ssh_exec_batch_retry', {
        batchId: retryBatch.batchId, stepIds: ['second'],
      }), 'ssh_exec_batch_retry');
      const resumedDone = await pollCommandBatch(call, retryBatch.batchId, (snapshot) => snapshot.state !== 'running');
      assert.deepEqual(resumedDone.steps.map((step) => step.state), ['failed', 'succeeded']);
      assert.equal(resumedDone.steps[1].attempt, 1);

      const cancelBatch = ok(await call('ssh_exec_batch_start', {
        connectionId,
        steps: [
          { id: 'slow', command: 'sleep 30' },
          { id: 'after', command: 'echo after' },
        ],
        stopOnError: false,
      }), 'ssh_exec_batch_start cancel');
      await delay(300);
      ok(await call('ssh_exec_batch_cancel', { batchId: cancelBatch.batchId }), 'ssh_exec_batch_cancel');
      const cancelledBatch = await pollCommandBatch(call, cancelBatch.batchId,
        (snapshot) => ['cancelled', 'unknown_after_disconnect'].includes(snapshot.state));
      assert.equal(cancelledBatch.state, 'cancelled');
      assert.deepEqual(cancelledBatch.steps.map((step) => step.state), ['cancelled', 'blocked']);

      expectError(await call('ssh_exec_batch_start', {
        connectionId, name: '   ', steps: [{ id: 'x', command: 'true' }],
      }), '空白批次名', 'Input validation error');
      check('命令批次：顺序执行、退出码、text 输出、blocked 重试、取消与名称校验');

      // ---- 远端临时目录 ----
      const created = ok(await call('ssh_exec', {
        connectionId, command: 'mktemp -d /tmp/ssh-mcp-wsl-e2e.XXXXXXXX', outputFormat: 'structured',
      }), '创建远端目录');
      assert.equal(created.exitCode, 0);
      const remoteDir = created.stdout.trim();
      remoteRoots.push(remoteDir);
      assert.match(remoteDir, /^\/tmp\/ssh-mcp-wsl-e2e\.[A-Za-z0-9]+$/);

      // ---- SFTP 基础 ----
      const localText = path.join(tmp, 'small.txt');
      fs.writeFileSync(localText, 'hello-sftp\n');
      const remoteText = `${remoteDir}/small.txt`;
      const uploaded = ok(await call('sftp_upload', {
        connectionId, localPath: localText, remotePath: remoteText,
      }), 'sftp_upload');
      assert.equal(uploaded.bytes, Buffer.byteLength('hello-sftp\n'));
      assert.equal(uploaded.atomicPublish, true);
      const remoteHash = ok(await call('ssh_exec', {
        connectionId, command: `sha256sum '${remoteText}'`, outputFormat: 'structured',
      }), '远端 sha256');
      assert.match(String(remoteHash.stdout), /^[0-9a-f]{64}/);

      expectError(await call('sftp_upload', {
        connectionId, localPath: localText, remotePath: remoteText,
      }), '默认不覆盖上传', 'FILE_EXISTS');

      fs.writeFileSync(localText, 'hello-sftp-v2\n');
      const overwritten = ok(await call('sftp_upload', {
        connectionId, localPath: localText, remotePath: remoteText, overwrite: true, verifyAfterWrite: true,
      }), 'sftp_upload overwrite');
      assert.equal(overwritten.overwritten, true);
      assert.equal(overwritten.verified, true);
      const remoteContent = ok(await call('sftp_read_text', {
        connectionId, remotePath: remoteText, mode: 'tail', length: 256, outputFormat: 'structured',
      }), '确认覆盖内容');
      assert.equal(remoteContent.content, 'hello-sftp-v2\n');
      check('sftp_upload：原子发布、默认不覆盖、覆盖与回读校验');

      const listing = ok(await call('sftp_list', {
        connectionId, remotePath: remoteDir, pageSize: 1,
      }), 'sftp_list');
      assert.equal(listing.entries.length, 1);
      assert.equal(listing.totalEntries, 1);
      assert.equal(listing.nextCursor, null);

      const statFile = ok(await call('sftp_stat', {
        connectionId, remotePath: remoteText,
      }), 'sftp_stat file');
      assert.equal(statFile.type, 'file');
      assert.equal(statFile.size, Buffer.byteLength('hello-sftp-v2\n'));

      const statDir = ok(await call('sftp_stat', {
        connectionId, remotePath: remoteDir,
      }), 'sftp_stat dir');
      assert.equal(statDir.type, 'directory');

      ok(await call('ssh_exec', {
        connectionId, command: `ln -s '${remoteText}' '${remoteDir}/link.txt'`, outputFormat: 'structured',
      }), '创建符号链接');
      const linkStat = ok(await call('sftp_stat', {
        connectionId, remotePath: `${remoteDir}/link.txt`,
      }), 'sftp_stat link');
      assert.equal(linkStat.type, 'symlink');
      assert.equal(linkStat.linkTarget, remoteText);
      const followed = ok(await call('sftp_stat', {
        connectionId, remotePath: `${remoteDir}/link.txt`, followSymlink: true,
      }), 'sftp_stat followed');
      assert.equal(followed.type, 'file');
      assert.equal(followed.followedSymlink, true);
      check('sftp_list 分页、sftp_stat 文件/目录/符号链接');

      // ---- 日志读取与 UTF-8 游标 ----
      const unicodeText = '前😀中\n'.repeat(200);
      const unicodeLocal = path.join(tmp, 'unicode.log');
      fs.writeFileSync(unicodeLocal, unicodeText);
      ok(await call('sftp_upload', {
        connectionId, localPath: unicodeLocal, remotePath: `${remoteDir}/unicode.log`,
      }), '上传 UTF-8 文件');

      let cursor = 0;
      let collectedUnicode = '';
      for (let page = 0; ; page += 1) {
        assert.ok(page < 100, 'UTF-8 翻页必须结束');
        const chunk = ok(await call('sftp_read_text', {
          connectionId, remotePath: `${remoteDir}/unicode.log`, mode: 'range', offset: cursor, length: 256,
          outputFormat: 'structured',
        }), 'sftp_read_text range');
        collectedUnicode += chunk.content;
        assert.ok(chunk.nextOffset > cursor || chunk.eof === true, '游标必须推进');
        cursor = chunk.nextOffset;
        if (chunk.eof) break;
      }
      assert.equal(collectedUnicode, unicodeText);
      assert.doesNotMatch(collectedUnicode, /\uFFFD/);

      const middle = ok(await call('sftp_read_text', {
        connectionId, remotePath: `${remoteDir}/unicode.log`, mode: 'range', offset: 1, length: 256,
      }), 'sftp_read_text mid-char');
      assert.equal(middle.startOffset, 3);
      assert.ok(middle.content.startsWith('😀'));

      const tail = ok(await call('sftp_read_text', {
        connectionId, remotePath: `${remoteDir}/unicode.log`, mode: 'tail', length: 256,
      }), 'sftp_read_text tail');
      assert.ok(tail.startOffset >= Buffer.byteLength(unicodeText) - 256);
      assert.match(tail.content, /\n$/);
      assert.doesNotMatch(tail.content, /\uFFFD/);

      const readTextMode = await call('sftp_read_text', {
        connectionId, remotePath: `${remoteDir}/unicode.log`, mode: 'tail', length: 256, outputFormat: 'text',
      });
      assert.equal(ok(readTextMode, 'sftp_read_text text').content, undefined);
      assert.ok(textOf(readTextMode).length > 200);

      expectError(await call('sftp_read_text', {
        connectionId, remotePath: `${remoteDir}/unicode.log`, mode: 'range', offset: 0, length: 256,
        expectedSize: Buffer.byteLength(unicodeText) + 1,
      }), '快照大小不符', 'SOURCE_CHANGED');
      expectError(await call('sftp_read_text', {
        connectionId, remotePath: remoteDir,
      }), '读取目录', 'INVALID_ARGUMENT');
      check('sftp_read_text：tail/range、UTF-8 游标、字符中间偏移、text 模式与快照校验');

      // ---- 同步下载 ----
      const downloadPath = path.join(tmp, 'downloaded.txt');
      const downloaded = ok(await call('sftp_download', {
        connectionId, remotePath: remoteText, localPath: downloadPath,
      }), 'sftp_download');
      assert.equal(downloaded.atomicPublish, true);
      assert.equal(fs.readFileSync(downloadPath, 'utf8'), 'hello-sftp-v2\n');
      expectError(await call('sftp_download', {
        connectionId, remotePath: remoteText, localPath: downloadPath,
      }), '默认不覆盖下载', 'FILE_EXISTS');
      const replacedLocal = ok(await call('sftp_download', {
        connectionId, remotePath: remoteText, localPath: downloadPath, overwrite: true,
      }), 'sftp_download overwrite');
      assert.equal(replacedLocal.overwritten, true);
      check('sftp_download：本地原子发布、默认不覆盖与显式覆盖');

      // ---- 后台传输与取消 ----
      const bigLocal = path.join(tmp, 'big-local.bin');
      fs.writeFileSync(bigLocal, crypto.randomBytes(4 * 1024 * 1024));
      const startedUpload = ok(await call('sftp_upload_start', {
        connectionId, localPath: bigLocal, remotePath: `${remoteDir}/cancelled-upload.bin`,
      }, 5000), 'sftp_upload_start');
      const uploadProgress = await pollTransfer(call, startedUpload.transferId,
        (status) => status.phase === 'transferring' && Number(status.bytesTransferred) > 0);
      assert.ok(Number(uploadProgress.bytesTransferred) > 0);
      const transferList = ok(await call('sftp_transfer_list', {}), 'sftp_transfer_list');
      assert.ok(transferList.transfers.some((item) => item.transferId === startedUpload.transferId));
      ok(await call('sftp_transfer_cancel', { transferId: startedUpload.transferId }), 'sftp_transfer_cancel');
      const cancelledUpload = await pollTransfer(call, startedUpload.transferId);
      assert.equal(cancelledUpload.state, 'cancelled');
      assert.equal(cancelledUpload.targetState, 'untouched');
      assert.equal(cancelledUpload.tempCleaned, true);
      expectError(await call('sftp_stat', {
        connectionId, remotePath: `${remoteDir}/cancelled-upload.bin`,
      }), '取消后目标不存在', 'FILE_NOT_FOUND');

      ok(await call('ssh_exec', {
        connectionId,
        command: `dd if=/dev/zero of='${remoteDir}/big.bin' bs=1048576 count=2 status=none`,
        outputFormat: 'structured',
      }), '创建远端大文件');
      const downloadTarget = path.join(tmp, 'big-download.bin');
      const startedDownload = ok(await call('sftp_download_start', {
        connectionId, remotePath: `${remoteDir}/big.bin`, localPath: downloadTarget,
      }, 5000), 'sftp_download_start');
      const completedDownload = await pollTransfer(call, startedDownload.transferId);
      assert.equal(completedDownload.state, 'completed', JSON.stringify(completedDownload));
      assert.equal(completedDownload.targetState, 'published');
      assert.equal(fs.statSync(downloadTarget).size, 2 * 1024 * 1024);
      check('后台传输：进度、列表、取消清理，以及后台下载完成');

      // ---- 目录批量传输 ----
      const uploadRoot = path.join(tmp, 'batch-upload');
      fs.mkdirSync(path.join(uploadRoot, 'nested'), { recursive: true });
      fs.writeFileSync(path.join(uploadRoot, 'a.log'), 'a-log');
      fs.writeFileSync(path.join(uploadRoot, 'nested', 'b.log'), 'b-log');
      fs.writeFileSync(path.join(uploadRoot, 'ignore.txt'), 'ignore');
      const remoteUploadRoot = `${remoteDir}/batch-upload`;
      ok(await call('ssh_exec', {
        connectionId, command: `mkdir -p '${remoteUploadRoot}'`, outputFormat: 'structured',
      }), '创建远端批量目录');

      const plan = ok(await call('sftp_batch_plan', {
        connectionId, direction: 'upload', localRoot: uploadRoot, remoteRoot: remoteUploadRoot,
        include: '**/*.log', overwrite: false,
      }), 'sftp_batch_plan upload');
      assert.equal(plan.totalFiles, 2);
      assert.equal(plan.counts.pending, 2);
      const page = ok(await call('sftp_batch_status', {
        batchId: plan.batchId, pageSize: 1,
      }), 'sftp_batch_status page');
      assert.equal(page.files.length, 1);
      assert.equal(page.nextOffset, 1);
      ok(await call('sftp_batch_start', { batchId: plan.batchId }), 'sftp_batch_start upload');
      const uploadBatchDone = await pollBatch(call, plan.batchId, (status) => status.state !== 'running');
      assert.equal(uploadBatchDone.state, 'completed', JSON.stringify(uploadBatchDone));
      const uploadedFile = ok(await call('sftp_read_text', {
        connectionId, remotePath: `${remoteUploadRoot}/nested/b.log`, mode: 'tail', length: 256,
      }), '批量上传内容');
      assert.equal(uploadedFile.content, 'b-log');

      const planAgain = ok(await call('sftp_batch_plan', {
        connectionId, direction: 'upload', localRoot: uploadRoot, remoteRoot: remoteUploadRoot,
        include: '**/*.log', overwrite: false,
      }), 'sftp_batch_plan again');
      assert.equal(planAgain.counts.skipped, 2);
      ok(await call('sftp_batch_discard', { batchId: planAgain.batchId }), 'sftp_batch_discard upload');

      // 下载批次中途取消后续传
      const remoteDownloadRoot = `${remoteDir}/batch-download`;
      ok(await call('ssh_exec', {
        connectionId,
        command: `mkdir -p '${remoteDownloadRoot}' && printf 'first' > '${remoteDownloadRoot}/01.log' && dd if=/dev/zero of='${remoteDownloadRoot}/02.log' bs=1048576 count=4 status=none`,
        outputFormat: 'structured',
      }), '创建下载批次源');
      const downloadRoot = path.join(tmp, 'batch-download');
      fs.mkdirSync(downloadRoot);
      const downPlan = ok(await call('sftp_batch_plan', {
        connectionId, direction: 'download', localRoot: downloadRoot, remoteRoot: remoteDownloadRoot,
        include: '*.log',
      }), 'sftp_batch_plan download');
      assert.equal(downPlan.totalFiles, 2);
      ok(await call('sftp_batch_start', { batchId: downPlan.batchId }), 'sftp_batch_start download');
      await pollBatch(call, downPlan.batchId, async (status) => {
        if (status.state !== 'running') return true;
        if (!status.activeTransferId) return false;
        const transfer = ok(await call('sftp_transfer_status', { transferId: status.activeTransferId }), '下载批次进度');
        return transfer.phase === 'transferring' && Number(transfer.bytesTransferred) >= 64 * 1024;
      });
      ok(await call('sftp_batch_cancel', { batchId: downPlan.batchId }), 'sftp_batch_cancel');
      const cancelledDownloadBatch = await pollBatch(call, downPlan.batchId, (status) => status.state === 'cancelled');
      assert.equal(cancelledDownloadBatch.counts.completed, 1);
      assert.equal(cancelledDownloadBatch.counts.interrupted, 1);
      assert.equal(fs.readFileSync(path.join(downloadRoot, '01.log'), 'utf8'), 'first');

      ok(await call('sftp_batch_retry', { batchId: downPlan.batchId }), 'sftp_batch_retry download');
      const resumedBatch = await pollBatch(call, downPlan.batchId, (status) => status.state !== 'running');
      assert.equal(resumedBatch.state, 'completed', JSON.stringify(resumedBatch));
      const resumedEntry = resumedBatch.files.find((file) => file.relativePath === '02.log');
      assert.ok(resumedEntry);
      assert.equal(resumedEntry.checkpointKind, null);
      assert.ok(Number(resumedEntry.resumedBytes) > 0);
      assert.equal(fs.statSync(path.join(downloadRoot, '02.log')).size, 4 * 1024 * 1024);
      ok(await call('sftp_batch_discard', { batchId: downPlan.batchId }), 'sftp_batch_discard download');
      check('目录批量：预览/分页/执行/重复跳过/取消/续传/丢弃');

      // ---- 诊断 ----
      const diagnostics = ok(await call('diagnostics_recent', {
        transferId: startedUpload.transferId, limit: 50,
      }), 'diagnostics_recent');
      const diagnosticsText = JSON.stringify(diagnostics);
      assert.match(diagnosticsText, /TRANSFER_CANCELLED/);
      assert.equal(diagnosticsText.includes(tmp), false);
      assert.equal(diagnosticsText.includes(remoteDir), false);
      check('diagnostics_recent：按 transferId 关联且不泄露路径');

      // ---- 断连统计 ----
      if (remoteRoots.length > 0) {
        ok(await call('ssh_exec', {
          connectionId,
          command: remoteRoots.map((dir) => `rm -rf '${dir}'`).join(' && '),
          outputFormat: 'structured',
        }), '清理远端临时目录');
        remoteRoots.length = 0;
      }
      const slowTask = ok(await call('ssh_exec_start', { connectionId, command: 'sleep 30' }), '断连前慢任务');
      await delay(200);
      const disconnected = ok(await call('ssh_disconnect', { connectionId }), 'ssh_disconnect');
      assert.equal(disconnected.closed, true);
      assert.equal(typeof disconnected.activeTransfers, 'number');
      assert.equal(typeof disconnected.activeCommandBatches, 'number');
      assert.ok(Number(disconnected.affectedTasks) >= 1);
      expectError(await call('ssh_exec', { connectionId, command: 'true' }), '断连后执行', 'CONNECTION_NOT_FOUND');
      const afterDisconnect = ok(await call('ssh_task_poll', { taskId: slowTask.taskId }), '断连后任务');
      assert.equal(afterDisconnect.state, 'unknown_after_disconnect');
      const again = ok(await call('ssh_disconnect', { connectionId }), '重复断连');
      assert.equal(again.alreadyClosed, true);
      connectionId = undefined;
      check('ssh_disconnect：活跃任务统计、断连后拒绝操作与幂等关闭');
    });

    // ---- known_hosts 拒连 ----
    const wrongKnown = path.join(tmp, 'known_hosts_wrong');
    const otherKey = fs.readFileSync(`${KEY_PATH}.pub`, 'utf8').trim();
    fs.writeFileSync(wrongKnown, `[127.0.0.1]:${PORT} ${otherKey}\n`);
    await withClient({ SSH_MCP_KNOWN_HOSTS: wrongKnown }, async (_client, call) => {
      const rejected = await call('ssh_connect', {
        host: HOST, port: PORT, username: USERNAME,
        auth: { type: 'keyPath', keyPath: KEY_PATH },
      });
      expectError(rejected, '错误 known_hosts', 'HOST_KEY_NOT_TRUSTED');
      assert.match(textOf(rejected), /SHA256:/);
      assert.match(textOf(rejected), /待独立核验/);
    });
    check('known_hosts 密钥不一致：fail closed 并展示待核验指纹');

    console.log('\n全部通过');
  } finally {
    try {
      if (connectionId && clientRef) {
        await clientRef.callTool({
          name: 'ssh_exec',
          arguments: {
            connectionId,
            command: remoteRoots.map((dir) => `rm -rf '${dir}'`).join(' && ') || 'true',
            outputFormat: 'structured',
          },
        }, undefined, { timeout: 10_000 });
      }
    } catch {
      // 清理失败不影响验收结论；临时目录在 /tmp 下。
    }
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

await main();

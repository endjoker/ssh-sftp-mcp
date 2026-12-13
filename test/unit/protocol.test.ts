import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

const ENTRY = fileURLToPath(new URL('../../src/index.js', import.meta.url));

const EXPECTED_TOOLS = [
  'ssh_connect',
  'ssh_connect_status',
  'ssh_connect_cancel',
  'ssh_exec',
  'ssh_exec_start',
  'ssh_task_poll',
  'ssh_task_cancel',
  'ssh_shell_open',
  'ssh_shell_send',
  'ssh_shell_read',
  'ssh_shell_close',
  'ssh_connection_list',
  'ssh_disconnect',
  'sftp_list',
  'sftp_stat',
  'sftp_download',
  'sftp_upload',
  'sftp_download_start',
  'sftp_upload_start',
  'sftp_transfer_status',
  'sftp_transfer_cancel',
  'sftp_transfer_list',
  'diagnostics_recent',
  'sftp_batch_plan',
  'sftp_batch_start',
  'sftp_batch_status',
  'sftp_batch_retry',
  'sftp_batch_cancel',
  'sftp_batch_discard',
  'sftp_read_text',
  'ssh_exec_batch_start',
  'ssh_exec_batch_status',
  'ssh_exec_batch_cancel',
  'ssh_exec_batch_retry',
];

const EXPECTED_COMPACT_TOOLS = [
  'ssh_connection',
  'job_inspect',
  'sftp_browse',
  'sftp_read_text',
  'ssh_exec',
  'ssh_shell',
  'sftp_transfer',
  'job_cancel',
  'sftp_batch',
];

function createTransport(extraEnv: Record<string, string> = {}): StdioClientTransport {
  const env: Record<string, string> = {};
  for (const [key, value] of Object.entries(process.env)) {
    if (typeof value === 'string') env[key] = value;
  }
  delete env['SSH_MCP_TOOLSET'];
  env['SSH_MCP_LOG_LEVEL'] = 'silent';
  Object.assign(env, extraEnv);
  return new StdioClientTransport({
    command: process.execPath,
    args: [ENTRY],
    env,
    stderr: 'pipe',
  });
}

test('MCP stdio 端到端：默认 compact 工具发现与无副作用调用', async () => {
  const client = new Client({ name: 'ssh-sftp-mcp-compact-test', version: '1.0.0' });
  await client.connect(createTransport());

  try {
    const tools = await client.listTools();
    const names = tools.tools.map((tool) => tool.name).sort();
    assert.deepEqual(names, [...EXPECTED_COMPACT_TOOLS].sort());

    const inspected = await client.callTool({ name: 'job_inspect', arguments: { action: 'connections' } });
    assert.equal(inspected.isError, undefined);
    const structured = inspected.structuredContent as { count: number; connections: unknown[] };
    assert.equal(structured.count, 0);
    assert.deepEqual(structured.connections, []);
  } finally {
    await client.close();
  }
});

test('MCP stdio 端到端（full 模式）：初始化、工具发现与无副作用调用', async () => {
  const client = new Client({ name: 'ssh-sftp-mcp-test', version: '1.0.0' });
  await client.connect(createTransport({ SSH_MCP_TOOLSET: 'full' }));

  try {
    const serverVersion = client.getServerVersion();
    const pkg = JSON.parse(fs.readFileSync(new URL('../../../package.json', import.meta.url), 'utf8')) as { version: string };
    assert.equal(serverVersion?.name, 'ssh-sftp-mcp');
    assert.equal(serverVersion?.version, pkg.version);

    const tools = await client.listTools();
    const names = tools.tools.map((tool) => tool.name).sort();
    assert.deepEqual(names, [...EXPECTED_TOOLS].sort());

    for (const tool of tools.tools) {
      assert.ok(tool.description && tool.description.length > 20, `${tool.name} 缺少说明`);
    }

    const list = await client.callTool({ name: 'ssh_connection_list', arguments: {} });
    assert.equal(list.isError, undefined);
    const structured = list.structuredContent as { count: number; connections: unknown[] };
    assert.equal(structured.count, 0);
    assert.deepEqual(structured.connections, []);

    const notFound = await client.callTool({
      name: 'ssh_exec',
      arguments: { connectionId: 'c_does_not_exist', command: 'uptime' },
    });
    assert.equal(notFound.isError, true);
    const text = (notFound.content as Array<{ type: string; text: string }>)[0]?.text ?? '';
    assert.match(text, /CONNECTION_NOT_FOUND/);

    const badHost = await client.callTool({
      name: 'ssh_connect',
      arguments: { host: 'bad host', username: 'ops', auth: { type: 'agent' } },
    });
    assert.equal(badHost.isError, true);
    const badText = (badHost.content as Array<{ type: string; text: string }>)[0]?.text ?? '';
    assert.match(badText, /INVALID_ARGUMENT/);

    const unknownTask = await client.callTool({
      name: 'ssh_task_poll',
      arguments: { taskId: 't_missing' },
    });
    assert.equal(unknownTask.isError, true);
  } finally {
    await client.close();
  }
});

test('原始 JSON-RPC：协议版本协商与 stdout 纯净性', async () => {
  const rawEnv: Record<string, string> = {};
  for (const [key, value] of Object.entries(process.env)) {
    if (typeof value === 'string') rawEnv[key] = value;
  }
  delete rawEnv['SSH_MCP_TOOLSET'];
  rawEnv['SSH_MCP_LOG_LEVEL'] = 'debug';
  const child = spawn(process.execPath, [ENTRY], {
    stdio: ['pipe', 'pipe', 'pipe'],
    // 故意打开 debug 日志：日志必须只出现在 stderr，不能污染 stdout 的 JSON-RPC。
    env: rawEnv,
  });
  child.stdout.setEncoding('utf8');
  child.stderr.setEncoding('utf8');

  const messages: Array<Record<string, unknown>> = [];
  let buffer = '';
  child.stdout.on('data', (chunk: string) => {
    buffer += chunk;
    let index = buffer.indexOf('\n');
    while (index >= 0) {
      const line = buffer.slice(0, index).trim();
      buffer = buffer.slice(index + 1);
      if (line !== '') {
        // 只要 stdout 出现非 JSON 文本，这里就会抛错——即验证协议通道纯净。
        messages.push(JSON.parse(line) as Record<string, unknown>);
      }
      index = buffer.indexOf('\n');
    }
  });

  const waitFor = async (id: number): Promise<Record<string, unknown>> => {
    const deadline = Date.now() + 15_000;
    while (Date.now() < deadline) {
      const found = messages.find((message) => message['id'] === id);
      if (found) return found;
      await new Promise((resolve) => setTimeout(resolve, 20));
    }
    throw new Error(`等待 id=${id} 的响应超时`);
  };

  try {
    child.stdin.write(
      `${JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: {
          protocolVersion: '2025-11-25',
          capabilities: {},
          clientInfo: { name: 'raw-test', version: '1.0.0' },
        },
      })}\n`,
    );

    const init = await waitFor(1);
    const result = init['result'] as { protocolVersion?: string; serverInfo?: { name?: string } };
    assert.equal(result.protocolVersion, '2025-11-25');
    assert.equal(result.serverInfo?.name, 'ssh-sftp-mcp');

    child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' })}\n`);
    child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} })}\n`);

    const listed = await waitFor(2);
    const tools = (listed['result'] as { tools?: Array<{ name: string }> }).tools ?? [];
    assert.equal(tools.length, EXPECTED_COMPACT_TOOLS.length);
  } finally {
    child.kill();
  }
});

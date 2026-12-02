/**
 * MCP 工具注册层：严格输入 schema、结构化输出与稳定错误码。
 *
 * 工具描述必须如实说明高权限后果（任意远程命令、任意本地路径读写），
 * 不得把参数校验描述成安全沙箱。
 */

import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import type { Config } from './config.js';
import { ConnectionManager } from './connection-manager.js';
import { toToolError } from './errors.js';
import type { Logger } from './logger.js';
import { resolveTimeoutMs } from './policy.js';
import { SftpService, type TransferParams } from './sftp.js';
import { TransferManager, type Direction } from './transfer-manager.js';
import { Diagnostics } from './diagnostics.js';
import { execCommand } from './ssh-exec.js';
import { TaskManager } from './task-manager.js';

export const SERVER_NAME = 'ssh-sftp-mcp';
export const SERVER_VERSION = '0.1.0';
/** 固定 SDK 支持的协议版本；2026-07-28 不在 @modelcontextprotocol/sdk@1.32.2 支持范围。 */
export const TARGET_PROTOCOL_VERSION = '2025-11-25';

const text = (value: string): { type: 'text'; text: string } => ({ type: 'text', text: value });

/**
 * 默认在文本中呈现命令输出，方便仅使用 content 的客户端。
 */
function renderStreams(stdout: string, stderr: string): string {
  const parts: string[] = [];
  if (stdout !== '') parts.push(stdout);
  if (stderr !== '') parts.push(`--- stderr ---\n${stderr}`);
  return parts.join('\n');
}

function ok(structured: Record<string, unknown>, summary: string) {
  return { content: [text(summary)], structuredContent: structured };
}

function fail(error: unknown) {
  const { code, message, hint } = toToolError(error);
  const body = hint ? `${code}: ${message}\n${hint}` : `${code}: ${message}`;
  return { isError: true as const, content: [text(body)] };
}

const authSchema = z.discriminatedUnion('type', [
  z.object({
    type: z.literal('keyPath'),
    keyPath: z.string().min(1).describe('本机私钥文件路径；服务进程的 OS 账号必须可读'),
    passphraseEnv: z
      .string()
      .min(1)
      .optional()
      .describe('私钥口令所在的本机环境变量名（不接受明文口令）'),
  }),
  z.object({
    type: z.literal('agent'),
  }),
  z.object({
    type: z.literal('password'),
    passwordEnv: z
      .string()
      .min(1)
      .describe('密码所在的本机环境变量名，必须以服务配置的 SSH_MCP_PASSWORD_ENV_PREFIX 开头'),
  }),
]);

const connectionStateSchema = z.enum(['connecting', 'ready', 'closing', 'closed', 'lost']);
const taskStateSchema = z.enum([
  'running',
  'cancel_requested',
  'channel_closed',
  'completed',
  'failed',
  'expired',
  'unknown_after_disconnect',
]);
const remoteTypeSchema = z.enum(['file', 'directory', 'symlink', 'other']);

const connectOutputSchema = z.object({
  connectionId: z.string(),
  host: z.string(),
  port: z.number().int(),
  username: z.string(),
  state: connectionStateSchema,
  authType: z.enum(['keyPath', 'agent', 'password']),
  serverFingerprint: z.string(),
  reused: z.boolean(),
});

const outputFormat = z.enum(['text', 'structured', 'both']).default('text')
  .describe('text 将正文放在文本，structured 将正文放在结构化结果，both 兼容旧格式');

const remotePathStyle = z.enum(['posix', 'windows']).default('posix')
  .describe('远端是 Windows OpenSSH 时可选择 windows，接受完整盘符路径或普通相对路径');

const execOutputSchema = z.object({
  stdout: z.string().optional(),
  stderr: z.string().optional(),
  exitCode: z.number().int().nullable(),
  signal: z.string().nullable(),
  durationMs: z.number(),
  timedOut: z.boolean(),
  truncated: z.boolean(),
  stdoutBytes: z.number(),
  stderrBytes: z.number(),
});

const taskSummarySchema = z.object({
  taskId: z.string(),
  connectionId: z.string(),
  state: taskStateSchema,
  exitCode: z.number().int().nullable(),
  signal: z.string().nullable(),
  startedAt: z.string(),
  updatedAt: z.string(),
  endedAt: z.string().nullable(),
  cancelRequested: z.boolean(),
  note: z.string().optional(),
});

const offsetSliceSchema = z.object({
  text: z.string().optional(),
  fromOffset: z.number(),
  nextOffset: z.number(),
  droppedBeforeOffset: z.number(),
  truncatedInSlice: z.boolean(),
});

const pollOutputSchema = taskSummarySchema.extend({
  stdout: offsetSliceSchema,
  stderr: offsetSliceSchema,
  buffer: z.object({
    stdout: z.object({ endOffset: z.number(), startOffset: z.number() }),
    stderr: z.object({ endOffset: z.number(), startOffset: z.number() }),
  }),
});

const cancelOutputSchema = taskSummarySchema.extend({
  channelCloseConfirmed: z.boolean(),
});

const connectionInfoSchema = z.object({
  connectionId: z.string(),
  host: z.string(),
  port: z.number().int(),
  username: z.string(),
  state: connectionStateSchema,
  authType: z.enum(['keyPath', 'agent', 'password']),
  connectedAt: z.string(),
  lastActivityAt: z.string(),
  operationCount: z.number().int(),
  activeChannels: z.number().int(),
});

const listOutputSchema = z.object({
  remotePath: z.string(),
  entries: z.array(
    z.object({
      name: z.string(),
      type: remoteTypeSchema,
      size: z.number(),
      mtime: z.string().nullable(),
      mode: z.string(),
    }),
  ),
  pageSize: z.number().int(),
  nextCursor: z.string().nullable(),
  totalEntries: z.number().int(),
  truncated: z.boolean(),
});

const statOutputSchema = z.object({
  remotePath: z.string(),
  type: remoteTypeSchema,
  size: z.number(),
  mode: z.string(),
  uid: z.number().int(),
  gid: z.number().int(),
  mtime: z.string().nullable(),
  atime: z.string().nullable(),
  followedSymlink: z.boolean(),
  linkTarget: z.string().optional(),
  note: z.string().optional(),
});

const transferOutputSchema = z.object({
  localPath: z.string(),
  remotePath: z.string(),
  bytes: z.number(),
  sha256: z.string(),
  durationMs: z.number(),
  overwritten: z.boolean(),
  atomicPublish: z.boolean(),
  verified: z.boolean(),
  expectedSha256Matched: z.boolean().nullable(),
  tempCleaned: z.boolean(),
});

const transferStatusSchema = z.object({
  transferId: z.string(), connectionId: z.string(), direction: z.enum(['upload', 'download']),
  state: z.enum(['running', 'cancelling', 'completed', 'failed', 'cancelled', 'timed_out']),
  phase: z.enum(['preparing', 'transferring', 'verifying', 'publishing', 'cleaning', 'done']),
  startedAt: z.string(), endedAt: z.string().nullable(),
  bytesTransferred: z.number(), totalBytes: z.number().nullable(), bytesVerified: z.number(),
  targetState: z.enum(['untouched', 'published', 'unknown', 'may_be_partial']), tempCleaned: z.boolean(),
  result: transferOutputSchema.optional(),
  error: z.object({ code: z.string(), message: z.string(), hint: z.string().optional() }).optional(),
});

type TransferStatus = z.infer<typeof transferStatusSchema>;

function formatTransfer(status: TransferStatus): string {
  const header = [status.transferId, status.direction, status.state, '(' + status.phase + ')'].join(' ');
  const progress = status.bytesTransferred + '/' + (status.totalBytes ?? '?') + ' B，回读 ' + status.bytesVerified +
    ' B，目标 ' + status.targetState + '，临时文件清理确认 ' + status.tempCleaned;
  return [header, progress, status.error ? status.error.code + ': ' + status.error.message : '',
    status.error?.hint ?? ''].filter(Boolean).join('\n');
}

export interface ServerDeps {
  config: Config;
  logger: Logger;
}

export interface BuiltServer {
  server: McpServer;
  manager: ConnectionManager;
  tasks: TaskManager;
  sftp: SftpService;
  shutdown: () => Promise<void>;
}

export function buildServer(deps: ServerDeps): BuiltServer {
  const { config } = deps;
  const diagnostics = new Diagnostics();
  const logger = diagnostics.wrap(deps.logger);
  const transfers = new TransferManager(config, logger);
  const manager = new ConnectionManager(config, logger);
  const tasks = new TaskManager(config, manager, logger);
  const sftp = new SftpService(config, manager, logger);
  const server = new McpServer({ name: SERVER_NAME, version: SERVER_VERSION });

  manager.start();

  server.registerTool(
    'ssh_connect',
    {
      title: '建立 SSH 连接',
      description:
        '按调用参数连接任意主机（不设应用层主机白名单）并返回 connectionId，后续 exec/SFTP 复用同一 SSH 会话。' +
        '认证只支持私钥路径、SSH Agent 或本机环境变量中的密码；密码值不会出现在工具参数里。' +
        '主机密钥必须已存在于 known_hosts，未知或变更的密钥一律拒绝连接（不会自动信任首次连接）。' +
        '该工具使服务进程能够连接其网络层可达的任意地址（含 localhost、内网），网络范围由运行环境的防火墙约束。',
      inputSchema: {
        host: z.string().min(1).describe('目标主机名、IPv4 或 IPv6（IPv6 可用 [::1] 形式）'),
        port: z.number().int().min(1).max(65535).default(22),
        username: z.string().min(1).max(128),
        auth: authSchema,
        connectTimeoutMs: z.number().int().min(1000).max(120000).optional(),
      },
      outputSchema: connectOutputSchema,
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: false,
        openWorldHint: true,
      },
    },
    async (args) => {
      try {
        const info = await manager.connect({
          host: args.host,
          port: args.port,
          username: args.username,
          auth: args.auth,
          ...(args.connectTimeoutMs !== undefined ? { connectTimeoutMs: args.connectTimeoutMs } : {}),
        });
        // 严格按 outputSchema 返回：多一个字段都会被客户端的 additionalProperties:false 拒绝。
        const payload = {
          connectionId: info.connectionId,
          host: info.host,
          port: info.port,
          username: info.username,
          state: info.state,
          authType: info.authType,
          serverFingerprint: info.serverFingerprint,
          reused: info.reused,
        };
        return ok(
          payload,
          `已连接 ${info.host}:${info.port}（${info.authType}），connectionId=${info.connectionId}，指纹 ${info.serverFingerprint}。`,
        );
      } catch (error) {
        logger.warn('tool.ssh_connect.failed', { code: toToolError(error).code });
        return fail(error);
      }
    },
  );

  server.registerTool(
    'ssh_exec',
    {
      title: '执行短时远程命令',
      description:
        '在已建立连接的远端执行非交互命令（不分配 PTY、不接受 stdin），返回 stdout/stderr/退出码。' +
        '命令拥有该 SSH 账号的全部 shell 权限，可在远端产生任意副作用；服务不做命令关键字拦截。' +
        '输出有字节上限，超时或截断都会显式标记。需要长时间运行时请改用 ssh_exec_start。',
      inputSchema: {
        connectionId: z.string().min(1),
        command: z.string().min(1).max(100000).describe('原样传给远端 shell 的命令文本'),
        timeoutMs: z.number().int().min(1000).optional(),
        outputFormat,
      },
      outputSchema: execOutputSchema,
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: false,
        openWorldHint: true,
      },
    },
    async (args) => {
      try {
        const timeoutMs = resolveTimeoutMs(
          args.timeoutMs,
          config.execTimeoutMs,
          config.maxExecTimeoutMs,
          'timeoutMs',
        );
        const result = await execCommand(
          manager,
          args.connectionId,
          args.command,
          timeoutMs,
          config.maxOutputBytes,
          logger,
        );
        const meta =
          `[exitCode=${result.exitCode ?? 'null'} durationMs=${result.durationMs}` +
          `${result.timedOut ? ' timedOut' : ''}${result.truncated ? ' truncated' : ''}` +
          `${result.signal ? ` signal=${result.signal}` : ''}]`;
        const { stdout, stderr, ...metadata } = result;
        const body = args.outputFormat === 'structured' ? '' : renderStreams(stdout, stderr);
        return ok(args.outputFormat === 'text' ? metadata : result, body === '' ? meta : body + '\n' + meta);
      } catch (error) {
        return fail(error);
      }
    },
  );

  server.registerTool(
    'ssh_exec_start',
    {
      title: '启动长任务',
      description:
        '启动一个长时非交互远程命令，立即返回 taskId；随后用 ssh_task_poll 增量取回输出，用 ssh_task_cancel 请求停止。' +
        '任务状态与输出缓存只保存在当前服务进程内存中，服务重启或连接断开后无法确认远端状态（会标记 unknown_after_disconnect），且绝不自动重放命令。' +
        '取消只关闭本服务持有的 SSH 通道，不保证远端进程或子孙进程已终止。',
      inputSchema: {
        connectionId: z.string().min(1),
        command: z.string().min(1).max(100000),
        timeoutMs: z.number().int().min(1000).optional(),
      },
      outputSchema: z.object({
        taskId: z.string(),
        connectionId: z.string(),
        state: taskStateSchema,
        startedAt: z.string(),
      }),
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: false,
        openWorldHint: true,
      },
    },
    async (args) => {
      try {
        const timeoutMs = resolveTimeoutMs(
          args.timeoutMs,
          config.execTimeoutMs,
          config.maxExecTimeoutMs,
          'timeoutMs',
        );
        const task = await tasks.start(args.connectionId, args.command, timeoutMs);
        return ok(
          {
            taskId: task.taskId,
            connectionId: task.connectionId,
            state: task.state,
            startedAt: task.startedAt,
          },
          `任务已启动：taskId=${task.taskId} state=${task.state}`,
        );
      } catch (error) {
        return fail(error);
      }
    },
  );

  server.registerTool(
    'ssh_task_poll',
    {
      title: '轮询长任务',
      description:
        '查询任务状态并使用独立字节偏移增量读取 stdout/stderr。无新输出时立即返回 running，不会阻塞。' +
        '分别传入 stdoutAfterOffset / stderrAfterOffset，并使用各自返回的 nextOffset；缓冲回收缺口在对应流的 droppedBeforeOffset 中报告。',
      inputSchema: {
        taskId: z.string().min(1),
        stdoutAfterOffset: z.number().int().min(0).default(0).describe('stdout 上次返回的 nextOffset；首次传 0'),
        stderrAfterOffset: z.number().int().min(0).default(0).describe('stderr 上次返回的 nextOffset；首次传 0'),
        outputFormat,
        maxBytes: z.number().int().min(256).max(1048576).default(65536).describe('本次每条流最多返回的字节数'),
      },
      outputSchema: pollOutputSchema,
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    async (args) => {
      try {
        const result = tasks.poll(args.taskId, args.stdoutAfterOffset, args.stderrAfterOffset, args.maxBytes);
        const { text: stdout, ...stdoutMetadata } = result.stdout;
        const { text: stderr, ...stderrMetadata } = result.stderr;
        const body = args.outputFormat === 'structured' ? '' : renderStreams(stdout, stderr);
        const meta =
          `[state=${result.state} next stdout=${result.stdout.nextOffset} stderr=${result.stderr.nextOffset}` +
          `${result.stdout.droppedBeforeOffset > 0 ? ` stdoutDroppedBefore=${result.stdout.droppedBeforeOffset}` : ''}` +
          `${result.stderr.droppedBeforeOffset > 0 ? ` stderrDroppedBefore=${result.stderr.droppedBeforeOffset}` : ''}` +
          `${result.exitCode !== null ? ` exitCode=${result.exitCode}` : ''}` +
          `${result.note ? ` ${result.note}` : ''}]`;
        const metadata = { ...result, stdout: stdoutMetadata, stderr: stderrMetadata };
        return ok(args.outputFormat === 'text' ? metadata : result, body === '' ? meta : body + '\n' + meta);
      } catch (error) {
        return fail(error);
      }
    },
  );

  server.registerTool(
    'ssh_task_cancel',
    {
      title: '请求取消长任务',
      description:
        '请求关闭该任务持有的 SSH exec channel。返回 channelCloseConfirmed 表示是否观察到通道关闭或远端退出状态；' +
        '这只能说明本次请求已被服务端/远端响应，不能据此断定远端命令或子孙进程已经终止。',
      inputSchema: { taskId: z.string().min(1) },
      outputSchema: cancelOutputSchema,
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    async (args) => {
      try {
        const result = await tasks.cancel(args.taskId);
        return ok(
          { ...result },
          `state=${result.state} channelCloseConfirmed=${result.channelCloseConfirmed}` +
            `${result.note ? `（${result.note}）` : ''}`,
        );
      } catch (error) {
        return fail(error);
      }
    },
  );

  server.registerTool(
    'ssh_connection_list',
    {
      title: '列出当前连接',
      description: '列出本服务进程当前持有的 SSH 连接元数据（不含私钥、密码或完整命令历史）。',
      inputSchema: {},
      outputSchema: z.object({ connections: z.array(connectionInfoSchema), count: z.number().int() }),
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    async () => {
      const connections = manager.list();
      const lines = connections.map(
        (item) =>
          `${item.connectionId} ${item.username}@${item.host}:${item.port} state=${item.state} ` +
          `auth=${item.authType} channels=${item.activeChannels} ops=${item.operationCount} idleSince=${item.lastActivityAt}`,
      );
      return ok(
        { connections, count: connections.length },
        lines.length === 0 ? '当前没有连接' : [...lines, `共 ${connections.length} 个连接`].join('\n'),
      );
    },
  );

  server.registerTool(
    'ssh_disconnect',
    {
      title: '关闭 SSH 连接',
      description:
        '关闭指定连接及其 SFTP/exec 通道，并释放相关任务缓存。幂等：已关闭或不存在的连接返回 closed=false。' +
        '该连接上未完成的长任务会变为失败或 unknown_after_disconnect。',
      inputSchema: { connectionId: z.string().min(1) },
      outputSchema: z.object({
        connectionId: z.string(),
        closed: z.boolean(),
        alreadyClosed: z.boolean(),
        affectedTasks: z.number().int(),
      }),
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    async (args) => {
      try {
        const activeBefore = tasks.listActive().filter((task) => task.connectionId === args.connectionId).length;
        const result = await manager.disconnect(args.connectionId);
        return ok(
          {
            connectionId: args.connectionId,
            closed: result.closed,
            alreadyClosed: result.alreadyClosed,
            affectedTasks: activeBefore,
          },
          result.closed ? '连接已关闭' : '连接不存在或此前已关闭',
        );
      } catch (error) {
        return fail(error);
      }
    },
  );

  server.registerTool(
    'sftp_list',
    {
      title: '列出远端目录',
      description:
        '按名称排序列出远端目录条目，返回名称、类型、大小、修改时间与权限字符串；不返回文件内容。' +
        '大目录通过 nextCursor 分页；游标仅在本进程内有效，且不保证目录并发变化时的快照一致性。',
      inputSchema: {
        connectionId: z.string().min(1),
        remotePath: z.string().min(1),
        remotePathStyle,
        pageSize: z.number().int().min(1).max(500).default(100),
        cursor: z.string().min(1).optional(),
      },
      outputSchema: listOutputSchema,
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    async (args) => {
      try {
        const result = await sftp.list(args.connectionId, args.remotePath, args.pageSize, args.cursor, args.remotePathStyle);
        const lines = result.entries.map(
          (entry) => `${entry.type === 'directory' ? 'd' : entry.type === 'symlink' ? 'l' : '-'} ${entry.mode} ${String(entry.size).padStart(12)} ${entry.mtime ?? '-'} ${entry.name}`,
        );
        const footer =
          `${result.remotePath}：本页 ${result.entries.length} 项，共 ${result.totalEntries} 项` +
          `${result.nextCursor ? `；还有下一页，cursor=${result.nextCursor}` : ''}`;
        return ok({ ...result }, [...lines, footer].join('\n'));
      } catch (error) {
        return fail(error);
      }
    },
  );

  server.registerTool(
    'sftp_stat',
    {
      title: '查看远端文件信息',
      description:
        '读取远端文件/目录元数据。默认 lstat 不跟随符号链接；可选 followSymlink=true 读取链接目标。不读取文件内容。',
      inputSchema: {
        connectionId: z.string().min(1),
        remotePath: z.string().min(1),
        remotePathStyle,
        followSymlink: z.boolean().default(false),
      },
      outputSchema: statOutputSchema,
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    async (args) => {
      try {
        const result = await sftp.stat(args.connectionId, args.remotePath, args.followSymlink, args.remotePathStyle);
        const lines = [
          `path: ${result.remotePath}`,
          `type: ${result.type}`,
          `size: ${result.size} bytes`,
          `mode: ${result.mode}`,
          `owner: uid=${result.uid} gid=${result.gid}`,
          `mtime: ${result.mtime ?? '-'}`,
          `atime: ${result.atime ?? '-'}`,
        ];
        if (result.linkTarget) lines.push(`linkTarget: ${result.linkTarget}`);
        return ok({ ...result }, lines.join('\n'));
      } catch (error) {
        return fail(error);
      }
    },
  );

  const transferInput = {
    connectionId: z.string().min(1),
    remotePath: z.string().min(1),
    remotePathStyle,
    localPath: z.string().min(1),
    overwrite: z.boolean().default(false),
    verifyAfterWrite: z.boolean().default(false).describe('回读比对 SHA-256，有额外磁盘或网络 I/O'),
    expectedSha256: z.string().regex(/^[\da-fA-F]{64}$/).optional().describe('单遍核对已知 SHA-256'),
  };
  const uploadInput = {
    ...transferInput,
    allowNonAtomicNoOverwrite: z.boolean().default(false)
      .describe('显式用 SFTP 排他创建直接写入目标，失败或取消可能留下部分文件'),
  };
  const transferAnnotations = { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true };
  const readAnnotations = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false };
  const start = (direction: Direction, args: TransferParams, requestSignal?: AbortSignal) => {
    manager.get(args.connectionId);
    return transfers.start(args.connectionId, direction, (progress, signal, abort) =>
      sftp.transfer(direction, args, progress, signal, abort), requestSignal);
  };
  const sync = async (direction: Direction, args: TransferParams, requestSignal: AbortSignal) => {
    try {
      const result = await start(direction, args, requestSignal).completion;
      return ok({ ...result }, `传输完成 ${result.bytes} B，sha256=${result.sha256}，atomicPublish=${result.atomicPublish}`);
    } catch (error) {
      return fail(error);
    }
  };
  const background = (direction: Direction, args: TransferParams, requestSignal: AbortSignal) => {
    try {
      requestSignal.throwIfAborted();
      const { status } = start(direction, args);
      return ok(status, formatTransfer(status));
    } catch (error) {
      return fail(error);
    }
  };
  const uploadDescription = '上传服务进程账号可读的本机文件。默认通过远端硬链接原子发布且禁止覆盖。' +
    'allowNonAtomicNoOverwrite=true 用排他创建直接写目标，失败时可能留下部分文件。';
  const downloadDescription = '下载到服务进程账号可写的本机路径。默认原子发布，目标已存在则拒绝。';
  const syncDescription = ' 此调用等待传输完成。耗时较长时请使用对应的 *_start 工具。';
  const asyncDescription = ' 立即返回 transferId，使用 sftp_transfer_status 查询进度和最终结果。';

  server.registerTool('sftp_download', {
    description: downloadDescription + syncDescription,
    inputSchema: transferInput, outputSchema: transferOutputSchema, annotations: transferAnnotations,
  }, (args, extra) => sync('download', args, extra.signal));

  server.registerTool('sftp_upload', {
    description: uploadDescription + syncDescription,
    inputSchema: uploadInput, outputSchema: transferOutputSchema, annotations: transferAnnotations,
  }, (args, extra) => sync('upload', args, extra.signal));

  server.registerTool('sftp_download_start', {
    description: downloadDescription + asyncDescription,
    inputSchema: transferInput, outputSchema: transferStatusSchema, annotations: transferAnnotations,
  }, (args, extra) => background('download', args, extra.signal));

  server.registerTool('sftp_upload_start', {
    description: uploadDescription + asyncDescription,
    inputSchema: uploadInput, outputSchema: transferStatusSchema, annotations: transferAnnotations,
  }, (args, extra) => background('upload', args, extra.signal));

  server.registerTool('sftp_transfer_status', {
    description: '查询传输状态、已处理字节、校验字节与最终结果。发布应答丢失时 targetState=unknown，先检查目标再决定是否重试。',
    inputSchema: { transferId: z.string().min(1) }, outputSchema: transferStatusSchema, annotations: readAnnotations,
  }, ({ transferId }) => {
    try {
      const status = transfers.status(transferId);
      const resultText = status.result ? '\n' + JSON.stringify(status.result) : '';
      return ok(status, formatTransfer(status) + resultText);
    } catch (error) { return fail(error); }
  });

  server.registerTool('sftp_transfer_cancel', {
    description: '取消进行中的传输，继续查询直至清理完成。文件正在发布时无法保证撤销，请查询最终状态。',
    inputSchema: { transferId: z.string().min(1) }, outputSchema: transferStatusSchema,
    annotations: { ...transferAnnotations, idempotentHint: true },
  }, ({ transferId }) => {
    try {
      const status = transfers.cancel(transferId);
      const note = status.phase === 'publishing' && status.state === 'running' ? '\n正在发布，请继续查询最终状态。' : '';
      return ok(status, formatTransfer(status) + note);
    } catch (error) { return fail(error); }
  });

  server.registerTool('sftp_transfer_list', {
    description: '列出当前与近期传输，包含仍在运行的旧版同步调用及其 transferId。',
    inputSchema: {}, outputSchema: z.object({ transfers: z.array(transferStatusSchema) }), annotations: readAnnotations,
  }, () => {
    const list = transfers.list();
    return ok({ transfers: list }, list.map(formatTransfer).join('\n') || '当前没有传输记录');
  });

  server.registerTool('diagnostics_recent', {
    description: '查看本进程近期脱敏诊断事件，可按 transferId 筛选。',
    inputSchema: { transferId: z.string().min(1).optional(), limit: z.number().int().min(1).max(100).default(25) },
    outputSchema: z.object({ events: z.array(z.object({ seq: z.number(), ts: z.string(),
      level: z.string(), event: z.string(), fields: z.record(z.string(), z.union([z.string(), z.number(), z.boolean()])),
    })) }),
    annotations: readAnnotations,
  }, ({ transferId, limit }) => {
    const events = diagnostics.recent(limit, transferId);
    return ok({ events }, events.map((event) => JSON.stringify(event)).join('\n') || '当前没有匹配的诊断事件');
  });

  let shuttingDown: Promise<void> | undefined;
  const shutdown = (): Promise<void> => {
    shuttingDown ??= (async () => {
      await Promise.all([tasks.shutdown(), transfers.shutdown()]);
      await manager.shutdown();
    })();
    return shuttingDown;
  };

  return { server, manager, tasks, sftp, shutdown };
}
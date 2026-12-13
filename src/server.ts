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
import { takePlaintextPassword } from './credentials.js';
import { toToolError } from './errors.js';
import { InteractiveConnections, type InteractiveStatus } from './interactive-connect.js';
import type { Logger } from './logger.js';
import { formatDataLostWarning, OutputBufferBudget } from './offset-buffer.js';
import { promptForPassword, type CredentialPrompt } from './password-dialog.js';
import { resolveTimeoutMs } from './policy.js';
import { SftpService, type TransferParams } from './sftp.js';
import { TransferManager, type Direction } from './transfer-manager.js';
import { Diagnostics } from './diagnostics.js';
import { SftpBatches } from './sftp-batches.js';
import { CommandBatches } from './command-batches.js';
import { execCommand } from './ssh-exec.js';
import { TaskManager } from './task-manager.js';
import { ShellManager } from './shell-manager.js';
import { compactInstructionsFor, registerCompactTools } from './compact-tools.js';
import {
  buildConnectPayload,
  buildErrorResponse,
  buildFullAuthSchema,
  buildSyncTransferErrorResponse,
  filterDisabledAuthInToolsList,
  formatBatchPlanManifest,
  formatConnectSuccessText,
  okResult as ok,
  renderStreams,
  resolveAuthCapabilities,
  taskUnifiedSemantics,
  transferUnifiedSemantics,
  type AuthCapabilities,
  type ErrorRecoveryContext,
} from './tool-helpers.js';

export const SERVER_NAME = 'ssh-sftp-mcp';
export const SERVER_VERSION = '0.1.0';
/** 固定 SDK 支持的协议版本；2026-07-28 不在 @modelcontextprotocol/sdk@1.32.2 支持范围。 */
export const TARGET_PROTOCOL_VERSION = '2025-11-25';

const authSchema = buildFullAuthSchema(true);

function installDynamicAuthToolsListFilter(server: McpServer, caps: AuthCapabilities, logger: Logger): void {
  const internal = server.server as unknown as {
    _requestHandlers?: Map<string, (request: unknown, extra: unknown) => Promise<unknown>>;
  };
  const orig = internal._requestHandlers?.get('tools/list');
  if (!orig || !internal._requestHandlers) {
    logger.warn('server.tools_list_filter_unavailable', { reason: 'sdk_request_handlers_missing' });
    return;
  }
  internal._requestHandlers.set('tools/list', async (request, extra) => {
    const res = await orig(request, extra);
    if (res && typeof res === 'object' && 'tools' in res) {
      return filterDisabledAuthInToolsList(
        res as { tools?: Array<{ name?: string; inputSchema?: Record<string, unknown> }> },
        caps.enabledTypes,
      );
    }
    return res;
  });
}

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
  connectionId: z.string().optional(),
  host: z.string(),
  port: z.number().int(),
  username: z.string(),
  state: z.enum([...connectionStateSchema.options, 'probing', 'awaiting_user', 'failed', 'cancelled', 'expired']),
  authType: z.enum(['keyPath', 'agent', 'password']).optional(),
  serverFingerprint: z.string().optional(),
  reused: z.boolean().optional(),
  viaConnectionId: z.string().optional(),
  legacyAlgorithms: z.boolean().optional(),
  requestId: z.string().optional(),
  stage: z.enum(['host_verification', 'password']).optional(),
  promptMode: z.enum(['password_and_host', 'host_confirm_only']).optional(),
  expiresAt: z.string().optional(),
  trustScope: z.enum(['once', 'known_hosts']).optional(),
  trustWarning: z.string().optional(),
  error: z.object({ code: z.string(), message: z.string(), hint: z.string().optional() }).optional(),
});

const requestIdSchema = z.string().regex(/^req_[a-f0-9]{32}$/);

function interactiveResult(status: InteractiveStatus) {
  const target = `${status.host}:${status.port}`;
  const follow = `Call ssh_connect_status with requestId=${status.requestId} to continue the same connection request.`;
  switch (status.state) {
    case 'probing':
    case 'connecting':
      return ok(status, `SSH request for ${target} is ${status.state}. ${follow}`);
    case 'awaiting_user': {
      const action = status.promptMode === 'host_confirm_only'
        ? 'Compare the fingerprint in the local SSH-MCP window with a trusted source and choose Trust and Connect.'
        : status.stage === 'host_verification'
        ? 'Open the local SSH-MCP window and verify the host fingerprint using an independent trusted source.'
        : 'Enter the SSH password in the local SSH-MCP window.';
      return ok(status, `${target}: ${action} The request expires at ${status.expiresAt}. ${follow}`);
    }
    case 'failed':
      return ok(status, `${status.error.code}: ${status.error.message}${status.error.hint ? `\n${status.error.hint}` : ''}`);
    case 'ready':
      return ok(status, `Connected to ${target}; connectionId=${status.connectionId}.${status.trustWarning ? ` ${status.trustWarning}` : ''}`);
    case 'cancelled':
    case 'expired':
      return ok(status, `SSH request for ${target} ${status.state}.`);
  }
}

const outputFormat = z.enum(['text', 'structured', 'both']).default('text')
  .describe('text puts content in text, structured puts it in structuredContent, both keeps the legacy shape');
/** 读日志类工具默认保留既有的“结构化正文 + 文本摘要”行为。 */
const bodyOutputFormat = z.enum(['text', 'structured', 'both']).default('structured')
  .describe('structured keeps the body in structuredContent with a short text summary; text puts the body in the text block; both duplicates it');

const remotePathStyle = z.enum(['posix', 'windows']).default('posix')
  .describe('Use windows when the remote is Windows OpenSSH; accepts a full drive path or a plain relative path');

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
  outcome: z.enum(['succeeded', 'failed', 'timed_out', 'unknown']).optional(),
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
  droppedBytes: z.number().optional(),
  dataLost: z.boolean().optional(),
  truncatedInSlice: z.boolean(),
  eof: z.boolean(),
});

const pollOutputSchema = taskSummarySchema.extend({
  terminal: z.boolean().optional(),
  success: z.boolean().nullable().optional(),
  outcome: z.enum(['succeeded', 'failed', 'timed_out', 'cancelled', 'unknown']).optional(),
  durationMs: z.number().optional(),
  retryable: z.boolean().optional(),
  outputComplete: z.boolean().optional(),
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
  viaConnectionId: z.string().optional(),
  legacyAlgorithms: z.boolean().optional(),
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

const retryPolicySchema = z.enum(['never', 'before-dispatch', 'idempotent-once']);

const batchStepSummarySchema = z.object({
  id: z.string(),
  state: z.enum(['pending', 'running', 'succeeded', 'failed', 'timed_out', 'cancelled', 'unknown', 'blocked']),
  attempt: z.number().int(),
  retryCount: z.number().int(),
  startedAt: z.string().nullable(),
  endedAt: z.string().nullable(),
  durationMs: z.number().nullable(),
  exitCode: z.number().int().nullable(),
  signal: z.string().nullable(),
  stdoutBytes: z.number(),
  stderrBytes: z.number(),
  stdoutTruncated: z.boolean(),
  stderrTruncated: z.boolean(),
  stdoutStartOffset: z.number(),
  stdoutNextOffset: z.number(),
  stderrStartOffset: z.number(),
  stderrNextOffset: z.number(),
  errorCode: z.string().nullable(),
  note: z.string().nullable(),
});

const batchSummarySchema = z.object({
  batchId: z.string(),
  name: z.string().nullable(),
  connectionId: z.string(),
  state: z.enum(['queued', 'running', 'cancelling', 'completed', 'completed_with_errors', 'cancelled', 'unknown_after_disconnect']),
  terminal: z.boolean(),
  success: z.boolean().nullable(),
  outcome: z.enum(['succeeded', 'failed', 'timed_out', 'cancelled', 'unknown']),
  durationMs: z.number(),
  retryable: z.boolean(),
  stopOnError: z.boolean(),
  totalSteps: z.number().int(),
  counts: z.record(z.string(), z.number()),
  activeStepId: z.string().nullable(),
  activeAttempt: z.number().int().nullable(),
  startedAt: z.string(),
  updatedAt: z.string(),
  endedAt: z.string().nullable(),
  nextOffset: z.number().int().nullable(),
  steps: z.array(batchStepSummarySchema),
});

const offsetSliceOutputSchema = z.object({
  text: z.string().optional(),
  fromOffset: z.number(),
  nextOffset: z.number(),
  droppedBeforeOffset: z.number(),
  droppedBytes: z.number().optional(),
  dataLost: z.boolean().optional(),
  truncatedInSlice: z.boolean(),
  eof: z.boolean(),
});
const batchStatusOutputSchema = batchSummarySchema.extend({
  output: z.object({
    stepId: z.string(),
    outputComplete: z.boolean().optional(),
    stdout: offsetSliceOutputSchema,
    stderr: offsetSliceOutputSchema,
  }).optional(),
});

function formatBatch(status: z.infer<typeof batchSummarySchema>): string {
  const counts = Object.entries(status.counts)
    .filter(([, value]) => value > 0)
    .map(([key, value]) => `${key}=${value}`)
    .join(' ');
  return [
    `batch ${status.batchId} state=${status.state} outcome=${status.outcome} steps=${status.totalSteps}${counts ? ` (${counts})` : ''}`,
    status.activeStepId ? `active=${status.activeStepId}#${status.activeAttempt ?? 0}` : '',
    status.nextOffset === null ? '' : `next step offset=${status.nextOffset}`,
  ].filter(Boolean).join('\n');
}

const readTextOutputSchema = z.object({
  remotePath: z.string(),
  mode: z.enum(['tail', 'range']),
  encoding: z.literal('utf8'),
  content: z.string().optional(),
  startOffset: z.number(),
  nextOffset: z.number(),
  fileSize: z.number(),
  snapshotSize: z.number().nullable(),
  eof: z.boolean(),
  truncated: z.boolean(),
  mtime: z.string().nullable(),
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
  terminal: z.boolean().optional(),
  success: z.boolean().nullable().optional(),
  outcome: z.enum(['succeeded', 'failed', 'timed_out', 'cancelled', 'unknown']).optional(),
  durationMs: z.number().optional(),
  retryable: z.boolean().optional(),
  result: transferOutputSchema.optional(),
  error: z.object({ code: z.string(), message: z.string(), hint: z.string().optional() }).optional(),
});

type TransferStatus = z.infer<typeof transferStatusSchema>;

function formatTransfer(status: TransferStatus): string {
  const header = [status.transferId, status.direction, status.state, '(' + status.phase + ')'].join(' ');
  const progress = status.bytesTransferred + '/' + (status.totalBytes ?? '?') + ' B, read back ' + status.bytesVerified +
    ' B, target ' + status.targetState + '; temp cleaned ' + status.tempCleaned;
  return [header, progress, status.error ? status.error.code + ': ' + status.error.message : '',
    status.error?.hint ?? ''].filter(Boolean).join('\n');
}

export interface ServerDeps {
  config: Config;
  logger: Logger;
  credentialPrompt?: CredentialPrompt;
  interactiveTimeoutMs?: number;
  /** 可选覆盖本机交互式密码窗口可用性（主要用于跨平台自动化测试）。 */
  desktopPromptAvailable?: boolean;
}

export interface BuiltServer {
  server: McpServer;
  manager: ConnectionManager;
  tasks: TaskManager;
  shells: ShellManager;
  sftp: SftpService;
  shutdown: () => Promise<void>;
}

export function buildServer(deps: ServerDeps): BuiltServer {
  const { config } = deps;
  const startedAtMs = Date.now();
  const diagnostics = new Diagnostics();
  const logger = diagnostics.wrap(deps.logger);
  const transfers = new TransferManager(config, logger);
  const manager = new ConnectionManager(config, logger);
  const desktopPromptAvailable = deps.desktopPromptAvailable ?? (
    deps.credentialPrompt !== undefined || (process.platform === 'win32' && Boolean(process.env['SystemRoot']))
  );
  const caps = resolveAuthCapabilities(config, desktopPromptAvailable);
  const interactive = new InteractiveConnections(manager, deps.credentialPrompt ?? promptForPassword(logger),
    logger, deps.interactiveTimeoutMs, config.toolset);
  const outputBudget = new OutputBufferBudget(config.totalOutputBufferBytes);
  const tasks = new TaskManager(config, manager, logger, outputBudget);
  const shells = new ShellManager(config, manager, logger, outputBudget);
  const sftp = new SftpService(config, manager, logger);
  const batches = new SftpBatches(config, manager, sftp, transfers);
  const commandBatches = new CommandBatches(config, manager, logger, undefined, outputBudget);

  const fullAuthInstructions = [
    caps.desktopPromptAvailable
      ? 'For on-demand password login on a local desktop, call ssh_connect with auth {"type":"interactivePassword"}, poll ssh_connect_status with requestId, guide the user to verify unfamiliar hosts and enter the password in the local SSH-MCP window, and continue with connectionId when ready.'
      : caps.passwordEnabled
        ? 'Use ssh_connect with keyPath, agent, or password (passwordEnv); local desktop password prompt is unavailable on this host.'
        : 'Password login is disabled; use ssh_connect with keyPath or agent.',
    caps.plaintextEnabled
      ? 'When the user voluntarily provides a password in chat, plaintextPassword connects directly for trusted hosts or requests local fingerprint confirmation for unknown hosts (never ask for passwords in chat).'
      : '',
  ].filter(Boolean).join(' ');

  const server = new McpServer({ name: SERVER_NAME, version: SERVER_VERSION }, {
    instructions: config.toolset !== 'full'
      ? compactInstructionsFor(config.toolset, caps)
      : `${fullAuthInstructions} ` +
        'Use ssh_exec for short non-interactive commands (supports optional one-shot stdin/stdinEnv). Use ssh_exec_start plus ssh_task_poll for long-running commands, ' +
        'ssh_shell_open / ssh_shell_send / ssh_shell_read / ssh_shell_close for interactive PTY menus/CLIs, ' +
        'and ssh_exec_batch_start for an ordered diagnostic sequence on one host. ' +
        'Use sftp_read_text (mode=tail or range) to inspect remote logs without transferring whole files. ' +
        'Use sftp_upload_start / sftp_download_start plus sftp_transfer_status for large transfers, and sftp_batch_plan ' +
        'before sftp_batch_start for directory transfers. Commands and transfers are never replayed automatically after an unknown outcome.',
  });

  manager.start();

  let shuttingDown: Promise<void> | undefined;
  const shutdown = (): Promise<void> => {
    shuttingDown ??= (async () => {
      await Promise.all([
        interactive.shutdown(),
        tasks.shutdown(),
        shells.shutdown(),
        transfers.shutdown(),
        batches.shutdown(),
        commandBatches.shutdown(),
      ]);
      await manager.shutdown();
    })();
    return shuttingDown;
  };

  if (config.toolset !== 'full') {
    registerCompactTools({
      server,
      config,
      logger,
      manager,
      interactive,
      tasks,
      shells,
      sftp,
      transfers,
      batches,
      commandBatches,
      outputBudget,
      diagnostics,
      desktopPromptAvailable,
      startedAtMs,
    });
    installDynamicAuthToolsListFilter(server, caps, logger);
    return { server, manager, tasks, shells, sftp, shutdown };
  }

  const errCtx = (extra: Partial<ErrorRecoveryContext> = {}): ErrorRecoveryContext => ({
    toolset: config.toolset,
    caps,
    ...extra,
  });
  const fail = (error: unknown, extra: Partial<ErrorRecoveryContext> = {}) => buildErrorResponse(error, errCtx(extra));

  const transferAnnotations = { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true };
  const readAnnotations = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false };

  const fullConnectAuthDesc = [
    caps.desktopPromptAvailable
      ? 'For desktop password login, use auth {"type":"interactivePassword"} and poll ssh_connect_status; verify unfamiliar hosts in the local window.'
      : '',
    caps.passwordEnabled
      ? 'For injected password, use auth {"type":"password","passwordEnv":"SSH_MCP_PASSWORD_..."}.'
      : 'Password login is disabled.',
    caps.plaintextEnabled
      ? 'With plaintext password enabled, plaintextPassword connects directly for trusted hosts and confirms unknown hosts locally.'
      : '',
    'Private key (keyPath) and SSH Agent (agent) require a known_hosts match. Changed or revoked keys are rejected.',
  ].filter(Boolean).join(' ');

  server.registerTool(
    'ssh_connect',
    {
      title: 'Connect via SSH',
      description:
        `Connects to the specified host (supports optional ProxyJump viaConnectionId, opt-in reuseExisting, and opt-in allowLegacyAlgorithms). ${fullConnectAuthDesc} ` +
        'Exec and SFTP use connectionId after readiness. This tool can connect to any network-reachable address bounded by host allowlist/firewall.',
      inputSchema: {
        host: z.string().min(1).describe('Target hostname, IPv4, or IPv6 (IPv6 may be written as [::1])'),
        port: z.number().int().min(1).max(65535).default(22),
        username: z.string().min(1).max(128),
        auth: authSchema,
        connectTimeoutMs: z.number().int().min(1000).max(120000).optional(),
        viaConnectionId: z.string().min(1).optional()
          .describe('Optional ready jump connectionId (ProxyJump); supports chaining up to 4 hops'),
        allowLegacyAlgorithms: z.boolean().optional()
          .describe('Opt-in to append legacy SHA-1/CBC algorithms for old servers (requires SSH_MCP_ALLOW_LEGACY_ALGORITHMS=true)'),
        reuseExisting: z.boolean().default(false)
          .describe('Reuse an existing matching ready connection when host trust and auth scope match'),
      },
      outputSchema: connectOutputSchema,
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: false,
        openWorldHint: true,
      },
    },
    async (args, extra) => {
      try {
        const targetParams = {
          host: args.host,
          port: args.port,
          username: args.username,
          ...(args.connectTimeoutMs !== undefined ? { connectTimeoutMs: args.connectTimeoutMs } : {}),
          ...(args.viaConnectionId !== undefined ? { viaConnectionId: args.viaConnectionId } : {}),
          ...(args.allowLegacyAlgorithms !== undefined ? { allowLegacyAlgorithms: args.allowLegacyAlgorithms } : {}),
          ...(args.reuseExisting ? { reuseExisting: true } : {}),
        };
        if (args.auth.type === 'interactivePassword') {
          const started = interactive.start(targetParams, extra.signal);
          if ('requestId' in started) return interactiveResult(started);
          return ok(buildConnectPayload(started), formatConnectSuccessText(started));
        }
        const info = args.auth.type === 'plaintextPassword'
          ? await interactive.startWithPassword(targetParams, takePlaintextPassword(args.auth, config), extra.signal)
          : await manager.connect({
              ...targetParams,
              auth: args.auth,
            }, extra.signal);
        if ('requestId' in info) return interactiveResult(info);
        return ok(buildConnectPayload(info), formatConnectSuccessText(info));
      } catch (error) {
        logger.warn('tool.ssh_connect.failed', { code: toToolError(error).code });
        return fail(error, { host: args.host, port: args.port, username: args.username });
      }
    },
  );

  server.registerTool('ssh_connect_status', {
    title: 'Check interactive SSH connection',
    description: 'Poll the requestId returned by ssh_connect for a local password or host confirmation prompt. While awaiting_user, direct the user to the local SSH-MCP window. When ready, use connectionId to continue the original task.',
    inputSchema: { requestId: requestIdSchema },
    outputSchema: connectOutputSchema,
    annotations: readAnnotations,
  }, ({ requestId }) => {
    try { return interactiveResult(interactive.get(requestId)); }
    catch (error) { return fail(error); }
  });

  server.registerTool('ssh_connect_cancel', {
    title: 'Cancel interactive SSH connection',
    description: 'Cancel a pending interactive SSH connection request and close its local prompt. To close an established session, use ssh_disconnect.',
    inputSchema: { requestId: requestIdSchema },
    outputSchema: connectOutputSchema,
    annotations: { ...readAnnotations, readOnlyHint: false, idempotentHint: true },
  }, ({ requestId }) => {
    try { return interactiveResult(interactive.cancel(requestId)); }
    catch (error) { return fail(error); }
  });

  server.registerTool(
    'ssh_exec',
    {
      title: 'Run a short remote command',
      description:
        'Runs a non-interactive command on the remote host (no PTY; optional one-shot stdin/stdinEnv) and returns stdout/stderr/exit code. ' +
        'The command has the full shell privileges of that SSH account and may cause any remote side effect; the server does not block commands by keyword. ' +
        'Output is byte-capped; timeouts and truncation are reported explicitly. Use ssh_exec_start for long-running work or ssh_shell_open for interactive TTY menus.',
      inputSchema: {
        connectionId: z.string().min(1),
        command: z.string().min(1).max(100000).describe('Command text passed verbatim to the remote shell'),
        timeoutMs: z.number().int().min(1000).optional(),
        retryPolicy: z.enum(['never', 'before-dispatch']).default('before-dispatch')
          .describe('before-dispatch retries once on the existing SSH connection if the server explicitly rejects opening the session due to resource shortage. Ambiguous results are never replayed.'),
        stdin: z.string().optional().describe('Optional UTF-8 stdin text written once and closed (EOF); mutually exclusive with stdinEnv'),
        stdinEnv: z.string().min(1).optional()
          .describe('Environment variable holding sensitive stdin (e.g. sudo -S password); must start with SSH_MCP_PASSWORD_ENV_PREFIX'),
        stdinAppendNewline: z.boolean().optional()
          .describe('Append trailing newline if missing (defaults to true for stdinEnv, false for stdin)'),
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
    async (args, extra) => {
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
          {
            retry: args.retryPolicy,
            signal: extra.signal,
            config,
            ...(args.stdin !== undefined ? { stdin: args.stdin } : {}),
            ...(args.stdinEnv !== undefined ? { stdinEnv: args.stdinEnv } : {}),
            ...(args.stdinAppendNewline !== undefined ? { stdinAppendNewline: args.stdinAppendNewline } : {}),
          },
        );
        const meta =
          `[exitCode=${result.exitCode ?? 'null'} outcome=${result.outcome} durationMs=${result.durationMs}` +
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
      title: 'Start a long-running command',
      description:
        'Starts a long-running non-interactive remote command and returns a taskId immediately; poll output increments with ssh_task_poll and stop it with ssh_task_cancel. ' +
        'Task state and output buffers live only in this server process; after a restart or disconnect the remote state cannot be confirmed (marked unknown_after_disconnect), and commands are never replayed automatically. ' +
        'Cancel only closes the SSH channel owned by this server; it does not guarantee that the remote process or its children have terminated.',
      inputSchema: {
        connectionId: z.string().min(1),
        command: z.string().min(1).max(100000),
        timeoutMs: z.number().int().min(1000).optional(),
        stdin: z.string().optional().describe('Optional UTF-8 stdin text written once and closed (EOF); mutually exclusive with stdinEnv'),
        stdinEnv: z.string().min(1).optional()
          .describe('Environment variable holding sensitive stdin; must start with SSH_MCP_PASSWORD_ENV_PREFIX'),
        stdinAppendNewline: z.boolean().optional()
          .describe('Append trailing newline if missing (defaults to true for stdinEnv, false for stdin)'),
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
    async (args, extra) => {
      try {
        const timeoutMs = resolveTimeoutMs(
          args.timeoutMs,
          config.execTimeoutMs,
          config.maxExecTimeoutMs,
          'timeoutMs',
        );
        const task = await tasks.start(args.connectionId, args.command, timeoutMs, extra.signal, {
          ...(args.stdin !== undefined ? { stdin: args.stdin } : {}),
          ...(args.stdinEnv !== undefined ? { stdinEnv: args.stdinEnv } : {}),
          ...(args.stdinAppendNewline !== undefined ? { stdinAppendNewline: args.stdinAppendNewline } : {}),
        });
        return ok(
          {
            taskId: task.taskId,
            connectionId: task.connectionId,
            state: task.state,
            startedAt: task.startedAt,
          },
          `Task started: taskId=${task.taskId} state=${task.state}`,
        );
      } catch (error) {
        return fail(error);
      }
    },
  );

  server.registerTool(
    'ssh_task_poll',
    {
      title: 'Poll a long-running task',
      description:
        'Returns task state and reads stdout/stderr increments from independent byte offsets. Returns running immediately when there is no new output; it never blocks. ' +
        'Pass stdoutAfterOffset / stderrAfterOffset and use the returned nextOffset of each stream; gaps from buffer recycling are reported in the droppedBeforeOffset of that stream.',
      inputSchema: {
        taskId: z.string().min(1),
        stdoutAfterOffset: z.number().int().min(0).default(0).describe('stdout nextOffset from the previous poll; use 0 on the first call'),
        stderrAfterOffset: z.number().int().min(0).default(0).describe('stderr nextOffset from the previous poll; use 0 on the first call'),
        outputFormat,
        maxBytes: z.number().int().min(256).max(1048576).default(65536).describe('Maximum bytes returned per stream in this call'),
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
        const semantics = taskUnifiedSemantics(result);
        const { text: stdout, ...stdoutMetadata } = result.stdout;
        const { text: stderr, ...stderrMetadata } = result.stderr;
        const warnings = [
          formatDataLostWarning('stdout', result.stdout, result.buffer.stdout.endOffset),
          formatDataLostWarning('stderr', result.stderr, result.buffer.stderr.endOffset),
        ].filter(Boolean);
        const body = args.outputFormat === 'structured' ? '' : renderStreams(stdout, stderr);
        const meta =
          `[state=${result.state} outcome=${semantics.outcome} next stdout=${result.stdout.nextOffset} stderr=${result.stderr.nextOffset}` +
          `${result.stdout.droppedBeforeOffset > 0 ? ` stdoutDroppedBefore=${result.stdout.droppedBeforeOffset}` : ''}` +
          `${result.stderr.droppedBeforeOffset > 0 ? ` stderrDroppedBefore=${result.stderr.droppedBeforeOffset}` : ''}` +
          `${result.outputComplete ? '' : ' outputComplete=false'}` +
          `${result.exitCode !== null ? ` exitCode=${result.exitCode}` : ''}` +
          `${result.note ? ` ${result.note}` : ''}]`;
        const metadata = { ...result, ...semantics, stdout: stdoutMetadata, stderr: stderrMetadata };
        const textOut = [...warnings, body, meta].filter(Boolean).join('\n');
        return ok(args.outputFormat === 'text' ? metadata : { ...result, ...semantics }, textOut);
      } catch (error) {
        return fail(error);
      }
    },
  );

  server.registerTool(
    'ssh_task_cancel',
    {
      title: 'Cancel a long-running task',
      description:
        'Requests termination and closure of the SSH exec channel owned by this task. channelCloseConfirmed reports whether channel closure was observed. ' +
        'that only means the request was acknowledged by the server or remote side, and does not prove the remote command or its children have terminated.',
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

  const shellStateSchema = z.enum(['running', 'closing', 'closed', 'lost']);

  server.registerTool(
    'ssh_shell_open',
    {
      title: 'Open an interactive PTY shell',
      description:
        'Opens a bounded interactive PTY shell channel (e.g. for iFORT bastion menus, network devices, or interactive CLIs) and returns a shellId with initial screen output. ' +
        'ANSI/VT100 escape sequences are stripped by default (stripAnsi=true). Never auto-replayed on disconnect.',
      inputSchema: {
        connectionId: z.string().min(1),
        term: z.string().min(1).max(64).default('xterm-256color'),
        cols: z.number().int().min(20).max(500).default(120),
        rows: z.number().int().min(5).max(200).default(40),
        stripAnsi: z.boolean().default(true).describe('Strip ANSI/VT100 escape sequences for clean LLM consumption'),
        waitForRegex: z.string().min(1).max(256).optional()
          .describe('Optional JS regex (multiline) to wait for in initial screen output before returning'),
        quietMs: z.number().int().min(50).max(10_000).default(300)
          .describe('Silence window after output arrives before returning when waitForRegex is omitted'),
        timeoutMs: z.number().int().min(200).max(60_000).optional(),
        maxBytes: z.number().int().min(256).max(1_048_576).default(65_536),
        outputFormat,
      },
      outputSchema: z.object({
        shellId: z.string(),
        connectionId: z.string(),
        state: shellStateSchema,
        term: z.string(),
        cols: z.number().int(),
        rows: z.number().int(),
        stripAnsi: z.boolean(),
        startedAt: z.string(),
        output: z.string().optional(),
        fromOffset: z.number(),
        nextOffset: z.number(),
        droppedBeforeOffset: z.number(),
        droppedBytes: z.number().optional(),
        dataLost: z.boolean().optional(),
        endOffset: z.number().optional(),
        outputComplete: z.boolean().optional(),
        matched: z.boolean(),
        timedOut: z.boolean(),
        eof: z.boolean(),
        exitCode: z.number().int().nullable(),
        signal: z.string().nullable(),
      }),
      annotations: { ...transferAnnotations, idempotentHint: false },
    },
    async (args, extra) => {
      try {
        const result = await shells.open({
          connectionId: args.connectionId,
          term: args.term,
          cols: args.cols,
          rows: args.rows,
          stripAnsi: args.stripAnsi,
          ...(args.waitForRegex !== undefined ? { waitForRegex: args.waitForRegex } : {}),
          quietMs: args.quietMs,
          ...(args.timeoutMs !== undefined ? { timeoutMs: args.timeoutMs } : {}),
          maxBytes: args.maxBytes,
        }, extra.signal);
        const { output, ...metadata } = result;
        const lostWarn = formatDataLostWarning('pty output', result, result.endOffset);
        const meta = `[shellId=${result.shellId} state=${result.state} next=${result.nextOffset}${result.timedOut ? ' timedOut' : ''}${result.dataLost ? ` droppedBytes=${result.droppedBytes}` : ''}]`;
        const textOut = [lostWarn, args.outputFormat === 'structured' ? '' : output, meta].filter(Boolean).join('\n');
        return ok(args.outputFormat === 'text' ? metadata : result, textOut);
      } catch (error) {
        return fail(error);
      }
    },
  );

  server.registerTool(
    'ssh_shell_send',
    {
      title: 'Send input to a PTY shell',
      description:
        'Sends interactive input (menu selection, command, control character like \\u0003, or inputEnv secret) to an open PTY shell, ' +
        'waits for waitForRegex or output silence (quietMs), and returns incremental output from byte offsets. Never automatically retried.',
      inputSchema: {
        shellId: z.string().min(1),
        input: z.string().optional().describe('Text or control chars to send; mutually exclusive with inputEnv'),
        inputEnv: z.string().min(1).optional()
          .describe('Environment variable holding sensitive input (e.g. bastion secondary password or sudo); must start with SSH_MCP_PASSWORD_ENV_PREFIX'),
        appendNewline: z.boolean().default(true).describe('Append carriage return (\\r) when input does not end with \\r or \\n'),
        waitForRegex: z.string().min(1).max(256).optional(),
        quietMs: z.number().int().min(50).max(10_000).default(300),
        timeoutMs: z.number().int().min(200).max(120_000).optional(),
        maxBytes: z.number().int().min(256).max(1_048_576).default(65_536),
        outputFormat,
      },
      outputSchema: z.object({
        shellId: z.string(),
        connectionId: z.string(),
        state: shellStateSchema,
        output: z.string().optional(),
        fromOffset: z.number(),
        nextOffset: z.number(),
        droppedBeforeOffset: z.number(),
        droppedBytes: z.number().optional(),
        dataLost: z.boolean().optional(),
        endOffset: z.number().optional(),
        outputComplete: z.boolean().optional(),
        truncatedInSlice: z.boolean(),
        matched: z.boolean(),
        timedOut: z.boolean(),
        eof: z.boolean(),
        exitCode: z.number().int().nullable(),
        signal: z.string().nullable(),
      }),
      annotations: { ...transferAnnotations, idempotentHint: false },
    },
    async (args, extra) => {
      try {
        const result = await shells.send({
          shellId: args.shellId,
          ...(args.input !== undefined ? { input: args.input } : {}),
          ...(args.inputEnv !== undefined ? { inputEnv: args.inputEnv } : {}),
          appendNewline: args.appendNewline,
          ...(args.waitForRegex !== undefined ? { waitForRegex: args.waitForRegex } : {}),
          quietMs: args.quietMs,
          ...(args.timeoutMs !== undefined ? { timeoutMs: args.timeoutMs } : {}),
          maxBytes: args.maxBytes,
        }, extra.signal);
        const { output, ...metadata } = result;
        const lostWarn = formatDataLostWarning('pty output', result, result.endOffset);
        const meta = `[state=${result.state} next=${result.nextOffset} matched=${result.matched}${result.timedOut ? ' timedOut' : ''}${result.eof ? ' eof' : ''}${result.dataLost ? ` droppedBytes=${result.droppedBytes}` : ''}]`;
        const textOut = [lostWarn, args.outputFormat === 'structured' ? '' : output, meta].filter(Boolean).join('\n');
        return ok(args.outputFormat === 'text' ? metadata : result, textOut);
      } catch (error) {
        return fail(error);
      }
    },
  );

  server.registerTool(
    'ssh_shell_read',
    {
      title: 'Read buffered output from a PTY shell',
      description: 'Reads incremental PTY shell output from afterOffset without blocking.',
      inputSchema: {
        shellId: z.string().min(1),
        afterOffset: z.number().int().min(0).default(0),
        maxBytes: z.number().int().min(256).max(1_048_576).default(65_536),
        outputFormat,
      },
      outputSchema: z.object({
        shellId: z.string(),
        connectionId: z.string(),
        state: shellStateSchema,
        output: z.string().optional(),
        fromOffset: z.number(),
        nextOffset: z.number(),
        droppedBeforeOffset: z.number(),
        droppedBytes: z.number().optional(),
        dataLost: z.boolean().optional(),
        endOffset: z.number().optional(),
        outputComplete: z.boolean().optional(),
        truncatedInSlice: z.boolean(),
        eof: z.boolean(),
        exitCode: z.number().int().nullable(),
        signal: z.string().nullable(),
      }),
      annotations: readAnnotations,
    },
    async (args) => {
      try {
        const result = shells.read(args.shellId, args.afterOffset, args.maxBytes);
        const { output, ...metadata } = result;
        const lostWarn = formatDataLostWarning('pty output', result, result.endOffset);
        const meta = `[state=${result.state} next=${result.nextOffset}${result.eof ? ' eof' : ''}${result.dataLost ? ` droppedBytes=${result.droppedBytes}` : ''}]`;
        const textOut = [lostWarn, args.outputFormat === 'structured' ? '' : output, meta].filter(Boolean).join('\n');
        return ok(args.outputFormat === 'text' ? metadata : result, textOut);
      } catch (error) {
        return fail(error);
      }
    },
  );

  server.registerTool(
    'ssh_shell_close',
    {
      title: 'Close an interactive PTY shell',
      description: 'Closes the PTY shell channel and releases its connection channel slot. Idempotent.',
      inputSchema: { shellId: z.string().min(1) },
      outputSchema: z.object({
        shellId: z.string(),
        connectionId: z.string(),
        state: shellStateSchema,
        channelCloseConfirmed: z.boolean(),
        exitCode: z.number().int().nullable(),
        signal: z.string().nullable(),
      }),
      annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: false },
    },
    async (args) => {
      try {
        const result = await shells.close(args.shellId);
        return ok({ ...result }, `shell=${result.shellId} state=${result.state} channelCloseConfirmed=${result.channelCloseConfirmed}`);
      } catch (error) {
        return fail(error);
      }
    },
  );

  server.registerTool(
    'ssh_exec_batch_start',
    {
      title: 'Run a batch of commands on one host',
      description:
        'Starts an ordered batch of diagnostic commands on one existing connection and returns a batchId immediately. ' +
        'Steps run one at a time, each in its own SSH exec channel and with its own exit code, duration and output offsets. ' +
        'A non-zero exit code is a real step result, not a transport error. stopOnError blocks later steps; an unknown outcome always stops the batch and is never replayed automatically. ' +
        'Poll with ssh_exec_batch_status and read step output by byte offset.',
      inputSchema: {
        connectionId: z.string().min(1),
        name: z.string().min(1).max(64).refine((value) => value.trim() !== '', 'name must not be blank')
          .optional().describe('Optional label for the batch'),
        steps: z.array(z.object({
          id: z.string().min(1).max(64).describe('Unique step id (letters, digits, . : _ -)'),
          command: z.string().min(1).max(config.batchStepCommandChars),
          timeoutMs: z.number().int().min(1000).max(config.maxExecTimeoutMs).optional(),
          retry: retryPolicySchema.default('never')
            .describe('idempotent-once lets this step retry once after an unknown result; only for side-effect-free commands'),
        })).min(1).max(config.batchMaxSteps),
        stopOnError: z.boolean().default(true),
        maxOutputBytesPerStream: z.number().int().min(256).max(1_048_576).default(65_536),
      },
      outputSchema: batchSummarySchema,
      annotations: { ...transferAnnotations, idempotentHint: false },
    },
    (args, extra) => {
      try {
        const steps = args.steps.map((step) => ({
          id: step.id,
          command: step.command,
          timeoutMs: resolveTimeoutMs(step.timeoutMs, config.execTimeoutMs, config.maxExecTimeoutMs, `steps.${step.id}.timeoutMs`),
          retry: step.retry,
        }));
        const result = commandBatches.start({
          connectionId: args.connectionId,
          ...(args.name !== undefined ? { name: args.name } : {}),
          steps,
          stopOnError: args.stopOnError,
          maxOutputBytesPerStream: args.maxOutputBytesPerStream,
        }, extra.signal);
        return ok({ ...result }, formatBatch(result));
      } catch (error) {
        return fail(error);
      }
    },
  );

  server.registerTool(
    'ssh_exec_batch_status',
    {
      title: 'Poll a command batch',
      description:
        'Returns batch and step summaries. Step output is not repeated here: pass stepId with stdoutAfterOffset / stderrAfterOffset to read one step output page. ' +
        'eof on a stream means that step has finished and no more bytes will arrive for it. outputFormat=text moves the selected page body into the text block.',
      inputSchema: {
        batchId: z.string().min(1),
        stepOffset: z.number().int().min(0).default(0),
        pageSize: z.number().int().min(1).max(100).default(20),
        stepId: z.string().min(1).optional().describe('Read output for this step'),
        stdoutAfterOffset: z.number().int().min(0).default(0),
        stderrAfterOffset: z.number().int().min(0).default(0),
        maxBytes: z.number().int().min(256).max(1_048_576).default(65_536),
        outputFormat: bodyOutputFormat,
      },
      outputSchema: batchStatusOutputSchema,
      annotations: readAnnotations,
    },
    (args) => {
      try {
        const result = commandBatches.status(args.batchId, args.stepOffset, args.pageSize,
          args.stepId === undefined ? undefined : {
            stepId: args.stepId,
            stdoutAfterOffset: args.stdoutAfterOffset,
            stderrAfterOffset: args.stderrAfterOffset,
            maxBytes: args.maxBytes,
          });
        const summary = formatBatch(result);
        const page = (result as {
          output?: {
            stepId: string;
            outputComplete?: boolean;
            stdout: { text: string; fromOffset: number; nextOffset: number; droppedBeforeOffset: number; droppedBytes: number; dataLost: boolean; eof: boolean };
            stderr: { text: string; fromOffset: number; nextOffset: number; droppedBeforeOffset: number; droppedBytes: number; dataLost: boolean; eof: boolean };
          };
        }).output;
        const stepMeta = page ? result.steps.find((s) => s.id === page.stepId) : undefined;
        const warnings = page
          ? [
              formatDataLostWarning('stdout', page.stdout, stepMeta?.stdoutNextOffset ?? page.stdout.nextOffset),
              formatDataLostWarning('stderr', page.stderr, stepMeta?.stderrNextOffset ?? page.stderr.nextOffset),
            ].filter(Boolean)
          : [];
        const extraText = page
          ? `step ${page.stepId} stdout=${page.stdout.fromOffset}..${page.stdout.nextOffset}${page.stdout.eof ? ' eof' : ''}` +
            ` stderr=${page.stderr.fromOffset}..${page.stderr.nextOffset}${page.stderr.eof ? ' eof' : ''}` +
            `${page.outputComplete === false ? ' outputComplete=false' : ''}`
          : '';
        const includeBody = page !== undefined && args.outputFormat !== 'structured';
        const body = includeBody
          ? [...warnings, page.stdout.text, page.stderr.text ? `--- stderr ---\n${page.stderr.text}` : '', extraText]
              .filter((part) => part !== '').join('\n')
          : [summary, ...warnings, extraText].filter((part) => part !== '').join('\n');
        if (page && args.outputFormat === 'text') {
          const { text: stdoutText, ...stdoutMeta } = page.stdout;
          const { text: stderrText, ...stderrMeta } = page.stderr;
          void stdoutText;
          void stderrText;
          return ok({ ...result, output: { stepId: page.stepId, ...(page.outputComplete !== undefined ? { outputComplete: page.outputComplete } : {}), stdout: stdoutMeta, stderr: stderrMeta } }, body);
        }
        return ok({ ...result }, body);
      } catch (error) {
        return fail(error);
      }
    },
  );

  server.registerTool(
    'ssh_exec_batch_cancel',
    {
      title: 'Cancel a command batch',
      description:
        'Requests stopping the batch: no further step starts, and the active exec channel is closed. ' +
        'Closing the channel does not prove the remote process or its children have terminated; keep polling until the batch settles.',
      inputSchema: { batchId: z.string().min(1) },
      outputSchema: batchSummarySchema,
      annotations: { ...transferAnnotations, idempotentHint: true },
    },
    (args) => {
      try {
        const result = commandBatches.cancel(args.batchId);
        return ok({ ...result }, formatBatch(result));
      } catch (error) {
        return fail(error);
      }
    },
  );

  server.registerTool(
    'ssh_exec_batch_retry',
    {
      title: 'Retry eligible batch steps',
      description:
        'Starts pending steps or retries failures known to have occurred before dispatch when retry is enabled. ' +
        'Replay an unknown step at most once with retry=idempotent-once, stepIds, and confirmUnknownStepIds. ' +
        'Timed-out, cancelled, and confirmed exit outcomes cannot be replayed.',
      inputSchema: {
        batchId: z.string().min(1),
        stepIds: z.array(z.string().min(1)).min(1).optional().describe('Explicit step ids to retry'),
        confirmUnknownStepIds: z.array(z.string().min(1)).optional()
          .describe('Selected unknown-outcome steps the caller has verified and allows to be replayed once'),
        connectionId: z.string().min(1).optional().describe('Reconnect target if the original connection was closed'),
      },
      outputSchema: batchSummarySchema,
      annotations: { ...transferAnnotations, idempotentHint: false },
    },
    (args, extra) => {
      try {
        const result = commandBatches.retry(args.batchId, args.stepIds, args.confirmUnknownStepIds, args.connectionId, extra.signal);
        return ok({ ...result }, formatBatch(result));
      } catch (error) {
        return fail(error);
      }
    },
  );

  server.registerTool(
    'ssh_connection_list',
    {
      title: 'List SSH connections',
      description: 'Lists metadata for SSH connections held by this server process (no private keys, passwords, or full command history).',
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
          `auth=${item.authType} channels=${item.activeChannels} ops=${item.operationCount} idleSince=${item.lastActivityAt}` +
          `${item.viaConnectionId ? ` via=${item.viaConnectionId}` : ''}` +
          `${item.legacyAlgorithms ? ' legacy=true' : ''}`,
      );
      return ok(
        { connections, count: connections.length },
        lines.length === 0 ? 'No active connections' : [...lines, `${connections.length} connection(s)`].join('\n'),
      );
    },
  );

  server.registerTool(
    'ssh_disconnect',
    {
      title: 'Close an SSH connection',
      description:
        'Closes the connection (and cascades child ProxyJump connections), its SFTP/exec channels, and releases related task buffers. Idempotent. Pass dryRun=true to preview affected resources without closing.',
      inputSchema: {
        connectionId: z.string().min(1),
        dryRun: z.boolean().default(false).describe('Preview cascade impact without disconnecting'),
      },
      outputSchema: z.object({
        connectionId: z.string(),
        dryRun: z.boolean().optional(),
        closed: z.boolean(),
        alreadyClosed: z.boolean(),
        affectedConnections: z.number().int().optional(),
        affectedTasks: z.number().int(),
        affectedTransfers: z.number().int().optional(),
        activeTransfers: z.number().int().optional(),
        affectedShells: z.number().int().optional(),
        affectedCommandBatches: z.number().int().optional(),
        activeCommandBatches: z.number().int().optional(),
        affectedSftpBatches: z.number().int().optional(),
        affectedChildConnections: z.number().int().optional(),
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
        const tree = manager.collectDescendantTree(args.connectionId);
        const affectedIds = tree.connectionIds;
        const affectedTasks = affectedIds.reduce((sum, id) => sum + tasks.activeCountFor(id), 0);
        const affectedTransfers = affectedIds.reduce((sum, id) => sum + transfers.activeCountFor(id), 0);
        const affectedShells = affectedIds.reduce((sum, id) => sum + shells.activeCountFor(id), 0);
        const affectedCommandBatches = affectedIds.reduce((sum, id) => sum + commandBatches.activeCountFor(id), 0);
        const affectedSftpBatches = affectedIds.reduce((sum, id) => sum + batches.activeCountFor(id), 0);

        if (args.dryRun) {
          return ok(
            {
              connectionId: args.connectionId,
              dryRun: true,
              closed: false,
              alreadyClosed: !tree.targetActive,
              affectedConnections: affectedIds.length,
              affectedTasks,
              affectedTransfers,
              activeTransfers: affectedTransfers,
              affectedShells,
              affectedCommandBatches,
              activeCommandBatches: affectedCommandBatches,
              affectedSftpBatches,
              affectedChildConnections: tree.childConnectionIds.length,
            },
            tree.targetActive
              ? `Dry-run disconnect: would close ${affectedIds.length} connection(s) (${tree.childConnectionIds.length} child), affecting tasks=${affectedTasks}, transfers=${affectedTransfers}, shells=${affectedShells}.`
              : 'Connection not found or already closed',
          );
        }

        const result = await manager.disconnect(args.connectionId);
        return ok(
          {
            connectionId: args.connectionId,
            closed: result.closed,
            alreadyClosed: result.alreadyClosed,
            affectedConnections: result.closed ? 1 + result.affectedChildConnections : result.affectedChildConnections,
            affectedTasks,
            affectedTransfers,
            activeTransfers: affectedTransfers,
            affectedShells,
            affectedCommandBatches,
            activeCommandBatches: affectedCommandBatches,
            affectedSftpBatches,
            affectedChildConnections: result.affectedChildConnections,
          },
          result.closed
            ? `Connection closed${result.affectedChildConnections > 0 ? ` (cascade closed ${result.affectedChildConnections} child connection(s))` : ''}`
            : 'Connection not found or already closed',
        );
      } catch (error) {
        return fail(error, { connectionId: args.connectionId });
      }
    },
  );

  server.registerTool(
    'sftp_list',
    {
      title: 'List a remote directory',
      description:
        'Lists remote directory entries sorted by name, with name, type, size, mtime and permission string; file contents are never returned. ' +
        'Large directories are paged via short-lived snapshot cursors bound to connection and path; pass refresh=true to rescan.',
      inputSchema: {
        connectionId: z.string().min(1),
        remotePath: z.string().min(1),
        remotePathStyle,
        pageSize: z.number().int().min(1).max(500).default(100),
        cursor: z.string().min(1).optional(),
        refresh: z.boolean().default(false).describe('Bypass cached directory snapshot and rescan'),
      },
      outputSchema: listOutputSchema,
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    async (args, extra) => {
      try {
        const result = await sftp.list(args.connectionId, args.remotePath, args.pageSize, args.cursor, args.remotePathStyle, extra.signal, args.refresh);
        const lines = result.entries.map(
          (entry) => `${entry.type === 'directory' ? 'd' : entry.type === 'symlink' ? 'l' : '-'} ${entry.mode} ${String(entry.size).padStart(12)} ${entry.mtime ?? '-'} ${entry.name}`,
        );
        const footer =
          `${result.remotePath}: ${result.entries.length} entries on this page, ${result.totalEntries} total` +
          `${result.nextCursor ? `; more pages available, cursor=${result.nextCursor}` : ''}`;
        return ok({ ...result }, [...lines, footer].join('\n'));
      } catch (error) {
        return fail(error, { connectionId: args.connectionId });
      }
    },
  );

  server.registerTool(
    'sftp_stat',
    {
      title: 'Stat a remote path',
      description:
        'Reads remote file/directory metadata. Defaults to lstat without following symlinks; set followSymlink=true to read the link target. File contents are never read.',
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
    async (args, extra) => {
      try {
        const result = await sftp.stat(args.connectionId, args.remotePath, args.followSymlink, args.remotePathStyle, extra.signal);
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

  server.registerTool(
    'sftp_read_text',
    {
      title: 'Read a remote text file range',
      description:
        'Reads a bounded range of a regular remote text file, typically the tail of a log. Rejects symbolic links and non-regular files. ' +
        'Offsets are UTF-8 byte offsets; tail starts at the first complete character in the window and range.nextOffset points to the first complete character not returned. ' +
        'By default the body stays in structuredContent with a short text summary; outputFormat=text puts the body in the text block. ' +
        'mode=tail reads the last `length` bytes; mode=range reads from a byte offset. Use sftp_download when the whole file is needed.',
      inputSchema: {
        connectionId: z.string().min(1),
        remotePath: z.string().min(1),
        remotePathStyle,
        mode: z.enum(['tail', 'range']).default('tail'),
        offset: z.number().int().min(0).default(0).describe('Byte offset for range mode; ignored in tail mode'),
        length: z.number().int().min(256).max(config.readTextMaxBytes).default(65536)
          .describe('Maximum bytes returned in this call; up to 3 extra bytes may be inspected at each boundary for UTF-8 alignment'),
        expectedSize: z.number().int().min(0).optional()
          .describe('Snapshot size from an earlier tail; a smaller file now returns SOURCE_CHANGED'),
        outputFormat: bodyOutputFormat,
      },
      outputSchema: readTextOutputSchema,
      annotations: readAnnotations,
    },
    async (args, extra) => {
      try {
        const result = await sftp.readText(args.connectionId, {
          remotePath: args.remotePath,
          style: args.remotePathStyle,
          mode: args.mode,
          offset: args.offset,
          length: args.length,
          ...(args.expectedSize !== undefined ? { expectedSize: args.expectedSize } : {}),
        }, extra.signal);
        const summary =
          `${result.remotePath} ${result.mode} bytes=${result.startOffset}..${result.nextOffset}/${result.fileSize} ` +
          `eof=${result.eof} encoding=${result.encoding}${result.truncated ? ' truncated' : ''}` +
          `${result.note ? `\n${result.note}` : ''}`;
        const includeBody = args.outputFormat !== 'structured';
        const body = includeBody && result.content !== '' ? `${result.content}\n${summary}` : summary;
        if (args.outputFormat === 'text') {
          const { content, ...metadata } = result;
          void content;
          return ok(metadata, body);
        }
        return ok({ ...result }, body);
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
    verifyAfterWrite: z.boolean().default(false).describe('Read back and verify SHA-256; adds extra disk or network I/O'),
    expectedSha256: z.string().regex(/^[\da-fA-F]{64}$/).optional().describe('Verify a known SHA-256 in a single pass'),
  };
  const uploadInput = {
    ...transferInput,
    allowNonAtomicNoOverwrite: z.boolean().default(false)
      .describe('Opt in to exclusive-create writes directly to the target; a failure or cancel may leave a partial file'),
  };
  const start = (direction: Direction, args: TransferParams, requestSignal?: AbortSignal) => {
    manager.get(args.connectionId);
    return transfers.start(args.connectionId, direction, (progress, signal, abort) =>
      sftp.transfer(direction, args, progress, signal, abort), requestSignal);
  };
  const sync = async (direction: Direction, args: TransferParams, requestSignal: AbortSignal) => {
    let transferId: string | undefined;
    try {
      const job = start(direction, args, requestSignal);
      transferId = job.status.transferId;
      const result = await job.completion;
      return ok({ ...result }, `Transfer complete: ${result.bytes} B, sha256=${result.sha256}, atomicPublish=${result.atomicPublish}`);
    } catch (error) {
      if (transferId) {
        return buildSyncTransferErrorResponse(transfers, transferId, error, errCtx({ connectionId: args.connectionId }));
      }
      return fail(error, { connectionId: args.connectionId });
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
  const uploadDescription = 'Uploads a local file readable by the server account. localPath is on this machine; remotePath uses POSIX form (or remotePathStyle=windows for a Windows OpenSSH server). ' +
    'Publishes atomically via a remote hardlink and refuses to overwrite by default. ' +
    'allowNonAtomicNoOverwrite=true writes the target directly with exclusive create and may leave a partial file on failure.';
  const downloadDescription = 'Downloads a remote file to a local path writable by the server account. localPath is on this machine; remotePath uses POSIX form. ' +
    'Publishes atomically and refuses to overwrite by default.';
  const syncDescription = ' This call waits for the transfer to finish. Use the matching *_start tool for long transfers.';
  const asyncDescription = ' Returns a transferId immediately; query progress and the final result with sftp_transfer_status.';

  server.registerTool('sftp_download', {
    title: 'Download a remote file',
    description: downloadDescription + syncDescription,
    inputSchema: transferInput, outputSchema: transferOutputSchema, annotations: transferAnnotations,
  }, (args, extra) => sync('download', args, extra.signal));

  server.registerTool('sftp_upload', {
    title: 'Upload a local file',
    description: uploadDescription + syncDescription,
    inputSchema: uploadInput, outputSchema: transferOutputSchema, annotations: transferAnnotations,
  }, (args, extra) => sync('upload', args, extra.signal));

  server.registerTool('sftp_download_start', {
    title: 'Start a background download',
    description: downloadDescription + asyncDescription,
    inputSchema: transferInput, outputSchema: transferStatusSchema, annotations: transferAnnotations,
  }, (args, extra) => background('download', args, extra.signal));

  server.registerTool('sftp_upload_start', {
    title: 'Start a background upload',
    description: uploadDescription + asyncDescription,
    inputSchema: uploadInput, outputSchema: transferStatusSchema, annotations: transferAnnotations,
  }, (args, extra) => background('upload', args, extra.signal));

  server.registerTool('sftp_transfer_status', {
    title: 'Check transfer status',
    description: 'Returns transfer state, bytes processed, bytes verified and the final result. If the publish acknowledgement was lost, targetState=unknown - check the target before retrying.',
    inputSchema: { transferId: z.string().min(1) }, outputSchema: transferStatusSchema, annotations: readAnnotations,
  }, ({ transferId }) => {
    try {
      const status = transfers.status(transferId);
      const semantics = transferUnifiedSemantics(status);
      const resultText = status.result ? '\n' + JSON.stringify(status.result) : '';
      return ok({ ...status, ...semantics }, formatTransfer(status) + resultText);
    } catch (error) { return fail(error, { transferId }); }
  });

  server.registerTool('sftp_transfer_cancel', {
    title: 'Cancel a transfer',
    description: 'Cancels an in-flight transfer; keep polling until cleanup finishes. Once publishing has started the cancel cannot be guaranteed, so check the final state.',
    inputSchema: { transferId: z.string().min(1) }, outputSchema: transferStatusSchema,
    annotations: { ...transferAnnotations, idempotentHint: true },
  }, ({ transferId }) => {
    try {
      const status = transfers.cancel(transferId);
      const note = status.phase === 'publishing' && status.state === 'running' ? '\nPublishing already started; keep polling for the final state.' : '';
      return ok(status, formatTransfer(status) + note);
    } catch (error) { return fail(error); }
  });

  server.registerTool('sftp_transfer_list', {
    title: 'List transfers',
    description: 'Lists current and recent transfers, including in-flight legacy synchronous calls and their transferId.',
    inputSchema: {}, outputSchema: z.object({ transfers: z.array(transferStatusSchema) }), annotations: readAnnotations,
  }, () => {
    const list = transfers.list();
    return ok({ transfers: list }, list.map(formatTransfer).join('\n') || 'No transfers recorded');
  });

  server.registerTool('diagnostics_recent', {
    title: 'Show recent diagnostics',
    description: 'Shows recent redacted diagnostic events in this process, optionally filtered by transferId, batchId, or connectionId.',
    inputSchema: {
      transferId: z.string().min(1).optional(),
      batchId: z.string().min(1).optional(),
      connectionId: z.string().min(1).optional(),
      limit: z.number().int().min(1).max(100).default(25),
    },
    outputSchema: z.object({ events: z.array(z.object({ seq: z.number(), ts: z.string(),
      level: z.string(), event: z.string(), fields: z.record(z.string(), z.union([z.string(), z.number(), z.boolean()])),
    })) }),
    annotations: readAnnotations,
  }, ({ transferId, batchId, connectionId, limit }) => {
    const events = diagnostics.recent(limit, {
      ...(transferId !== undefined ? { transferId } : {}),
      ...(batchId !== undefined ? { batchId } : {}),
      ...(connectionId !== undefined ? { connectionId } : {}),
    });
    return ok({ events }, events.map((event) => JSON.stringify(event)).join('\n') || 'No matching diagnostic events');
  });

  const batchItemSchema = z.object({
    relativePath: z.string(), size: z.number(), mtime: z.string(),
    state: z.enum(['pending', 'running', 'completed', 'skipped', 'failed', 'interrupted', 'unknown']),
    reason: z.string().optional(), checkpointBytes: z.number(),
    checkpointKind: z.enum(['resumable', 'cleanup']).nullable(), partialRetained: z.boolean(), resumedBytes: z.number(),
    sha256: z.string().optional(),
    unknownVerification: z.object({
      checkedAt: z.string(),
      exists: z.boolean(),
      targetSize: z.number().optional(),
      targetSha256: z.string().optional(),
      matched: z.boolean(),
      reason: z.string(),
      verificationToken: z.string().optional(),
    }).optional(),
    error: z.object({ code: z.string(), message: z.string(), hint: z.string().optional() }).optional(),
  });
  const batchOutputSchema = z.object({
    batchId: z.string(), connectionId: z.string(), state: z.enum(['planned', 'running', 'cancelling', 'completed', 'completed_with_errors', 'cancelled']),
    terminal: z.boolean(),
    success: z.boolean().nullable(),
    outcome: z.enum(['succeeded', 'failed', 'timed_out', 'cancelled', 'unknown']),
    durationMs: z.number(),
    retryable: z.boolean(),
    direction: z.enum(['upload', 'download']), localRoot: z.string(), remoteRoot: z.string(), overwrite: z.boolean(),
    ignored: z.number(), totalFiles: z.number(), totalBytes: z.number(),
    counts: z.object({ pending: z.number(), running: z.number(), completed: z.number(), skipped: z.number(), failed: z.number(), interrupted: z.number(), unknown: z.number() }),
    activeTransferId: z.string().nullable(), nextOffset: z.number().nullable(), files: z.array(batchItemSchema),
  });
  const batchPlanInput = {
    connectionId: z.string().min(1), direction: z.enum(['upload', 'download']),
    localRoot: z.string().min(1), remoteRoot: z.string().min(1), remotePathStyle,
    include: z.string().min(1).max(256).optional().describe('Node glob applied to relative file paths; directories are always traversed when recursive=true'),
    recursive: z.boolean().default(true), overwrite: z.boolean().default(false),
    verifyAfterWrite: z.boolean().default(false),
    allowNonAtomicNoOverwrite: z.boolean().default(false).describe('Explicit direct exclusive-create fallback; failed uploads may leave partial destination files'),
  };
  server.registerTool('sftp_batch_plan', {
    title: 'Preview a directory transfer',
    description: 'Scans one source directory against one existing destination root and returns a file manifest. No file content is transferred. Existing files are skipped by default. Symlinks and unsupported names are not followed.',
    inputSchema: batchPlanInput, outputSchema: batchOutputSchema,
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  }, async (args, extra) => {
    try {
      const result = await batches.plan(args, extra.signal);
      return ok(result, `${formatBatchPlanManifest(result)}\nReview the manifest, then call sftp_batch_start.`);
    }
    catch (error) { return fail(error, { connectionId: args.connectionId }); }
  });

  server.registerTool('sftp_batch_start', {
    title: 'Start a directory transfer', description: 'Runs pending files from a reviewed batch manifest. Creates missing destination subdirectories. No destination files are deleted.',
    inputSchema: { batchId: z.string().min(1), restart: z.boolean().default(false) }, outputSchema: batchOutputSchema,
    annotations: transferAnnotations,
  }, ({ batchId, restart }) => {
    try { return ok(batches.start(batchId, false, restart), 'Batch started. Poll sftp_batch_status for per-file results.'); }
    catch (error) { return fail(error, { batchId }); }
  });

  server.registerTool('sftp_batch_status', {
    title: 'Poll a directory transfer', description: 'Returns counts and a paged per-file manifest, including errors and resumable checkpoint sizes. Set onlyFailed=true to inspect only failed/interrupted/unknown items.',
    inputSchema: {
      batchId: z.string().min(1),
      offset: z.number().int().min(0).default(0),
      pageSize: z.number().int().min(1).max(100).default(50),
      onlyFailed: z.boolean().default(false),
    },
    outputSchema: batchOutputSchema, annotations: readAnnotations,
  }, ({ batchId, offset, pageSize, onlyFailed }) => {
    try { return ok(batches.status(batchId, offset, pageSize, onlyFailed), 'Batch status and file manifest.'); }
    catch (error) { return fail(error, { batchId }); }
  });

  server.registerTool('sftp_batch_retry', {
    title: 'Retry directory transfer items', description: 'Retries failed/interrupted files and verifies unknown items. Confirmed partial temporary files are checksum-validated and resumed; pass restart=true to discard resumable checkpoints and restart interrupted files from zero (does not bypass unknown protection). Pass confirmUnknownFiles to explicitly re-transfer verified unknown items. Confirmed published files only retry temporary cleanup.',
    inputSchema: {
      batchId: z.string().min(1),
      connectionId: z.string().min(1).optional(),
      restart: z.boolean().default(false),
      confirmUnknownFiles: z.array(z.union([
        z.string().min(1),
        z.object({ relativePath: z.string().min(1), verificationToken: z.string().min(1) }),
      ])).optional(),
    },
    outputSchema: batchOutputSchema, annotations: transferAnnotations,
  }, ({ batchId, connectionId, restart, confirmUnknownFiles }) => {
    try { return ok(batches.start(batchId, true, restart, connectionId, confirmUnknownFiles), 'Batch retry started. Poll sftp_batch_status.'); }
    catch (error) { return fail(error); }
  });

  server.registerTool('sftp_batch_cancel', {
    title: 'Cancel a directory transfer', description: 'Stops scheduling new files and cancels the active file. Completed files remain. The interrupted file is resumable where its checkpoint was confirmed.',
    inputSchema: { batchId: z.string().min(1) }, outputSchema: batchOutputSchema,
    annotations: { ...transferAnnotations, idempotentHint: true },
  }, ({ batchId }) => {
    try { return ok(batches.cancel(batchId), 'Batch cancellation requested. Poll status for cleanup and final state.'); }
    catch (error) { return fail(error); }
  });

  server.registerTool('sftp_batch_discard', {
    title: 'Discard a directory transfer', description: 'Deletes only this batch’s recorded temporary partial files, then discards its in-memory manifest. Pass force=true to release the batch slot even when the remote connection is unavailable or partial cleanup fails. It does not delete completed destination files.',
    inputSchema: {
      batchId: z.string().min(1),
      connectionId: z.string().min(1).optional(),
      force: z.boolean().default(false).describe('Release the in-memory batch even if the connection is lost or partial cleanup fails'),
    },
    outputSchema: z.object({ batchId: z.string(), discarded: z.boolean(), uncleanedPartials: z.number().int().optional() }),
    annotations: { ...transferAnnotations, idempotentHint: true },
  }, async ({ batchId, connectionId, force }, extra) => {
    try {
      const result = await batches.discard(batchId, connectionId, extra.signal, force);
      const suffix = result.uncleanedPartials
        ? ` (${result.uncleanedPartials} partial file(s) could not be removed)`
        : '';
      return ok(result, `Batch discarded; completed files were left untouched.${suffix}`);
    } catch (error) { return fail(error); }
  });

  installDynamicAuthToolsListFilter(server, caps, logger);
  return { server, manager, tasks, shells, sftp, shutdown };
}

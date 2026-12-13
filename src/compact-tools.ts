/**
 * 精简工具集（SSH_MCP_TOOLSET=compact | core | readonly）：
 * - 读写分离：高频只读观测统一为 readOnlyHint=true（job_inspect / sftp_browse / sftp_read_text），
 *   破坏性取消独立为单参数 job_cancel，避免 MCP 客户端在轮询时反复弹出审批确认。
 * - 四档模式：full(34) / compact(9) / core(8) / readonly(4)。
 * - 整合 v3 优化：动态认证发现、智能连接复用、级联断开统计/预览、目录快照刷新、
 *   事件驱动长轮询、结构化错误与恢复指引、列表过滤/摘要模式、统一任务语义与可观测性摘要。
 */

import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import type { CommandBatches } from './command-batches.js';
import type { Config, ToolsetMode } from './config.js';
import type { ConnectionManager } from './connection-manager.js';
import { interactivePasswordHint, takePlaintextPassword, type AuthInput } from './credentials.js';
import type { Diagnostics } from './diagnostics.js';
import { AppError, toToolError } from './errors.js';
import type { InteractiveConnections } from './interactive-connect.js';
import type { Logger } from './logger.js';
import { formatDataLostWarning, type OutputBufferBudget } from './offset-buffer.js';
import { resolveTimeoutMs } from './policy.js';
import type { SftpBatches } from './sftp-batches.js';
import type { SftpService } from './sftp.js';
import type { ShellManager } from './shell-manager.js';
import { listSshConfigAliases, pickIdentityFile, resolveSshConfigAlias } from './ssh-config.js';
import type { TaskManager } from './task-manager.js';
import {
  buildConnectPayload,
  buildDiagnosticsSummary,
  buildErrorResponse,
  buildFullAuthSchema,
  buildSyncTransferErrorResponse,
  formatBatchPlanManifest,
  formatConnectSuccessText,
  formatInteractiveSummary,
  interactiveUnifiedSemantics,
  okResult,
  renderStreams,
  resolveAuthCapabilities,
  shellUnifiedSemantics,
  taskUnifiedSemantics,
  transferUnifiedSemantics,
  type AuthCapabilities,
  type ErrorRecoveryContext,
} from './tool-helpers.js';
import type { TransferManager } from './transfer-manager.js';

export interface CompactDeps {
  server: McpServer;
  config: Config;
  logger: Logger;
  manager: ConnectionManager;
  interactive: InteractiveConnections;
  tasks: TaskManager;
  shells: ShellManager;
  sftp: SftpService;
  transfers: TransferManager;
  batches: SftpBatches;
  commandBatches: CommandBatches;
  outputBudget: OutputBufferBudget;
  diagnostics: Diagnostics;
  desktopPromptAvailable: boolean;
  startedAtMs: number;
}

function requireField<T>(value: T | undefined, name: string, action: string): T {
  if (value === undefined || value === '') {
    throw new AppError('INVALID_ARGUMENT', `${name} is required when action=${action}`);
  }
  return value;
}

const authSchema = buildFullAuthSchema(false);
const remotePathStyle = z.enum(['posix', 'windows']).default('posix');
const outputFormat = z.enum(['text', 'structured', 'both']).default('text');

const DEFAULT_PAGE_BYTES = 65_536;
const MAX_PAGE_BYTES = 1_048_576;
const pageBytes = z.number().int().min(256).max(MAX_PAGE_BYTES).optional()
  .describe('Bytes per stream (default 65536, max 1048576)');

function formatTransferSummary(status: ReturnType<TransferManager['status']>): string {
  const header = [status.transferId, status.direction, status.state, `(${status.phase})`].join(' ');
  const progress = `${status.bytesTransferred}/${status.totalBytes ?? '?'} B, verified ${status.bytesVerified} B, target ${status.targetState}, tempCleaned=${status.tempCleaned}`;
  return [
    header,
    progress,
    status.error ? `${status.error.code}: ${status.error.message}` : '',
    status.error?.hint ?? '',
  ].filter(Boolean).join('\n');
}

function formatBatchSummary(status: ReturnType<SftpBatches['status']>): string {
  const counts = Object.entries(status.counts)
    .filter(([, count]) => count > 0)
    .map(([key, count]) => `${key}=${count}`)
    .join(' ');
  return `batch ${status.batchId} ${status.direction} state=${status.state} outcome=${status.outcome} files=${status.totalFiles}${counts ? ` (${counts})` : ''}`;
}

function buildContinueHint(poll: ReturnType<TaskManager['poll']>, format: z.infer<typeof outputFormat>, requestedBytes?: number): string {
  const needsMore = poll.state === 'running' || !poll.stdout.eof || !poll.stderr.eof;
  if (!needsMore) return '';
  const backlog = Math.max(poll.buffer.stdout.endOffset - poll.stdout.nextOffset, poll.buffer.stderr.endOffset - poll.stderr.nextOffset);
  const nextBytes = requestedBytes ?? Math.min(MAX_PAGE_BYTES, backlog);
  const sizeHint = requestedBytes !== undefined || nextBytes > DEFAULT_PAGE_BYTES ? `, maxBytes=${nextBytes}` : '';
  const formatHint = format === 'text' ? '' : `, outputFormat="${format}"`;
  return `\n[continue: job_inspect(action="status", jobId="${poll.taskId}", stdoutAfterOffset=${poll.stdout.nextOffset}, stderrAfterOffset=${poll.stderr.nextOffset}${sizeHint}${formatHint})]`;
}

export function compactInstructionsFor(
  mode: Exclude<ToolsetMode, 'full'>,
  capsOrPlaintext: AuthCapabilities | boolean = false,
  passwordEnabled = true,
): string {
  const caps: AuthCapabilities = typeof capsOrPlaintext === 'boolean'
    ? {
        passwordEnabled,
        desktopPromptAvailable: passwordEnabled && process.platform === 'win32',
        plaintextEnabled: passwordEnabled && capsOrPlaintext,
        enabledTypes: ['keyPath', 'agent'],
      }
    : capsOrPlaintext;

  const authParts: string[] = [];
  if (caps.desktopPromptAvailable) {
    authParts.push(
      'For desktop password login, use ssh_connection(action="connect", auth={"type":"interactivePassword"}) and poll req_* via job_inspect (no password env var or pre-enrolled host needed; verify unfamiliar hosts in the local window).',
    );
  } else if (caps.passwordEnabled) {
    authParts.push('Password login uses passwordEnv (or keyPath/agent); local desktop password dialog is unavailable on this host.');
  } else {
    authParts.push('Password login is disabled; use keyPath or agent.');
  }
  if (caps.plaintextEnabled) {
    authParts.push(
      'If the user voluntarily supplies a password in chat, plaintextPassword connects directly for trusted hosts or requests local fingerprint confirmation for unknown hosts (never ask for passwords in chat).',
    );
  }

  const common =
    'Read-only inspection tools (job_inspect, sftp_browse, sftp_read_text) have no side effects. ' +
    'Use ssh_connection to connect (supports ~/.ssh/config aliases, viaConnectionId ProxyJump, opt-in reuseExisting, and opt-in legacy algorithms) and disconnect. ' +
    authParts.join(' ') + ' ' +
    'Use sftp_read_text (tail/range) to inspect logs without downloading whole files. ';
  if (mode === 'readonly') {
    return `${common}This server runs in readonly mode: command execution, PTY shells, and file writes are disabled.`;
  }
  const execNote =
    'Use ssh_exec for commands (auto-switches to background t_* if still running after waitMs; supports one-shot stdin/stdinEnv) ' +
    'and ssh_shell for interactive PTY menus/CLIs (sh_*). ' +
    'Use sftp_transfer for single-file upload/download (auto-switches to x_* after waitMs), ' +
    'job_inspect to poll t_*/x_*/b_*/req_*/sh_* (supports waitMs long-poll) or list active jobs/connections, and job_cancel to cancel/close any job. ' +
    'Commands and transfers are never replayed automatically after an unknown outcome.';
  if (mode === 'core') {
    return `${common}${execNote}`;
  }
  return `${common}${execNote} Use sftp_batch (plan -> run -> discard) for directory transfers.`;
}

export function registerCompactTools(deps: CompactDeps): void {
  const {
    server, config, logger, manager, interactive, tasks, shells,
    sftp, transfers, batches, commandBatches, outputBudget, diagnostics, desktopPromptAvailable, startedAtMs,
  } = deps;
  const readOnly = config.toolset === 'readonly';
  const includeBatch = config.toolset === 'compact';
  const caps = resolveAuthCapabilities(config, desktopPromptAvailable);

  const errCtx = (extra: Partial<ErrorRecoveryContext> = {}): ErrorRecoveryContext => ({
    toolset: config.toolset,
    caps,
    ...extra,
  });

  const readAnnotations = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false };
  const writeAnnotations = { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true };

  const connectionAuthDesc = caps.desktopPromptAvailable
    ? 'For desktop password login, use interactivePassword and poll req_* via job_inspect(action="status"); verify new hosts in the local window. Use passwordEnv for injected secrets, or keyPath/agent.'
    : caps.passwordEnabled
      ? 'Use keyPath, agent, or password (passwordEnv).'
      : 'Password login is disabled; use keyPath or agent.';

  // 1) ssh_connection（会话建立、断开与挂起交互登录取消）
  server.registerTool(
    'ssh_connection',
    {
      title: 'Connect or disconnect SSH',
      description:
        'Connects (action="connect") to a host or ~/.ssh/config alias (supports viaConnectionId ProxyJump, opt-in reuseExisting, opt-in allowLegacyAlgorithms), ' +
        'disconnects (action="disconnect", idempotent, cascades child connections, optional dryRun), or cancels a pending interactive login (action="cancel_request"). ' +
        connectionAuthDesc,
      inputSchema: {
        action: z.enum(['connect', 'disconnect', 'cancel_request']),
        host: z.string().min(1).optional().describe('Hostname, IP, or ~/.ssh/config alias'),
        port: z.number().int().min(1).max(65535).optional(),
        username: z.string().min(1).max(128).optional().describe('Optional if set in ~/.ssh/config'),
        auth: authSchema.optional().describe('Optional if ~/.ssh/config provides IdentityFile'),
        connectTimeoutMs: z.number().int().min(1000).max(120000).optional(),
        viaConnectionId: z.string().min(1).optional().describe('Ready jump connectionId (up to 4 hops)'),
        allowLegacyAlgorithms: z.boolean().optional().describe('Opt-in legacy SHA-1/CBC algorithms'),
        reuseExisting: z.boolean().default(false).describe('Reuse matching ready session if trusted'),
        connectionId: z.string().min(1).optional().describe('Target connectionId for disconnect'),
        dryRun: z.boolean().default(false).describe('Preview cascade impact without disconnecting'),
        requestId: z.string().regex(/^req_[a-f0-9]{32}$/).optional().describe('Target requestId for cancel_request'),
      },
      // 包含级联断开等高影响操作，权限注解覆盖最高影响（P3-03）。
      annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true },
    },
    async (args, extra) => {
      try {
        if (args.action === 'cancel_request') {
          const reqId = requireField(args.requestId, 'requestId', 'cancel_request');
          const status = interactive.cancel(reqId);
          return okResult(
            { ...status, ...interactiveUnifiedSemantics(status) },
            formatInteractiveSummary(status, config.toolset),
          );
        }

        if (args.action === 'disconnect') {
          const connectionId = requireField(args.connectionId, 'connectionId', 'disconnect');
          const tree = manager.collectDescendantTree(connectionId);
          const affectedIds = tree.connectionIds;
          const affectedTasks = affectedIds.reduce((sum, id) => sum + tasks.activeCountFor(id), 0);
          const affectedTransfers = affectedIds.reduce((sum, id) => sum + transfers.activeCountFor(id), 0);
          const affectedShells = affectedIds.reduce((sum, id) => sum + shells.activeCountFor(id), 0);
          const affectedCommandBatches = affectedIds.reduce((sum, id) => sum + commandBatches.activeCountFor(id), 0);
          const affectedSftpBatches = affectedIds.reduce((sum, id) => sum + batches.activeCountFor(id), 0);

          if (args.dryRun) {
            const payload = {
              connectionId,
              dryRun: true,
              closed: false,
              alreadyClosed: !tree.targetActive,
              affectedConnections: affectedIds.length,
              affectedChildConnections: tree.childConnectionIds.length,
              affectedTasks,
              affectedTransfers,
              activeTransfers: affectedTransfers,
              affectedShells,
              affectedCommandBatches,
              affectedSftpBatches,
            };
            const summary = tree.targetActive
              ? `Dry-run disconnect ${connectionId}: would close ${affectedIds.length} connection(s) (${tree.childConnectionIds.length} child), affecting tasks=${affectedTasks}, transfers=${affectedTransfers}, shells=${affectedShells}, batches=${affectedSftpBatches + affectedCommandBatches}.`
              : `Connection ${connectionId} not found or already closed`;
            return okResult(payload, summary);
          }

          const result = await manager.disconnect(connectionId);
          const payload = {
            connectionId,
            closed: result.closed,
            alreadyClosed: result.alreadyClosed,
            affectedConnections: result.closed ? 1 + result.affectedChildConnections : result.affectedChildConnections,
            affectedTasks,
            affectedTransfers,
            activeTransfers: affectedTransfers,
            affectedShells,
            affectedCommandBatches,
            affectedSftpBatches,
            affectedChildConnections: result.affectedChildConnections,
          };
          const summary = result.closed
            ? `Connection ${connectionId} closed${result.affectedChildConnections > 0 ? ` (cascade closed ${result.affectedChildConnections} child)` : ''}`
            : `Connection ${connectionId} not found or already closed`;
          return okResult(payload, summary);
        }

        const rawHost = requireField(args.host, 'host', 'connect');
        const aliasCfg = resolveSshConfigAlias(rawHost, config.sshConfigPath, {
          ...(args.port !== undefined ? { port: args.port } : {}),
          ...(args.username !== undefined ? { user: args.username } : {}),
        });
        const resolvedHost = aliasCfg?.hostName ?? rawHost;
        const resolvedPort = args.port ?? aliasCfg?.port ?? 22;
        const resolvedUser = args.username ?? aliasCfg?.user;
        if (!resolvedUser) {
          throw new AppError('INVALID_ARGUMENT', 'username is required (not provided and not found in ~/.ssh/config)');
        }

        let resolvedAuth: z.infer<typeof authSchema> | undefined = args.auth;
        if (!resolvedAuth) {
          const pickedKey = aliasCfg ? pickIdentityFile(aliasCfg.identityFiles) : undefined;
          if (!pickedKey) {
            const hint = interactivePasswordHint(config, desktopPromptAvailable);
            throw new AppError('INVALID_ARGUMENT', 'auth is required (no IdentityFile found in ~/.ssh/config for this host)',
              hint ? { hint } : {});
          }
          resolvedAuth = { type: 'keyPath', keyPath: pickedKey };
        }

        const targetBase = {
          host: resolvedHost,
          port: resolvedPort,
          username: resolvedUser,
          ...(args.connectTimeoutMs !== undefined ? { connectTimeoutMs: args.connectTimeoutMs } : {}),
          ...(args.viaConnectionId !== undefined ? { viaConnectionId: args.viaConnectionId } : {}),
          ...(args.allowLegacyAlgorithms !== undefined ? { allowLegacyAlgorithms: args.allowLegacyAlgorithms } : {}),
          ...(args.reuseExisting ? { reuseExisting: true } : {}),
        };

        if (resolvedAuth.type === 'interactivePassword') {
          const status = interactive.start(targetBase, extra.signal);
          if ('requestId' in status) {
            return okResult(
              { ...status, ...interactiveUnifiedSemantics(status), ...(aliasCfg ? { resolvedFromAlias: rawHost } : {}) },
              formatInteractiveSummary(status, config.toolset),
            );
          }
          return okResult(
            buildConnectPayload(status, aliasCfg ? rawHost : undefined),
            formatConnectSuccessText(status),
          );
        }

        if (resolvedAuth.type === 'plaintextPassword') {
          const pw = takePlaintextPassword(resolvedAuth, config);
          const result = await interactive.startWithPassword(targetBase, pw, extra.signal);
          if ('requestId' in result) {
            return okResult(
              { ...result, ...interactiveUnifiedSemantics(result), ...(aliasCfg ? { resolvedFromAlias: rawHost } : {}) },
              formatInteractiveSummary(result, config.toolset),
            );
          }
          return okResult(
            buildConnectPayload(result, aliasCfg ? rawHost : undefined),
            formatConnectSuccessText(result),
          );
        }

        const info = await manager.connect({
          ...targetBase,
          auth: resolvedAuth as AuthInput,
        }, extra.signal);

        return okResult(
          buildConnectPayload(info, aliasCfg ? rawHost : undefined),
          formatConnectSuccessText(info),
        );
      } catch (error) {
        logger.warn('tool.ssh_connection.failed', { code: toToolError(error).code });
        return buildErrorResponse(error, errCtx({
          ...(args.host ? { host: args.host } : {}),
          ...(args.port !== undefined ? { port: args.port } : {}),
          ...(args.username ? { username: args.username } : {}),
          ...(args.connectionId ? { connectionId: args.connectionId } : {}),
        }));
      }
    },
  );

  // 2) job_inspect（全只读统一观测：status / list / connections / diagnostics）
  server.registerTool(
    'job_inspect',
    {
      title: 'Inspect jobs, connections, and diagnostics',
      description:
        'Read-only inspection (no side effects). ' +
        'status: poll t_*/x_*/b_*/req_*/sh_* (supports waitMs event-driven long-poll, summaryOnly, onlyFailed). ' +
        'list: filter jobs by jobType/connectionId/activeOnly with limit/offset pagination. ' +
        'connections: list sessions (includeAliases=false skips ~/.ssh/config). ' +
        'diagnostics: recent redacted events or summaryOnly runtime metrics.',
      inputSchema: {
        action: z.enum(['status', 'list', 'connections', 'diagnostics']),
        jobId: z.string().min(1).optional().describe('ID prefixed with t_/x_/b_/req_/sh_ (status)'),
        waitMs: z.number().int().min(0).max(30_000).default(0).describe('Long-poll wait ms for action=status'),
        summaryOnly: z.boolean().default(false).describe('Omit output body (status) or return runtime stats (diagnostics)'),
        onlyFailed: z.boolean().default(false).describe('For b_* status: list only failed/interrupted/unknown items'),
        jobType: z.enum(['all', 'task', 'transfer', 'batch', 'shell', 'request']).default('all').describe('Filter for action=list'),
        stdoutAfterOffset: z.number().int().min(0).default(0),
        stderrAfterOffset: z.number().int().min(0).default(0),
        afterOffset: z.number().int().min(0).default(0).describe('Byte offset for sh_* PTY reads'),
        maxBytes: pageBytes,
        outputFormat,
        offset: z.number().int().min(0).default(0).describe('Page offset for list or b_* status'),
        limit: z.number().int().min(1).max(200).default(20),
        activeOnly: z.boolean().default(true).describe('For action=list: return only active jobs'),
        includeAliases: z.boolean().default(true).describe('For connections: include ~/.ssh/config aliases'),
        connectionId: z.string().min(1).optional().describe('Filter for list or diagnostics'),
        targetId: z.string().min(1).optional().describe('Filter transferId/batchId/taskId for diagnostics'),
        level: z.enum(['debug', 'info', 'warn', 'error']).optional(),
      },
      annotations: readAnnotations,
    },
    async (args, extra) => {
      try {
        if (args.action === 'connections') {
          const connections = manager.list();
          const aliases = args.includeAliases ? listSshConfigAliases(config.sshConfigPath) : [];
          const lines = connections.map(
            (item) =>
              `${item.connectionId} ${item.username}@${item.host}:${item.port} state=${item.state} auth=${item.authType} channels=${item.activeChannels}` +
              `${item.viaConnectionId ? ` via=${item.viaConnectionId}` : ''}` +
              `${item.legacyAlgorithms ? ' legacy=true' : ''}`,
          );
          if (aliases.length > 0) {
            lines.push(`aliases (${aliases.length}): ${aliases.map((a) => a.alias).join(', ')}`);
          }
          return okResult(
            { connections, count: connections.length, aliases },
            lines.length === 0 ? 'No active connections' : lines.join('\n'),
          );
        }

        if (args.action === 'diagnostics') {
          if (args.summaryOnly) {
            const summary = buildDiagnosticsSummary({
              config, manager, tasks, shells, transfers, sftp, commandBatches, outputBudget, diagnostics, startedAtMs,
            });
            const c = summary['connections'] as Record<string, number>;
            const t = summary['tasks'] as Record<string, number>;
            const sh = summary['shells'] as Record<string, number>;
            const tr = summary['transfers'] as Record<string, number>;
            const ob = summary['outputBuffers'] as Record<string, number>;
            const dc = summary['dirCache'] as Record<string, number>;
            const textSummary =
              `toolset=${config.toolset} uptimeMs=${summary['uptimeMs']} ` +
              `conn=${c['active']}/${c['max']} (pending=${c['pending']}, channels=${c['usedChannels']} used/${c['availableChannels']} free) ` +
              `tasks=${t['active']}/${t['max']} (retained=${t['retained']}) ` +
              `shells=${sh['active']}/${sh['max']} transfers=${tr['active']}/${tr['max']} ` +
              `outBuf=${ob['bytes']}/${ob['maxTotalBytes']}B dirCache=${dc['snapshots']} snaps/${dc['estimatedBytes']}B ` +
              `recentWarnErr=${summary['recentErrorAndWarnCount']}`;
            return okResult(summary, textSummary);
          }

          const idFilter = args.targetId ?? args.jobId;
          const connectionId = args.connectionId ?? (idFilter?.startsWith('c_') ? idFilter : undefined);
          const filter = {
            ...(idFilter?.startsWith('x_') ? { transferId: idFilter } : {}),
            ...(idFilter?.startsWith('b_') ? { batchId: idFilter } : {}),
            ...(idFilter?.startsWith('t_') ? { taskId: idFilter } : {}),
            ...(connectionId !== undefined ? { connectionId } : {}),
            ...(args.level !== undefined ? { level: args.level } : {}),
          };
          const events = diagnostics.recent(args.limit, filter);
          const lines = events.map((e) => `${e.ts} ${e.level} ${e.event} ${JSON.stringify(e.fields)}`);
          return okResult({ events, count: events.length }, lines.join('\n') || 'No matching diagnostic events');
        }

        if (args.action === 'list') {
          const want = (kind: string): boolean => args.jobType === 'all' || args.jobType === kind;
          const allTasks = want('task')
            ? tasks.list({ activeOnly: args.activeOnly, includeEphemeral: false, ...(args.connectionId ? { connectionId: args.connectionId } : {}) })
            : [];
          const allTransfers = want('transfer') ? transfers.list(args.activeOnly, args.connectionId) : [];
          const allBatches = includeBatch && want('batch') ? batches.list(args.activeOnly, args.connectionId) : [];
          const allShells = want('shell') ? shells.list(args.activeOnly, args.connectionId) : [];
          const allRequests = want('request') && !args.connectionId ? interactive.list(args.activeOnly) : [];

          type Entry = { kind: 'request' | 'task' | 'shell' | 'transfer' | 'batch'; item: unknown; line: string };
          const combined: Entry[] = [
            ...allRequests.map((r): Entry => ({ kind: 'request', item: r, line: `${r.requestId} ${r.username}@${r.host}:${r.port} state=${r.state}` })),
            ...allTasks.map((t): Entry => ({ kind: 'task', item: t, line: `${t.taskId} ${t.state}${t.exitCode !== null ? ` exit=${t.exitCode}` : ''}` })),
            ...allShells.map((s): Entry => ({ kind: 'shell', item: s, line: `${s.shellId} pty state=${s.state} next=${s.nextOffset}` })),
            ...allTransfers.map((x): Entry => ({ kind: 'transfer', item: x, line: `${x.transferId} ${x.direction} ${x.state} ${x.bytesTransferred}/${x.totalBytes ?? '?'}B` })),
            ...allBatches.map((b): Entry => ({ kind: 'batch', item: b, line: formatBatchSummary(b) })),
          ];
          const total = combined.length;
          const page = combined.slice(args.offset, args.offset + args.limit);
          const nextOffset = args.offset + page.length < total ? args.offset + page.length : null;

          const pagedRequests = page.filter((e) => e.kind === 'request').map((e) => e.item);
          const pagedTasks = page.filter((e) => e.kind === 'task').map((e) => e.item);
          const pagedShells = page.filter((e) => e.kind === 'shell').map((e) => e.item);
          const pagedTransfers = page.filter((e) => e.kind === 'transfer').map((e) => e.item);
          const pagedBatches = page.filter((e) => e.kind === 'batch').map((e) => e.item);
          const lines = page.map((e) => e.line);

          return okResult(
            {
              tasks: pagedTasks,
              transfers: pagedTransfers,
              batches: pagedBatches,
              shells: pagedShells,
              interactiveRequests: pagedRequests,
              total,
              offset: args.offset,
              limit: args.limit,
              nextOffset,
              counts: {
                tasks: pagedTasks.length,
                transfers: pagedTransfers.length,
                batches: pagedBatches.length,
                shells: pagedShells.length,
                interactiveRequests: pagedRequests.length,
              },
              totalCounts: {
                tasks: allTasks.length,
                transfers: allTransfers.length,
                batches: allBatches.length,
                shells: allShells.length,
                interactiveRequests: allRequests.length,
              },
            },
            lines.length === 0 ? (args.activeOnly ? 'No active jobs' : 'No jobs') : lines.join('\n'),
          );
        }

        const jobId = requireField(args.jobId, 'jobId', 'status');
        if (jobId.startsWith('req_')) {
          const status = args.waitMs > 0
            ? await interactive.waitForUpdate(jobId, args.waitMs, extra.signal)
            : interactive.get(jobId);
          return okResult(
            { ...status, ...interactiveUnifiedSemantics(status) },
            formatInteractiveSummary(status, config.toolset),
          );
        }

        if (jobId.startsWith('sh_')) {
          if (args.waitMs > 0) {
            await shells.waitForUpdate(jobId, args.afterOffset, args.waitMs, extra.signal);
          }
          const result = shells.read(jobId, args.afterOffset, args.maxBytes ?? DEFAULT_PAGE_BYTES);
          const semantics = shellUnifiedSemantics(result);
          const { output, ...metadata } = result;
          const lostWarn = formatDataLostWarning('pty output', result, result.endOffset);
          const meta = `[shellId=${result.shellId} state=${result.state} outcome=${semantics.outcome} next=${result.nextOffset}${result.eof ? ' eof' : ''}${result.dataLost ? ` droppedBytes=${result.droppedBytes}` : ''}]`;
          if (args.summaryOnly) {
            return okResult({ ...metadata, ...semantics }, [lostWarn, meta].filter(Boolean).join('\n'));
          }
          const bodyParts = [lostWarn, args.outputFormat === 'structured' ? '' : output, meta].filter(Boolean);
          return okResult(args.outputFormat === 'text' ? { ...metadata, ...semantics } : { ...result, ...semantics }, bodyParts.join('\n'));
        }

        if (jobId.startsWith('t_')) {
          if (args.waitMs > 0) {
            await tasks.waitForUpdate(jobId, args.stdoutAfterOffset, args.stderrAfterOffset, args.waitMs, extra.signal);
          }
          const result = tasks.poll(jobId, args.stdoutAfterOffset, args.stderrAfterOffset, args.maxBytes ?? DEFAULT_PAGE_BYTES);
          const semantics = taskUnifiedSemantics(result);
          const warnings = [
            formatDataLostWarning('stdout', result.stdout, result.buffer.stdout.endOffset),
            formatDataLostWarning('stderr', result.stderr, result.buffer.stderr.endOffset),
          ].filter(Boolean);
          const meta =
            `[state=${result.state} outcome=${semantics.outcome} exit=${result.exitCode ?? 'null'} durationMs=${semantics.durationMs} ` +
            `stdout=${result.stdout.fromOffset}..${result.stdout.nextOffset}${result.stdout.eof ? '(eof)' : ''} ` +
            `stderr=${result.stderr.fromOffset}..${result.stderr.nextOffset}${result.stderr.eof ? '(eof)' : ''}` +
            `${result.outputComplete ? '' : ' outputComplete=false'}]` +
            `${result.note ? ` ${result.note}` : ''}${buildContinueHint(result, args.outputFormat, args.maxBytes)}`;
          if (args.summaryOnly) {
            const { text: _o, ...stdoutMeta } = result.stdout;
            const { text: _e, ...stderrMeta } = result.stderr;
            return okResult(
              { ...result, ...semantics, stdout: stdoutMeta, stderr: stderrMeta },
              [...warnings, meta].filter(Boolean).join('\n'),
            );
          }
          const streams = renderStreams(result.stdout.text, result.stderr.text);
          const textParts = [...warnings, args.outputFormat === 'structured' ? '' : streams, meta].filter(Boolean);
          const textOut = textParts.join('\n');
          if (args.outputFormat === 'text') {
            const { text: _o, ...stdoutMeta } = result.stdout;
            const { text: _e, ...stderrMeta } = result.stderr;
            return okResult({ ...result, ...semantics, stdout: stdoutMeta, stderr: stderrMeta }, textOut);
          }
          return okResult({ ...result, ...semantics }, textOut);
        }

        if (jobId.startsWith('x_')) {
          if (args.waitMs > 0) {
            await transfers.waitForUpdate(jobId, args.waitMs, extra.signal);
          }
          const status = transfers.status(jobId);
          const semantics = transferUnifiedSemantics(status);
          return okResult({ ...status, ...semantics }, formatTransferSummary(status));
        }

        if (jobId.startsWith('b_')) {
          if (args.waitMs > 0) {
            await batches.waitForUpdate(jobId, args.waitMs, extra.signal);
          }
          const status = batches.status(jobId, args.offset, args.limit, args.onlyFailed);
          return okResult({ ...status }, formatBatchSummary(status));
        }

        throw new AppError('INVALID_ARGUMENT', `Unrecognized jobId prefix: ${jobId} (expected t_*, x_*, b_*, req_*, or sh_*)`);
      } catch (error) {
        return buildErrorResponse(error, errCtx({
          ...(args.jobId ? { jobId: args.jobId } : {}),
          ...(args.connectionId ? { connectionId: args.connectionId } : {}),
        }));
      }
    },
  );

  // 3) sftp_browse（只读目录列举与文件 stat）
  server.registerTool(
    'sftp_browse',
    {
      title: 'Browse or stat remote path',
      description: 'Read-only SFTP directory listing (action="list" with snapshot cursor pagination, optional refresh) or file/symlink metadata (action="stat").',
      inputSchema: {
        action: z.enum(['list', 'stat']),
        connectionId: z.string().min(1),
        remotePath: z.string().min(1),
        pageSize: z.number().int().min(1).max(500).default(100),
        cursor: z.string().optional(),
        refresh: z.boolean().default(false).describe('Bypass cached directory snapshot and rescan'),
        followSymlink: z.boolean().default(false),
        remotePathStyle,
      },
      annotations: readAnnotations,
    },
    async (args, extra) => {
      try {
        if (args.action === 'stat') {
          const result = await sftp.stat(args.connectionId, args.remotePath, args.followSymlink, args.remotePathStyle, extra.signal);
          const link = result.linkTarget ? ` -> ${result.linkTarget}` : '';
          return okResult(
            { ...result },
            `${result.remotePath}: ${result.type}${link} size=${result.size} mode=${result.mode} mtime=${result.mtime ?? 'unknown'}`,
          );
        }

        const result = await sftp.list(
          args.connectionId,
          args.remotePath,
          args.pageSize,
          args.cursor,
          args.remotePathStyle,
          extra.signal,
          args.refresh,
        );
        const lines = result.entries.map((entry) => `${entry.type.padEnd(9)} ${String(entry.size).padStart(10)} ${entry.mode} ${entry.name}`);
        const footer = `${result.entries.length}/${result.totalEntries} entries${result.nextCursor ? ` nextCursor=${result.nextCursor}` : ''}`;
        return okResult({ ...result }, [...lines, footer].join('\n'));
      } catch (error) {
        return buildErrorResponse(error, errCtx({ connectionId: args.connectionId }));
      }
    },
  );

  // 4) sftp_read_text（只读 UTF-8 日志 tail/range）
  server.registerTool(
    'sftp_read_text',
    {
      title: 'Read remote text or log slice',
      description:
        'Reads a UTF-8 character-aligned slice (mode="tail" or "range") from a remote regular file; refuses symlinks. ' +
        'Pass expectedSize on subsequent range reads to detect log rotation.',
      inputSchema: {
        connectionId: z.string().min(1),
        remotePath: z.string().min(1),
        mode: z.enum(['tail', 'range']).default('tail'),
        offset: z.number().int().min(0).default(0),
        length: z.number().int().min(1).max(config.readTextMaxBytes).default(Math.min(65_536, config.readTextMaxBytes)),
        expectedSize: z.number().int().min(0).optional(),
        remotePathStyle,
        outputFormat,
      },
      annotations: readAnnotations,
    },
    async (args, extra) => {
      try {
        const result = await sftp.readText(
          args.connectionId,
          {
            remotePath: args.remotePath,
            style: args.remotePathStyle,
            mode: args.mode,
            offset: args.offset,
            length: args.length,
            ...(args.expectedSize !== undefined ? { expectedSize: args.expectedSize } : {}),
          },
          extra.signal,
        );
        const meta =
          `[${result.remotePath} bytes=${result.startOffset}..${result.nextOffset}/${result.fileSize}` +
          `${result.eof ? ' eof' : ''}${result.truncated ? ' truncated' : ''}]${result.note ? ` ${result.note}` : ''}`;
        const textOut = args.outputFormat === 'structured' || result.content === '' ? meta : `${result.content}\n${meta}`;
        if (args.outputFormat === 'text') {
          const { content: _content, ...metadata } = result;
          return okResult(metadata, textOut);
        }
        return okResult({ ...result }, textOut);
      } catch (error) {
        return buildErrorResponse(error, errCtx({ connectionId: args.connectionId }));
      }
    },
  );

  if (readOnly) return;

  // 5) ssh_exec（统一命令执行：短等待自动转后台 + 支持一次性 stdin）
  server.registerTool(
    'ssh_exec',
    {
      title: 'Run remote command (sync or background)',
      description:
        'Executes a remote command (no PTY; optional one-shot stdin/stdinEnv) with full SSH account privileges. ' +
        'After SSH confirms the exec channel, waits up to waitMs (default 15000ms, 0 for background). ' +
        'Cancelling a pending call requests channel closure. After a taskId is returned, use job_inspect or job_cancel.',
      inputSchema: {
        connectionId: z.string().min(1),
        command: z.string().min(1).max(100_000),
        waitMs: z.number().int().min(0).max(120_000).default(15_000),
        timeoutMs: z.number().int().min(1_000).optional()
          .describe('Total remote task lifetime limit (defaults to SSH_MCP_BG_TASK_TIMEOUT_MS)'),
        retryPolicy: z.enum(['never', 'before-dispatch']).default('before-dispatch'),
        stdin: z.string().optional().describe('One-shot UTF-8 stdin text (EOF after write); mutually exclusive with stdinEnv'),
        stdinEnv: z.string().min(1).optional().describe('Env var holding sensitive stdin (must match SSH_MCP_PASSWORD_ENV_PREFIX)'),
        stdinAppendNewline: z.boolean().optional(),
        maxBytes: pageBytes,
        outputFormat,
      },
      annotations: writeAnnotations,
    },
    async (args, extra) => {
      try {
        const effectiveTimeout = resolveTimeoutMs(args.timeoutMs, config.bgTaskTimeoutMs, config.maxExecTimeoutMs, 'timeoutMs');
        const task = await tasks.start(args.connectionId, args.command, effectiveTimeout, extra.signal, {
          retryPolicy: args.retryPolicy,
          ...(args.stdin !== undefined ? { stdin: args.stdin } : {}),
          ...(args.stdinEnv !== undefined ? { stdinEnv: args.stdinEnv } : {}),
          ...(args.stdinAppendNewline !== undefined ? { stdinAppendNewline: args.stdinAppendNewline } : {}),
        });
        if (args.waitMs > 0) {
          await tasks.wait(task.taskId, Math.min(args.waitMs, effectiveTimeout), extra.signal);
        }
        // The pending call owns the channel until it returns the taskId to the client.
        if (extra.signal.aborted) {
          await tasks.cancel(task.taskId);
          throw new AppError('TRANSFER_CANCELLED', '客户端已取消命令调用；已请求关闭执行通道。');
        }
        const poll = tasks.poll(task.taskId, 0, 0, args.maxBytes ?? DEFAULT_PAGE_BYTES);
        const semantics = taskUnifiedSemantics(poll);
        const completedAll = poll.state !== 'running' && poll.stdout.eof && poll.stderr.eof;
        if (completedAll) {
          tasks.markEphemeral(task.taskId);
        }
        const continueHint = buildContinueHint(poll, args.outputFormat, args.maxBytes);
        const warnings = [
          formatDataLostWarning('stdout', poll.stdout, poll.buffer.stdout.endOffset),
          formatDataLostWarning('stderr', poll.stderr, poll.buffer.stderr.endOffset),
        ].filter(Boolean);
        const meta =
          `[taskId=${poll.taskId} state=${poll.state} outcome=${semantics.outcome} exit=${poll.exitCode ?? 'null'}` +
          `${poll.stdout.eof ? '' : ` stdoutMore@${poll.stdout.nextOffset}`}` +
          `${poll.stderr.eof ? '' : ` stderrMore@${poll.stderr.nextOffset}`}` +
          `${poll.outputComplete ? '' : ' outputComplete=false'}]` +
          `${poll.note ? ` ${poll.note}` : ''}${continueHint}`;
        const streams = renderStreams(poll.stdout.text, poll.stderr.text);
        const textOut = [...warnings, args.outputFormat === 'structured' ? '' : streams, meta].filter(Boolean).join('\n');
        if (args.outputFormat === 'text') {
          const { text: _o, ...stdoutMeta } = poll.stdout;
          const { text: _e, ...stderrMeta } = poll.stderr;
          return okResult({ ...poll, ...semantics, stdout: stdoutMeta, stderr: stderrMeta }, textOut);
        }
        return okResult({ ...poll, ...semantics }, textOut);
      } catch (error) {
        return buildErrorResponse(error, errCtx({ connectionId: args.connectionId }));
      }
    },
  );

  // 6) ssh_shell（交互式 PTY 会话：open / send / close；历史缓冲只读读取走 job_inspect）
  server.registerTool(
    'ssh_shell',
    {
      title: 'Interactive PTY shell (open, send, close)',
      description:
        'Manages an interactive PTY shell for bastion menus (e.g. iFORT), network devices, or interactive CLIs. ' +
        'open creates a shell (sh_*), send sends text/control chars/inputEnv and waits for waitForRegex or quietMs, close closes the PTY. ' +
        'Read buffered output anytime via job_inspect(action="status", jobId="sh_...").',
      inputSchema: {
        action: z.enum(['open', 'send', 'close']),
        connectionId: z.string().min(1).optional().describe('Required for open'),
        shellId: z.string().min(1).optional().describe('Required for send/close'),
        term: z.string().min(1).max(64).default('xterm-256color'),
        cols: z.number().int().min(20).max(500).default(120),
        rows: z.number().int().min(5).max(200).default(40),
        stripAnsi: z.boolean().default(true),
        input: z.string().optional().describe('Text/control chars to send; mutually exclusive with inputEnv'),
        inputEnv: z.string().min(1).optional().describe('Env var holding sensitive PTY input'),
        appendNewline: z.boolean().default(true).describe('Append \\r when input lacks trailing newline'),
        waitForRegex: z.string().min(1).max(256).optional(),
        quietMs: z.number().int().min(50).max(10_000).default(300),
        timeoutMs: z.number().int().min(200).max(120_000).optional(),
        maxBytes: z.number().int().min(256).max(1_048_576).default(65_536),
        outputFormat,
      },
      annotations: writeAnnotations,
    },
    async (args, extra) => {
      try {
        if (args.action === 'open') {
          const connectionId = requireField(args.connectionId, 'connectionId', 'open');
          const result = await shells.open({
            connectionId,
            term: args.term,
            cols: args.cols,
            rows: args.rows,
            stripAnsi: args.stripAnsi,
            ...(args.waitForRegex !== undefined ? { waitForRegex: args.waitForRegex } : {}),
            quietMs: args.quietMs,
            ...(args.timeoutMs !== undefined ? { timeoutMs: args.timeoutMs } : {}),
            maxBytes: args.maxBytes,
          }, extra.signal);
          const semantics = shellUnifiedSemantics(result);
          const { output, ...metadata } = result;
          const lostWarn = formatDataLostWarning('pty output', result, result.endOffset);
          const meta = `[shellId=${result.shellId} state=${result.state} next=${result.nextOffset}${result.timedOut ? ' timedOut' : ''}${result.dataLost ? ` droppedBytes=${result.droppedBytes}` : ''}]`;
          const textOut = [lostWarn, args.outputFormat === 'structured' ? '' : output, meta].filter(Boolean).join('\n');
          return okResult(args.outputFormat === 'text' ? { ...metadata, ...semantics } : { ...result, ...semantics }, textOut);
        }

        if (args.action === 'send') {
          const shellId = requireField(args.shellId, 'shellId', 'send');
          const result = await shells.send({
            shellId,
            ...(args.input !== undefined ? { input: args.input } : {}),
            ...(args.inputEnv !== undefined ? { inputEnv: args.inputEnv } : {}),
            appendNewline: args.appendNewline,
            ...(args.waitForRegex !== undefined ? { waitForRegex: args.waitForRegex } : {}),
            quietMs: args.quietMs,
            ...(args.timeoutMs !== undefined ? { timeoutMs: args.timeoutMs } : {}),
            maxBytes: args.maxBytes,
          }, extra.signal);
          const semantics = shellUnifiedSemantics(result);
          const { output, ...metadata } = result;
          const lostWarn = formatDataLostWarning('pty output', result, result.endOffset);
          const meta = `[shellId=${result.shellId} state=${result.state} next=${result.nextOffset} matched=${result.matched}${result.timedOut ? ' timedOut' : ''}${result.eof ? ' eof' : ''}${result.dataLost ? ` droppedBytes=${result.droppedBytes}` : ''}]`;
          const textOut = [lostWarn, args.outputFormat === 'structured' ? '' : output, meta].filter(Boolean).join('\n');
          return okResult(args.outputFormat === 'text' ? { ...metadata, ...semantics } : { ...result, ...semantics }, textOut);
        }

        const shellId = requireField(args.shellId, 'shellId', 'close');
        const result = await shells.close(shellId);
        return okResult({ ...result, ...shellUnifiedSemantics(result) }, `shell=${result.shellId} state=${result.state} channelCloseConfirmed=${result.channelCloseConfirmed}`);
      } catch (error) {
        return buildErrorResponse(error, errCtx({
          ...(args.connectionId ? { connectionId: args.connectionId } : {}),
          ...(args.shellId ? { jobId: args.shellId } : {}),
        }));
      }
    },
  );

  // 7) sftp_transfer（统一单文件上传/下载：短等待自动转后台）
  server.registerTool(
    'sftp_transfer',
    {
      title: 'Upload or download a file via SFTP',
      description:
        'Streams a single file (upload/download) with SHA-256 verification and atomic publish. ' +
        'Refuses overwrite by default. Waits up to waitMs (default 15000ms); returns transferId (x_*) to poll via job_inspect.',
      inputSchema: {
        direction: z.enum(['upload', 'download']),
        connectionId: z.string().min(1),
        localPath: z.string().min(1),
        remotePath: z.string().min(1),
        remotePathStyle,
        waitMs: z.number().int().min(0).max(60_000).default(15_000),
        overwrite: z.boolean().default(false),
        verifyAfterWrite: z.boolean().default(false),
        allowNonAtomicNoOverwrite: z.boolean().default(false),
        expectedSha256: z.string().regex(/^[0-9a-fA-F]{64}$/).optional(),
      },
      annotations: writeAnnotations,
    },
    async (args, extra) => {
      try {
        extra.signal.throwIfAborted();
        manager.get(args.connectionId);
        const job = transfers.start(args.connectionId, args.direction, (progress, signal, abort) =>
          sftp.transfer(
            args.direction,
            {
              connectionId: args.connectionId,
              localPath: args.localPath,
              remotePath: args.remotePath,
              overwrite: args.overwrite,
              verifyAfterWrite: args.verifyAfterWrite,
              allowNonAtomicNoOverwrite: args.allowNonAtomicNoOverwrite,
              remotePathStyle: args.remotePathStyle,
              ...(args.expectedSha256 ? { expectedSha256: args.expectedSha256 } : {}),
            },
            progress,
            signal,
            abort,
          ),
        );
        if (args.waitMs > 0) {
          const waitOutcome = await new Promise<'done' | 'timeout' | 'aborted'>((resolve) => {
            let settled = false;
            let timer: NodeJS.Timeout | undefined;
            const onAbort = () => finish('aborted');
            const finish = (outcome: 'done' | 'timeout' | 'aborted') => {
              if (settled) return;
              settled = true;
              if (timer) clearTimeout(timer);
              extra.signal.removeEventListener('abort', onAbort);
              resolve(outcome);
            };
            if (extra.signal.aborted) {
              finish('aborted');
              return;
            }
            extra.signal.addEventListener('abort', onAbort, { once: true });
            timer = setTimeout(() => finish('timeout'), args.waitMs);
            timer.unref?.();
            void job.completion.then(() => finish('done'), () => finish('done'));
          });

          if (waitOutcome === 'aborted') {
            transfers.cancel(job.status.transferId);
            // 给清理逻辑一个极短窗口落盘终态，避免同步错误快照与后续 status 查询状态不一致。
            await Promise.race([
              job.completion.catch(() => undefined),
              new Promise((resolve) => setTimeout(resolve, 150)),
            ]);
            return buildSyncTransferErrorResponse(
              transfers,
              job.status.transferId,
              new AppError('TRANSFER_CANCELLED', 'Client cancelled sftp_transfer request'),
              errCtx({ connectionId: args.connectionId }),
            );
          }
          if (waitOutcome === 'done') {
            try {
              const result = await job.completion;
              return okResult(
                {
                  transferId: job.status.transferId,
                  direction: args.direction,
                  state: 'completed',
                  terminal: true,
                  success: true,
                  outcome: 'succeeded',
                  retryable: false,
                  ...result,
                },
                `Transfer complete (${job.status.transferId}): ${result.bytes} B, sha256=${result.sha256}, atomicPublish=${result.atomicPublish}`,
              );
            } catch (error) {
              return buildSyncTransferErrorResponse(
                transfers,
                job.status.transferId,
                error,
                errCtx({ connectionId: args.connectionId }),
              );
            }
          }
        }
        const status = transfers.status(job.status.transferId);
        return okResult({ ...status, ...transferUnifiedSemantics(status) }, formatTransferSummary(status));
      } catch (error) {
        return buildErrorResponse(error, errCtx({ connectionId: args.connectionId }));
      }
    },
  );

  // 8) job_cancel（独立破坏性取消入口：支持 t_*/x_*/b_*/req_*/sh_*）
  server.registerTool(
    'job_cancel',
    {
      title: 'Cancel or close a job',
      description:
        'Cancels a background exec task (t_*), SFTP transfer (x_*), SFTP batch (b_*), interactive login (req_*), or closes a PTY shell (sh_*). ' +
        'Separated from job_inspect so read-only polling stays approval-free.',
      inputSchema: {
        jobId: z.string().regex(/^(t|x|b|req|sh)_.+/, 'jobId must start with t_, x_, b_, req_, or sh_'),
      },
      annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: false },
    },
    async (args) => {
      try {
        const { jobId } = args;
        if (jobId.startsWith('t_')) {
          const result = await tasks.cancel(jobId);
          return okResult(
            { ...result, ...taskUnifiedSemantics(result) },
            `task=${result.taskId} state=${result.state} channelCloseConfirmed=${result.channelCloseConfirmed}${result.note ? ` (${result.note})` : ''}`,
          );
        }
        if (jobId.startsWith('x_')) {
          const before = transfers.status(jobId);
          const result = transfers.cancel(jobId);
          const preparingHint = before.phase === 'preparing'
            ? '\nNote: cancelled while opening the SFTP channel; if the remote server delays closing it, the connection may be quarantined (reconnect if a subsequent call reports CONNECTION_LOST).'
            : '';
          return okResult({ ...result, ...transferUnifiedSemantics(result) }, `${formatTransferSummary(result)}${preparingHint}`);
        }
        if (jobId.startsWith('b_')) {
          const result = batches.cancel(jobId);
          return okResult({ ...result }, formatBatchSummary(result));
        }
        if (jobId.startsWith('req_')) {
          const status = interactive.cancel(jobId);
          return okResult({ ...status, ...interactiveUnifiedSemantics(status) }, formatInteractiveSummary(status, config.toolset));
        }
        if (jobId.startsWith('sh_')) {
          const result = await shells.close(jobId);
          return okResult({ ...result, ...shellUnifiedSemantics(result) }, `shell=${result.shellId} state=${result.state} channelCloseConfirmed=${result.channelCloseConfirmed}`);
        }
        throw new AppError('INVALID_ARGUMENT', `Unrecognized jobId prefix: ${jobId}`);
      } catch (error) {
        return buildErrorResponse(error, errCtx({ jobId: args.jobId }));
      }
    },
  );

  // 9) sftp_batch（仅 compact 模式：目录批量 plan / run / discard）
  if (!includeBatch) return;

  server.registerTool(
    'sftp_batch',
    {
      title: 'Batch directory SFTP transfer',
      description:
        'Manages directory batch transfers: plan previews files (b_*), run starts/resumes failed or interrupted items (verifies unknown items; pass confirmUnknownFiles to re-transfer verified unknown files), ' +
        'discard cleans temp files and removes batch state. Poll b_* via job_inspect, cancel via job_cancel.',
      inputSchema: {
        action: z.enum(['plan', 'run', 'discard']),
        batchId: z.string().min(1).optional().describe('Required for run/discard'),
        direction: z.enum(['upload', 'download']).optional().describe('Required for plan'),
        connectionId: z.string().min(1).optional().describe('Required for plan; reconnect target for run/discard'),
        localRoot: z.string().min(1).optional().describe('Required for plan'),
        remoteRoot: z.string().min(1).optional().describe('Required for plan'),
        remotePathStyle,
        include: z.string().min(1).max(256).optional(),
        recursive: z.boolean().default(true),
        overwrite: z.boolean().default(false),
        verifyAfterWrite: z.boolean().default(false),
        allowNonAtomicNoOverwrite: z.boolean().default(false),
        restart: z.boolean().default(false).describe('Ignore partial checkpoints and restart from byte 0 (preserves unknown protection)'),
        confirmUnknownFiles: z.array(z.union([
          z.string().min(1),
          z.object({ relativePath: z.string().min(1), verificationToken: z.string().min(1) }),
        ])).optional().describe('Explicitly verified unknown files ({relativePath, verificationToken} or "path@token"; bare filename rejected)'),
        force: z.boolean().default(false).describe('For discard: release batch even if cleanup fails'),
      },
      annotations: writeAnnotations,
    },
    async (args, extra) => {
      try {
        if (args.action === 'plan') {
          const result = await batches.plan({
            direction: requireField(args.direction, 'direction', 'plan'),
            connectionId: requireField(args.connectionId, 'connectionId', 'plan'),
            localRoot: requireField(args.localRoot, 'localRoot', 'plan'),
            remoteRoot: requireField(args.remoteRoot, 'remoteRoot', 'plan'),
            remotePathStyle: args.remotePathStyle,
            ...(args.include !== undefined ? { include: args.include } : {}),
            recursive: args.recursive,
            overwrite: args.overwrite,
            verifyAfterWrite: args.verifyAfterWrite,
            allowNonAtomicNoOverwrite: args.allowNonAtomicNoOverwrite,
          }, extra.signal);
          return okResult(
            { ...result },
            `${formatBatchPlanManifest(result)}\nReview manifest, then call sftp_batch(action="run", batchId="${result.batchId}").`,
          );
        }

        const batchId = requireField(args.batchId, 'batchId', args.action);
        if (args.action === 'run') {
          const result = batches.runOrRetry(batchId, args.restart, args.connectionId, args.confirmUnknownFiles);
          return okResult({ ...result }, `${formatBatchSummary(result)}\nPoll progress via job_inspect(action="status", jobId="${batchId}").`);
        }

        const result = await batches.discard(batchId, args.connectionId, extra.signal, args.force);
        const suffix = result.uncleanedPartials ? ` (${result.uncleanedPartials} partial file(s) uncleaned)` : '';
        return okResult({ ...result }, `Batch ${batchId} discarded; completed files untouched.${suffix}`);
      } catch (error) {
        return buildErrorResponse(error, errCtx({
          ...(args.connectionId ? { connectionId: args.connectionId } : {}),
          ...(args.batchId ? { batchId: args.batchId, jobId: args.batchId } : {}),
        }));
      }
    },
  );
}

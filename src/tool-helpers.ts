/**
 * 公共工具业务层：统一认证能力探测、动态 Schema 过滤、结构化错误与恢复指引、
 * 统一任务语义、以及可观测性摘要构建（供 compact/core/readonly 与 full 共享）。
 */

import { z } from 'zod';
import type { CommandBatches } from './command-batches.js';
import type { Config, ToolsetMode } from './config.js';
import type { ConnectionManager, ConnectResult } from './connection-manager.js';
import type { Diagnostics } from './diagnostics.js';
import { AppError, toToolError, type ErrorCode } from './errors.js';
import type { InteractiveStatus } from './interactive-connect.js';
import type { OutputBufferBudget } from './offset-buffer.js';
import type { SftpBatches } from './sftp-batches.js';
import type { SftpService } from './sftp.js';
import type { ShellManager, ShellState } from './shell-manager.js';
import type { TaskManager, TaskState } from './task-manager.js';
import type { TransferManager, TransferState, TargetState } from './transfer-manager.js';

export type UnifiedOutcome = 'succeeded' | 'failed' | 'timed_out' | 'cancelled' | 'unknown';

export type AuthTypeName = 'keyPath' | 'agent' | 'password' | 'interactivePassword' | 'plaintextPassword';

export interface NextAction {
  tool: string;
  arguments: Record<string, unknown>;
}

export interface UnifiedErrorPayload {
  ok: false;
  error: {
    code: ErrorCode;
    message: string;
    retryable: boolean;
    outcome: UnifiedOutcome;
    hint?: string;
  };
  nextAction?: NextAction;
  [key: string]: unknown;
}

export interface AuthCapabilities {
  passwordEnabled: boolean;
  desktopPromptAvailable: boolean;
  plaintextEnabled: boolean;
  enabledTypes: AuthTypeName[];
}

export function resolveAuthCapabilities(
  config: Config,
  desktopPromptAvailable: boolean,
): AuthCapabilities {
  const passwordEnabled = config.enablePasswordAuth;
  const interactiveEnabled = passwordEnabled && desktopPromptAvailable;
  const plaintextEnabled = passwordEnabled && config.allowPlaintextPassword;
  const enabledTypes: AuthTypeName[] = ['keyPath', 'agent'];
  if (passwordEnabled) enabledTypes.push('password');
  if (interactiveEnabled) enabledTypes.push('interactivePassword');
  if (plaintextEnabled) enabledTypes.push('plaintextPassword');
  return {
    passwordEnabled,
    desktopPromptAvailable: interactiveEnabled,
    plaintextEnabled,
    enabledTypes,
  };
}

/**
 * 服务端输入校验仍接收完整 authSchema，以便历史客户端传入已禁用的认证方式时
 * 能进入服务端权限校验并返回稳定 AUTH_FAILED；但 tools/list 动态裁剪掉未启用的分支。
 */
export function buildFullAuthSchema(verbose: boolean) {
  if (!verbose) {
    return z.discriminatedUnion('type', [
      z.object({
        type: z.literal('keyPath'),
        keyPath: z.string().min(1),
        passphraseEnv: z.string().min(1).optional(),
      }),
      z.object({ type: z.literal('agent') }),
      z.object({
        type: z.literal('password'),
        passwordEnv: z.string().min(1),
        allowKeyboardInteractive: z.boolean().optional(),
      }),
      z.strictObject({
        type: z.literal('interactivePassword'),
      }),
      z.object({
        type: z.literal('plaintextPassword'),
        password: z.string().describe('One-time password; requires explicit server opt-in'),
      }),
    ]);
  }
  return z.discriminatedUnion('type', [
    z.object({
      type: z.literal('keyPath'),
      keyPath: z.string().min(1).describe('Path to the private key file readable by the server account'),
      passphraseEnv: z.string().min(1).optional().describe('Env var holding the key passphrase'),
    }),
    z.object({ type: z.literal('agent') }),
    z.object({
      type: z.literal('password'),
      passwordEnv: z.string().min(1).describe('Env var holding the password (must match SSH_MCP_PASSWORD_ENV_PREFIX)'),
      allowKeyboardInteractive: z.boolean().optional().describe('Allow single hidden keyboard-interactive prompt (default: true)'),
    }),
    z.strictObject({
      type: z.literal('interactivePassword').describe('Prompt in the local Windows window for a one-time SSH password'),
    }),
    z.object({
      type: z.literal('plaintextPassword'),
      password: z.string().describe('One-time SSH password (1-4096 UTF-8 bytes; requires explicit server opt-in)'),
    }),
  ]);
}

/** 裁剪 tools/list 返回的 JSON Schema 中已禁用的 auth 分支。 */
export function filterDisabledAuthInToolsList<T extends { tools?: Array<{ name?: string; inputSchema?: Record<string, unknown> }> }>(
  result: T,
  enabledTypes: readonly AuthTypeName[],
): T {
  if (!result || !Array.isArray(result.tools)) return result;
  const allowed = new Set<string>(enabledTypes);
  const extractType = (variant: unknown): string | undefined => {
    if (!variant || typeof variant !== 'object') return undefined;
    const props = (variant as { properties?: Record<string, unknown> }).properties;
    const typeProp = props?.['type'] as { const?: unknown; enum?: unknown[] } | undefined;
    if (typeof typeProp?.const === 'string') return typeProp.const;
    if (Array.isArray(typeProp?.enum) && typeProp.enum.length === 1 && typeof typeProp.enum[0] === 'string') {
      return typeProp.enum[0];
    }
    return undefined;
  };
  const filterSchemaNode = (node: unknown): unknown => {
    if (!node || typeof node !== 'object') return node;
    const obj = node as Record<string, unknown>;
    const unionKey = Array.isArray(obj['anyOf']) ? 'anyOf' : Array.isArray(obj['oneOf']) ? 'oneOf' : undefined;
    if (unionKey) {
      const variants = obj[unionKey] as unknown[];
      const filtered = variants.filter((variant) => {
        const tag = extractType(variant);
        return tag === undefined || allowed.has(tag);
      });
      if (filtered.length > 0 && filtered.length !== variants.length) {
        return { ...obj, [unionKey]: filtered };
      }
    }
    return obj;
  };
  return {
    ...result,
    tools: result.tools.map((tool) => {
      if (tool.name !== 'ssh_connection' && tool.name !== 'ssh_connect') return tool;
      const schema = tool.inputSchema;
      if (!schema || typeof schema !== 'object') return tool;
      const props = schema['properties'] as Record<string, unknown> | undefined;
      if (!props || !props['auth']) return tool;
      return {
        ...tool,
        inputSchema: {
          ...schema,
          properties: {
            ...props,
            auth: filterSchemaNode(props['auth']),
          },
        },
      };
    }),
  };
}

export function textBlock(value: string): { type: 'text'; text: string } {
  return { type: 'text', text: value };
}

export function okResult(structured: Record<string, unknown>, summary: string) {
  return { content: [textBlock(summary)], structuredContent: structured };
}

export function renderStreams(stdout: string, stderr: string): string {
  const parts: string[] = [];
  if (stdout !== '') parts.push(stdout);
  if (stderr !== '') parts.push(`--- stderr ---\n${stderr}`);
  return parts.join('\n');
}

export function formatConnectSuccessText(info: Pick<ConnectResult, 'host' | 'port' | 'authType' | 'connectionId' | 'serverFingerprint' | 'viaConnectionId' | 'legacyAlgorithms' | 'reused'>): string {
  const extras = [
    info.viaConnectionId ? ` via=${info.viaConnectionId}` : '',
    info.legacyAlgorithms ? ' (legacy)' : '',
    info.reused ? ' (reused)' : '',
  ].join('');
  return `Connected to ${info.host}:${info.port} via ${info.authType}${extras}; connectionId=${info.connectionId}, fingerprint ${info.serverFingerprint}.`;
}

export function buildConnectPayload(
  info: ConnectResult & { trustScope?: 'once' | 'known_hosts' },
  resolvedFromAlias?: string,
): Record<string, unknown> {
  return {
    connectionId: info.connectionId,
    host: info.host,
    port: info.port,
    username: info.username,
    state: info.state,
    authType: info.authType,
    serverFingerprint: info.serverFingerprint,
    reused: info.reused,
    ...(info.trustScope ? { trustScope: info.trustScope } : {}),
    ...(info.viaConnectionId ? { viaConnectionId: info.viaConnectionId } : {}),
    ...(info.legacyAlgorithms ? { legacyAlgorithms: info.legacyAlgorithms } : {}),
    ...(resolvedFromAlias ? { resolvedFromAlias } : {}),
  };
}

export function formatInteractiveSummary(status: InteractiveStatus, toolset: ToolsetMode): string {
  const target = `${status.host}:${status.port}`;
  const follow = toolset === 'full'
    ? `Call ssh_connect_status(requestId="${status.requestId}") to continue.`
    : `Call job_inspect(action="status", jobId="${status.requestId}") to continue.`;
  switch (status.state) {
    case 'probing':
    case 'connecting':
      return `SSH request for ${target} is ${status.state}. ${follow}`;
    case 'awaiting_user': {
      const action = status.promptMode === 'host_confirm_only'
        ? 'Compare the fingerprint in the local SSH-MCP window with a trusted source and choose Trust and Connect.'
        : status.stage === 'host_verification'
        ? 'Open the local SSH-MCP window and verify the host fingerprint using an independent trusted source.'
        : 'Enter the SSH password in the local SSH-MCP window.';
      return `${target}: ${action} Expires at ${status.expiresAt}. ${follow}`;
    }
    case 'failed':
      return `${status.error.code}: ${status.error.message}${status.error.hint ? `\n${status.error.hint}` : ''}`;
    case 'cancelled':
      return `SSH login request ${status.requestId} for ${target} was cancelled.`;
    case 'expired':
      return `SSH login request ${status.requestId} for ${target} expired.`;
    case 'ready': {
      const extras = [
        status.viaConnectionId ? ` via=${status.viaConnectionId}` : '',
        status.legacyAlgorithms ? ' (legacy)' : '',
      ].join('');
      const warn = status.trustWarning ? ` Warning: ${status.trustWarning}` : '';
      return `Connected to ${target} via ${status.authType}${extras}; connectionId=${status.connectionId}, fingerprint ${status.serverFingerprint}.${warn}`;
    }
  }
}

export interface ErrorRecoveryContext {
  toolset: ToolsetMode;
  caps: AuthCapabilities;
  /** 非敏感上下文（禁止放入密码、私钥、敏感 stdin）。 */
  host?: string;
  port?: number;
  username?: string;
  viaConnectionId?: string;
  allowLegacyAlgorithms?: boolean;
  connectionId?: string;
  jobId?: string;
  transferId?: string;
  batchId?: string;
}

function defaultConnectNextAction(ctx: ErrorRecoveryContext): NextAction | undefined {
  if (!ctx.host || !ctx.username) return undefined;
  const auth = ctx.caps.desktopPromptAvailable
    ? { type: 'interactivePassword' }
    : { type: 'agent' };
  const baseArgs: Record<string, unknown> = {
    host: ctx.host,
    ...(ctx.port !== undefined ? { port: ctx.port } : {}),
    username: ctx.username,
    ...(ctx.viaConnectionId ? { viaConnectionId: ctx.viaConnectionId } : {}),
    ...(ctx.allowLegacyAlgorithms === true ? { allowLegacyAlgorithms: true } : {}),
    auth,
  };
  return ctx.toolset === 'full'
    ? { tool: 'ssh_connect', arguments: baseArgs }
    : { tool: 'ssh_connection', arguments: { action: 'connect', ...baseArgs } };
}

function listConnectionsAction(toolset: ToolsetMode): NextAction {
  return toolset === 'full'
    ? { tool: 'ssh_connection_list', arguments: {} }
    : { tool: 'job_inspect', arguments: { action: 'connections', includeAliases: false } };
}

function listActiveJobsAction(toolset: ToolsetMode): NextAction {
  return toolset === 'full'
    ? { tool: 'sftp_transfer_list', arguments: {} }
    : { tool: 'job_inspect', arguments: { action: 'list', activeOnly: true } };
}

function inspectJobAction(toolset: ToolsetMode, id: string): NextAction | undefined {
  if (toolset !== 'full') {
    return { tool: 'job_inspect', arguments: { action: 'status', jobId: id } };
  }
  if (id.startsWith('t_')) return { tool: 'ssh_task_poll', arguments: { taskId: id } };
  if (id.startsWith('x_')) return { tool: 'sftp_transfer_status', arguments: { transferId: id } };
  if (id.startsWith('b_')) return { tool: 'sftp_batch_status', arguments: { batchId: id } };
  if (id.startsWith('e_')) return { tool: 'ssh_exec_batch_status', arguments: { batchId: id } };
  if (id.startsWith('req_')) return { tool: 'ssh_connect_status', arguments: { requestId: id } };
  if (id.startsWith('sh_')) return { tool: 'ssh_shell_read', arguments: { shellId: id } };
  return undefined;
}

export function buildErrorResponse(
  error: unknown,
  ctx: ErrorRecoveryContext,
  extraStructured: Record<string, unknown> = {},
) {
  const toolError = toToolError(error);
  const details = error instanceof AppError ? error.details : undefined;
  const msg = toolError.message;

  let retryable = false;
  let outcome: UnifiedOutcome = 'failed';
  let nextAction: NextAction | undefined;

  switch (toolError.code) {
    case 'COMMAND_RESULT_UNKNOWN':
      retryable = false;
      outcome = 'unknown';
      if (ctx.jobId) nextAction = inspectJobAction(ctx.toolset, ctx.jobId);
      break;
    case 'CONNECTION_LOST':
      retryable = false;
      // A failed handshake has no command outcome. Never change the route or
      // authentication method to recover from a network / forwarding error.
      outcome = ctx.host ? 'failed' : 'unknown';
      if (ctx.host) toolError.hint ??= ctx.viaConnectionId
        ? '检查原跳板连接和目标转发权限，保留原跳板与认证方式。'
        : '检查目标地址、端口与网络连通性，保留原认证方式。';
      nextAction = (ctx.jobId ? inspectJobAction(ctx.toolset, ctx.jobId) : undefined)
        ?? listConnectionsAction(ctx.toolset);
      break;
    case 'CONNECTION_NOT_FOUND':
      retryable = false;
      outcome = 'failed';
      nextAction = listConnectionsAction(ctx.toolset);
      break;
    case 'LIMIT_EXCEEDED':
      retryable = true;
      outcome = 'failed';
      if (details?.['resource'] !== 'sftp_batches') nextAction = listActiveJobsAction(ctx.toolset);
      else if (ctx.toolset === 'compact') {
        nextAction = { tool: 'job_inspect', arguments: { action: 'list', jobType: 'batch', activeOnly: false } };
      }
      break;
    case 'EXEC_TIMEOUT':
    case 'TRANSFER_TIMEOUT':
    case 'CONNECT_TIMEOUT':
      retryable = toolError.code === 'CONNECT_TIMEOUT';
      outcome = 'timed_out';
      if (ctx.transferId) nextAction = inspectJobAction(ctx.toolset, ctx.transferId);
      else if (ctx.jobId) nextAction = inspectJobAction(ctx.toolset, ctx.jobId);
      break;
    case 'TRANSFER_CANCELLED':
      retryable = false;
      outcome = 'cancelled';
      if (ctx.transferId) nextAction = inspectJobAction(ctx.toolset, ctx.transferId);
      break;
    case 'HOST_KEY_NOT_TRUSTED': {
      retryable = false;
      outcome = 'failed';
      const verdict = typeof details?.['verdict'] === 'string' ? details['verdict'] : undefined;
      // 仅在明确判定为首次未知主机且本机支持桌面交互核验时，才给出交互式核验指引；
      // 密钥不匹配、已撤销、CA 不支持或任何不确定/冲突情况一律 fail-closed，绝不推荐交互密码登录。
      const isExplicitFirstUse = verdict !== undefined
        ? verdict === 'unknown'
        : (/不在 known_hosts|首次连接/.test(msg) &&
          !/不一致|变更|已变化|变化|撤销|cert-authority|revoked|changed|mismatch|ca-unsupported/i.test(msg));
      if (isExplicitFirstUse && ctx.caps.desktopPromptAvailable && ctx.host && ctx.username) {
        nextAction = defaultConnectNextAction(ctx);
      }
      break;
    }
    case 'AUTH_FAILED':
      retryable = false;
      outcome = 'failed';
      toolError.hint ??= '检查用户名、原认证方式和凭据来源。切换登录方式前请确认用户意图。';
      break;
    case 'INVALID_ARGUMENT':
      retryable = false;
      outcome = 'failed';
      if (details?.['candidateConnectionIds']) {
        nextAction = listConnectionsAction(ctx.toolset);
      } else if (/auth is required/i.test(msg) && ctx.host && ctx.username) {
        nextAction = defaultConnectNextAction(ctx);
      }
      break;
    default:
      retryable = false;
      outcome = 'failed';
      break;
  }

  const structured: UnifiedErrorPayload = {
    ok: false,
    ...extraStructured,
    error: {
      code: toolError.code,
      message: toolError.message,
      retryable,
      outcome,
      ...(toolError.hint ? { hint: toolError.hint } : {}),
    },
    ...(nextAction ? { nextAction } : {}),
  };

  const nextHint = nextAction
    ? `Next: ${nextAction.tool}(${JSON.stringify(nextAction.arguments)})`
    : '';
  const lines = [
    `${toolError.code}: ${toolError.message}`,
    toolError.hint ?? '',
    ...(ctx.toolset === 'full' ? [nextHint] : []),
  ].filter(Boolean);
  if (ctx.toolset === 'full') {
    // full 模式工具注册了严格 outputSchema，SDK 客户端会对带 structuredContent 的错误响应强校验成功 Schema，
    // 因此错误响应仅返回 isError + 完整兼容文本与恢复指引，不附带冲突的 structuredContent。
    return {
      isError: true as const,
      content: [textBlock(lines.join('\n'))],
    };
  }
  return {
    isError: true as const,
    content: [textBlock(lines.join('\n'))],
    structuredContent: structured,
  };
}

const RETRYABLE_TRANSFER_ERROR_CODES = new Set<string>([
  'TRANSFER_TIMEOUT',
  'TRANSFER_CANCELLED',
  'CONNECTION_LOST',
  'TRANSFER_FAILED',
]);

/** 传输可重试性唯一真相：确保同步传输失败返回与后续 status 查询完全一致。 */
export function isTransferRetryable(
  snapshot: {
    state: TransferState;
    targetState: TargetState;
    tempCleaned: boolean;
    error?: { code: string };
  },
  fallbackErrorCode?: string,
): boolean {
  if (snapshot.state === 'running' || snapshot.state === 'cancelling' || snapshot.state === 'completed') {
    return false;
  }
  const code = snapshot.error?.code ?? fallbackErrorCode;
  if (!code || !RETRYABLE_TRANSFER_ERROR_CODES.has(code)) return false;
  return snapshot.targetState === 'untouched' && snapshot.tempCleaned;
}

export function buildSyncTransferErrorResponse(
  snapshot: ReturnType<TransferManager['status']>,
  error: unknown,
  ctx: ErrorRecoveryContext,
) {
  const toolError = toToolError(error);

  const retryable = isTransferRetryable(snapshot, toolError.code);
  const outcome: UnifiedOutcome = snapshot.targetState === 'unknown'
    ? 'unknown'
    : toolError.code === 'TRANSFER_TIMEOUT'
      ? 'timed_out'
      : toolError.code === 'TRANSFER_CANCELLED'
        ? 'cancelled'
        : 'failed';
  const nextAction: NextAction = ctx.toolset === 'full'
    ? { tool: 'sftp_transfer_status', arguments: { transferId: snapshot.transferId } }
    : { tool: 'job_inspect', arguments: { action: 'status', jobId: snapshot.transferId } };

  const structured: UnifiedErrorPayload = {
    ok: false,
    transferId: snapshot.transferId,
    state: snapshot.state,
    targetState: snapshot.targetState,
    bytesTransferred: snapshot.bytesTransferred,
    tempCleaned: snapshot.tempCleaned,
    retryable,
    error: {
      code: toolError.code,
      message: toolError.message,
      retryable,
      outcome,
      ...(toolError.hint ? { hint: toolError.hint } : {}),
    },
    nextAction,
  };
  const pollCmd = ctx.toolset === 'full'
    ? `sftp_transfer_status(transferId="${snapshot.transferId}")`
    : `job_inspect(action="status", jobId="${snapshot.transferId}")`;
  const lines = [
    `${toolError.code}: ${toolError.message}`,
    `transferId=${snapshot.transferId} state=${snapshot.state} targetState=${snapshot.targetState} bytesTransferred=${snapshot.bytesTransferred} tempCleaned=${snapshot.tempCleaned} retryable=${retryable}`,
    toolError.hint ?? '',
    `Check status via ${pollCmd}.`,
  ].filter(Boolean);
  if (ctx.toolset === 'full') {
    return {
      isError: true as const,
      content: [textBlock(lines.join('\n'))],
    };
  }
  return {
    isError: true as const,
    content: [textBlock(lines.join('\n'))],
    structuredContent: structured,
  };
}

/** 统一任务语义字段（P3-02）：兼容原有 state 字段，补充 terminal / success / outcome / durationMs / retryable。 */
export function taskUnifiedSemantics(task: {
  state: TaskState;
  exitCode: number | null;
  signal: string | null;
  startedAt: string;
  endedAt: string | null;
  outputComplete?: boolean;
}): {
  terminal: boolean;
  success: boolean | null;
  outcome: UnifiedOutcome;
  durationMs: number;
  retryable: boolean;
  outputComplete?: boolean;
} {
  const startMs = Date.parse(task.startedAt);
  const endMs = task.endedAt ? Date.parse(task.endedAt) : Date.now();
  const durationMs = Math.max(0, Number.isFinite(endMs - startMs) ? endMs - startMs : 0);
  switch (task.state) {
    case 'running':
    case 'cancel_requested':
      return { terminal: false, success: null, outcome: 'unknown', durationMs, retryable: false, ...(task.outputComplete !== undefined ? { outputComplete: task.outputComplete } : {}) };
    case 'completed': {
      const ok = task.exitCode === 0 && task.signal === null;
      return { terminal: true, success: ok, outcome: ok ? 'succeeded' : 'failed', durationMs, retryable: false, ...(task.outputComplete !== undefined ? { outputComplete: task.outputComplete } : {}) };
    }
    case 'expired':
      return { terminal: true, success: null, outcome: 'timed_out', durationMs, retryable: false, ...(task.outputComplete !== undefined ? { outputComplete: task.outputComplete } : {}) };
    case 'channel_closed':
      return { terminal: true, success: null, outcome: 'cancelled', durationMs, retryable: false, ...(task.outputComplete !== undefined ? { outputComplete: task.outputComplete } : {}) };
    case 'unknown_after_disconnect':
    case 'failed':
      return { terminal: true, success: null, outcome: 'unknown', durationMs, retryable: false, ...(task.outputComplete !== undefined ? { outputComplete: task.outputComplete } : {}) };
  }
}

export function transferUnifiedSemantics(status: {
  state: TransferState;
  targetState: TargetState;
  tempCleaned: boolean;
  startedAt: string;
  endedAt: string | null;
  error?: { code: string };
}): {
  terminal: boolean;
  success: boolean | null;
  outcome: UnifiedOutcome;
  durationMs: number;
  retryable: boolean;
} {
  const startMs = Date.parse(status.startedAt);
  const endMs = status.endedAt ? Date.parse(status.endedAt) : Date.now();
  const durationMs = Math.max(0, Number.isFinite(endMs - startMs) ? endMs - startMs : 0);
  if (status.state === 'running' || status.state === 'cancelling') {
    return { terminal: false, success: null, outcome: 'unknown', durationMs, retryable: false };
  }
  if (status.state === 'completed') {
    return { terminal: true, success: true, outcome: 'succeeded', durationMs, retryable: false };
  }
  const unknownTarget = status.targetState === 'unknown';
  const retryable = isTransferRetryable(status);
  const outcome: UnifiedOutcome = unknownTarget
    ? 'unknown'
    : status.state === 'timed_out'
      ? 'timed_out'
      : status.state === 'cancelled'
        ? 'cancelled'
        : 'failed';
  return { terminal: true, success: unknownTarget ? null : false, outcome, durationMs, retryable };
}

export function shellUnifiedSemantics(shell: {
  state: ShellState;
  exitCode: number | null;
  signal: string | null;
  outputComplete?: boolean;
}): {
  terminal: boolean;
  success: boolean | null;
  outcome: UnifiedOutcome;
  retryable: boolean;
  outputComplete?: boolean;
} {
  if (shell.state === 'running' || shell.state === 'closing') {
    return { terminal: false, success: null, outcome: 'unknown', retryable: false, ...(shell.outputComplete !== undefined ? { outputComplete: shell.outputComplete } : {}) };
  }
  if (shell.state === 'lost') {
    return { terminal: true, success: null, outcome: 'unknown', retryable: false, ...(shell.outputComplete !== undefined ? { outputComplete: shell.outputComplete } : {}) };
  }
  const ok = shell.exitCode === null ? true : shell.exitCode === 0 && shell.signal === null;
  return {
    terminal: true,
    success: ok,
    outcome: ok ? 'succeeded' : 'failed',
    retryable: false,
    ...(shell.outputComplete !== undefined ? { outputComplete: shell.outputComplete } : {}),
  };
}

export function interactiveUnifiedSemantics(status: InteractiveStatus): {
  terminal: boolean;
  success: boolean | null;
  outcome: UnifiedOutcome;
  retryable: boolean;
} {
  switch (status.state) {
    case 'probing':
    case 'awaiting_user':
    case 'connecting':
      return { terminal: false, success: null, outcome: 'unknown', retryable: false };
    case 'ready':
      return { terminal: true, success: true, outcome: 'succeeded', retryable: false };
    case 'cancelled':
      return { terminal: true, success: false, outcome: 'cancelled', retryable: true };
    case 'expired':
      return { terminal: true, success: false, outcome: 'timed_out', retryable: true };
    case 'failed':
      return { terminal: true, success: false, outcome: 'failed', retryable: status.error.code !== 'HOST_KEY_NOT_TRUSTED' };
  }
}

export interface UnifiedBatchSemantics {
  terminal: boolean;
  success: boolean | null;
  outcome: UnifiedOutcome;
  durationMs: number;
  retryable: boolean;
}

export function commandBatchUnifiedSemantics(input: {
  state: 'queued' | 'running' | 'cancelling' | 'completed' | 'completed_with_errors' | 'cancelled' | 'unknown_after_disconnect';
  counts: {
    pending: number;
    running: number;
    succeeded: number;
    failed: number;
    timed_out: number;
    cancelled: number;
    unknown: number;
    blocked: number;
  };
  deadlineHit: boolean;
  hasSafeRetryableStep: boolean;
  createdAt: number;
  endedAt: number | null;
}): UnifiedBatchSemantics {
  const durationMs = Math.max(0, (input.endedAt ?? Date.now()) - input.createdAt);
  if (input.state === 'queued' || input.state === 'running' || input.state === 'cancelling') {
    return { terminal: false, success: null, outcome: 'unknown', durationMs, retryable: false };
  }
  if (input.state === 'unknown_after_disconnect' || input.counts.unknown > 0) {
    return { terminal: true, success: null, outcome: 'unknown', durationMs, retryable: false };
  }
  if (input.state === 'completed') {
    return { terminal: true, success: true, outcome: 'succeeded', durationMs, retryable: false };
  }
  if (input.state === 'cancelled') {
    return { terminal: true, success: false, outcome: 'cancelled', durationMs, retryable: input.hasSafeRetryableStep };
  }
  // completed_with_errors
  const isTimedOut = input.counts.failed === 0 && (input.counts.timed_out > 0 || input.deadlineHit);
  return {
    terminal: true,
    success: false,
    outcome: isTimedOut ? 'timed_out' : 'failed',
    durationMs,
    retryable: input.hasSafeRetryableStep,
  };
}

export function sftpBatchUnifiedSemantics(input: {
  state: 'planned' | 'running' | 'cancelling' | 'completed' | 'completed_with_errors' | 'cancelled';
  counts: {
    pending: number;
    running: number;
    completed: number;
    skipped: number;
    failed: number;
    interrupted: number;
    unknown: number;
  };
  allIncompleteTimedOut: boolean;
  hasSafeRetryableItem: boolean;
  startedAt: number | null;
  endedAt: number | null;
}): UnifiedBatchSemantics {
  const durationMs = input.startedAt === null
    ? 0
    : Math.max(0, (input.endedAt ?? Date.now()) - input.startedAt);
  if (input.state === 'planned' || input.state === 'running' || input.state === 'cancelling') {
    return { terminal: false, success: null, outcome: 'unknown', durationMs, retryable: false };
  }
  if (input.counts.unknown > 0) {
    // 存在 unknown 文件时禁止建议 Agent 自动重放
    return { terminal: true, success: null, outcome: 'unknown', durationMs, retryable: false };
  }
  if (input.state === 'completed') {
    return { terminal: true, success: true, outcome: 'succeeded', durationMs, retryable: input.hasSafeRetryableItem };
  }
  if (input.state === 'cancelled') {
    return { terminal: true, success: false, outcome: 'cancelled', durationMs, retryable: input.hasSafeRetryableItem };
  }
  // completed_with_errors
  return {
    terminal: true,
    success: false,
    outcome: input.allIncompleteTimedOut ? 'timed_out' : 'failed',
    durationMs,
    retryable: input.hasSafeRetryableItem,
  };
}

export function buildDiagnosticsSummary(deps: {
  config: Config;
  manager: ConnectionManager;
  tasks: TaskManager;
  shells: ShellManager;
  transfers: TransferManager;
  sftp: SftpService;
  commandBatches?: CommandBatches;
  batches?: SftpBatches;
  outputBudget?: OutputBufferBudget;
  diagnostics: Diagnostics;
  startedAtMs: number;
}): Record<string, unknown> {
  const connStats = deps.manager.stats();
  const taskStats = deps.tasks.stats();
  const shellStats = deps.shells.stats();
  const transferStats = deps.transfers.stats();
  const cmdBatchBytes = deps.commandBatches?.retainedOutputBytes() ?? 0;
  const totalOutputBytes = deps.outputBudget
    ? deps.outputBudget.totalRetainedBytes()
    : taskStats.outputBufferBytes + shellStats.outputBufferBytes + cmdBatchBytes;
  const dirCache = deps.sftp.dirCacheStats();
  const recentErrors = deps.diagnostics.recent(200, { level: 'error' }).length +
    deps.diagnostics.recent(200, { level: 'warn' }).length;
  const maxTotalChannels = connStats.activeConnections * connStats.maxChannelsPerConnection;
  return {
    toolset: deps.config.toolset,
    uptimeMs: Math.max(0, Date.now() - deps.startedAtMs),
    connections: {
      active: connStats.activeConnections,
      pending: connStats.pendingConnections,
      max: connStats.maxConnections,
      usedChannels: connStats.usedChannels,
      availableChannels: Math.max(0, maxTotalChannels - connStats.usedChannels),
      maxChannelsPerConnection: connStats.maxChannelsPerConnection,
    },
    tasks: {
      active: taskStats.activeTasks,
      pending: taskStats.pendingTasks,
      retained: taskStats.retainedTasks,
      max: taskStats.maxTasks,
      maxRetained: taskStats.maxRetainedTasks,
    },
    shells: {
      active: shellStats.activeShells,
      pending: shellStats.pendingShells,
      retained: shellStats.retainedShells,
      max: shellStats.maxShells,
      maxRetained: shellStats.maxRetainedShells,
    },
    transfers: {
      active: transferStats.activeTransfers,
      retained: transferStats.retainedTransfers,
      max: transferStats.maxActiveTransfers,
    },
    outputBuffers: {
      bytes: totalOutputBytes,
      maxTotalBytes: deps.config.totalOutputBufferBytes,
    },
    dirCache,
    ...(deps.batches ? { sftpBatches: deps.batches.stats() } : {}),
    recentErrorAndWarnCount: recentErrors,
  };
}

export function formatBatchPlanManifest(status: ReturnType<SftpBatches['status']>, maxLines = 20): string {
  const counts = Object.entries(status.counts)
    .filter(([, count]) => count > 0)
    .map(([key, count]) => `${key}=${count}`)
    .join(' ');
  const header = `batch ${status.batchId} ${status.direction} state=${status.state} files=${status.totalFiles} bytes=${status.totalBytes}${counts ? ` (${counts})` : ''}`;
  const preview = status.files.slice(0, maxLines).map((file) => {
    const extra = file.reason ? ` (${file.reason})` : file.error ? ` (${file.error.code})` : '';
    return `  - [${file.state}] ${file.relativePath} (${file.size} B)${extra}`;
  });
  const remaining = status.totalFiles - preview.length;
  const tail = remaining > 0 ? `  ... and ${remaining} more file(s)` : '';
  return [header, ...preview, tail].filter(Boolean).join('\n');
}

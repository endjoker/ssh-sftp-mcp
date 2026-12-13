/**
 * 同步命令执行：非交互、无 PTY、有界输出、有界时长。
 * 超时/截断都显式报告，绝不伪造 exit code。
 *
 * 关键实现细节：远端可能在 exec 打开后的同一 I/O 轮次就发出 exit-status，
 * 若先 await 再挂监听会漏掉 'exit'。因此通道句柄在 exec 回调内**同步**挂好
 * exit/close 监听，调用方后续只读它们记录的结果。
 */

import type { ClientChannel } from 'ssh2';
import { StringDecoder } from 'node:string_decoder';
import type { Config } from './config.js';
import type { ConnectionManager } from './connection-manager.js';
import { resolvePrefixedEnvSecret } from './credentials.js';
import { AppError } from './errors.js';
import type { Logger } from './logger.js';

export const MAX_EXEC_STDIN_BYTES = 65_536;

export interface ExecStdinInput {
  stdin?: string;
  stdinEnv?: string;
  stdinAppendNewline?: boolean;
}

/** 解析 exec 一次性标准输入；stdin 与 stdinEnv 互斥，且 stdinEnv 受前缀保护。 */
export function resolveExecStdin(
  input: ExecStdinInput,
  config?: Config,
  env: NodeJS.ProcessEnv = process.env,
): Buffer | undefined {
  if (input.stdin !== undefined && input.stdinEnv !== undefined) {
    throw new AppError('INVALID_ARGUMENT', 'stdin 与 stdinEnv 不能同时传入');
  }
  if (input.stdin === undefined && input.stdinEnv === undefined) return undefined;

  let text: string;
  const appendNewline = input.stdinAppendNewline ?? (input.stdinEnv !== undefined);
  if (input.stdinEnv !== undefined) {
    if (!config) throw new AppError('INTERNAL_ERROR', '缺少服务配置，无法读取 stdinEnv');
    text = resolvePrefixedEnvSecret(input.stdinEnv, config, env, 'stdinEnv', 'stdin 凭据');
  } else {
    text = input.stdin!;
  }
  if (appendNewline && !text.endsWith('\n')) {
    text += '\n';
  }
  const buffer = Buffer.from(text, 'utf8');
  if (buffer.length > MAX_EXEC_STDIN_BYTES) {
    buffer.fill(0);
    throw new AppError('INVALID_ARGUMENT', `stdin 大小不能超过 ${MAX_EXEC_STDIN_BYTES} 字节`);
  }
  return buffer;
}

/**
 * 向 exec 通道写入一次性标准输入并在写入回调确认消费后发送 EOF；
 * 若写入排队、失败、通道提前关闭或外部取消，确保在缓冲区安全释放后再清零，避免提前覆写为 NUL。
 */
export function writeAndCloseExecStdin(
  channel: ClientChannel,
  buffer: Buffer | undefined,
  signal?: AbortSignal,
): () => void {
  if (!buffer) return () => undefined;

  let wiped = false;
  let cancelled = false;

  const wipe = (): void => {
    if (wiped) return;
    wiped = true;
    channel.off('close', onChannelClose);
    channel.off('error', onChannelError);
    signal?.removeEventListener('abort', onAbort);
    buffer.fill(0);
  };
  const onChannelClose = (): void => {
    wipe();
  };
  const onChannelError = (): void => {
    wipe();
  };
  const onAbort = (): void => {
    cancelled = true;
    signal?.removeEventListener('abort', onAbort);
  };

  if (signal?.aborted) {
    cancelled = true;
    wipe();
    return onAbort;
  }

  if (buffer.length === 0) {
    wipe();
    try {
      channel.end();
    } catch {
      // 通道可能正在关闭，忽略写入竞态由后续关闭逻辑兜底。
    }
    return onAbort;
  }

  channel.once('close', onChannelClose);
  channel.once('error', onChannelError);
  signal?.addEventListener('abort', onAbort, { once: true });

  let queued = false;
  try {
    channel.write(buffer, (error?: Error | null) => {
      const wasCancelled = cancelled;
      wipe();
      if (!error && !wasCancelled) {
        try {
          channel.end();
        } catch {
          // 通道可能正在关闭，忽略写入竞态由后续关闭逻辑兜底。
        }
      }
    });
    queued = true;
  } catch {
    // 通道可能正在关闭，忽略写入竞态由后续关闭逻辑兜底。
    if (!queued) wipe();
  }

  return onAbort;
}

export interface ExecExitState {
  code: number | null;
  signal: string | null;
}

export interface ExecChannelHandle {
  channel: ClientChannel;
  release: () => void;
  /** 通道关闭（close 事件）后 resolve。 */
  closed: Promise<void>;
  /** 收到远端 exit-status 后 resolve（可能早于 close，某些服务器甚至不发 close）。 */
  exitSignal: Promise<ExecExitState>;
  /** 读取远端退出状态；未收到则 code/signal 均为 null。 */
  exited: () => ExecExitState;
}

export interface OpenExecOptions {
  /** 调用方取消信号：只影响尚未完成通道打开的等待。 */
  signal?: AbortSignal;
  /** exec 确认的绝对截止时间（epoch ms），覆盖“申请通道 → 通道打开”阶段。 */
  deadlineAt?: number;
}

/** 关闭或取消后等待底层 close 的宽限期。超过后强制收尾并隔离连接。 */
export const CHANNEL_CLOSE_GRACE_MS = 2_000;
/** exec 确认超时后，等待迟到回调的观察期；仍未到达则隔离连接，回收挂起的通道请求。 */
export const CHANNEL_OPEN_WATCHDOG_MS = 5_000;

// ssh2 1.17.0 sets a numeric reason for SSH_MSG_CHANNEL_OPEN_FAILURE.
// Other Client.exec callback errors can arrive after the exec request was sent.
const CHANNEL_RESOURCE_SHORTAGE = 4;

function classifyExecOpenError(error: unknown, label: string): AppError {
  const reason = (error as { reason?: unknown } | undefined)?.reason;
  if (typeof reason === 'number') {
    return new AppError(reason === CHANNEL_RESOURCE_SHORTAGE ? 'LIMIT_EXCEEDED' : 'INVALID_ARGUMENT',
      `${label}：远端拒绝打开 SSH 会话通道，命令尚未发送`, {
        cause: error,
        details: { retryableChannelOpen: reason === CHANNEL_RESOURCE_SHORTAGE },
      });
  }
  return new AppError('COMMAND_RESULT_UNKNOWN', `${label}：未能确认远端是否已接收命令，未自动重放`, {
    cause: error,
  });
}

function abortError(signal: AbortSignal): unknown {
  return signal.reason instanceof AppError
    ? signal.reason
    : new AppError('TRANSFER_CANCELLED', 'Command was cancelled');
}

export function openExecChannel(
  manager: ConnectionManager,
  connectionId: string,
  command: string,
  label: string,
  options: OpenExecOptions = {},
): Promise<ExecChannelHandle> {
  options.signal?.throwIfAborted();
  const { entry, release } = manager.acquireChannel(connectionId);
  manager.touch(entry);

  return new Promise((resolve, reject) => {
    let settled = false;
    let timer: NodeJS.Timeout | undefined;
    let watchdog: NodeJS.Timeout | undefined;

    const clearWatchdog = (): void => {
      if (watchdog) clearTimeout(watchdog);
      watchdog = undefined;
    };
    const watchLateOpen = (): void => {
      if (watchdog) return;
      watchdog = setTimeout(() => {
        // The exec request never resolved. No channel handle exists to close,
        // so close the whole session to reclaim the pending channel request.
        manager.destroyUnresponsive(connectionId, 'exec channel open unconfirmed');
      }, CHANNEL_OPEN_WATCHDOG_MS);
      watchdog.unref?.();
    };
    const onAbort = (): void => fail(abortError(options.signal!), true);
    const detach = (): void => {
      if (timer) clearTimeout(timer);
      timer = undefined;
      options.signal?.removeEventListener('abort', onAbort);
    };
    const fail = (error: unknown, watchOpen = false): void => {
      if (settled) return;
      settled = true;
      detach();
      release();
      if (watchOpen) watchLateOpen();
      reject(error);
    };

    if (options.signal) {
      if (options.signal.aborted) {
        fail(abortError(options.signal));
        return;
      }
      options.signal.addEventListener('abort', onAbort, { once: true });
    }
    if (options.deadlineAt !== undefined) {
      const remaining = Math.max(0, options.deadlineAt - Date.now());
      timer = setTimeout(() => fail(new AppError(
        'COMMAND_RESULT_UNKNOWN',
        `${label}：等待远端确认打开会话通道超时，无法确认命令是否已发送，未自动重放`,
      ), true), remaining);
      timer.unref?.();
    }

    try {
      entry.client.exec(command, { pty: false }, (error, channel) => {
        if (settled) {
          clearWatchdog();
          if (!error && channel) {
            // A late exec reply still leaves a real channel to reclaim.
            let closeTimer: NodeJS.Timeout;
            channel.once('close', () => clearTimeout(closeTimer));
            channel.on('error', ignoreChannelError);
            closeTimer = setTimeout(() => manager.destroyUnresponsive(connectionId,
              'late exec channel close unconfirmed'), CHANNEL_CLOSE_GRACE_MS);
            closeTimer.unref?.();
            safeTerminate(channel);
          }
          return;
        }
        if (error) {
          fail(classifyExecOpenError(error, label));
          return;
        }

        // 同步捕获 exit / close，避免漏事件。
        const exitState: ExecExitState = { code: null, signal: null };
        let resolveClosed: () => void = () => undefined;
        let resolveExit: (state: ExecExitState) => void = () => undefined;
        const closed = new Promise<void>((resolveClosedPromise) => {
          resolveClosed = resolveClosedPromise;
        });
        const exitSignal = new Promise<ExecExitState>((resolveExitPromise) => {
          resolveExit = resolveExitPromise;
        });
        channel.on('exit', (code: number | undefined, signal?: string) => {
          exitState.code = typeof code === 'number' ? code : null;
          exitState.signal = signal ?? null;
          resolveExit({ ...exitState });
        });
        channel.once('close', resolveClosed);
        channel.on('error', ignoreChannelError);

        settled = true;
        detach();
        resolve({ channel, release, closed, exitSignal, exited: () => ({ ...exitState }) });
      });
    } catch (error) {
      fail(classifyExecOpenError(error, label));
    }
  });
}

/** Retry only a confirmed transient session-open rejection on a live connection. */
export async function openExecChannelWithRetry(
  manager: ConnectionManager,
  connectionId: string,
  command: string,
  label: string,
  logger: Logger,
  policy: 'never' | 'before-dispatch',
  signal?: AbortSignal,
  deadlineAt?: number,
): Promise<{ handle: ExecChannelHandle; attempt: number }> {
  signal?.throwIfAborted();
  const open = () => openExecChannel(manager, connectionId, command, label,
    { ...(signal ? { signal } : {}), ...(deadlineAt !== undefined ? { deadlineAt } : {}) });
  try {
    return { handle: await open(), attempt: 1 };
  } catch (error) {
    if (policy === 'never' || signal?.aborted || manager.stateOf(connectionId) !== 'ready' ||
      !(error instanceof AppError) || error.details?.retryableChannelOpen !== true) throw error;
    logger.warn('ssh.connection.retry', { connection: connectionId.slice(0, 10), attempt: 2,
      phase: 'opening_channel', code: error.code });
    return { handle: await open(), attempt: 2 };
  }
}

function ignoreChannelError(): void {
  // Keep late errors handled after the operation-specific listeners are removed.
}

/** Wait for actual channel closure, including when exit arrives by itself. */
export function monitorExecChannel(
  manager: ConnectionManager,
  connectionId: string,
  handle: ExecChannelHandle,
  onError?: (error: Error) => void,
): { done: Promise<boolean>; stop: () => void } {
  const { channel } = handle;
  let finished = false;
  let closeTimer: NodeJS.Timeout | undefined;
  let watchdog: NodeJS.Timeout | undefined;
  let resolveDone!: (confirmed: boolean) => void;
  const done = new Promise<boolean>((resolve) => { resolveDone = resolve; });

  const finish = (confirmed: boolean): void => {
    if (finished) return;
    finished = true;
    clearTimeout(closeTimer);
    clearTimeout(watchdog);
    channel.off('error', handleError);
    resolveDone(confirmed);
  };
  const closeWithinGrace = (terminate: boolean): void => {
    if (finished || watchdog) return;
    watchdog = setTimeout(() => {
      manager.destroyUnresponsive(connectionId, 'exec channel close unconfirmed');
      finish(false);
    }, CHANNEL_CLOSE_GRACE_MS);
    watchdog.unref?.();
    if (terminate) requestTermination(channel);
    // Allow the peer to report the result of TERM, or drain data after a normal exit.
    closeTimer = setTimeout(() => safeClose(channel), 300);
    closeTimer.unref?.();
  };
  const handleError = (error: Error): void => {
    onError?.(error);
    closeWithinGrace(false);
  };
  channel.on('error', handleError);
  void handle.closed.then(() => finish(true));
  void handle.exitSignal.then(() => closeWithinGrace(false));
  return { done, stop: () => closeWithinGrace(true) };
}

export async function waitForExecCompletion(
  manager: ConnectionManager,
  connectionId: string,
  handle: ExecChannelHandle,
  deadlineAt: number,
  signal?: AbortSignal,
  onError?: (error: Error) => void,
): Promise<{ closedConfirmed: boolean; timedOut: boolean; cancelled: boolean }> {
  const lifecycle = monitorExecChannel(manager, connectionId, handle, onError);
  let timedOut = false;
  let cancelled = false;
  const onAbort = (): void => {
    cancelled = true;
    lifecycle.stop();
  };
  const timer = setTimeout(() => {
    const exit = handle.exited();
    if (exit.code !== null || exit.signal !== null) return;
    timedOut = true;
    lifecycle.stop();
  }, Math.max(0, deadlineAt - Date.now()));
  timer.unref?.();
  signal?.addEventListener('abort', onAbort, { once: true });
  if (signal?.aborted) onAbort();
  try {
    const closedConfirmed = await lifecycle.done;
    return { closedConfirmed, timedOut, cancelled };
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener('abort', onAbort);
  }
}

export interface ExecResult {
  stdout: string;
  stderr: string;
  exitCode: number | null;
  signal: string | null;
  durationMs: number;
  timedOut: boolean;
  truncated: boolean;
  stdoutBytes: number;
  stderrBytes: number;
  outcome: 'succeeded' | 'failed' | 'timed_out' | 'unknown';
}

interface CaptureState {
  stdoutChunks: string[];
  stderrChunks: string[];
  stdoutBytes: number;
  stderrBytes: number;
  truncated: boolean;
}

export async function execCommand(
  manager: ConnectionManager,
  connectionId: string,
  command: string,
  timeoutMs: number,
  maxOutputBytes: number,
  logger: Logger,
  options: {
    retry?: 'never' | 'before-dispatch';
    signal?: AbortSignal;
    config?: Config;
    stdin?: string;
    stdinEnv?: string;
    stdinAppendNewline?: boolean;
  } = {},
): Promise<ExecResult> {
  if (typeof command !== 'string' || command.trim() === '') {
    throw new AppError('INVALID_ARGUMENT', 'command 不能为空');
  }
  if (command.length > 100_000) {
    throw new AppError('INVALID_ARGUMENT', 'command 过长（上限 100000 字符）');
  }

  const stdinBuffer = resolveExecStdin(
    {
      ...(options.stdin !== undefined ? { stdin: options.stdin } : {}),
      ...(options.stdinEnv !== undefined ? { stdinEnv: options.stdinEnv } : {}),
      ...(options.stdinAppendNewline !== undefined ? { stdinAppendNewline: options.stdinAppendNewline } : {}),
    },
    options.config,
  );
  const startedAt = Date.now();
  const deadlineAt = startedAt + timeoutMs;
  let handle: ExecChannelHandle;
  try {
    ({ handle } = await openExecChannelWithRetry(manager, connectionId, command, 'ssh_exec', logger,
      options.retry ?? 'before-dispatch', options.signal, deadlineAt));
  } catch (error) {
    stdinBuffer?.fill(0);
    if (!(error instanceof AppError) || error.code !== 'COMMAND_RESULT_UNKNOWN') throw error;
    if (options.signal?.aborted) throw abortError(options.signal);
    logger.warn('ssh.exec.result_unknown', { connection: connectionId.slice(0, 10), phase: 'opening_channel' });
    return { stdout: '', stderr: '', exitCode: null, signal: null, durationMs: Date.now() - startedAt,
      timedOut: false, truncated: false, stdoutBytes: 0, stderrBytes: 0, outcome: 'unknown' };
  }
  const { channel, release } = handle;

  const state: CaptureState = {
    stdoutChunks: [],
    stderrChunks: [],
    stdoutBytes: 0,
    stderrBytes: 0,
    truncated: false,
  };
  const stdoutDecoder = new StringDecoder('utf8');
  const stderrDecoder = new StringDecoder('utf8');

  // stdout / stderr 分别累计上限，避免一条流挤占另一条。
  const append = (stream: 'stdout' | 'stderr', chunk: Buffer): void => {
    const current = stream === 'stdout' ? state.stdoutBytes : state.stderrBytes;
    const remaining = maxOutputBytes - current;
    if (remaining <= 0) {
      state.truncated = true;
      return;
    }
    const slice = chunk.length <= remaining ? chunk : chunk.subarray(0, remaining);
    const text = (stream === 'stdout' ? stdoutDecoder : stderrDecoder).write(slice);
    if (text !== '') {
      (stream === 'stdout' ? state.stdoutChunks : state.stderrChunks).push(text);
    }
    if (stream === 'stdout') state.stdoutBytes += slice.length;
    else state.stderrBytes += slice.length;
    if (chunk.length > slice.length) state.truncated = true;
  };

  const onStdout = (chunk: Buffer): void => append('stdout', chunk);
  const onStderr = (chunk: Buffer): void => append('stderr', chunk);
  channel.on('data', onStdout);
  channel.stderr.on('data', onStderr);
  const disposeStdin = writeAndCloseExecStdin(channel, stdinBuffer, options.signal);
  const { timedOut, cancelled } = await waitForExecCompletion(manager, connectionId, handle, deadlineAt,
    options.signal, (error) => logger.warn('ssh.exec.channel_error', { message: error.message }));
  disposeStdin();
  channel.off('data', onStdout);
  channel.stderr.off('data', onStderr);

  // 补上解码器尾部残留（例如被截断在多字节中间时）。
  const stdoutTail = stdoutDecoder.end();
  const stderrTail = stderrDecoder.end();
  if (stdoutTail !== '') state.stdoutChunks.push(stdoutTail);
  if (stderrTail !== '') state.stderrChunks.push(stderrTail);

  release();
  const exit = handle.exited();
  if (cancelled) throw abortError(options.signal!);
  const confirmed = exit.code !== null || exit.signal !== null;
  const outcome: ExecResult['outcome'] = timedOut
    ? 'timed_out'
    : confirmed
      ? exit.code === 0 ? 'succeeded' : 'failed'
      : 'unknown';
  if (outcome === 'unknown') {
    logger.warn('ssh.exec.result_unknown', {
      connection: connectionId.slice(0, 10),
      bytesTransferred: state.stdoutBytes + state.stderrBytes,
    });
  }

  return {
    stdout: state.stdoutChunks.join(''),
    stderr: state.stderrChunks.join(''),
    exitCode: exit.code,
    signal: exit.signal,
    durationMs: Date.now() - startedAt,
    timedOut,
    truncated: state.truncated,
    stdoutBytes: state.stdoutBytes,
    stderrBytes: state.stderrBytes,
    outcome,
  };
}

export function safeClose(channel: ClientChannel): void {
  try {
    channel.close();
  } catch {
    // 忽略
  }
}

/**
 * Best-effort termination before closing a channel. OpenSSH honours the
 * RFC 4254 "signal" request and reports SIGTERM via exit-status, so a timeout
 * or cancel does not have to wait for the remote process to finish naturally.
 */
function safeTerminate(channel: ClientChannel): void {
  requestTermination(channel);
  safeClose(channel);
}

function requestTermination(channel: ClientChannel): void {
  try {
    channel.signal('TERM');
  } catch {
    // 服务器可能不支持 signal 请求；继续 close。
  }
}
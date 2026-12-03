/**
 * 单次 exec attempt：把“派发前失败”和“派发后结果未知”分开。
 *
 * - 阶段：validating → opening_channel → dispatched → receiving_output → exit_confirmed
 * - opening_channel 失败时远端尚未收到 exec 请求，可按策略有界重试（主机密钥/认证不会降级）。
 * - 一旦派发，通道关闭但未收到 exit-status 时结果记为 unknown，绝不自动重放。
 */

import type { ClientChannel } from 'ssh2';
import { StringDecoder } from 'node:string_decoder';
import type { ConnectionManager } from './connection-manager.js';
import { AppError } from './errors.js';
import type { Logger } from './logger.js';
import { OffsetBuffer } from './offset-buffer.js';
import { openExecChannel, type ExecChannelHandle } from './ssh-exec.js';

export type ExecOutcome = 'succeeded' | 'failed' | 'timed_out' | 'unknown' | 'cancelled';
export type RetryPolicy = 'never' | 'before-dispatch' | 'idempotent-once';
export type AttemptPhase = 'validating' | 'opening_channel' | 'dispatched' | 'receiving_output' | 'exit_confirmed';

export interface AttemptRequest {
  connectionId: string;
  command: string;
  timeoutMs: number;
  maxBytesPerStream: number;
  retry: RetryPolicy;
  label: string;
  signal?: AbortSignal;
}

export interface AttemptResult {
  attempt: number;
  outcome: ExecOutcome;
  exitCode: number | null;
  signal: string | null;
  durationMs: number;
  phase: AttemptPhase;
  dispatched: boolean;
  stdout: OffsetBuffer;
  stderr: OffsetBuffer;
  stdoutBytes: number;
  stderrBytes: number;
  stdoutTruncated: boolean;
  stderrTruncated: boolean;
  errorCode?: string;
  note?: string;
}

const MAX_COMMAND_CHARS = 100_000;

function validate(request: AttemptRequest): void {
  if (typeof request.command !== 'string' || request.command.trim() === '') {
    throw new AppError('INVALID_ARGUMENT', 'command must not be empty');
  }
  if (request.command.length > MAX_COMMAND_CHARS) {
    throw new AppError('INVALID_ARGUMENT', `command is too long (limit ${MAX_COMMAND_CHARS} characters)`);
  }
}

/**
 * 跑一次 attempt。opening_channel 失败时的重试由此函数内部完成（遵循 retry 策略），
 * 返回结果里 attempt 表示实际使用的尝试序号。
 */
export async function runExecAttempt(
  manager: ConnectionManager,
  logger: Logger,
  request: AttemptRequest,
): Promise<AttemptResult> {
  validate(request);

  let attempt = 0;
  let lastOpenError: unknown;
  const maxAttempts = request.retry === 'never' ? 1 : 2;
  for (; attempt < maxAttempts; attempt += 1) {
    if (request.signal?.aborted) throw request.signal.reason;
    try {
      return await attemptOnce(manager, logger, request, attempt + 1);
    } catch (error) {
      const dispatched = (error as { dispatched?: boolean }).dispatched === true;
      if (dispatched || attempt + 1 >= maxAttempts) throw error;
      lastOpenError = error;
      if (error instanceof AppError && error.code !== 'CONNECTION_LOST' && error.code !== 'CONNECTION_NOT_FOUND') {
        throw error;
      }
      logger.warn('ssh.connection.retry', {
        connection: request.connectionId.slice(0, 10),
        attempt: attempt + 1,
        phase: 'opening_channel',
        code: (error as AppError).code ?? 'UNKNOWN',
      });
    }
  }
  throw lastOpenError;
}

async function attemptOnce(
  manager: ConnectionManager,
  logger: Logger,
  request: AttemptRequest,
  attempt: number,
): Promise<AttemptResult> {
  const startedAt = Date.now();
  let phase: AttemptPhase = 'opening_channel';

  let handle: ExecChannelHandle;
  try {
    handle = await openExecChannel(manager, request.connectionId, request.command, request.label);
  } catch (error) {
    // 未派发：允许上层决定是否重试，因此标记 dispatched=false。
    throw Object.assign(error instanceof Error ? error : new AppError('CONNECTION_LOST', request.label), {
      dispatched: false,
    });
  }

  phase = 'dispatched';
  logger.info('ssh.exec.dispatch', {
    connection: request.connectionId.slice(0, 10),
    attempt,
    step: request.label,
  });

  const { channel } = handle;
  const stdout = new OffsetBuffer(request.maxBytesPerStream);
  const stderr = new OffsetBuffer(request.maxBytesPerStream);
  const stdoutDecoder = new StringDecoder('utf8');
  const stderrDecoder = new StringDecoder('utf8');

  channel.on('data', (chunk: Buffer) => {
    phase = 'receiving_output';
    stdout.push(stdoutDecoder.write(chunk));
  });
  channel.stderr.on('data', (chunk: Buffer) => {
    phase = 'receiving_output';
    stderr.push(stderrDecoder.write(chunk));
  });

  let timedOut = false;
  let cancelled = false;
  let closedEarly = false;

  const timer = setTimeout(() => {
    timedOut = true;
    safeClose(channel);
    setTimeout(() => undefined, 1_000).unref?.();
  }, request.timeoutMs);
  timer.unref?.();

  const onAbort = () => {
    cancelled = true;
    safeClose(channel);
  };
  request.signal?.addEventListener('abort', onAbort, { once: true });

  await new Promise<void>((resolve) => {
    let settled = false;
    const finish = (): void => {
      if (settled) return;
      settled = true;
      resolve();
    };
    void handle.closed.then(() => {
      closedEarly = handle.exited().code === null && handle.exited().signal === null;
      finish();
    });
    channel.on('error', () => {
      closedEarly = true;
      finish();
    });
    void handle.exitSignal.then(() => {
      const grace = setTimeout(finish, 300);
      grace.unref?.();
    });
    if (request.signal?.aborted) finish();
  });

  clearTimeout(timer);
  request.signal?.removeEventListener('abort', onAbort);

  const stdoutTail = stdoutDecoder.end();
  const stderrTail = stderrDecoder.end();
  if (stdoutTail !== '') stdout.push(stdoutTail);
  if (stderrTail !== '') stderr.push(stderrTail);

  handle.release();
  const exit = handle.exited();
  const exitConfirmed = exit.code !== null || exit.signal !== null;
  if (exitConfirmed) phase = 'exit_confirmed';

  const durationMs = Date.now() - startedAt;
  const base = {
    attempt,
    exitCode: exit.code,
    signal: exit.signal,
    durationMs,
    phase,
    dispatched: true,
    stdout,
    stderr,
    stdoutBytes: stdout.endOffset,
    stderrBytes: stderr.endOffset,
    stdoutTruncated: stdout.endOffset > request.maxBytesPerStream,
    stderrTruncated: stderr.endOffset > request.maxBytesPerStream,
  };

  if (cancelled) {
    return { ...base, outcome: 'cancelled', errorCode: 'TRANSFER_CANCELLED', note: 'Attempt was cancelled.' };
  }
  if (timedOut) {
    return {
      ...base,
      outcome: 'timed_out',
      errorCode: 'EXEC_TIMEOUT',
      note: 'Timeout reached; the channel was closed and the remote process state is unconfirmed.',
    };
  }
  if (exitConfirmed) {
    return exit.code === 0
      ? { ...base, outcome: 'succeeded' }
      : { ...base, outcome: 'failed' };
  }

  // 已派发但未收到 exit-status：不能把通道关闭当成成功或失败。
  const connectionReady = manager.stateOf(request.connectionId) === 'ready';
  logger.warn('ssh.exec.result_unknown', {
    connection: request.connectionId.slice(0, 10),
    attempt,
    step: request.label,
    bytesTransferred: base.stdoutBytes + base.stderrBytes,
  });
  return {
    ...base,
    outcome: 'unknown',
    errorCode: 'COMMAND_RESULT_UNKNOWN',
    note: connectionReady
      ? closedEarly
        ? 'Channel closed without an exit status; the command result is unknown and was not replayed.'
        : 'No exit status was received; the command result is unknown and was not replayed.'
      : 'SSH connection was lost after the command was dispatched; the result is unknown and was not replayed.',
  };
}

function safeClose(channel: ClientChannel): void {
  try {
    channel.close();
  } catch {
    // 忽略
  }
}
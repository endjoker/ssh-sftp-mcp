/**
 * 单次 exec attempt：把“派发前失败”和“派发后结果未知”分开。
 *
 * - 阶段：validating → opening_channel → dispatched → receiving_output → exit_confirmed
 * - 仅当远端明确拒绝打开会话通道时，才能确认 exec 请求尚未发送。
 * - 一旦派发，通道关闭但未收到 exit-status 时结果记为 unknown，绝不自动重放。
 * - 执行时限从申请通道起计时，超时/取消后最多等待一个有限宽限期再强制收尾，
 *   保证终态只写一次、槽位一定回收。
 */

import { StringDecoder } from 'node:string_decoder';
import type { ConnectionManager } from './connection-manager.js';
import { AppError } from './errors.js';
import type { Logger } from './logger.js';
import { OffsetBuffer } from './offset-buffer.js';
import { openExecChannelWithRetry, waitForExecCompletion } from './ssh-exec.js';

export type ExecOutcome = 'succeeded' | 'failed' | 'timed_out' | 'unknown' | 'cancelled';
export type RetryPolicy = 'never' | 'before-dispatch' | 'idempotent-once';
export type AttemptPhase = 'validating' | 'opening_channel' | 'dispatched' | 'receiving_output' | 'exit_confirmed';

export interface AttemptRequest {
  connectionId: string;
  command: string;
  timeoutMs: number;
  maxBytesPerStream: number;
  retry: RetryPolicy;
  /** 原始步骤 ID；批次 ID 单独通过 batchId 记录，避免拼接后超过诊断字段上限。 */
  label: string;
  batchId?: string;
  signal?: AbortSignal;
  /** 可选外部缓冲与输出回调，供 CommandBatches 接入共享全局输出内存预算。 */
  stdoutBuffer?: OffsetBuffer;
  stderrBuffer?: OffsetBuffer;
  onOutput?: () => void;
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

/** Run one command, optionally retrying a confirmed pre-dispatch rejection. */
export async function runExecAttempt(
  manager: ConnectionManager,
  logger: Logger,
  request: AttemptRequest,
): Promise<AttemptResult> {
  validate(request);
  const startedAt = Date.now();
  const deadlineAt = startedAt + request.timeoutMs;
  const { handle, attempt } = await openExecChannelWithRetry(manager, request.connectionId, request.command,
    request.label, logger, request.retry === 'never' ? 'never' : 'before-dispatch', request.signal, deadlineAt);
  let phase: AttemptPhase = 'dispatched';
  logger.info('ssh.exec.dispatch', {
    connection: request.connectionId.slice(0, 10),
    attempt,
    step: request.label,
    ...(request.batchId ? { batchId: request.batchId } : {}),
  });

  const { channel } = handle;
  const stdout = request.stdoutBuffer ?? new OffsetBuffer(request.maxBytesPerStream);
  const stderr = request.stderrBuffer ?? new OffsetBuffer(request.maxBytesPerStream);
  const stdoutDecoder = new StringDecoder('utf8');
  const stderrDecoder = new StringDecoder('utf8');
  const onStdout = (chunk: Buffer): void => {
    phase = 'receiving_output';
    stdout.push(stdoutDecoder.write(chunk));
    request.onOutput?.();
  };
  const onStderr = (chunk: Buffer): void => {
    phase = 'receiving_output';
    stderr.push(stderrDecoder.write(chunk));
    request.onOutput?.();
  };
  channel.on('data', onStdout);
  channel.stderr.on('data', onStderr);
  const { timedOut, cancelled, closedConfirmed } = await waitForExecCompletion(
    manager, request.connectionId, handle, deadlineAt, request.signal);
  channel.off('data', onStdout);
  channel.stderr.off('data', onStderr);

  const stdoutTail = stdoutDecoder.end();
  const stderrTail = stderrDecoder.end();
  if (stdoutTail !== '') {
    stdout.push(stdoutTail);
    request.onOutput?.();
  }
  if (stderrTail !== '') {
    stderr.push(stderrTail);
    request.onOutput?.();
  }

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
    stdoutTruncated: stdout.startOffset > 0 || stdout.endOffset > request.maxBytesPerStream,
    stderrTruncated: stderr.startOffset > 0 || stderr.endOffset > request.maxBytesPerStream,
  };

  if (cancelled) {
    return {
      ...base,
      outcome: 'cancelled',
      errorCode: 'TRANSFER_CANCELLED',
      note: exitConfirmed
        ? 'Attempt was cancelled; the remote process reported exit after the TERM request, but descendants are not guaranteed to have stopped.'
        : 'Attempt was cancelled; closing the local channel does not confirm that the remote process stopped.',
    };
  }
  if (timedOut) {
    return {
      ...base,
      outcome: 'timed_out',
      errorCode: 'EXEC_TIMEOUT',
      note: exitConfirmed
        ? 'Timeout reached; the remote process reported exit after the TERM request, but descendants are not guaranteed to have stopped.'
        : !closedConfirmed
          ? 'Timeout reached; the channel did not confirm closure and the connection was closed. The remote process state is unconfirmed.'
          : 'Timeout reached; the channel was closed and the remote process state is unconfirmed.',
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
    ...(request.batchId ? { batchId: request.batchId } : {}),
    bytesTransferred: base.stdoutBytes + base.stderrBytes,
  });
  return {
    ...base,
    outcome: 'unknown',
    errorCode: 'COMMAND_RESULT_UNKNOWN',
    note: connectionReady
      ? closedConfirmed
        ? 'Channel closed without an exit status; the command result is unknown and was not replayed.'
        : 'No exit status was received; the command result is unknown and was not replayed.'
      : 'SSH connection was lost after the command was dispatched; the result is unknown and was not replayed.',
  };
}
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
import type { ConnectionManager } from './connection-manager.js';
import { AppError } from './errors.js';
import type { Logger } from './logger.js';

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

export function openExecChannel(
  manager: ConnectionManager,
  connectionId: string,
  command: string,
  label: string,
): Promise<ExecChannelHandle> {
  const { entry, release } = manager.acquireChannel(connectionId);
  manager.touch(entry);

  return new Promise((resolve, reject) => {
    let settled = false;
    const fail = (error: AppError): void => {
      if (settled) return;
      settled = true;
      release();
      reject(error);
    };

    try {
      entry.client.exec(command, { pty: false }, (error, channel) => {
        if (error) {
          fail(
            new AppError('CONNECTION_LOST', `${label}：无法在远端启动命令`, {
              hint: '确认会话仍可用；部分服务器会限制并发 session 数量。',
              cause: error,
            }),
          );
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
        channel.on('close', () => resolveClosed());
        channel.on('error', () => resolveClosed());

        if (settled) {
          channel.close();
          return;
        }
        settled = true;
        resolve({ channel, release, closed, exitSignal, exited: () => ({ ...exitState }) });
      });
    } catch (error) {
      fail(new AppError('CONNECTION_LOST', `${label}：发起远端命令失败`, { cause: error }));
    }
  });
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
  options: { retry?: 'never' | 'before-dispatch' | 'idempotent-once' } = {},
): Promise<ExecResult> {
  if (typeof command !== 'string' || command.trim() === '') {
    throw new AppError('INVALID_ARGUMENT', 'command 不能为空');
  }
  if (command.length > 100_000) {
    throw new AppError('INVALID_ARGUMENT', 'command 过长（上限 100000 字符）');
  }

  const startedAt = Date.now();
  const retry = options.retry ?? 'before-dispatch';
  let handle: ExecChannelHandle;
  try {
    handle = await openExecChannel(manager, connectionId, command, 'ssh_exec');
  } catch (error) {
    if (retry === 'never') throw error;
    logger.warn('ssh.connection.retry', {
      connection: connectionId.slice(0, 10),
      attempt: 1,
      phase: 'opening_channel',
      code: error instanceof AppError ? error.code : 'UNKNOWN',
    });
    handle = await openExecChannel(manager, connectionId, command, 'ssh_exec');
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

  let timedOut = false;

  await new Promise<void>((resolve) => {
    let settled = false;
    const finish = (): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve();
    };

    const timer = setTimeout(() => {
      timedOut = true;
      try {
        channel.close();
      } catch {
        // 忽略
      }
      // 服务器若不回 close，1.5 秒后也不再等待。
      setTimeout(finish, 1_500).unref?.();
    }, timeoutMs);
    timer.unref?.();

    channel.on('data', (chunk: Buffer) => append('stdout', chunk));
    // ssh2 的 stderr 是独立可读流，不通过 'stderr' 事件派发。
    channel.stderr.on('data', (chunk: Buffer) => append('stderr', chunk));
    channel.on('error', (error: Error) => {
      logger.warn('ssh.exec.channel_error', { message: error.message });
      finish();
    });
    void handle.closed.then(finish);
    // 某些服务器（如真实 OpenSSH 在客户端主动 close 后）只回 exit-status 而不回 close；
    // 收到退出状态后再给 300ms 收尾，确保输出排空且不长时间占用通道名额。
    void handle.exitSignal.then(() => {
      const timerAfterExit = setTimeout(finish, 300);
      timerAfterExit.unref?.();
    });
  });

  // 补上解码器尾部残留（例如被截断在多字节中间时）。
  const stdoutTail = stdoutDecoder.end();
  const stderrTail = stderrDecoder.end();
  if (stdoutTail !== '') state.stdoutChunks.push(stdoutTail);
  if (stderrTail !== '') state.stderrChunks.push(stderrTail);

  release();
  const exit = handle.exited();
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
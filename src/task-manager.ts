/**
 * 长任务：ssh_exec_start / ssh_task_poll / ssh_task_cancel。
 *
 * 语义要点（按设计）：
 * - 取消只表示“请求关闭本服务持有的 SSH exec channel”，不承诺远端进程/子孙进程已终止；
 * - 只有收到远端 exit 状态才报告 completed 与退出码；
 * - 连接断开或服务退出后无法确认远端状态，标记 unknown_after_disconnect，且绝不自动重放命令；
 * - 输出按字节偏移分页，缓冲上限之外从前部回收并报告缺口。
 */

import type { ClientChannel } from 'ssh2';
import { StringDecoder } from 'node:string_decoder';
import crypto from 'node:crypto';
import type { Config } from './config.js';
import type { ConnectionManager } from './connection-manager.js';
import { AppError } from './errors.js';
import type { Logger } from './logger.js';
import { OffsetBuffer } from './offset-buffer.js';
import { openExecChannel, type ExecChannelHandle } from './ssh-exec.js';

export type TaskState =
  | 'running'
  | 'cancel_requested'
  | 'channel_closed'
  | 'completed'
  | 'failed'
  | 'expired'
  | 'unknown_after_disconnect';

export interface TaskSummary {
  taskId: string;
  connectionId: string;
  state: TaskState;
  exitCode: number | null;
  signal: string | null;
  startedAt: string;
  updatedAt: string;
  endedAt: string | null;
  cancelRequested: boolean;
  note?: string;
}

export interface TaskPollResult extends TaskSummary {
  stdout: {
    text: string;
    fromOffset: number;
    nextOffset: number;
    droppedBeforeOffset: number;
    truncatedInSlice: boolean;
    eof: boolean;
  };
  stderr: {
    text: string;
    fromOffset: number;
    nextOffset: number;
    droppedBeforeOffset: number;
    truncatedInSlice: boolean;
    eof: boolean;
  };
  buffer: {
    stdout: { endOffset: number; startOffset: number };
    stderr: { endOffset: number; startOffset: number };
  };
}

interface Task {
  id: string;
  connectionId: string;
  state: TaskState;
  createdAt: number;
  updatedAt: number;
  endedAt: number | null;
  exitCode: number | null;
  signal: string | null;
  cancelRequested: boolean;
  note?: string;
  stdout: OffsetBuffer;
  stderr: OffsetBuffer;
  handle?: ExecChannelHandle;
  channel?: ClientChannel;
  releaseChannel: (() => void) | undefined;
  execTimer?: NodeJS.Timeout;
  lifetimeTimer?: NodeJS.Timeout;
  cleanupTimer?: NodeJS.Timeout;
  closed: boolean;
}

const FINISHED_STATES = new Set<TaskState>([
  'channel_closed',
  'completed',
  'failed',
  'expired',
  'unknown_after_disconnect',
]);

export class TaskManager {
  private readonly tasks = new Map<string, Task>();
  private readonly unsubscribe: () => void;
  private shutdownFlag = false;

  constructor(
    private readonly config: Config,
    private readonly manager: ConnectionManager,
    private readonly logger: Logger,
  ) {
    const handler = (connectionId: string): void => this.handleConnectionLost(connectionId);
    this.manager.onConnectionLost(handler);
    this.unsubscribe = () => this.manager.off('lost', handler);
  }

  private activeCount(): number {
    let count = 0;
    for (const task of this.tasks.values()) {
      if (!FINISHED_STATES.has(task.state)) count += 1;
    }
    return count;
  }

  async start(connectionId: string, command: string, timeoutMs: number): Promise<TaskSummary> {
    if (this.shutdownFlag) {
      throw new AppError('INTERNAL_ERROR', '服务正在关闭，不再接受新任务');
    }
    if (this.activeCount() >= this.config.maxTasks) {
      throw new AppError('LIMIT_EXCEEDED', `在途长任务数已达上限（${this.config.maxTasks}）`, {
        hint: '先轮询/取消已有任务，或调大 SSH_MCP_MAX_TASKS。',
      });
    }

    const handle = await openExecChannel(this.manager, connectionId, command, 'ssh_exec_start');
    const id = `t_${crypto.randomBytes(16).toString('hex')}`;
    const now = Date.now();

    const task: Task = {
      id,
      connectionId,
      state: 'running',
      createdAt: now,
      updatedAt: now,
      endedAt: null,
      exitCode: null,
      signal: null,
      cancelRequested: false,
      stdout: new OffsetBuffer(this.config.taskOutputBufferBytes),
      stderr: new OffsetBuffer(this.config.taskOutputBufferBytes),
      handle,
      channel: handle.channel,
      releaseChannel: handle.release,
      closed: false,
    };
    this.tasks.set(id, task);

    const stdoutDecoder = new StringDecoder('utf8');
    const stderrDecoder = new StringDecoder('utf8');

    handle.channel.on('data', (chunk: Buffer) => {
      task.stdout.push(stdoutDecoder.write(chunk));
      task.updatedAt = Date.now();
    });
    // ssh2 的 stderr 是独立可读流。
    handle.channel.stderr.on('data', (chunk: Buffer) => {
      task.stderr.push(stderrDecoder.write(chunk));
      task.updatedAt = Date.now();
    });
    handle.channel.on('error', (error: Error) => {
      this.logger.warn('ssh.task.channel_error', { task: id.slice(0, 10), message: error.message });
    });
    void handle.closed.then(() => this.handleChannelClosed(task, stdoutDecoder, stderrDecoder));
    // 真实 OpenSSH 在客户端主动 close 后可能只回 exit-status、不回 close；
    // 收到退出状态后延迟 300ms 收尾，避免任务与通道名额长期悬挂。
    void handle.exitSignal.then(() => {
      const timer = setTimeout(
        () => this.handleChannelClosed(task, stdoutDecoder, stderrDecoder),
        300,
      );
      timer.unref?.();
    });

    // 单任务执行时限
    task.execTimer = setTimeout(() => {
      if (FINISHED_STATES.has(task.state)) return;
      task.state = 'expired';
      task.note = `任务执行时限（${timeoutMs}ms）已到，已关闭通道；远端进程是否终止未确认。`;
      this.closeChannel(task);
    }, timeoutMs);
    task.execTimer.unref?.();

    // 任务总存活时限：到时强制关闭并标记 expired
    task.lifetimeTimer = setTimeout(() => {
      if (FINISHED_STATES.has(task.state)) return;
      task.state = 'expired';
      task.note = `任务存活时限（${this.config.taskMaxLifetimeMs}ms）已到，已关闭通道。`;
      this.closeChannel(task);
    }, this.config.taskMaxLifetimeMs);
    task.lifetimeTimer.unref?.();

    this.logger.info('ssh.task.started', { task: id.slice(0, 10), connection: connectionId.slice(0, 10) });
    return this.summary(task);
  }

  private closeChannel(task: Task): void {
    try {
      task.channel?.close();
    } catch {
      // 忽略
    }
  }

  private handleChannelClosed(task: Task, stdoutDecoder: StringDecoder, stderrDecoder: StringDecoder): void {
    if (task.closed) return;
    task.closed = true;

    const stdoutTail = stdoutDecoder.end();
    const stderrTail = stderrDecoder.end();
    if (stdoutTail !== '') task.stdout.push(stdoutTail);
    if (stderrTail !== '') task.stderr.push(stderrTail);

    if (task.execTimer) clearTimeout(task.execTimer);
    if (task.lifetimeTimer) clearTimeout(task.lifetimeTimer);

    const exit = task.handle?.exited() ?? { code: null, signal: null };
    task.exitCode = exit.code;
    task.signal = exit.signal;

    const previous = task.state;
    const connectionState = this.manager.stateOf(task.connectionId);
    if (previous === 'expired') {
      // 保留 expired
    } else if (previous === 'unknown_after_disconnect') {
      // 保留断线结论
    } else if (connectionState !== 'ready') {
      // 连接已被关闭/断开时，通道关闭不足以确认远端命令的最终状态。
      task.state = 'unknown_after_disconnect';
      task.note = 'SSH 连接已关闭，无法确认远端命令是否仍在运行；不会自动重放。';
    } else if (task.exitCode !== null || task.signal !== null) {
      // 收到可靠远端退出状态（含被信号终止）才算 completed。
      task.state = 'completed';
      if (task.cancelRequested) {
        task.note = '取消后收到远端退出状态；子孙进程是否全部终止仍未确认。';
      }
    } else if (task.cancelRequested) {
      task.state = 'channel_closed';
      task.note = '已关闭本服务持有的 exec channel；远端命令或子孙进程是否终止未确认。';
    } else {
      task.state = 'failed';
      task.note = '通道在未收到远端退出状态的情况下关闭；无法确认远端命令结果。';
    }

    task.endedAt = Date.now();
    task.updatedAt = task.endedAt;
    task.releaseChannel?.();
    task.releaseChannel = undefined;
    task.channel = undefined;

    this.logger.info('ssh.task.finished', {
      task: task.id.slice(0, 10),
      state: task.state,
      exitCode: task.exitCode,
    });

    task.cleanupTimer = setTimeout(() => this.tasks.delete(task.id), 5 * 60_000);
    task.cleanupTimer.unref?.();
  }

  private handleConnectionLost(connectionId: string): void {
    for (const task of this.tasks.values()) {
      if (task.connectionId !== connectionId) continue;
      if (FINISHED_STATES.has(task.state)) continue;
      task.state = 'unknown_after_disconnect';
      task.note = 'SSH 连接已断开，无法确认远端命令是否仍在运行；不会自动重放。';
      task.updatedAt = Date.now();
      if (!task.closed) {
        task.closed = true;
        task.releaseChannel?.();
        task.releaseChannel = undefined;
        task.channel = undefined;
        if (task.execTimer) clearTimeout(task.execTimer);
        if (task.lifetimeTimer) clearTimeout(task.lifetimeTimer);
        task.endedAt = Date.now();
        task.cleanupTimer = setTimeout(() => this.tasks.delete(task.id), 5 * 60_000);
        task.cleanupTimer.unref?.();
      }
    }
  }

  private get(taskId: string): Task {
    const task = this.tasks.get(taskId);
    if (!task) {
      throw new AppError('TASK_NOT_FOUND', 'taskId 不存在（任务已过期清理、已关闭或服务已重启）', {
        hint: '任务状态只保存在当前进程内存中；重启后失效。',
      });
    }
    return task;
  }

  poll(taskId: string, stdoutAfterOffset: number, stderrAfterOffset: number, maxBytes: number): TaskPollResult {
    const task = this.get(taskId);
    const stdout = task.stdout.slice(stdoutAfterOffset, maxBytes);
    const stderr = task.stderr.slice(stderrAfterOffset, maxBytes);
    const finished = FINISHED_STATES.has(task.state);
    return {
      ...this.summary(task),
      stdout: { ...stdout, eof: finished && stdout.nextOffset >= task.stdout.endOffset },
      stderr: { ...stderr, eof: finished && stderr.nextOffset >= task.stderr.endOffset },
      buffer: {
        stdout: { endOffset: task.stdout.endOffset, startOffset: task.stdout.startOffset },
        stderr: { endOffset: task.stderr.endOffset, startOffset: task.stderr.startOffset },
      },
    };
  }

  async cancel(taskId: string): Promise<TaskSummary & { channelCloseConfirmed: boolean }> {
    const task = this.get(taskId);
    if (FINISHED_STATES.has(task.state)) {
      return { ...this.summary(task), channelCloseConfirmed: task.closed };
    }
    task.cancelRequested = true;
    task.state = 'cancel_requested';
    task.updatedAt = Date.now();
    task.note = '已请求关闭 exec channel；等待通道关闭事件确认。';
    this.closeChannel(task);

    // 等待 close 事件或远端退出状态（最多 2 秒）；不承诺远端进程终止。
    const confirmed = task.closed
      ? true
      : await new Promise<boolean>((resolve) => {
          const timer = setTimeout(() => resolve(false), 2_000);
          timer.unref?.();
          void task.handle?.closed.then(() => {
            clearTimeout(timer);
            resolve(true);
          });
          void task.handle?.exitSignal.then(() => {
            clearTimeout(timer);
            resolve(true);
          });
        });

    if (!confirmed && !task.closed) {
      task.note = '已请求取消，但未在 2 秒内收到通道关闭或远端退出确认；远端状态未知。';
      task.updatedAt = Date.now();
    } else if (!FINISHED_STATES.has(task.state)) {
      // 给 finalize 一点时间，让返回值反映终态而不是中间的 cancel_requested。
      await new Promise<void>((resolve) => {
        const timer = setTimeout(resolve, 500);
        timer.unref?.();
      });
    }

    return { ...this.summary(task), channelCloseConfirmed: confirmed };
  }

  listActive(): TaskSummary[] {
    return [...this.tasks.values()]
      .filter((task) => !FINISHED_STATES.has(task.state))
      .map((task) => this.summary(task));
  }

  private summary(task: Task): TaskSummary {
    return {
      taskId: task.id,
      connectionId: task.connectionId,
      state: task.state,
      exitCode: task.exitCode,
      signal: task.signal,
      startedAt: new Date(task.createdAt).toISOString(),
      updatedAt: new Date(task.updatedAt).toISOString(),
      endedAt: task.endedAt === null ? null : new Date(task.endedAt).toISOString(),
      cancelRequested: task.cancelRequested,
      ...(task.note ? { note: task.note } : {}),
    };
  }

  async shutdown(): Promise<void> {
    this.shutdownFlag = true;
    this.unsubscribe();
    for (const task of this.tasks.values()) {
      if (task.execTimer) clearTimeout(task.execTimer);
      if (task.lifetimeTimer) clearTimeout(task.lifetimeTimer);
      if (task.cleanupTimer) clearTimeout(task.cleanupTimer);
      if (!task.closed) {
        task.state = 'unknown_after_disconnect';
        task.note = '服务正在关闭，无法确认远端命令是否仍在运行。';
        this.closeChannel(task);
        task.releaseChannel?.();
        task.releaseChannel = undefined;
      }
    }
    this.tasks.clear();
  }
}
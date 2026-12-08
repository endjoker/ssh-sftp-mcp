/**
 * 长任务：ssh_exec_start / ssh_task_poll / ssh_task_cancel。
 *
 * 语义要点（按设计）：
 * - 取消只表示“请求关闭本服务持有的 SSH exec channel”，不承诺远端进程/子孙进程已终止；
 * - 只有收到远端 exit 状态才报告 completed 与退出码；
 * - 连接断开或服务退出后无法确认远端状态，标记 unknown_after_disconnect，且绝不自动重放命令；
 * - 输出按字节偏移分页，缓冲上限之外从前部回收并报告缺口。
 */

import { StringDecoder } from 'node:string_decoder';
import crypto from 'node:crypto';
import type { Config } from './config.js';
import type { ConnectionManager } from './connection-manager.js';
import { AppError } from './errors.js';
import type { Logger } from './logger.js';
import { OffsetBuffer } from './offset-buffer.js';
import { monitorExecChannel, openExecChannel } from './ssh-exec.js';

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
  closeConfirmed: boolean;
  stop?: () => void;
  finish?: (confirmed: boolean) => void;
  completion?: Promise<void>;
  expiryNote?: string;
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

  async start(connectionId: string, command: string, timeoutMs: number, signal?: AbortSignal): Promise<TaskSummary> {
    if (this.shutdownFlag) {
      throw new AppError('INTERNAL_ERROR', '服务正在关闭，不再接受新任务');
    }
    if (this.activeCount() >= this.config.maxTasks) {
      throw new AppError('LIMIT_EXCEEDED', `在途长任务数已达上限（${this.config.maxTasks}）`, {
        hint: '先轮询/取消已有任务，或调大 SSH_MCP_MAX_TASKS。',
      });
    }

    const deadlineAt = Date.now() + timeoutMs;
    const handle = await openExecChannel(this.manager, connectionId, command, 'ssh_exec_start', {
      ...(signal ? { signal } : {}),
      // 启动调用本身也必须有时限；否则 exec 确认丢失会一直占用申请方。
      deadlineAt,
    });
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
      closeConfirmed: false,
      closed: false,
    };
    this.tasks.set(id, task);

    const stdoutDecoder = new StringDecoder('utf8');
    const stderrDecoder = new StringDecoder('utf8');

    const { channel } = handle;
    const onStdout = (chunk: Buffer): void => {
      task.stdout.push(stdoutDecoder.write(chunk));
      task.updatedAt = Date.now();
    };
    const onStderr = (chunk: Buffer): void => {
      task.stderr.push(stderrDecoder.write(chunk));
      task.updatedAt = Date.now();
    };
    channel.on('data', onStdout);
    channel.stderr.on('data', onStderr);
    const lifecycle = monitorExecChannel(this.manager, connectionId, handle, (error) => {
      this.logger.warn('ssh.task.channel_error', { task: id.slice(0, 10), message: error.message });
    });
    task.stop = lifecycle.stop;
    const finish = (confirmed: boolean): void => {
      if (task.closed) return;
      channel.off('data', onStdout);
      channel.stderr.off('data', onStderr);
      task.stdout.push(stdoutDecoder.end());
      task.stderr.push(stderrDecoder.end());
      handle.release();
      const exit = handle.exited();
      task.exitCode = exit.code;
      task.signal = exit.signal;
      this.finishTask(task, confirmed);
    };
    task.finish = finish;
    task.completion = lifecycle.done.then(finish);

    const expire = (note: string): void => {
      const exit = handle.exited();
      if (task.closed || task.cancelRequested || exit.code !== null || exit.signal !== null) return;
      task.expiryNote ??= note;
      lifecycle.stop();
    };
    task.execTimer = setTimeout(() => expire(`任务执行时限（${timeoutMs}ms）已到，远端进程是否终止未确认。`),
      Math.max(0, deadlineAt - Date.now()));
    task.execTimer.unref?.();
    task.lifetimeTimer = setTimeout(() => expire(`任务存活时限（${this.config.taskMaxLifetimeMs}ms）已到，远端进程是否终止未确认。`),
      this.config.taskMaxLifetimeMs);
    task.lifetimeTimer.unref?.();

    this.logger.info('ssh.task.started', { task: id.slice(0, 10), connection: connectionId.slice(0, 10) });
    return this.summary(task);
  }

  private finishTask(task: Task, confirmed: boolean): void {
    task.closed = true;
    task.closeConfirmed = confirmed;
    clearTimeout(task.execTimer);
    clearTimeout(task.lifetimeTimer);
    delete task.finish;
    delete task.stop;
    delete task.completion;

    const previous = task.state;
    const connectionState = this.manager.stateOf(task.connectionId);
    if (task.expiryNote) {
      task.state = 'expired';
      task.note = task.expiryNote;
    } else if (previous === 'unknown_after_disconnect') {
      // Preserve the shutdown conclusion.
    } else if (task.exitCode !== null || task.signal !== null) {
      task.state = 'completed';
      if (task.cancelRequested) {
        task.note = '取消后收到远端退出状态；子孙进程是否全部终止仍未确认。';
      }
    } else if (!confirmed || connectionState !== 'ready') {
      task.state = 'unknown_after_disconnect';
      task.note = 'SSH 连接已断开或通道关闭未获确认，无法确认远端命令结果；不会自动重放。';
    } else if (task.cancelRequested) {
      task.state = 'channel_closed';
      task.note = '已关闭本服务持有的 exec channel；远端命令或子孙进程是否终止未确认。';
    } else {
      task.state = 'failed';
      task.note = '通道在未收到远端退出状态的情况下关闭；无法确认远端命令结果。';
    }

    task.endedAt = Date.now();
    task.updatedAt = task.endedAt;

    this.logger.info('ssh.task.finished', {
      task: task.id.slice(0, 10),
      state: task.state,
      exitCode: task.exitCode,
    });

    if (!this.shutdownFlag) {
      task.cleanupTimer = setTimeout(() => this.tasks.delete(task.id), 5 * 60_000);
      task.cleanupTimer.unref?.();
    }
  }

  private handleConnectionLost(connectionId: string): void {
    for (const task of this.tasks.values()) {
      if (task.connectionId === connectionId) task.finish?.(false);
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
    if (!task.closed) {
      task.cancelRequested = true;
      task.state = 'cancel_requested';
      task.updatedAt = Date.now();
      task.note = '已请求取消，正在等待 exec channel 关闭。';
      task.stop?.();
      await task.completion;
    }
    return { ...this.summary(task), channelCloseConfirmed: task.closeConfirmed };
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
        task.stop?.();
        task.finish?.(false);
      }
    }
    this.tasks.clear();
  }
}
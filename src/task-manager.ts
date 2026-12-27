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
import { OffsetBuffer, OutputBufferBudget } from './offset-buffer.js';
import {
  monitorExecChannel,
  openExecChannelWithRetry,
  resolveExecStdin,
  writeAndCloseExecStdin,
  type ExecStdinInput,
} from './ssh-exec.js';

export interface StartTaskOptions extends ExecStdinInput {
  retryPolicy?: 'never' | 'before-dispatch';
}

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
  outputComplete: boolean;
  stdout: {
    text: string;
    fromOffset: number;
    nextOffset: number;
    droppedBeforeOffset: number;
    droppedBytes: number;
    dataLost: boolean;
    truncatedInSlice: boolean;
    eof: boolean;
  };
  stderr: {
    text: string;
    fromOffset: number;
    nextOffset: number;
    droppedBeforeOffset: number;
    droppedBytes: number;
    dataLost: boolean;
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
  lastUse: number;
  endedAt: number | null;
  exitCode: number | null;
  signal: string | null;
  cancelRequested: boolean;
  note?: string;
  stdout: OffsetBuffer;
  stderr: OffsetBuffer;
  listeners: Set<() => void>;
  closeConfirmed: boolean;
  stop?: () => void;
  finish?: (confirmed: boolean) => void;
  completion?: Promise<void>;
  expiryNote?: string;
  execTimer?: NodeJS.Timeout;
  lifetimeTimer?: NodeJS.Timeout;
  cleanupTimer?: NodeJS.Timeout;
  closed: boolean;
  /** 在单次 ssh_exec 内同步完成且输出全部读完的短任务，默认不污染 job_inspect(list)。 */
  ephemeral?: boolean;
}

const EPHEMERAL_TASK_TTL_MS = 5_000;
const MAX_EPHEMERAL_TASKS = 32;

function oldestHistoryFirst(a: Task, b: Task): number {
  if (Boolean(a.ephemeral) !== Boolean(b.ephemeral)) return a.ephemeral ? -1 : 1;
  return a.lastUse - b.lastUse;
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
  private readonly outputBudget: OutputBufferBudget;
  private pendingTasks = 0;
  // Completion counts as a fresh use. A sequence also orders same-millisecond events.
  private useSequence = 0;
  private shutdownFlag = false;

  constructor(
    private readonly config: Config,
    private readonly manager: ConnectionManager,
    private readonly logger: Logger,
    outputBudget?: OutputBufferBudget,
  ) {
    this.outputBudget = outputBudget ?? new OutputBufferBudget(this.config.totalOutputBufferBytes);
    this.outputBudget.register(this);
    const handler = (connectionId: string): void => this.handleConnectionLost(connectionId);
    this.manager.onConnectionLost(handler);
    this.unsubscribe = () => this.manager.off('lost', handler);
  }

  private activeCount(): number {
    let count = this.pendingTasks;
    for (const task of this.tasks.values()) {
      if (!FINISHED_STATES.has(task.state)) count += 1;
    }
    return count;
  }

  /** 在异步打开 exec 通道前原子预留任务名额，防止并发请求突破 maxTasks。 */
  private reserveTaskSlot(): () => void {
    if (this.shutdownFlag) {
      throw new AppError('INTERNAL_ERROR', '服务正在关闭，不再接受新任务');
    }
    if (this.activeCount() >= this.config.maxTasks) {
      throw new AppError('LIMIT_EXCEEDED', `在途长任务数已达上限（${this.config.maxTasks}）`, {
        hint: '先轮询/取消已有任务，或调大 SSH_MCP_MAX_TASKS。',
      });
    }
    this.pendingTasks += 1;
    let released = false;
    return () => {
      if (released) return;
      released = true;
      this.pendingTasks = Math.max(0, this.pendingTasks - 1);
    };
  }

  async start(
    connectionId: string,
    command: string,
    timeoutMs: number,
    signal?: AbortSignal,
    options: StartTaskOptions = {},
  ): Promise<TaskSummary> {
    return this.summary(await this.startTask(connectionId, command, timeoutMs, signal, options));
  }

  /** Keep a direct reference until the first reply, even if history rotates during the wait. */
  async startAndPoll(
    connectionId: string, command: string, timeoutMs: number, signal: AbortSignal,
    options: StartTaskOptions, waitMs: number, maxBytes: number,
  ): Promise<TaskPollResult> {
    const task = await this.startTask(connectionId, command, timeoutMs, signal, options);
    if (waitMs > 0) await this.wait(task, Math.min(waitMs, timeoutMs), signal);
    if (signal.aborted) {
      await this.cancelTask(task);
      throw new AppError('TRANSFER_CANCELLED', '客户端已取消命令调用；已请求关闭执行通道。');
    }
    const result = this.readTask(task, 0, 0, maxBytes);
    if (result.stdout.eof && result.stderr.eof) this.markEphemeral(task.id);
    return result;
  }

  private async startTask(
    connectionId: string, command: string, timeoutMs: number, signal: AbortSignal | undefined,
    options: StartTaskOptions,
  ): Promise<Task> {
    if (this.shutdownFlag) {
      throw new AppError('INTERNAL_ERROR', '服务正在关闭，不再接受新任务');
    }
    if (typeof command !== 'string' || command.trim() === '') {
      throw new AppError('INVALID_ARGUMENT', 'command 不能为空');
    }
    if (command.length > 100_000) {
      throw new AppError('INVALID_ARGUMENT', 'command 过长（上限 100000 字符）');
    }
    signal?.throwIfAborted();

    const stdinBuffer = resolveExecStdin(options, this.config);
    let releaseSlot: (() => void) | undefined;
    try {
      releaseSlot = this.reserveTaskSlot();
      const deadlineAt = Date.now() + timeoutMs;
      const { handle } = await openExecChannelWithRetry(
        this.manager,
        connectionId,
        command,
        this.config.toolset === 'full' ? 'ssh_exec_start' : 'ssh_exec',
        this.logger,
        options.retryPolicy ?? 'never',
        signal,
        deadlineAt,
      );
      if (this.shutdownFlag) {
        try { handle.channel.close(); } catch { /* 忽略 */ }
        handle.release();
        throw new AppError('INTERNAL_ERROR', '服务正在关闭，不再接受新任务');
      }
      const id = `t_${crypto.randomBytes(16).toString('hex')}`;
      const now = Date.now();

      const perStreamCap = Math.min(this.config.taskOutputBufferBytes, this.config.totalOutputBufferBytes);
      const task: Task = {
        id,
        connectionId,
        state: 'running',
        createdAt: now,
        updatedAt: now,
        lastUse: ++this.useSequence,
        endedAt: null,
        exitCode: null,
        signal: null,
        cancelRequested: false,
        stdout: new OffsetBuffer(perStreamCap),
        stderr: new OffsetBuffer(perStreamCap),
        listeners: new Set(),
        closeConfirmed: false,
        closed: false,
      };
      this.tasks.set(id, task);
      releaseSlot();

      const stdoutDecoder = new StringDecoder('utf8');
      const stderrDecoder = new StringDecoder('utf8');

      const { channel } = handle;
      const notify = (): void => {
        for (const listener of [...task.listeners]) listener();
      };
      const onStdout = (chunk: Buffer): void => {
        task.stdout.push(stdoutDecoder.write(chunk));
        task.updatedAt = Date.now();
        this.outputBudget.enforce(task.id);
        notify();
      };
      const onStderr = (chunk: Buffer): void => {
        task.stderr.push(stderrDecoder.write(chunk));
        task.updatedAt = Date.now();
        this.outputBudget.enforce(task.id);
        notify();
      };
      channel.on('data', onStdout);
      channel.stderr.on('data', onStderr);
      const disposeStdin = writeAndCloseExecStdin(channel, stdinBuffer);
      const lifecycle = monitorExecChannel(this.manager, connectionId, handle, (error) => {
        this.logger.warn('ssh.task.channel_error', { task: id.slice(0, 10), message: error.message });
      });
      task.stop = () => {
        disposeStdin();
        lifecycle.stop();
      };
      const finish = (confirmed: boolean): void => {
        if (task.closed) return;
        disposeStdin();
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
      return task;
    } catch (error) {
      stdinBuffer?.fill(0);
      throw error;
    } finally {
      releaseSlot?.();
    }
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
    task.lastUse = ++this.useSequence;
    for (const listener of [...task.listeners]) listener();

    this.logger.info('ssh.task.finished', {
      task: task.id.slice(0, 10),
      state: task.state,
      exitCode: task.exitCode,
    });

    if (!this.shutdownFlag) {
      task.cleanupTimer = setTimeout(() => this.tasks.delete(task.id), 5 * 60_000);
      task.cleanupTimer.unref?.();
      this.pruneRetained();
      this.outputBudget.enforce(task.id);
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
    return this.readTask(this.get(taskId), stdoutAfterOffset, stderrAfterOffset, maxBytes);
  }

  async pollAfterUpdate(
    taskId: string, stdoutAfterOffset: number, stderrAfterOffset: number, maxBytes: number,
    waitMs: number, signal?: AbortSignal, summaryOnly = false,
  ): Promise<TaskPollResult> {
    const task = this.get(taskId);
    if (waitMs > 0) await this.waitForUpdate(task, stdoutAfterOffset, stderrAfterOffset, waitMs, signal);
    return this.readTask(task, stdoutAfterOffset, stderrAfterOffset, maxBytes, summaryOnly);
  }

  private readTask(task: Task, stdoutAfterOffset: number, stderrAfterOffset: number, maxBytes: number, summaryOnly = false): TaskPollResult {
    task.lastUse = ++this.useSequence;
    const stdout = task.stdout.slice(stdoutAfterOffset, maxBytes, summaryOnly);
    const stderr = task.stderr.slice(stderrAfterOffset, maxBytes, summaryOnly);
    const finished = FINISHED_STATES.has(task.state);
    const stdoutEof = finished && stdout.nextOffset >= task.stdout.endOffset;
    const stderrEof = finished && stderr.nextOffset >= task.stderr.endOffset;
    const outputComplete = finished && task.state !== 'unknown_after_disconnect' &&
      !stdout.dataLost && !stderr.dataLost && stdoutEof && stderrEof;
    return {
      ...this.summary(task),
      outputComplete,
      stdout: { ...stdout, eof: stdoutEof },
      stderr: { ...stderr, eof: stderrEof },
      buffer: {
        stdout: { endOffset: task.stdout.endOffset, startOffset: task.stdout.startOffset },
        stderr: { endOffset: task.stderr.endOffset, startOffset: task.stderr.startOffset },
      },
    };
  }

  /** 事件驱动长轮询：有新输出、数据淘汰或状态终结时立即唤醒；客户端取消只解除监听，不取消后台任务。 */
  private async waitForUpdate(
    task: Task,
    stdoutAfterOffset: number,
    stderrAfterOffset: number,
    waitMs: number,
    signal?: AbortSignal,
  ): Promise<void> {
    if (waitMs <= 0) return;
    const hasUpdate = (): boolean =>
      FINISHED_STATES.has(task.state) ||
      task.stdout.endOffset > stdoutAfterOffset ||
      task.stderr.endOffset > stderrAfterOffset ||
      task.stdout.startOffset > stdoutAfterOffset ||
      task.stderr.startOffset > stderrAfterOffset;
    if (hasUpdate() || signal?.aborted) return;
    await new Promise<void>((resolve) => {
      let settled = false;
      let timer: NodeJS.Timeout | undefined;
      const done = (): void => {
        if (settled) return;
        settled = true;
        if (timer) clearTimeout(timer);
        task.listeners.delete(check);
        signal?.removeEventListener('abort', done);
        resolve();
      };
      const check = (): void => {
        if (hasUpdate()) done();
      };
      task.listeners.add(check);
      signal?.addEventListener('abort', done, { once: true });
      timer = setTimeout(done, waitMs);
      timer.unref?.();
      check();
    });
  }

  activeCountFor(connectionId: string): number {
    let count = 0;
    for (const task of this.tasks.values()) {
      if (!FINISHED_STATES.has(task.state) && task.connectionId === connectionId) count += 1;
    }
    return count;
  }

  retainedOutputBytes(): number {
    let total = 0;
    for (const task of this.tasks.values()) {
      total += task.stdout.retainedSize + task.stderr.retainedSize;
    }
    return total;
  }

  stats(): {
    activeTasks: number;
    pendingTasks: number;
    retainedTasks: number;
    maxTasks: number;
    maxRetainedTasks: number;
    outputBufferBytes: number;
  } {
    let running = 0;
    for (const task of this.tasks.values()) {
      if (!FINISHED_STATES.has(task.state)) running += 1;
    }
    return {
      activeTasks: running,
      pendingTasks: this.pendingTasks,
      retainedTasks: this.tasks.size,
      maxTasks: this.config.maxTasks,
      maxRetainedTasks: this.config.maxRetainedTasks,
      outputBufferBytes: this.retainedOutputBytes(),
    };
  }

  private deleteTask(task: Task): void {
    if (task.cleanupTimer) clearTimeout(task.cleanupTimer);
    this.tasks.delete(task.id);
  }

  private pruneRetained(): void {
    const finished: Task[] = [];
    for (const task of this.tasks.values()) {
      if (FINISHED_STATES.has(task.state)) finished.push(task);
    }
    if (finished.length <= this.config.maxRetainedTasks) return;
    // 优先淘汰 ephemeral 短任务，其次按最久未访问/最早结束淘汰。
    finished.sort(oldestHistoryFirst);
    const excess = finished.length - this.config.maxRetainedTasks;
    for (let i = 0; i < excess; i += 1) {
      this.deleteTask(finished[i]!);
    }
  }

  evictFinishedOutput(bytesToFree: number, protectId?: string): number {
    if (bytesToFree <= 0) return 0;
    const finished: Task[] = [];
    for (const task of this.tasks.values()) {
      if (FINISHED_STATES.has(task.state) && task.id !== protectId) finished.push(task);
    }
    finished.sort(oldestHistoryFirst);
    let freed = 0;
    for (const victim of finished) {
      if (freed >= bytesToFree) break;
      const size = victim.stdout.retainedSize + victim.stderr.retainedSize;
      if (size === 0) continue;
      if (protectId === undefined) {
        // 兜底裁剪受保护刚结束项：保留任务记录但精确裁剪其缓冲头部，避免调用方拿不到任务元信息
        freed += victim.stdout.evictOldest(bytesToFree - freed);
        if (freed < bytesToFree) freed += victim.stderr.evictOldest(bytesToFree - freed);
      } else {
        // 仅释放历史输出缓冲、保留任务元信息（仍由 maxRetainedTasks 与 TTL 控制淘汰），与 ShellManager/CommandBatches 语义一致。
        freed += victim.stdout.clearRetained() + victim.stderr.clearRetained();
      }
    }
    return freed;
  }

  trimActiveOutput(bytesToFree: number): number {
    if (bytesToFree <= 0) return 0;
    const active = [...this.tasks.values()]
      .filter((task) => !FINISHED_STATES.has(task.state))
      .sort((a, b) => a.createdAt - b.createdAt);
    let freed = 0;
    for (const item of active) {
      if (freed >= bytesToFree) break;
      freed += item.stdout.evictOldest(bytesToFree - freed);
      if (freed < bytesToFree) {
        freed += item.stderr.evictOldest(bytesToFree - freed);
      }
    }
    return freed;
  }

  async cancel(taskId: string): Promise<TaskSummary & { channelCloseConfirmed: boolean }> {
    return this.cancelTask(this.get(taskId));
  }

  private async cancelTask(task: Task): Promise<TaskSummary & { channelCloseConfirmed: boolean }> {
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

  private async wait(task: Task, waitMs: number, signal?: AbortSignal): Promise<boolean> {
    if (FINISHED_STATES.has(task.state) || !task.completion) return true;
    if (waitMs <= 0) return false;
    const completion = task.completion;
    await new Promise<void>((resolve) => {
      let settled = false;
      let timer: NodeJS.Timeout | undefined;
      const done = () => {
        if (settled) return;
        settled = true;
        if (timer) clearTimeout(timer);
        signal?.removeEventListener('abort', done);
        resolve();
      };
      if (signal?.aborted) {
        done();
        return;
      }
      signal?.addEventListener('abort', done, { once: true });
      timer = setTimeout(done, waitMs);
      timer.unref?.();
      void completion.then(done, done);
    });
    return FINISHED_STATES.has(task.state);
  }

  private markEphemeral(taskId: string): void {
    const task = this.tasks.get(taskId);
    if (!task || !FINISHED_STATES.has(task.state)) return;
    task.ephemeral = true;
    // 短命同步任务已完成且输出全部读完：缩短清理窗口并限制堆积，避免大输出缓冲常驻内存。
    if (task.cleanupTimer) clearTimeout(task.cleanupTimer);
    task.cleanupTimer = setTimeout(() => {
      this.tasks.delete(task.id);
    }, EPHEMERAL_TASK_TTL_MS);
    task.cleanupTimer.unref?.();

    const ephemerals: Task[] = [];
    for (const item of this.tasks.values()) {
      if (item.ephemeral && FINISHED_STATES.has(item.state)) ephemerals.push(item);
    }
    if (ephemerals.length > MAX_EPHEMERAL_TASKS) {
      ephemerals.sort((a, b) => (a.endedAt ?? a.updatedAt) - (b.endedAt ?? b.updatedAt));
      const excess = ephemerals.length - MAX_EPHEMERAL_TASKS;
      for (let i = 0; i < excess; i += 1) {
        const victim = ephemerals[i]!;
        if (victim.id === task.id) continue;
        if (victim.cleanupTimer) clearTimeout(victim.cleanupTimer);
        this.tasks.delete(victim.id);
      }
    }
  }

  list(options: { activeOnly?: boolean; includeEphemeral?: boolean; connectionId?: string } = {}): TaskSummary[] {
    const activeOnly = options.activeOnly ?? false;
    const includeEphemeral = options.includeEphemeral ?? false;
    return [...this.tasks.values()]
      .filter((task) => {
        if (activeOnly && FINISHED_STATES.has(task.state)) return false;
        if (!includeEphemeral && task.ephemeral) return false;
        if (options.connectionId !== undefined && task.connectionId !== options.connectionId) return false;
        return true;
      })
      .reverse()
      .map((task) => this.summary(task));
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

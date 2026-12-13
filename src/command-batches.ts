/**
 * 单主机顺序命令批次：ssh_exec_batch_start / status / cancel / retry。
 *
 * 语义（按设计文档）：
 * - 每次只持有一个 exec channel，步骤串行，共享已建立的 SSH 连接。
 * - 每步独立状态、退出码、耗时与按字节偏移的输出游标。
 * - 非零退出码是真实结果（failed），不包装成工具传输错误。
 * - 派发后未收到 exit-status 记为 unknown，绝不自动重放；unknown 后不再执行后续步骤。
 * - 批次状态只在当前进程内存中，不跨重启恢复。
 */

import crypto from 'node:crypto';
import type { Config } from './config.js';
import type { ConnectionManager } from './connection-manager.js';
import { AppError } from './errors.js';
import { runExecAttempt, type AttemptResult, type RetryPolicy } from './exec-attempt.js';
import type { Logger } from './logger.js';
import { OffsetBuffer, OutputBufferBudget, type BufferSlice } from './offset-buffer.js';
import { commandBatchUnifiedSemantics } from './tool-helpers.js';

export type StepState = 'pending' | 'running' | 'succeeded' | 'failed' | 'timed_out' | 'cancelled' | 'unknown' | 'blocked';
export type BatchState = 'queued' | 'running' | 'cancelling' | 'completed' | 'completed_with_errors' | 'cancelled' | 'unknown_after_disconnect';

export interface BatchStepInput {
  id: string;
  command: string;
  timeoutMs: number;
  retry: RetryPolicy;
}

export interface BatchInput {
  connectionId: string;
  name?: string;
  steps: BatchStepInput[];
  stopOnError: boolean;
  maxOutputBytesPerStream: number;
}

interface StepAttemptRecord {
  attempt: number;
  state: StepState;
  exitCode: number | null;
  signal: string | null;
  durationMs: number;
  stdoutBytes: number;
  stderrBytes: number;
  errorCode?: string;
  note?: string;
}

interface BatchStep extends BatchStepInput {
  state: StepState;
  attempt: number;
  /** Number of explicitly confirmed post-dispatch replays already used. */
  retryCount: number;
  startedAt: number | null;
  endedAt: number | null;
  durationMs: number | null;
  exitCode: number | null;
  signal: string | null;
  stdout: OffsetBuffer;
  stderr: OffsetBuffer;
  stdoutBytes: number;
  stderrBytes: number;
  stdoutTruncated: boolean;
  stderrTruncated: boolean;
  errorCode?: string;
  note?: string;
  history: StepAttemptRecord[];
}

interface Batch {
  id: string;
  name?: string;
  connectionId: string;
  /** 原始目标主机与跳板链身份签名，防止重试误发到其他主机/端口/账号/指纹。 */
  identity: string;
  stopOnError: boolean;
  maxOutputBytesPerStream: number;
  steps: BatchStep[];
  state: BatchState;
  createdAt: number;
  updatedAt: number;
  endedAt: number | null;
  controller?: AbortController;
  completion?: Promise<void>;
  activeStepId?: string;
  activeAttempt?: number;
  deadline: number;
  /** 批次总时限导致步骤被提前截断或阻塞。 */
  deadlineHit: boolean;
}

const FINISHED: ReadonlySet<BatchState> = new Set(['completed', 'completed_with_errors', 'cancelled', 'unknown_after_disconnect']);
/** 这些错误发生在命令派发之前，失败步骤可以安全地再次启动。 */
const BEFORE_DISPATCH_CODES: ReadonlySet<string> = new Set([
  'CONNECTION_NOT_FOUND', 'CONNECTION_LOST', 'LIMIT_EXCEEDED', 'INVALID_ARGUMENT',
]);
const RETAIN_MS = 60 * 60 * 1_000;
const RETAIN_COUNT = 64;

export class CommandBatches {
  private readonly batches = new Map<string, Batch>();
  private readonly outputBudget: OutputBufferBudget;
  private stopping = false;

  constructor(
    private readonly config: Config,
    private readonly manager: ConnectionManager,
    private readonly logger: Logger,
    private readonly retainCount = RETAIN_COUNT,
    outputBudget?: OutputBufferBudget,
  ) {
    this.outputBudget = outputBudget ?? new OutputBufferBudget(this.config.totalOutputBufferBytes);
    this.outputBudget.register(this);
  }

  start(input: BatchInput, requestSignal: AbortSignal): ReturnType<CommandBatches['summary']> {
    requestSignal.throwIfAborted();
    this.prune();
    if (this.stopping) throw new AppError('INTERNAL_ERROR', 'Server is shutting down');
    if (this.activeCount() >= this.config.maxBatches) {
      throw new AppError('LIMIT_EXCEEDED', `Concurrent batch limit reached (${this.config.maxBatches})`, {
        hint: 'Wait for or cancel an existing batch, or raise SSH_MCP_MAX_BATCHES.',
      });
    }
    const activeOnConnection = this.activeCount(input.connectionId);
    if (activeOnConnection >= 2) {
      throw new AppError('LIMIT_EXCEEDED', `Connection already has ${activeOnConnection} active batches`, {
        hint: 'Only two batches may run per connection; cancel or wait for one to finish.',
      });
    }
    this.validate(input);
    const identity = this.identityOf(input.connectionId);

    const perStreamCap = Math.min(input.maxOutputBytesPerStream, this.config.totalOutputBufferBytes);
    const steps: BatchStep[] = input.steps.map((step) => ({
      ...step,
      state: 'pending',
      attempt: 0,
      retryCount: 0,
      startedAt: null,
      endedAt: null,
      durationMs: null,
      exitCode: null,
      signal: null,
      stdout: new OffsetBuffer(perStreamCap),
      stderr: new OffsetBuffer(perStreamCap),
      stdoutBytes: 0,
      stderrBytes: 0,
      stdoutTruncated: false,
      stderrTruncated: false,
      history: [],
    }));

    const now = Date.now();
    const trimmedName = input.name?.trim();
    const batch: Batch = {
      id: `e_${crypto.randomUUID()}`,
      ...(trimmedName ? { name: trimmedName } : {}),
      connectionId: input.connectionId,
      identity,
      stopOnError: input.stopOnError,
      maxOutputBytesPerStream: input.maxOutputBytesPerStream,
      steps,
      state: 'running',
      createdAt: now,
      updatedAt: now,
      endedAt: null,
      deadline: now + this.config.batchMaxDurationMs,
      deadlineHit: false,
    };
    batch.controller = new AbortController();
    this.batches.set(batch.id, batch);
    this.logger.info('ssh.batch.started', {
      batchId: batch.id,
      connection: batch.connectionId.slice(0, 10),
      step: steps.length,
    });
    batch.completion = this.run(batch, batch.controller.signal);
    void batch.completion.catch(() => undefined);
    return this.summary(batch);
  }

  status(
    batchId: string,
    stepOffset: number,
    pageSize: number,
    output?: { stepId: string; stdoutAfterOffset: number; stderrAfterOffset: number; maxBytes: number },
  ) {
    const batch = this.get(batchId);
    const summary = this.summary(batch, stepOffset, pageSize);
    if (!output) return summary;

    const step = batch.steps.find((item) => item.id === output.stepId);
    if (!step) throw new AppError('INVALID_ARGUMENT', `Unknown step id: ${output.stepId}`);
    const stepFinished = step.endedAt !== null && step.state !== 'running';
    const slice = (buffer: OffsetBuffer, after: number): BufferSlice & { eof: boolean } => {
      const page = buffer.slice(after, output.maxBytes);
      // 单步进入终态后不再有新增输出，无需等到整个批次结束才报告 eof。
      return { ...page, eof: page.nextOffset >= buffer.endOffset && (stepFinished || FINISHED.has(batch.state)) };
    };
    const stdoutPage = slice(step.stdout, output.stdoutAfterOffset);
    const stderrPage = slice(step.stderr, output.stderrAfterOffset);
    const outputComplete = stepFinished && step.state !== 'unknown' &&
      !stdoutPage.dataLost && !stderrPage.dataLost && stdoutPage.eof && stderrPage.eof;
    return {
      ...summary,
      output: {
        stepId: step.id,
        outputComplete,
        stdout: stdoutPage,
        stderr: stderrPage,
      },
    };
  }

  cancel(batchId: string) {
    const batch = this.get(batchId);
    if (!FINISHED.has(batch.state)) {
      batch.state = 'cancelling';
      batch.controller?.abort(new AppError('TRANSFER_CANCELLED', 'Batch was cancelled'));
    }
    return this.summary(batch);
  }

  retry(
    batchId: string,
    stepIds: string[] | undefined,
    confirmUnknownStepIds: string[] | undefined,
    connectionId: string | undefined,
    requestSignal: AbortSignal,
  ) {
    requestSignal.throwIfAborted();
    const batch = this.get(batchId);
    if (batch.controller) throw new AppError('INVALID_ARGUMENT', 'Wait for the batch to finish before retrying');
    if (this.activeCount() >= this.config.maxBatches) {
      throw new AppError('LIMIT_EXCEEDED', `Concurrent batch limit reached (${this.config.maxBatches})`);
    }
    if (this.stopping) throw new AppError('INTERNAL_ERROR', 'Server is shutting down');
    const requested = stepIds ?? [];
    const confirmed = new Set(confirmUnknownStepIds ?? []);
    const selected = new Set(stepIds ?? batch.steps.filter((step) =>
      step.state === 'pending' || this.canRetryBeforeDispatch(step)).map((step) => step.id));
    if (selected.size === 0) throw new AppError('RETRY_NOT_ALLOWED', 'Batch has no retryable steps');

    const stepsById = new Map(batch.steps.map((step) => [step.id, step]));
    for (const id of confirmed) {
      if (!requested.includes(id) || stepsById.get(id)?.state !== 'unknown') {
        throw new AppError('INVALID_ARGUMENT', `Confirmation must refer to an explicitly selected unknown step: ${id}`);
      }
    }
    for (const id of selected) {
      const step = stepsById.get(id);
      if (!step) throw new AppError('INVALID_ARGUMENT', `Unknown step id: ${id}`);
      if (step.state === 'unknown') {
        if (step.retry !== 'idempotent-once' || step.retryCount >= 1 || !confirmed.has(id)) {
          throw new AppError('RETRY_NOT_ALLOWED',
            `Step ${id} requires idempotent-once, an unused replay budget, and explicit confirmation`);
        }
      } else if (step.state !== 'pending' && !(step.state === 'blocked' && step.attempt === 0) &&
        !this.canRetryBeforeDispatch(step)) {
        throw new AppError('RETRY_NOT_ALLOWED', `Step ${id} cannot be retried from state ${step.state}`);
      }
    }

    const target = connectionId ?? batch.connectionId;
    const targetIdentity = this.identityOf(target);
    if (targetIdentity !== batch.identity) {
      throw new AppError(
        'POLICY_DENIED',
        'Target connection identity does not match the original command batch (host, port, username, host fingerprint, or jump chain differs)',
        { hint: 'Reconnect to the original target host and user before retrying this batch.' },
      );
    }
    if (this.activeCount(target) >= 2) {
      throw new AppError('LIMIT_EXCEEDED', 'Only two batches may run per connection');
    }
    batch.connectionId = target;
    batch.state = 'running';
    batch.endedAt = null;
    batch.updatedAt = Date.now();
    batch.deadline = batch.updatedAt + this.config.batchMaxDurationMs;
    batch.deadlineHit = false;
    batch.controller = new AbortController();
    batch.completion = this.run(batch, batch.controller.signal, selected);
    void batch.completion.catch(() => undefined);
    return this.summary(batch);
  }

  private identityOf(connectionId: string): string {
    const entry = this.manager.get(connectionId);
    if (typeof this.manager.connectionIdentity === 'function') {
      return this.manager.connectionIdentity(connectionId);
    }
    return JSON.stringify([[entry.host, entry.port, entry.username, entry.serverFingerprint]]);
  }

  private canRetryBeforeDispatch(step: BatchStep): boolean {
    return step.state === 'failed' && step.errorCode !== undefined &&
      BEFORE_DISPATCH_CODES.has(step.errorCode) && step.retry !== 'never' && step.retryCount === 0;
  }

  /** 当前在该连接上运行的批次数（供 ssh_disconnect 统计）。 */
  activeCountFor(connectionId: string): number {
    return this.activeCount(connectionId);
  }

  retainedOutputBytes(): number {
    let total = 0;
    for (const batch of this.batches.values()) {
      for (const step of batch.steps) {
        total += step.stdout.retainedSize + step.stderr.retainedSize;
      }
    }
    return total;
  }

  evictFinishedOutput(bytesToFree: number, protectId?: string): number {
    if (bytesToFree <= 0) return 0;
    const finished = [...this.batches.values()]
      .filter((batch) => FINISHED.has(batch.state) && batch.id !== protectId)
      .sort((a, b) => (a.endedAt ?? a.updatedAt) - (b.endedAt ?? b.updatedAt));
    let freed = 0;
    for (const batch of finished) {
      if (freed >= bytesToFree) break;
      for (const step of batch.steps) {
        if (freed >= bytesToFree) break;
        const need = bytesToFree - freed;
        const freedOut = step.stdout.evictOldest(need);
        if (freedOut > 0) step.stdoutTruncated = step.stdout.startOffset > 0;
        freed += freedOut;
        if (freed < bytesToFree) {
          const freedErr = step.stderr.evictOldest(bytesToFree - freed);
          if (freedErr > 0) step.stderrTruncated = step.stderr.startOffset > 0;
          freed += freedErr;
        }
      }
    }
    return freed;
  }

  trimActiveOutput(bytesToFree: number): number {
    if (bytesToFree <= 0) return 0;
    const active = [...this.batches.values()]
      .filter((batch) => !FINISHED.has(batch.state))
      .sort((a, b) => a.createdAt - b.createdAt);
    let freed = 0;
    for (const batch of active) {
      if (freed >= bytesToFree) break;
      for (const step of batch.steps) {
        if (freed >= bytesToFree) break;
        const freedOut = step.stdout.evictOldest(bytesToFree - freed);
        if (freedOut > 0) step.stdoutTruncated = step.stdout.startOffset > 0;
        freed += freedOut;
        if (freed < bytesToFree) {
          const freedErr = step.stderr.evictOldest(bytesToFree - freed);
          if (freedErr > 0) step.stderrTruncated = step.stderr.startOffset > 0;
          freed += freedErr;
        }
      }
    }
    return freed;
  }

  async shutdown(): Promise<void> {
    this.stopping = true;
    for (const batch of this.batches.values()) {
      if (!FINISHED.has(batch.state)) {
        batch.controller?.abort(new AppError('TRANSFER_CANCELLED', 'Server is shutting down'));
      }
    }
    await Promise.allSettled([...this.batches.values()].map((batch) => batch.completion).filter(Boolean));
    for (const batch of this.batches.values()) {
      for (const step of batch.steps) {
        step.stdout.clearRetained();
        step.stderr.clearRetained();
      }
    }
    this.batches.clear();
  }

  private async run(batch: Batch, signal: AbortSignal, selected?: ReadonlySet<string>): Promise<void> {
    try {
      for (const step of batch.steps) {
        if (signal.aborted) break;
        if (selected ? !selected.has(step.id) : step.state !== 'pending') continue;
        const remainingBatchMs = batch.deadline - Date.now();
        if (remainingBatchMs <= 0) {
          batch.deadlineHit = true;
          if (step.state === 'pending') {
            step.state = 'blocked';
            step.note = 'Batch time limit reached before this step started.';
          }
          break;
        }
        if (step.state === 'unknown') step.retryCount += 1;
        step.state = 'running';
        step.endedAt = null;
        step.durationMs = null;
        step.attempt += 1;
        // 批次剩余时间不足时按实际值约束该步；不足 1 秒也不向上取整。
        const stepTimeoutMs = Math.min(step.timeoutMs, remainingBatchMs);
        const limitedByBatch = stepTimeoutMs < step.timeoutMs;
        step.startedAt = Date.now();
        batch.activeStepId = step.id;
        batch.activeAttempt = step.attempt;
        batch.updatedAt = Date.now();

        let result: AttemptResult | undefined;
        const perStreamCap = Math.min(batch.maxOutputBytesPerStream, this.config.totalOutputBufferBytes);
        step.stdout = new OffsetBuffer(perStreamCap);
        step.stderr = new OffsetBuffer(perStreamCap);
        step.stdoutBytes = 0;
        step.stderrBytes = 0;
        step.stdoutTruncated = false;
        step.stderrTruncated = false;
        try {
          result = await runExecAttempt(this.manager, this.logger, {
            connectionId: batch.connectionId,
            command: step.command,
            timeoutMs: stepTimeoutMs,
            maxBytesPerStream: perStreamCap,
            retry: step.retry,
            label: step.id,
            batchId: batch.id,
            signal,
            stdoutBuffer: step.stdout,
            stderrBuffer: step.stderr,
            onOutput: () => this.outputBudget.enforce(batch.id),
          });
        } catch (error) {
          const failure = error instanceof AppError ? error : new AppError('INTERNAL_ERROR', 'Batch step failed', { cause: error });
          step.errorCode = failure.code;
          step.note = failure.message;
          const beforeDispatch = BEFORE_DISPATCH_CODES.has(failure.code);
          if (!beforeDispatch && failure.code !== 'TRANSFER_CANCELLED') {
            step.state = 'unknown';
            step.errorCode = 'COMMAND_RESULT_UNKNOWN';
          } else {
            step.state = beforeDispatch ? 'failed' : 'cancelled';
          }
          step.endedAt = Date.now();
          step.durationMs = step.endedAt - (step.startedAt ?? step.endedAt);
          step.history.push({
            attempt: step.attempt, state: step.state, exitCode: null, signal: null,
            durationMs: step.durationMs, stdoutBytes: 0, stderrBytes: 0, errorCode: step.errorCode, note: failure.message,
          });
          this.blockRemaining(batch, step, signal.aborted ? 'Batch cancelled.' : 'Previous step failed to start.');
          break;
        }

        step.stdout = result.stdout;
        step.stderr = result.stderr;
        step.stdoutBytes = result.stdoutBytes;
        step.stderrBytes = result.stderrBytes;
        step.stdoutTruncated = result.stdoutTruncated || step.stdout.startOffset > 0;
        step.stderrTruncated = result.stderrTruncated || step.stderr.startOffset > 0;
        this.outputBudget.enforce(batch.id);
        step.stdoutTruncated = step.stdoutTruncated || step.stdout.startOffset > 0;
        step.stderrTruncated = step.stderrTruncated || step.stderr.startOffset > 0;
        step.exitCode = result.exitCode;
        step.signal = result.signal;
        step.endedAt = Date.now();
        step.durationMs = result.durationMs;
        step.state = result.outcome === 'succeeded' ? 'succeeded'
          : result.outcome === 'failed' ? 'failed'
            : result.outcome === 'timed_out' ? 'timed_out'
              : result.outcome === 'cancelled' ? 'cancelled' : 'unknown';
        step.errorCode = result.errorCode;
        step.note = result.note;
        step.history.push({
          attempt: step.attempt, state: step.state, exitCode: step.exitCode, signal: step.signal,
          durationMs: result.durationMs, stdoutBytes: result.stdoutBytes, stderrBytes: result.stderrBytes,
          errorCode: result.errorCode, note: result.note,
        });
        this.logger.info('ssh.exec.exit', {
          connection: batch.connectionId.slice(0, 10),
          batchId: batch.id,
          step: step.id,
          attempt: step.attempt,
          state: step.state,
          bytesTransferred: result.stdoutBytes + result.stderrBytes,
          durationMs: result.durationMs,
        });

        if (signal.aborted) {
          this.blockRemaining(batch, step, 'Batch cancelled.');
          break;
        }
        if (result.outcome === 'timed_out' && limitedByBatch) {
          batch.deadlineHit = true;
          this.blockRemaining(batch, step, 'Batch time limit reached while this step was running.');
          break;
        }
        if (result.outcome === 'timed_out') {
          // 步骤自身超时同样停止批次，避免在已知卡住的命令后继续执行。
          this.blockRemaining(batch, step, `Step ${step.id} timed out.`);
          break;
        }
        if (result.outcome === 'unknown') {
          this.blockRemaining(batch, step, 'Previous step outcome is unknown.');
          break;
        }
        if (result.outcome !== 'succeeded' && batch.stopOnError) {
          this.blockRemaining(batch, step, `Step ${step.id} ended as ${step.state}.`);
          break;
        }
      }
    } finally {
      batch.endedAt = Date.now();
      batch.updatedAt = batch.endedAt;
      delete batch.activeStepId;
      delete batch.activeAttempt;
      delete batch.controller;
      batch.state = this.finalState(batch, signal.aborted);
      this.logger.info('ssh.batch.finished', { batchId: batch.id, connection: batch.connectionId.slice(0, 10), state: batch.state });
      this.prune();
      this.outputBudget.enforce(batch.id);
    }
  }

  private blockRemaining(batch: Batch, current: BatchStep, reason: string): void {
    for (const step of batch.steps) {
      if (step.state === 'pending' && step !== current) {
        step.state = 'blocked';
        step.note = reason;
      }
    }
  }

  private finalState(batch: Batch, cancelled: boolean): BatchState {
    if (batch.steps.some((step) => step.state === 'unknown')) return 'unknown_after_disconnect';
    if (cancelled) return 'cancelled';
    // 因批次总时限被截断/阻塞的步骤虽然状态是 blocked，不能再汇总为 completed。
    if (batch.deadlineHit) return 'completed_with_errors';
    if (batch.steps.some((step) => !['succeeded', 'blocked'].includes(step.state))) return 'completed_with_errors';
    return 'completed';
  }

  private validate(input: BatchInput): void {
    if (!Array.isArray(input.steps) || input.steps.length === 0) {
      throw new AppError('INVALID_ARGUMENT', 'steps must contain at least one step');
    }
    if (input.steps.length > this.config.batchMaxSteps) {
      throw new AppError('LIMIT_EXCEEDED', `A batch may contain at most ${this.config.batchMaxSteps} steps`);
    }
    const ids = new Set<string>();
    let chars = 0;
    for (const step of input.steps) {
      if (!/^[\w.:-]{1,64}$/.test(step.id)) {
        throw new AppError('INVALID_ARGUMENT', `Invalid step id: ${step.id}`);
      }
      if (ids.has(step.id)) throw new AppError('INVALID_ARGUMENT', `Duplicate step id: ${step.id}`);
      ids.add(step.id);
      if (typeof step.command !== 'string' || step.command.trim() === '') {
        throw new AppError('INVALID_ARGUMENT', `Step ${step.id} has an empty command`);
      }
      if (step.command.length > this.config.batchStepCommandChars) {
        throw new AppError('INVALID_ARGUMENT', `Step ${step.id} command exceeds ${this.config.batchStepCommandChars} characters`);
      }
      chars += step.command.length;
      if (step.timeoutMs < 1_000 || step.timeoutMs > this.config.maxExecTimeoutMs) {
        throw new AppError('INVALID_ARGUMENT', `Step ${step.id} timeoutMs must be between 1000 and ${this.config.maxExecTimeoutMs}`);
      }
    }
    if (chars > this.config.batchCommandChars) {
      throw new AppError('LIMIT_EXCEEDED', `Batch commands exceed ${this.config.batchCommandChars} characters in total`);
    }
  }

  private summary(batch: Batch, stepOffset = 0, pageSize = 20) {
    const counts: Record<StepState, number> = {
      pending: 0, running: 0, succeeded: 0, failed: 0, timed_out: 0, cancelled: 0, unknown: 0, blocked: 0,
    };
    for (const step of batch.steps) counts[step.state] += 1;
    const hasSafeRetryableStep = batch.steps.some((step) =>
      step.state === 'pending' || (step.state === 'blocked' && step.attempt === 0) || this.canRetryBeforeDispatch(step));
    const semantics = commandBatchUnifiedSemantics({
      state: batch.state,
      counts,
      deadlineHit: batch.deadlineHit,
      hasSafeRetryableStep,
      createdAt: batch.createdAt,
      endedAt: batch.endedAt,
    });
    const page = batch.steps.slice(stepOffset, stepOffset + pageSize);
    return {
      batchId: batch.id,
      name: batch.name ?? null,
      connectionId: batch.connectionId,
      state: batch.state,
      ...semantics,
      stopOnError: batch.stopOnError,
      totalSteps: batch.steps.length,
      counts,
      activeStepId: batch.activeStepId ?? null,
      activeAttempt: batch.activeAttempt ?? null,
      startedAt: new Date(batch.createdAt).toISOString(),
      updatedAt: new Date(batch.updatedAt).toISOString(),
      endedAt: batch.endedAt === null ? null : new Date(batch.endedAt).toISOString(),
      nextOffset: stepOffset + pageSize < batch.steps.length ? stepOffset + pageSize : null,
      steps: page.map((step) => ({
        id: step.id,
        state: step.state,
        attempt: step.attempt,
        retryCount: step.retryCount,
        startedAt: step.startedAt === null ? null : new Date(step.startedAt).toISOString(),
        endedAt: step.endedAt === null ? null : new Date(step.endedAt).toISOString(),
        durationMs: step.durationMs,
        exitCode: step.exitCode,
        signal: step.signal,
        stdoutBytes: step.stdoutBytes,
        stderrBytes: step.stderrBytes,
        stdoutTruncated: step.stdoutTruncated || step.stdout.startOffset > 0,
        stderrTruncated: step.stderrTruncated || step.stderr.startOffset > 0,
        stdoutStartOffset: step.stdout.startOffset,
        stdoutNextOffset: step.stdout.endOffset,
        stderrStartOffset: step.stderr.startOffset,
        stderrNextOffset: step.stderr.endOffset,
        errorCode: step.errorCode ?? null,
        note: step.note ?? null,
      })),
    };
  }

  private activeCount(connectionId?: string): number {
    let count = 0;
    for (const batch of this.batches.values()) {
      if (FINISHED.has(batch.state)) continue;
      if (connectionId === undefined || batch.connectionId === connectionId) count += 1;
    }
    return count;
  }

  private get(batchId: string): Batch {
    this.prune();
    const batch = this.batches.get(batchId);
    if (!batch) throw new AppError('BATCH_NOT_FOUND', 'batchId does not exist or has expired');
    return batch;
  }

  private prune(): void {
    const cutoff = Date.now() - RETAIN_MS;
    const finished: Batch[] = [];
    for (const [id, batch] of this.batches) {
      if (batch.endedAt === null) continue;
      if (batch.endedAt < cutoff) {
        this.batches.delete(id);
      } else {
        finished.push(batch);
      }
    }
    if (finished.length > this.retainCount) {
      finished.sort((a, b) => a.endedAt! - b.endedAt!);
      for (let index = 0; index < finished.length - this.retainCount; index += 1) {
        this.batches.delete(finished[index]!.id);
      }
    }
  }
}
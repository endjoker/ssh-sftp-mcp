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
import { OffsetBuffer, type BufferSlice } from './offset-buffer.js';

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
}

const FINISHED: ReadonlySet<BatchState> = new Set(['completed', 'completed_with_errors', 'cancelled', 'unknown_after_disconnect']);
const RETAIN_MS = 60 * 60 * 1_000;

export class CommandBatches {
  private readonly batches = new Map<string, Batch>();
  private stopping = false;

  constructor(
    private readonly config: Config,
    private readonly manager: ConnectionManager,
    private readonly logger: Logger,
  ) {}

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

    const steps: BatchStep[] = input.steps.map((step) => ({
      ...step,
      state: 'pending',
      attempt: 0,
      startedAt: null,
      endedAt: null,
      durationMs: null,
      exitCode: null,
      signal: null,
      stdout: new OffsetBuffer(input.maxOutputBytesPerStream),
      stderr: new OffsetBuffer(input.maxOutputBytesPerStream),
      stdoutBytes: 0,
      stderrBytes: 0,
      stdoutTruncated: false,
      stderrTruncated: false,
      history: [],
    }));

    const now = Date.now();
    const batch: Batch = {
      id: `e_${crypto.randomUUID()}`,
      name: input.name,
      connectionId: input.connectionId,
      stopOnError: input.stopOnError,
      maxOutputBytesPerStream: input.maxOutputBytesPerStream,
      steps,
      state: 'running',
      createdAt: now,
      updatedAt: now,
      endedAt: null,
      deadline: now + this.config.batchMaxDurationMs,
    };
    batch.controller = new AbortController();
    this.batches.set(batch.id, batch);
    this.logger.info('ssh.batch.started', {
      batchId: batch.id.slice(0, 10),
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
    const slice = (buffer: OffsetBuffer, after: number): BufferSlice & { eof: boolean } => {
      const page = buffer.slice(after, output.maxBytes);
      return { ...page, eof: page.nextOffset >= buffer.endOffset && FINISHED.has(batch.state) };
    };
    return {
      ...summary,
      output: {
        stepId: step.id,
        stdout: slice(step.stdout, output.stdoutAfterOffset),
        stderr: slice(step.stderr, output.stderrAfterOffset),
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
    if (connectionId && connectionId !== batch.connectionId) batch.connectionId = connectionId;
    const confirmed = new Set(confirmUnknownStepIds ?? []);
    const selected = stepIds
      ? batch.steps.filter((step) => stepIds.includes(step.id))
      : batch.steps.filter((step) => step.state === 'pending' || step.state === 'failed');
    if (selected.length === 0) throw new AppError('RETRY_NOT_ALLOWED', 'Batch has no retryable steps');

    for (const step of selected) {
      if (step.state === 'succeeded' || step.state === 'running') {
        throw new AppError('RETRY_NOT_ALLOWED', `Step ${step.id} cannot be retried from state ${step.state}`);
      }
      if (step.state === 'unknown') {
        if (step.retry !== 'idempotent-once') {
          throw new AppError('RETRY_NOT_ALLOWED', `Step ${step.id} is not declared idempotent-once`);
        }
        if (!confirmed.has(step.id)) {
          throw new AppError('RETRY_NOT_ALLOWED', `Step ${step.id} has an unknown outcome; pass it in confirmUnknownStepIds after verification`);
        }
      }
      step.state = 'pending';
      step.endedAt = null;
      step.durationMs = null;
    }

    batch.state = 'running';
    batch.deadline = Date.now() + this.config.batchMaxDurationMs;
    batch.controller = new AbortController();
    batch.completion = this.run(batch, batch.controller.signal);
    void batch.completion.catch(() => undefined);
    return this.summary(batch);
  }

  async shutdown(): Promise<void> {
    this.stopping = true;
    for (const batch of this.batches.values()) {
      if (!FINISHED.has(batch.state)) {
        batch.controller?.abort(new AppError('TRANSFER_CANCELLED', 'Server is shutting down'));
      }
    }
    await Promise.allSettled([...this.batches.values()].map((batch) => batch.completion).filter(Boolean));
  }

  private async run(batch: Batch, signal: AbortSignal): Promise<void> {
    try {
      for (const step of batch.steps) {
        if (signal.aborted) break;
        if (step.state !== 'pending') continue;
        if (Date.now() > batch.deadline) {
          step.state = 'blocked';
          step.note = 'Batch time limit reached before this step started.';
          break;
        }
        step.state = 'running';
        step.attempt += 1;
        step.startedAt = Date.now();
        batch.activeStepId = step.id;
        batch.activeAttempt = step.attempt;
        batch.updatedAt = Date.now();

        let result: AttemptResult | undefined;
        try {
          result = await runExecAttempt(this.manager, this.logger, {
            connectionId: batch.connectionId,
            command: step.command,
            timeoutMs: step.timeoutMs,
            maxBytesPerStream: batch.maxOutputBytesPerStream,
            retry: step.retry,
            label: `batch:${step.id}`,
            signal,
          });
        } catch (error) {
          const failure = error instanceof AppError ? error : new AppError('INTERNAL_ERROR', 'Batch step failed', { cause: error });
          step.errorCode = failure.code;
          step.note = failure.message;
          // 打开通道阶段的失败说明命令尚未派发，不能算 unknown。
          const beforeDispatch = ['CONNECTION_NOT_FOUND', 'CONNECTION_LOST', 'AUTH_FAILED',
            'HOST_KEY_NOT_TRUSTED', 'CONNECT_TIMEOUT', 'INVALID_ARGUMENT'].includes(failure.code);
          step.state = beforeDispatch ? (failure.code === 'INVALID_ARGUMENT' ? 'failed' : 'failed') : 'unknown';
          step.endedAt = Date.now();
          step.durationMs = step.endedAt - (step.startedAt ?? step.endedAt);
          step.history.push({
            attempt: step.attempt, state: step.state, exitCode: null, signal: null,
            durationMs: step.durationMs, stdoutBytes: 0, stderrBytes: 0, errorCode: failure.code, note: failure.message,
          });
          this.blockRemaining(batch, step, signal.aborted ? 'Batch cancelled.' : 'Previous step failed to start.');
          break;
        }

        step.stdout = result.stdout;
        step.stderr = result.stderr;
        step.stdoutBytes = result.stdoutBytes;
        step.stderrBytes = result.stderrBytes;
        step.stdoutTruncated = result.stdoutTruncated;
        step.stderrTruncated = result.stderrTruncated;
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
          step: step.id,
          attempt: step.attempt,
          state: step.state,
          bytesTransferred: result.stdoutBytes + result.stderrBytes,
          durationMs: result.durationMs,
        });

        if (signal.aborted) {
          step.state = 'cancelled';
          this.blockRemaining(batch, step, 'Batch cancelled.');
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
      this.logger.info('ssh.batch.finished', { batchId: batch.id.slice(0, 10), state: batch.state });
      this.prune();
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
    const page = batch.steps.slice(stepOffset, stepOffset + pageSize);
    return {
      batchId: batch.id,
      name: batch.name ?? null,
      connectionId: batch.connectionId,
      state: batch.state,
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
        startedAt: step.startedAt === null ? null : new Date(step.startedAt).toISOString(),
        endedAt: step.endedAt === null ? null : new Date(step.endedAt).toISOString(),
        durationMs: step.durationMs,
        exitCode: step.exitCode,
        signal: step.signal,
        stdoutBytes: step.stdoutBytes,
        stderrBytes: step.stderrBytes,
        stdoutTruncated: step.stdoutTruncated,
        stderrTruncated: step.stderrTruncated,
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
    for (const [id, batch] of this.batches) {
      if (batch.endedAt !== null && batch.endedAt < cutoff) this.batches.delete(id);
    }
  }
}
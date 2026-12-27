import crypto from 'node:crypto';
import type { Config } from './config.js';
import { AppError, toToolError } from './errors.js';
import { Semaphore } from './limiter.js';
import type { Logger } from './logger.js';
import type { TransferResult } from './sftp.js';
import type { TransferAbort } from './transfer-abort.js';

export type Direction = 'upload' | 'download';
export type TransferState = 'running' | 'cancelling' | 'completed' | 'failed' | 'cancelled' | 'timed_out';
export type TransferPhase = 'preparing' | 'transferring' | 'verifying' | 'publishing' | 'cleaning' | 'done';
export type TargetState = 'untouched' | 'published' | 'unknown' | 'may_be_partial';

export interface TransferProgress {
  phase: TransferPhase;
  bytesTransferred: number;
  measureBytes?: () => number;
  /** 单遍传输计算出的预期 SHA-256（供批次 unknown 核验使用，不直接暴露到旧状态 Schema）。 */
  computedSha256?: string;
  totalBytes: number | null;
  bytesVerified: number;
  targetState: TargetState;
  tempCleaned: boolean;
}

interface TransferJob {
  transferId: string;
  connectionId: string;
  direction: Direction;
  controller: AbortController;
  progress: TransferProgress;
  state: TransferState;
  startedAt: string;
  endedAt: string | null;
  result?: TransferResult;
  error?: ReturnType<typeof toToolError>;
  completion: Promise<TransferResult>;
  listeners: Set<() => void>;
  lastNotifiedAt: number;
  lastNotifiedBytes: number;
}

const RETAIN_MS = 60 * 60 * 1_000;
const RETAIN_COUNT = 128;

export class TransferManager {
  // Insertion order here is completion order, independent of job start times.
  private readonly finishedAt = new Map<string, number>();
  private readonly slots: Semaphore;
  private readonly jobs = new Map<string, TransferJob>();
  private stopping = false;

  constructor(private readonly config: Config, private readonly logger: Logger) {
    this.slots = new Semaphore(config.maxActiveTransfers, 'transfers');
  }

  waitForSlot(signal: AbortSignal): Promise<void> {
    return this.slots.waitForSlot(signal);
  }

  start(
    connectionId: string,
    direction: Direction,
    run: (progress: TransferProgress, signal: AbortSignal, abort: TransferAbort) => Promise<TransferResult>,
    requestSignal?: AbortSignal,
  ) {
    requestSignal?.throwIfAborted();
    if (this.stopping) throw new AppError('TRANSFER_CANCELLED', '服务正在关闭');
    const release = this.slots.tryAcquire();
    if (!release) {
      throw new AppError('LIMIT_EXCEEDED', '并发传输数已达上限', {
        hint: this.config.toolset === 'full' ? '用 sftp_transfer_list 查看传输。' : '用 job_inspect(action="list") 查看进行中的传输。',
      });
    }
    this.prune();
    const transferId = `x_${crypto.randomUUID()}`;
    const controller = new AbortController();
    const abort: TransferAbort = (error) => controller.abort(error);
    const cancelRequest = () => abort(new AppError('TRANSFER_CANCELLED', '客户端取消了同步传输调用'));
    requestSignal?.addEventListener('abort', cancelRequest, { once: true });
    const timer = setTimeout(() => abort(new AppError('TRANSFER_TIMEOUT', '传输超过服务端时限', {
      hint: '可调整 SSH_MCP_TRANSFER_TIMEOUT_MS。',
    })), this.config.transferTimeoutMs);
    timer.unref();
    const rawProgress: TransferProgress = {
      phase: 'preparing', bytesTransferred: 0, totalBytes: null, bytesVerified: 0,
      targetState: 'untouched', tempCleaned: true,
    };
    const listeners = new Set<() => void>();
    const notify = (): void => {
      for (const listener of [...listeners]) listener();
    };
    let job!: TransferJob;
    // 用 Proxy 感知阶段变化与节流合并进度更新，驱动 job_inspect(waitMs) 无轮询唤醒。
    const progress: TransferProgress = new Proxy(rawProgress, {
      set(target, prop, value) {
        const prev = (target as unknown as Record<PropertyKey, unknown>)[prop];
        (target as unknown as Record<PropertyKey, unknown>)[prop] = value;
        if (job) {
          if (prop === 'phase' || prop === 'targetState' || prop === 'tempCleaned') {
            if (prev !== value) {
              job.lastNotifiedAt = Date.now();
              notify();
            }
          } else if (prop === 'bytesTransferred' || prop === 'bytesVerified') {
            const now = Date.now();
            const currentBytes = prop === 'bytesVerified'
              ? target.bytesVerified
              : (target.measureBytes?.() || target.bytesTransferred);
            if (currentBytes !== job.lastNotifiedBytes &&
                (now - job.lastNotifiedAt >= 150 || Math.abs(currentBytes - job.lastNotifiedBytes) >= 65_536)) {
              job.lastNotifiedAt = now;
              job.lastNotifiedBytes = currentBytes;
              notify();
            }
          }
        }
        return true;
      },
    });
    job = {
      transferId, connectionId, direction, controller, progress, state: 'running',
      startedAt: new Date().toISOString(), endedAt: null,
      listeners, lastNotifiedAt: Date.now(), lastNotifiedBytes: 0,
      completion: Promise.resolve().then(async () => {
        try {
          controller.signal.throwIfAborted();
          const result = await run(progress, controller.signal, abort);
          job.result = result;
          job.state = 'completed';
          return result;
        } catch (error) {
          job.error = toToolError(error);
          job.state = job.error.code === 'TRANSFER_CANCELLED' ? 'cancelled'
            : job.error.code === 'TRANSFER_TIMEOUT' ? 'timed_out' : 'failed';
          throw error;
        } finally {
          clearTimeout(timer);
          requestSignal?.removeEventListener('abort', cancelRequest);
          // 终态不再停留在 cleaning，避免 completed (cleaning) 这种歧义显示。
          progress.phase = 'done';
          const endedAt = Date.now();
          job.endedAt = new Date(endedAt).toISOString();
          this.finishedAt.set(transferId, endedAt);
          release();
          notify();
          const fields = {
            connection: connectionId,
            transferId, direction, state: job.state, bytesTransferred: progress.bytesTransferred,
            targetState: progress.targetState, tempCleaned: progress.tempCleaned, code: job.error?.code,
          };
          if (job.state === 'completed') this.logger.info('sftp.transfer.ended', fields);
          else this.logger.warn('sftp.transfer.ended', fields);
          this.prune();
        }
      }),
    };
    this.jobs.set(transferId, job);
    void job.completion.catch(() => undefined);
    this.logger.info('sftp.transfer.started', { connection: connectionId, transferId, direction });
    return {
      status: this.snapshot(job), completion: job.completion,
      snapshot: () => this.snapshot(job), cancel: () => this.cancelJob(job),
    };
  }

  status(transferId: string) {
    return this.snapshot(this.get(transferId));
  }

  /** 事件驱动长轮询：阶段切换、进度发生显著变化或进入终态时唤醒；取消只解除监听。 */
  async statusAfterUpdate(transferId: string, waitMs: number, signal?: AbortSignal) {
    const job = this.get(transferId);
    if (waitMs <= 0 || job.endedAt !== null || signal?.aborted) return this.snapshot(job);
    const baseBytes = job.progress.measureBytes?.() || job.progress.bytesTransferred;
    const baseVerified = job.progress.bytesVerified;
    const basePhase = job.progress.phase;
    const baseState = job.state;
    // 以本次长轮询进入时的当前进度作为基准，保证进入后出现新进度即可及时触发唤醒。
    job.lastNotifiedBytes = baseBytes;
    await new Promise<void>((resolve) => {
      let settled = false;
      let timer: NodeJS.Timeout | undefined;
      const done = (): void => {
        if (settled) return;
        settled = true;
        if (timer) clearTimeout(timer);
        job.listeners.delete(check);
        signal?.removeEventListener('abort', done);
        resolve();
      };
      const check = (): void => {
        const curBytes = job.progress.measureBytes?.() || job.progress.bytesTransferred;
        if (
          job.endedAt !== null ||
          job.state !== baseState ||
          job.progress.phase !== basePhase ||
          curBytes !== baseBytes ||
          job.progress.bytesVerified !== baseVerified
        ) {
          done();
        }
      };
      job.listeners.add(check);
      signal?.addEventListener('abort', done, { once: true });
      timer = setTimeout(done, waitMs);
      timer.unref?.();
      check();
    });
    return this.snapshot(job);
  }

  list(activeOnly = false, connectionId?: string) {
    this.prune();
    return [...this.jobs.values()]
      .filter((job) => {
        if (activeOnly && job.endedAt !== null) return false;
        if (connectionId !== undefined && job.connectionId !== connectionId) return false;
        return true;
      })
      .reverse()
      .map((job) => this.snapshot(job, false));
  }

  stats(): { activeTransfers: number; retainedTransfers: number; maxActiveTransfers: number } {
    let activeTransfers = 0;
    for (const job of this.jobs.values()) {
      if (job.endedAt === null) activeTransfers += 1;
    }
    return {
      activeTransfers,
      retainedTransfers: this.jobs.size,
      maxActiveTransfers: this.config.maxActiveTransfers,
    };
  }

  /** Number of unfinished transfers on one connection (for ssh_disconnect). */
  activeCountFor(connectionId: string): number {
    let count = 0;
    for (const job of this.jobs.values()) {
      if (job.endedAt === null && job.connectionId === connectionId) count += 1;
    }
    return count;
  }

  cancel(transferId: string) {
    return this.cancelJob(this.get(transferId));
  }

  private cancelJob(job: TransferJob) {
    // 发布请求一旦发出，不能保证撤销。在这一步等待明确结果或传输时限。
    if (job.state === 'running' && !['publishing', 'cleaning'].includes(job.progress.phase)) {
      job.state = 'cancelling';
      for (const listener of [...job.listeners]) listener();
      job.controller.abort(new AppError('TRANSFER_CANCELLED', '传输已被取消'));
    }
    return this.snapshot(job);
  }

  async shutdown() {
    this.stopping = true;
    const active = [...this.jobs.values()].filter((job) => job.endedAt === null);
    for (const job of active) job.controller.abort(new AppError('TRANSFER_CANCELLED', '服务正在关闭'));
    await Promise.allSettled(active.map((job) => job.completion));
  }

  private get(transferId: string): TransferJob {
    this.prune();
    const job = this.jobs.get(transferId);
    if (!job) throw new AppError('TRANSFER_NOT_FOUND', 'transferId 不存在或已过期');
    return job;
  }

  private snapshot(job: TransferJob, includeResult = true) {
    const { measureBytes, computedSha256: _computedSha256, ...progress } = job.progress;
    return {
      transferId: job.transferId, connectionId: job.connectionId, direction: job.direction,
      state: job.state, startedAt: job.startedAt, endedAt: job.endedAt, ...progress,
      bytesTransferred: measureBytes?.() ?? progress.bytesTransferred,
      ...(includeResult && job.result ? { result: job.result } : {}),
      ...(job.error ? { error: job.error } : {}),
    };
  }

  private prune() {
    const cutoff = Date.now() - RETAIN_MS;
    for (const [id, endedAt] of this.finishedAt) {
      if (this.finishedAt.size <= RETAIN_COUNT && endedAt >= cutoff) break;
      this.finishedAt.delete(id);
      this.jobs.delete(id);
    }
  }
}

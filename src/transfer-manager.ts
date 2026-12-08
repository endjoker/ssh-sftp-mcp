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
}

const RETAIN_MS = 60 * 60 * 1_000;
const RETAIN_COUNT = 128;

export class TransferManager {
  private readonly slots: Semaphore;
  private readonly jobs = new Map<string, TransferJob>();
  private stopping = false;

  constructor(private readonly config: Config, private readonly logger: Logger) {
    this.slots = new Semaphore(config.maxActiveTransfers, 'transfers');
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
        hint: '用 sftp_transfer_list 查看任务，再等待或取消进行中的传输。',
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
    const progress: TransferProgress = {
      phase: 'preparing', bytesTransferred: 0, totalBytes: null, bytesVerified: 0,
      targetState: 'untouched', tempCleaned: true,
    };
    const job: TransferJob = {
      transferId, connectionId, direction, controller, progress, state: 'running',
      startedAt: new Date().toISOString(), endedAt: null,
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
          job.endedAt = new Date().toISOString();
          release();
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
    return { status: this.snapshot(job), completion: job.completion };
  }

  status(transferId: string) {
    return this.snapshot(this.get(transferId));
  }

  list() {
    this.prune();
    return [...this.jobs.values()].reverse().map((job) => this.snapshot(job, false));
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
    const job = this.get(transferId);
    // 发布请求一旦发出，不能保证撤销。在这一步等待明确结果或传输时限。
    if (job.state === 'running' && !['publishing', 'cleaning'].includes(job.progress.phase)) {
      job.state = 'cancelling';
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
    const { measureBytes, ...progress } = job.progress;
    return {
      transferId: job.transferId, connectionId: job.connectionId, direction: job.direction,
      state: job.state, startedAt: job.startedAt, endedAt: job.endedAt, ...progress,
      bytesTransferred: measureBytes?.() ?? progress.bytesTransferred,
      ...(includeResult && job.result ? { result: job.result } : {}),
      ...(job.error ? { error: job.error } : {}),
    };
  }

  private prune() {
    const finished = [...this.jobs.values()].filter((job) => job.endedAt !== null);
    const cutoff = Date.now() - RETAIN_MS;
    for (const [index, job] of finished.entries()) {
      if (index < finished.length - RETAIN_COUNT || Date.parse(job.endedAt!) < cutoff) this.jobs.delete(job.transferId);
    }
  }
}

import crypto from 'node:crypto';
import path from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import type { Config } from './config.js';
import type { ConnectionEntry, ConnectionManager } from './connection-manager.js';
import { AppError, toToolError } from './errors.js';
import { normalizeLocalPath } from './safe-path.js';
import {
  directoryChain, localBatchFs, remoteBatchFs, validBatchName,
  type BatchFs, type Entry as BatchEntry, type NamedEntry,
} from './sftp-batch-fs.js';
import {
  assertRemotePath, isResumableCheckpoint,
  type SftpService, type SourceVersion, type TransferCheckpoint, type TransferResult,
} from './sftp.js';
import type { Direction, TransferManager } from './transfer-manager.js';

const MAX_BATCHES = 16;
const MAX_FILES = 1_000;
const MAX_ENTRIES = 5_000;
const MAX_DEPTH = 32;
const PLAN_TIMEOUT_MS = 25_000;
const RETAIN_MS = 60 * 60 * 1_000;

type ItemState = 'pending' | 'running' | 'completed' | 'skipped' | 'failed' | 'interrupted' | 'unknown';
type BatchState = 'planned' | 'running' | 'cancelling' | 'completed' | 'completed_with_errors' | 'cancelled';

export interface BatchOptions {
  connectionId: string;
  direction: Direction;
  localRoot: string;
  remoteRoot: string;
  remotePathStyle: 'posix' | 'windows';
  include?: string;
  recursive: boolean;
  overwrite: boolean;
  verifyAfterWrite: boolean;
  allowNonAtomicNoOverwrite: boolean;
}

interface BatchItem {
  relativePath: string;
  parts: string[];
  version: SourceVersion;
  state: ItemState;
  reason?: string;
  checkpoint: TransferCheckpoint;
  result?: TransferResult;
  error?: ReturnType<typeof toToolError>;
}

interface Batch {
  id: string;
  options: BatchOptions;
  identity: string;
  items: BatchItem[];
  ignored: number;
  state: BatchState;
  touched: number;
  controller?: AbortController;
  completion?: Promise<void>;
  activeTransferId?: string;
  discarding?: boolean;
}

const endpoint = (entry: ConnectionEntry) => JSON.stringify([entry.host, entry.port, entry.username, entry.serverFingerprint]);

export class SftpBatches {
  private readonly batches = new Map<string, Batch>();
  private planning = 0;
  private stopping = false;
  private readonly stop = new AbortController();

  constructor(
    private readonly config: Config,
    private readonly connections: ConnectionManager,
    private readonly sftp: SftpService,
    private readonly transfers: TransferManager,
  ) {}

  async plan(input: BatchOptions, requestSignal: AbortSignal) {
    this.prune();
    if (this.stopping) throw new AppError('TRANSFER_CANCELLED', 'Server is shutting down');
    if (this.batches.size + this.planning >= MAX_BATCHES) {
      throw new AppError('LIMIT_EXCEEDED', 'Batch limit reached. Discard an old batch to free space.');
    }
    const identity = endpoint(this.connections.get(input.connectionId));
    const options = {
      ...input,
      localRoot: normalizeLocalPath(input.localRoot),
      remoteRoot: assertRemotePath(input.remoteRoot, input.remotePathStyle).replace(/\/+$/, '') || '/',
    };
    if (input.remotePathStyle === 'windows' && /^\/[a-z]:$/i.test(options.remoteRoot)) options.remoteRoot += '/';
    const batch: Batch = {
      id: `b_${crypto.randomUUID()}`, identity, options,
      items: [], ignored: 0, state: 'planned', touched: Date.now(),
    };
    this.planning += 1;
    try {
      await this.withRemote(options.connectionId, requestSignal, (remote, signal) => this.scan(batch, remote, signal));
      this.batches.set(batch.id, batch);
      return this.status(batch.id, 0, 20);
    } finally { this.planning -= 1; }
  }

  private async scan(batch: Batch, remote: BatchFs, signal: AbortSignal): Promise<void> {
    const { options } = batch;
    const upload = options.direction === 'upload';
    const source = upload ? localBatchFs : remote;
    const target = upload ? remote : localBatchFs;
    const sourceRoot = upload ? options.localRoot : options.remoteRoot;
    const targetRoot = upload ? options.remoteRoot : options.localRoot;
    const windowsTarget = upload ? options.remotePathStyle === 'windows' : process.platform === 'win32';
    const windowsSource = upload ? process.platform === 'win32' : options.remotePathStyle === 'windows';
    await directoryChain(source, sourceRoot, []);
    await directoryChain(target, targetRoot, []);
    let scanned = 0;
    const walk = async (parts: string[], targetDirectoryExists: boolean): Promise<void> => {
      if (parts.length >= MAX_DEPTH) throw new AppError('LIMIT_EXCEEDED', 'Batch directory depth limit exceeded');
      const folded = new Set<string>();
      const entries: NamedEntry[] = [];
      for await (const item of source.names(source.join(sourceRoot, ...parts))) {
        signal.throwIfAborted();
        if (++scanned > MAX_ENTRIES) throw new AppError('LIMIT_EXCEEDED', 'Batch scan exceeded 5000 directory entries');
        entries.push(item);
      }
      entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
      // One target directory listing replaces a stat per child when the
      // filesystem can provide it; unreliable attrs still fall back to stat.
      const targetIndex = targetDirectoryExists && target.index && entries.length > 0
        ? await target.index(target.join(targetRoot, ...parts), MAX_ENTRIES)
        : undefined;
      const targetEntries = targetIndex?.entries;
      // Windows 大小写不敏感目标需按小写折叠查找目录索引；若遇大小写冲突则回退 stat。
      let targetFolded: Map<string, { entry: BatchEntry | undefined; ambiguous: boolean }> | undefined;
      if (targetEntries && windowsTarget) {
        targetFolded = new Map();
        for (const [targetName, targetEntry] of targetEntries) {
          const key = targetName.toLowerCase();
          const prev = targetFolded.get(key);
          if (!prev) targetFolded.set(key, { entry: targetEntry, ambiguous: false });
          else {
            prev.ambiguous = true;
            prev.entry = undefined;
          }
        }
      }
      for (const item of entries) {
        signal.throwIfAborted();
        const name = item.name;
        if (!validBatchName(name, windowsTarget || windowsSource)) {
          batch.ignored += 1;
          continue;
        }
        const child = [...parts, name];
        const relativePath = child.join('/');
        const entry = item.entry ?? await source.stat(source.join(sourceRoot, ...child));
        if (!entry || entry.kind === 'other') {
          batch.ignored += 1;
          continue;
        }
        const selected = entry.kind === 'directory' ? options.recursive
          : !options.include || path.posix.matchesGlob(relativePath, options.include);
        if (!selected) continue;
        const foldedName = windowsTarget ? name.toLowerCase() : name;
        if (folded.has(foldedName)) throw new AppError('INVALID_ARGUMENT', 'Batch source names collide on the destination filesystem');
        folded.add(foldedName);
        let existing: BatchEntry | undefined;
        if (targetEntries) {
          // A present-but-unreliable value, or a missing key after the index was
          // truncated, falls back to lstat.
          if (targetFolded) {
            const hit = targetFolded.get(foldedName);
            if (hit) {
              existing = !hit.ambiguous && hit.entry ? hit.entry : await target.stat(target.join(targetRoot, ...child));
            } else if (targetIndex?.truncated) {
              existing = await target.stat(target.join(targetRoot, ...child));
            }
          } else if (targetEntries.has(name)) {
            existing = targetEntries.get(name) ?? await target.stat(target.join(targetRoot, ...child));
          } else if (targetIndex?.truncated) {
            existing = await target.stat(target.join(targetRoot, ...child));
          }
        } else if (targetDirectoryExists) {
          existing = await target.stat(target.join(targetRoot, ...child));
        }
        if (entry.kind === 'directory') {
          if (existing && existing.kind !== 'directory') {
            throw new AppError('INVALID_ARGUMENT', 'Batch destination contains a conflicting directory path');
          }
          await walk(child, Boolean(existing));
        } else if (entry.kind === 'file') {
          if (batch.items.length >= MAX_FILES) throw new AppError('LIMIT_EXCEEDED', 'Batch exceeds 1000 selected files');
          if (!Number.isSafeInteger(entry.version.size) || entry.version.size < 0 || !Number.isFinite(entry.version.mtime)) {
            throw new AppError('SFTP_UNSUPPORTED', 'Source size or modification time is unavailable');
          }
          const skip = existing && (existing.kind !== 'file' || !options.overwrite);
          batch.items.push({ relativePath, parts: child, version: entry.version, state: skip ? 'skipped' : 'pending',
            ...(skip ? { reason: existing?.kind === 'file' ? 'TARGET_EXISTS' : 'TARGET_TYPE_CONFLICT' } : {}),
            checkpoint: { resumedBytes: 0 },
          });
        }
      }
    };
    await walk([], true);
  }

  start(id: string, retry: boolean, restart: boolean, connectionId?: string) {
    const batch = this.get(id);
    if (this.stopping) throw new AppError('TRANSFER_CANCELLED', 'Server is shutting down');
    if (batch.controller || batch.discarding) throw new AppError('INVALID_ARGUMENT', 'Batch is busy');
    if (retry ? batch.state === 'planned' : batch.state !== 'planned') {
      throw new AppError('INVALID_ARGUMENT', retry ? 'Start the batch before retrying' : 'Use sftp_batch_retry for an existing run');
    }
    const nextConnection = connectionId ?? batch.options.connectionId;
    this.checkIdentity(batch, nextConnection);
    const items = batch.items.filter((item) => item.state === 'pending' ||
      (retry && (
        ((item.state === 'failed' || item.state === 'interrupted' || item.state === 'unknown') &&
          item.error?.code !== 'SOURCE_CHANGED') ||
        // A confirmed publish may still have a leftover temp file. Retrying such
        // an item only removes that file and never rewrites the target.
        (item.state === 'completed' && item.checkpoint.partial !== undefined &&
          !isResumableCheckpoint(item.checkpoint.partial))
      )))
    if (retry && items.length === 0) throw new AppError('INVALID_ARGUMENT', 'Batch has no retryable items');
    batch.options.connectionId = nextConnection;
    batch.state = 'running';
    batch.touched = Date.now();
    const controller = new AbortController();
    batch.controller = controller;
    batch.completion = this.run(batch, items, restart, controller.signal);
    return this.status(id, 0, 10);
  }

  private async run(batch: Batch, items: BatchItem[], restart: boolean, signal: AbortSignal): Promise<void> {
    try {
      for (const item of items) {
        if (signal.aborted) break;
        const cleanupOnly = item.checkpoint.partial !== undefined && !isResumableCheckpoint(item.checkpoint.partial);
        // Confirmed publishes remain completed even if their temporary file
        // needs multiple cleanup attempts, including with restart=true.
        if (cleanupOnly) {
          try {
            await this.removePartial(batch, item, signal);
            item.checkpoint.resumedBytes = 0;
            delete item.error;
          } catch (error) {
            item.error = toToolError(error);
            if (item.state !== 'completed') item.state = 'interrupted';
            if (['CONNECTION_LOST', 'CONNECTION_NOT_FOUND'].includes(item.error.code)) break;
            continue;
          }
          // A completed item already has a content outcome; only its leftover temp
          // needed cleanup. Anything else continues from zero in this run.
          if (item.state === 'completed') continue;
          item.state = 'pending';
          delete item.error;
        }
        let job: ReturnType<TransferManager['start']> | undefined;
        let progress: Parameters<SftpService['transfer']>[2] | undefined;
        try {
          const waitUntil = Date.now() + this.config.transferTimeoutMs + 30_000;
          while (!job) {
            signal.throwIfAborted();
            this.checkIdentity(batch, batch.options.connectionId);
            try {
              job = this.transfers.start(batch.options.connectionId, batch.options.direction, async (current, fileSignal, abort) => {
                progress = current;
                if (restart) await this.removePartial(batch, item, fileSignal);
                await this.prepareParents(batch, item, fileSignal);
                const { options } = batch;
                const localPath = localBatchFs.join(options.localRoot, ...item.parts);
                const remotePath = options.remoteRoot.replace(/\/$/, '') + '/' + item.relativePath;
                return this.sftp.transfer(options.direction, {
                  connectionId: options.connectionId, localPath, remotePath, overwrite: options.overwrite,
                  verifyAfterWrite: options.verifyAfterWrite, allowNonAtomicNoOverwrite: options.allowNonAtomicNoOverwrite, sourceVersion: item.version, checkpoint: item.checkpoint,
                }, current, fileSignal, abort);
              });
            } catch (error) {
              if (!(error instanceof AppError) || error.code !== 'LIMIT_EXCEEDED' || Date.now() >= waitUntil) throw error;
              await delay(100, undefined, { signal });
            }
          }
          item.state = 'running';
          delete item.error;
          item.checkpoint.resumedBytes = 0;
          batch.activeTransferId = job.status.transferId;
          item.result = await job.completion;
          item.state = 'completed';
        } catch (error) {
          if (signal.aborted && !job) break;
          item.error = toToolError(error);
          if (progress?.targetState === 'unknown' || progress?.targetState === 'published') item.state = 'unknown';
          else if (item.error.code === 'FILE_EXISTS' && !batch.options.overwrite) {
            item.state = 'skipped';
            item.reason = 'TARGET_EXISTS';
          } else if (signal.aborted || item.checkpoint.partial || ['TRANSFER_CANCELLED', 'TRANSFER_TIMEOUT', 'CONNECTION_LOST'].includes(item.error.code)) {
            item.state = 'interrupted';
          } else item.state = 'failed';
          if (['CONNECTION_LOST', 'CONNECTION_NOT_FOUND'].includes(item.error.code)) break;
        } finally { delete batch.activeTransferId; }
      }
    } finally {
      batch.state = signal.aborted ? 'cancelled' : batch.items.some((item) => !['completed', 'skipped'].includes(item.state))
        ? 'completed_with_errors' : 'completed';
      batch.touched = Date.now();
      delete batch.controller;
      delete batch.completion;
    }
  }

  private async prepareParents(batch: Batch, item: BatchItem, requestSignal: AbortSignal) {
    const { options } = batch;
    const parent = item.parts.slice(0, -1);
    await this.withRemote(options.connectionId, requestSignal, async (remote) => {
      if (options.direction === 'upload') {
        if (!(await directoryChain(localBatchFs, options.localRoot, parent))) throw new AppError('SOURCE_CHANGED', 'Batch source parent changed');
        await directoryChain(remote, options.remoteRoot, parent, true);
      } else {
        if (!(await directoryChain(remote, options.remoteRoot, parent))) throw new AppError('SOURCE_CHANGED', 'Batch source parent changed');
        await directoryChain(localBatchFs, options.localRoot, parent, true);
      }
    });
  }

  status(id: string, offset: number, pageSize: number) {
    const batch = this.get(id);
    const counts: Record<ItemState, number> = { pending: 0, running: 0, completed: 0, skipped: 0, failed: 0, interrupted: 0, unknown: 0 };
    let totalBytes = 0;
    for (const item of batch.items) {
      counts[item.state] += 1;
      if (item.state !== 'skipped') totalBytes += item.version.size;
    }
    return {
      batchId: id, connectionId: batch.options.connectionId, state: batch.state, direction: batch.options.direction,
      localRoot: batch.options.localRoot, remoteRoot: batch.options.remoteRoot, overwrite: batch.options.overwrite,
      ignored: batch.ignored, totalFiles: batch.items.length, totalBytes, counts,
      activeTransferId: batch.activeTransferId ?? null,
      nextOffset: offset + pageSize < batch.items.length ? offset + pageSize : null,
      files: batch.items.slice(offset, offset + pageSize).map((item) => ({
        relativePath: item.relativePath, size: item.version.size,
        mtime: new Date(item.version.mtime * (item.version.localIdentity ? 1 : 1_000)).toISOString(),
        state: item.state, reason: item.reason, checkpointBytes: item.checkpoint.partial?.bytes ?? 0,
        checkpointKind: item.checkpoint.partial === undefined ? null
          : isResumableCheckpoint(item.checkpoint.partial) ? 'resumable' : 'cleanup',
        partialRetained: item.checkpoint.partial !== undefined, resumedBytes: item.checkpoint.resumedBytes,
        sha256: item.result?.sha256, error: item.error,
      })),
    };
  }

  cancel(id: string) {
    const batch = this.get(id);
    if (batch.controller) {
      batch.state = 'cancelling';
      batch.controller.abort(new AppError('TRANSFER_CANCELLED', 'Batch cancelled'));
      if (batch.activeTransferId) { try { this.transfers.cancel(batch.activeTransferId); } catch { /* job may be completing */ } }
    }
    return this.status(id, 0, 10);
  }

  async discard(id: string, connectionId: string | undefined, signal: AbortSignal, force = false) {
    const batch = this.get(id);
    if (batch.controller || batch.discarding) throw new AppError('INVALID_ARGUMENT', 'Wait for the batch to finish before discarding it');
    let remoteCleanupAvailable = true;
    if (batch.options.direction === 'upload' && batch.items.some((item) => item.checkpoint.partial)) {
      const cleanupConnection = connectionId ?? batch.options.connectionId;
      try {
        this.checkIdentity(batch, cleanupConnection);
        batch.options.connectionId = cleanupConnection;
      } catch (error) {
        if (!force || (error instanceof AppError && error.code === 'INVALID_ARGUMENT')) throw error;
        remoteCleanupAvailable = false;
      }
    }
    batch.discarding = true;
    let uncleanedPartials = 0;
    try {
      for (const item of batch.items) {
        if (!item.checkpoint.partial) continue;
        if (batch.options.direction === 'upload' && !remoteCleanupAvailable) {
          uncleanedPartials += 1;
          continue;
        }
        try {
          await this.removePartial(batch, item, signal);
        } catch (error) {
          if (!force) throw error;
          uncleanedPartials += 1;
        }
      }
      this.batches.delete(id);
      return {
        batchId: id,
        discarded: true,
        ...(uncleanedPartials > 0 ? { uncleanedPartials } : {}),
      };
    } finally { delete batch.discarding; }
  }

  private async removePartial(batch: Batch, item: BatchItem, signal: AbortSignal) {
    if (!item.checkpoint.partial) return;
    signal.throwIfAborted();
    const { options } = batch;
    const filename = item.checkpoint.partial.path;
    const parent = item.parts.slice(0, -1);
    if (options.direction === 'upload') {
      await this.withRemote(options.connectionId, signal, async (remote) => {
        if (await directoryChain(remote, options.remoteRoot, parent)) await remote.unlink(filename);
      });
    } else if (await directoryChain(localBatchFs, options.localRoot, parent)) await localBatchFs.unlink(filename);
    delete item.checkpoint.partial;
  }

  async shutdown() {
    this.stopping = true;
    this.stop.abort(new AppError('TRANSFER_CANCELLED', 'Server is shutting down'));
    const active = [...this.batches.values()].filter((batch) => batch.controller);
    const completions = active.map((batch) => batch.completion);
    for (const batch of active) this.cancel(batch.id);
    await Promise.allSettled(completions);
    // Checkpoints are process-scoped. Cleanup on graceful shutdown where the destination is reachable.
    const cleanupSignal = AbortSignal.timeout(2_000);
    await Promise.allSettled([...this.batches.values()].map((batch) => this.discard(batch.id, undefined, cleanupSignal)));
  }

  private async withRemote<T>(connectionId: string, requestSignal: AbortSignal, run: (remote: BatchFs, signal: AbortSignal) => Promise<T>): Promise<T> {
    const channel = new AbortController();
    const signal = AbortSignal.any([requestSignal, channel.signal, AbortSignal.timeout(PLAN_TIMEOUT_MS)]);
    const { sftp, close } = await this.connections.openTransferSftp(connectionId, signal);
    const onClose = () => channel.abort(new AppError('CONNECTION_LOST', 'Batch SFTP channel closed'));
    sftp.once('close', onClose);
    sftp.on('error', onClose);
    try { return await run(remoteBatchFs(sftp, signal), signal); }
    catch (error) {
      if (signal.aborted) {
        if ((signal.reason as Error)?.name === 'TimeoutError') throw new AppError('TRANSFER_TIMEOUT', 'Batch directory operation timed out');
        throw signal.reason;
      }
      if (error instanceof AppError) throw error;
      throw new AppError('TRANSFER_FAILED', 'Batch directory operation failed', { cause: error });
    } finally {
      sftp.removeListener('close', onClose);
      close();
    }
  }

  private checkIdentity(batch: Batch, connectionId: string) {
    if (endpoint(this.connections.get(connectionId)) !== batch.identity) {
      throw new AppError('INVALID_ARGUMENT', 'Batch connection must use the same host, port, user and host key as the preview');
    }
  }

  private get(id: string): Batch {
    this.prune();
    const batch = this.batches.get(id);
    if (!batch) throw new AppError('BATCH_NOT_FOUND', 'Batch ID does not exist or has expired');
    return batch;
  }

  private prune() {
    const cutoff = Date.now() - RETAIN_MS;
    for (const [id, batch] of this.batches) {
      if (batch.touched < cutoff && !batch.controller && !batch.discarding && !batch.items.some((item) => item.checkpoint.partial)) {
        this.batches.delete(id);
      }
    }
  }
}

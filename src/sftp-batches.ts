import crypto from 'node:crypto';
import path from 'node:path';
import type { Config } from './config.js';
import type { ConnectionEntry, ConnectionManager } from './connection-manager.js';
import { AppError, toToolError } from './errors.js';
import type { Logger } from './logger.js';
import { assertRemotePathAllowed } from './policy.js';
import { assertLocalPathAllowed, normalizeLocalPath } from './safe-path.js';
import {
  directoryChain, localBatchFs, remoteBatchFs, validBatchName,
  type BatchFs, type Entry as BatchEntry, type NamedEntry,
} from './sftp-batch-fs.js';
import {
  assertRemotePath, assertRemoteRealPathAllowed, hashLocalFile, hashRemoteFile, isResumableCheckpoint,
  localSourceVersion,
  type SftpService, type SourceVersion, type TransferCheckpoint, type TransferResult,
} from './sftp.js';
import fsPromises from 'node:fs/promises';
import type { Direction, TransferManager } from './transfer-manager.js';
import { sftpBatchUnifiedSemantics } from './tool-helpers.js';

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

export interface UnknownTargetVerification {
  checkedAt: string;
  exists: boolean;
  targetSize?: number;
  targetSha256?: string;
  expectedSha256?: string;
  matched: boolean;
  reason: string;
  /** 服务端生成的随机一次性核验凭据，严格绑定 batchId、relativePath、目标身份及本次核验版本。 */
  token: string;
  /** 观测到的目标内容指纹（missing / type:<kind> / file:<size>:<sha256>），用于发布前实时漂移校验。 */
  contentDigest: string;
  batchId: string;
  relativePath: string;
  targetIdentity: string;
  /** 凭据一旦消费或被重新核验替换即永久失效。 */
  consumed: boolean;
}

export type ConfirmUnknownFileInput =
  | string
  | { relativePath: string; verificationToken: string };

interface ConfirmedUnknownGrant {
  token: string;
  expectedDigest: string;
}

interface BatchItem {
  relativePath: string;
  parts: string[];
  version: SourceVersion;
  state: ItemState;
  reason?: string;
  checkpoint: TransferCheckpoint;
  expectedSha256?: string;
  unknownVerification?: UnknownTargetVerification;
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
  createdAt: number;
  runStartedAt: number | null;
  endedAt: number | null;
  touched: number;
  controller?: AbortController;
  completion?: Promise<void>;
  activeTransferId?: string;
  discarding?: boolean;
  listeners: Set<() => void>;
}

const endpoint = (entry: ConnectionEntry) => JSON.stringify(
  entry.identityChain ?? [[entry.host, entry.port, entry.username, entry.serverFingerprint]],
);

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
    private readonly logger?: Logger,
  ) {}

  async plan(input: BatchOptions, requestSignal: AbortSignal) {
    this.prune();
    if (this.stopping) throw new AppError('TRANSFER_CANCELLED', 'Server is shutting down');
    // Reserve capacity without deleting a valid manifest for an invalid or cancelled plan.
    if (this.batches.size + this.planning >= MAX_BATCHES &&
        this.planning + this.batches.size - this.evictable().length >= MAX_BATCHES) throw this.capacityError();
    const identity = endpoint(this.connections.get(input.connectionId));
    const options = {
      ...input,
      localRoot: normalizeLocalPath(input.localRoot),
      remoteRoot: assertRemotePath(input.remoteRoot, input.remotePathStyle).replace(/\/+$/, '') || '/',
    };
    if (input.remotePathStyle === 'windows' && /^\/[a-z]:$/i.test(options.remoteRoot)) options.remoteRoot += '/';
    assertLocalPathAllowed(options.localRoot, this.config.localRoots);
    assertRemotePathAllowed(options.remoteRoot, this.config.remoteRoots, options.remotePathStyle);
    const now = Date.now();
    const batch: Batch = {
      id: `b_${crypto.randomUUID()}`, identity, options,
      items: [], ignored: 0, state: 'planned',
      createdAt: now, runStartedAt: null, endedAt: null, touched: now,
      listeners: new Set(),
    };
    this.planning += 1;
    try {
      await this.withRemote(options.connectionId, requestSignal, async (remote, signal, sftp) => {
        await assertRemoteRealPathAllowed(sftp, options.remoteRoot, this.config.remoteRoots, options.remotePathStyle, signal);
        await this.scan(batch, remote, signal);
      });
      requestSignal.throwIfAborted();
      if (this.stopping) throw new AppError('TRANSFER_CANCELLED', 'Server is shutting down');
      if (this.batches.size >= MAX_BATCHES) {
        const victim = this.evictable().sort((a, b) => a.touched - b.touched)[0];
        if (!victim) throw this.capacityError();
        this.batches.delete(victim.id);
      }
      this.batches.set(batch.id, batch);
      this.logger?.info('sftp.batch.planned', { batchId: batch.id, connection: options.connectionId, direction: options.direction });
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

  runOrRetry(id: string, restart: boolean, connectionId?: string, confirmUnknownFiles?: ConfirmUnknownFileInput[]) {
    const batch = this.get(id);
    return this.start(id, batch.state !== 'planned', restart, connectionId, confirmUnknownFiles);
  }

  list(activeOnly = false, connectionId?: string) {
    this.prune();
    return [...this.batches.values()]
      .filter((batch) => {
        if (activeOnly && !(batch.state === 'running' || batch.state === 'cancelling' || batch.state === 'planned')) return false;
        if (connectionId !== undefined && batch.options.connectionId !== connectionId) return false;
        return true;
      })
      .reverse()
      .map((batch) => this.describe(batch, 0, 0, false));
  }

  activeCountFor(connectionId: string): number {
    let count = 0;
    for (const batch of this.batches.values()) {
      if ((batch.state === 'running' || batch.state === 'cancelling') && batch.options.connectionId === connectionId) {
        count += 1;
      }
    }
    return count;
  }

  private async waitForUpdate(batch: Batch, waitMs: number, signal?: AbortSignal): Promise<void> {
    if (waitMs <= 0 || !batch.controller || signal?.aborted) return;
    await new Promise<void>((resolve) => {
      let settled = false;
      let timer: NodeJS.Timeout | undefined;
      const done = (): void => {
        if (settled) return;
        settled = true;
        if (timer) clearTimeout(timer);
        batch.listeners.delete(done);
        signal?.removeEventListener('abort', done);
        resolve();
      };
      batch.listeners.add(done);
      signal?.addEventListener('abort', done, { once: true });
      timer = setTimeout(done, waitMs);
      timer.unref?.();
      if (!batch.controller) done();
    });
  }

  private notifyBatch(batch: Batch): void {
    for (const listener of [...batch.listeners]) listener();
  }

  start(id: string, retry: boolean, restart: boolean, connectionId?: string, confirmUnknownFiles?: ConfirmUnknownFileInput[]) {
    const batch = this.get(id);
    if (this.stopping) throw new AppError('TRANSFER_CANCELLED', 'Server is shutting down');
    if (batch.controller || batch.discarding) throw new AppError('INVALID_ARGUMENT', 'Batch is busy');
    if (retry ? batch.state === 'planned' : batch.state !== 'planned') {
      throw new AppError('INVALID_ARGUMENT', retry ? 'Start the batch before retrying' : 'Use sftp_batch_retry for an existing run');
    }
    const nextConnection = connectionId ?? batch.options.connectionId;
    this.checkIdentity(batch, nextConnection);
    const confirmedUnknown = new Map<string, ConfirmedUnknownGrant>();
    const pendingConsume: UnknownTargetVerification[] = [];
    if (confirmUnknownFiles !== undefined && confirmUnknownFiles.length > 0) {
      if (!retry) {
        throw new AppError('INVALID_ARGUMENT', 'confirmUnknownFiles is only valid when retrying an existing batch');
      }
      const itemsByPath = new Map(batch.items.map((item) => [item.relativePath, item]));
      for (const rawEntry of confirmUnknownFiles) {
        let rel: string;
        let explicitToken: string | undefined;
        if (typeof rawEntry === 'string') {
          // 仅接受 "relativePath@verificationToken"（含服务端签发的 vt_ 凭据），禁止仅凭文件名确认覆盖。
          const atIdx = rawEntry.lastIndexOf('@');
          const hasToken = atIdx > 0 && !itemsByPath.has(rawEntry) && itemsByPath.has(rawEntry.slice(0, atIdx));
          rel = hasToken ? rawEntry.slice(0, atIdx) : rawEntry;
          explicitToken = hasToken ? rawEntry.slice(atIdx + 1) : undefined;
        } else {
          rel = rawEntry.relativePath;
          explicitToken = rawEntry.verificationToken;
        }
        const targetItem = itemsByPath.get(rel);
        if (!targetItem) {
          throw new AppError('INVALID_ARGUMENT', `confirmUnknownFiles contains unknown file path: ${rel}`);
        }
        if (targetItem.state !== 'unknown') {
          throw new AppError('INVALID_ARGUMENT', `confirmUnknownFiles may only reference items in unknown state: ${rel} (state=${targetItem.state})`);
        }
        if (!explicitToken || explicitToken.trim() === '') {
          throw new AppError(
            'RETRY_NOT_ALLOWED',
            `confirmUnknownFiles 必须为 ${rel} 提供服务端返回的最新 verificationToken（禁止仅凭文件名确认覆盖）`,
            {
              hint: '先执行普通重试完成目标核验并查询批次状态，再传入 { relativePath, verificationToken }。',
            },
          );
        }
        const saved = targetItem.unknownVerification;
        if (!saved) {
          throw new AppError(
            'RETRY_NOT_ALLOWED',
            `目标文件 ${rel} 尚未完成核验，禁止直接确认覆盖；请先执行普通重试完成核验后获取 verificationToken`,
            {
              hint: '先不带 confirmUnknownFiles 执行重试，再查询状态获取最新 verificationToken。',
            },
          );
        }
        if (
          saved.consumed ||
          saved.batchId !== batch.id ||
          saved.relativePath !== targetItem.relativePath ||
          saved.targetIdentity !== batch.identity ||
          saved.token !== explicitToken
        ) {
          throw new AppError(
            'RETRY_NOT_ALLOWED',
            `目标文件 ${rel} 的 verificationToken 无效、已失效或不匹配当前批次/文件，拒绝覆盖`,
            {
              hint: '确认令牌为单次有效且严格绑定批次与文件；请先重新核验并查询最新状态获取新的 verificationToken。',
            },
          );
        }
        pendingConsume.push(saved);
        confirmedUnknown.set(rel, { token: explicitToken, expectedDigest: saved.contentDigest });
      }
    }
    const items = batch.items.filter((item) => item.state === 'pending' ||
      (retry && (
        ((item.state === 'failed' || item.state === 'interrupted') &&
          item.error?.code !== 'SOURCE_CHANGED') ||
        // unknown 项不会被默认重传；仅作独立核验（匹配则恢复 completed），只有携带有效绑定令牌才允许重传。
        item.state === 'unknown' ||
        // A confirmed publish may still have a leftover temp file. Retrying such
        // an item only removes that file and never rewrites the target.
        (item.state === 'completed' && item.checkpoint.partial !== undefined &&
          !isResumableCheckpoint(item.checkpoint.partial))
      )));
    if (retry && items.length === 0) throw new AppError('INVALID_ARGUMENT', 'Batch has no retryable items');
    // 全部前置校验通过后立即原子消费本次一次性确认令牌，防止并发/重复提交复用同一令牌。
    for (const saved of pendingConsume) saved.consumed = true;
    const now = Date.now();
    batch.options.connectionId = nextConnection;
    batch.state = 'running';
    batch.runStartedAt = now;
    batch.endedAt = null;
    batch.touched = now;
    const controller = new AbortController();
    batch.controller = controller;
    this.logger?.info('sftp.batch.started', { batchId: batch.id, connection: nextConnection, retry });
    batch.completion = this.run(batch, items, restart, controller.signal, confirmedUnknown);
    return this.status(id, 0, 10);
  }

  private async verifyUnknownWithHandle(
    batch: Batch,
    item: BatchItem,
    signal: AbortSignal,
    reuseRemote?: { remote: BatchFs; sftp: import('ssh2').SFTPWrapper },
  ): Promise<UnknownTargetVerification> {
    const { options } = batch;
    const upload = options.direction === 'upload';
    const localPath = localBatchFs.join(options.localRoot, ...item.parts);
    const remotePath = options.remoteRoot.replace(/\/$/, '') + '/' + item.relativePath;
    let expectedSha256 = item.expectedSha256;
    if (!expectedSha256 && upload) {
      try {
        const srcStats = await fsPromises.lstat(localPath);
        if (srcStats.isFile()) {
          const srcVersion = localSourceVersion(srcStats as unknown as import('node:fs').Stats);
          if (srcVersion.size === item.version.size && srcVersion.mtime === item.version.mtime &&
            srcVersion.localIdentity === item.version.localIdentity) {
            expectedSha256 = await hashLocalFile(localPath, signal);
            item.expectedSha256 = expectedSha256;
          }
        }
      } catch {
        // 源文件不可用或变更时保持 expectedSha256 为空，稍后无法按哈希自动判等
      }
    }
    const checkedAt = new Date().toISOString();
    const issueToken = (): string => `vt_${crypto.randomBytes(16).toString('hex')}`;
    const baseMeta = {
      checkedAt,
      batchId: batch.id,
      relativePath: item.relativePath,
      targetIdentity: batch.identity,
      consumed: false,
    };

    const verifyRemoteTarget = async (
      remote: BatchFs,
      sftpSignal: AbortSignal,
      sftp: import('ssh2').SFTPWrapper,
    ): Promise<UnknownTargetVerification> => {
      await assertRemoteRealPathAllowed(sftp, options.remoteRoot, this.config.remoteRoots, options.remotePathStyle, sftpSignal);
      await assertRemoteRealPathAllowed(sftp, remotePath, this.config.remoteRoots, options.remotePathStyle, sftpSignal);
      const entry = await remote.stat(remotePath);
      if (!entry) {
        return {
          ...baseMeta,
          exists: false,
          ...(expectedSha256 ? { expectedSha256 } : {}),
          matched: false,
          reason: 'TARGET_MISSING',
          token: issueToken(),
          contentDigest: 'missing',
        };
      }
      if (entry.kind !== 'file') {
        return {
          ...baseMeta,
          exists: true,
          ...(expectedSha256 ? { expectedSha256 } : {}),
          matched: false,
          reason: 'TARGET_TYPE_CONFLICT',
          token: issueToken(),
          contentDigest: `type:${entry.kind}`,
        };
      }
      const targetSize = entry.version.size;
      // 任何大小的常规目标文件均强制流式计算完整 SHA-256（按文件大小动态调节并发，小文件避免无效预取，大文件保持流水线并发）。
      const targetSha256 = await hashRemoteFile(sftp, remotePath, sftpSignal, targetSize);
      const matched = targetSize === item.version.size && expectedSha256 !== undefined && targetSha256 === expectedSha256;
      const reason = matched
        ? 'TARGET_MATCHED'
        : targetSize !== item.version.size
          ? 'TARGET_SIZE_DIFFERS'
          : expectedSha256 === undefined
            ? 'EXPECTED_HASH_UNAVAILABLE'
            : 'TARGET_HASH_DIFFERS';
      return {
        ...baseMeta,
        exists: true,
        targetSize,
        targetSha256,
        ...(expectedSha256 ? { expectedSha256 } : {}),
        matched,
        reason,
        token: issueToken(),
        contentDigest: `file:${targetSize}:${targetSha256}`,
      };
    };

    if (upload) {
      if (reuseRemote) {
        return verifyRemoteTarget(reuseRemote.remote, signal, reuseRemote.sftp);
      }
      const verifyTimeoutMs = Math.max(PLAN_TIMEOUT_MS, this.config.transferTimeoutMs);
      return this.withRemote(options.connectionId, signal, verifyRemoteTarget, verifyTimeoutMs);
    }

    assertLocalPathAllowed(options.localRoot, this.config.localRoots);
    assertLocalPathAllowed(localPath, this.config.localRoots);
    const entry = await localBatchFs.stat(localPath);
    if (!entry) {
      return {
        ...baseMeta,
        exists: false,
        ...(expectedSha256 ? { expectedSha256 } : {}),
        matched: false,
        reason: 'TARGET_MISSING',
        token: issueToken(),
        contentDigest: 'missing',
      };
    }
    if (entry.kind !== 'file') {
      return {
        ...baseMeta,
        exists: true,
        ...(expectedSha256 ? { expectedSha256 } : {}),
        matched: false,
        reason: 'TARGET_TYPE_CONFLICT',
        token: issueToken(),
        contentDigest: `type:${entry.kind}`,
      };
    }
    const targetSize = entry.version.size;
    // 本地目标同样对任意大小流式计算完整 SHA-256，防止同大小同 mtime 漏检内容变更。
    const targetSha256 = await hashLocalFile(localPath, signal);
    const matched = targetSize === item.version.size && expectedSha256 !== undefined && targetSha256 === expectedSha256;
    const reason = matched
      ? 'TARGET_MATCHED'
      : targetSize !== item.version.size
        ? 'TARGET_SIZE_DIFFERS'
        : expectedSha256 === undefined
          ? 'EXPECTED_HASH_UNAVAILABLE'
          : 'TARGET_HASH_DIFFERS';
    return {
      ...baseMeta,
      exists: true,
      targetSize,
      targetSha256,
      ...(expectedSha256 ? { expectedSha256 } : {}),
      matched,
      reason,
      token: issueToken(),
      contentDigest: `file:${targetSize}:${targetSha256}`,
    };
  }

  private async run(
    batch: Batch,
    items: BatchItem[],
    restart: boolean,
    signal: AbortSignal,
    confirmedUnknown: ReadonlyMap<string, ConfirmedUnknownGrant> = new Map(),
  ): Promise<void> {
    try {
      for (const item of items) {
        if (signal.aborted) break;
        const wasUnknown = item.state === 'unknown';
        let confirmedOverwrite = false;
        let expectedTargetDigest: string | undefined;
        if (wasUnknown) {
          let verification: UnknownTargetVerification;
          try {
            verification = await this.verifyUnknownWithHandle(batch, item, signal);
          } catch (error) {
            // 无法可靠核验目标版本时：保持 unknown，使旧令牌失效，拒绝覆盖。
            if (item.unknownVerification) item.unknownVerification.consumed = true;
            item.error = toToolError(error);
            if (['CONNECTION_LOST', 'CONNECTION_NOT_FOUND'].includes(item.error.code)) break;
            continue;
          }
          if (verification.matched && verification.targetSha256) {
            item.unknownVerification = { ...verification, consumed: true };
            item.state = 'completed';
            delete item.error;
            if (item.checkpoint.partial && !isResumableCheckpoint(item.checkpoint.partial)) {
              try {
                await this.removePartial(batch, item, signal);
                item.checkpoint.resumedBytes = 0;
              } catch (error) {
                item.error = toToolError(error);
              }
            }
            const localPath = localBatchFs.join(batch.options.localRoot, ...item.parts);
            const remotePath = batch.options.remoteRoot.replace(/\/$/, '') + '/' + item.relativePath;
            item.result = {
              localPath,
              remotePath,
              bytes: item.version.size,
              sha256: verification.targetSha256,
              durationMs: 0,
              overwritten: batch.options.overwrite,
              atomicPublish: false,
              verified: true,
              expectedSha256Matched: true,
              tempCleaned: item.checkpoint.partial === undefined,
            };
            continue;
          }
          const grant = confirmedUnknown.get(item.relativePath);
          if (!grant) {
            // 普通重试或 restart=true 仅执行核验并签发最新令牌（旧令牌自动失效），绝不覆盖目标。
            item.unknownVerification = verification;
            item.error = {
              code: 'RETRY_NOT_ALLOWED',
              message: verification.exists
                ? `目标文件 ${item.relativePath} 状态未知且内容与预期不一致（${verification.reason}），禁止默认覆盖；核验后如需重传请携带最新 verificationToken 显式确认。`
                : `目标文件 ${item.relativePath} 发布结果未知且目标不存在，普通重试不自动重传；确认后请携带最新 verificationToken 显式重传。`,
              hint: `确认最新状态后传入 confirmUnknownFiles: [{ relativePath: "${item.relativePath}", verificationToken: "${verification.token}" }]。`,
            };
            continue;
          }
          if (grant.expectedDigest !== verification.contentDigest) {
            // 核验与确认期间目标文件内容发生了变化：签发新令牌、拒绝旧令牌、中止覆盖。
            item.unknownVerification = verification;
            item.error = {
              code: 'SOURCE_CHANGED',
              message: `目标文件 ${item.relativePath} 在核验后内容发生变化，已拒绝旧令牌并中止覆盖；请重新核对状态后使用新令牌确认。`,
              hint: `最新令牌为 ${verification.token}；请先查询批次状态核对 unknownVerification 后再决定是否重新确认。`,
            };
            continue;
          }
          // 实时核验一致：标记凭据已消费，并记住期望目标内容指纹用于发布前二次复核。
          item.unknownVerification = { ...verification, consumed: true };
          expectedTargetDigest = verification.contentDigest;
          confirmedOverwrite = verification.exists;
        }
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
            if (item.state !== 'completed' && item.state !== 'unknown') item.state = 'interrupted';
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
        const queueSignal = AbortSignal.any([signal, AbortSignal.timeout(this.config.transferTimeoutMs)]);
        try {
          while (!job) {
            await this.connections.waitForChannel(batch.options.connectionId, queueSignal);
            queueSignal.throwIfAborted();
            this.checkIdentity(batch, batch.options.connectionId);
            try {
              const effectiveOverwrite = batch.options.overwrite || confirmedOverwrite;
              const expectedDigest = expectedTargetDigest;
              job = this.transfers.start(batch.options.connectionId, batch.options.direction, async (current, fileSignal, abort) => {
                progress = current;
                if (restart) await this.removePartial(batch, item, fileSignal);
                const { options } = batch;
                const localPath = localBatchFs.join(options.localRoot, ...item.parts);
                const remotePath = options.remoteRoot.replace(/\/$/, '') + '/' + item.relativePath;
                return this.sftp.transfer(options.direction, {
                  connectionId: options.connectionId, localPath, remotePath, overwrite: effectiveOverwrite,
                  verifyAfterWrite: options.verifyAfterWrite, allowNonAtomicNoOverwrite: effectiveOverwrite ? false : options.allowNonAtomicNoOverwrite,
                  remotePathStyle: options.remotePathStyle, sourceVersion: item.version, checkpoint: item.checkpoint,
                  prepareParents: (sftp, prepareSignal) => this.prepareParents(batch, item, sftp, prepareSignal),
                  ...(expectedDigest !== undefined ? {
                    beforePublishCheck: async (sftp, publishSignal) => {
                      const live = await this.verifyUnknownWithHandle(
                        batch,
                        item,
                        publishSignal,
                        options.direction === 'upload'
                          ? { remote: remoteBatchFs(sftp, publishSignal), sftp }
                          : undefined,
                      );
                      if (live.contentDigest !== expectedDigest) {
                        item.unknownVerification = live;
                        throw new AppError(
                          'SOURCE_CHANGED',
                          `目标文件 ${item.relativePath} 在发布前发生变化，已中止覆盖并清理临时文件；请重新检查批次状态后再确认。`,
                          { hint: `最新令牌为 ${live.token}。` },
                        );
                      }
                    },
                  } : {}),
                }, current, fileSignal, abort);
              });
            } catch (error) {
              if (!(error instanceof AppError) || error.code !== 'LIMIT_EXCEEDED') throw error;
              await this.transfers.waitForSlot(queueSignal);
            }
          }
          item.state = 'running';
          delete item.error;
          item.checkpoint.resumedBytes = 0;
          batch.activeTransferId = job.status.transferId;
          item.result = await job.completion;
          item.expectedSha256 = item.result.sha256;
          delete item.unknownVerification;
          item.state = 'completed';
        } catch (error) {
          if (signal.aborted && !job) break;
          item.error = toToolError(!job && queueSignal.aborted
            ? new AppError('TRANSFER_TIMEOUT', '等待批次传输名额或 SSH 通道超时，请在资源释放后重试批次')
            : error);
          if (progress?.computedSha256) item.expectedSha256 = progress.computedSha256;
          if (progress?.targetState === 'unknown' || progress?.targetState === 'published' || wasUnknown) {
            item.state = 'unknown';
          } else if (item.error.code === 'FILE_EXISTS' && !batch.options.overwrite) {
            item.state = 'skipped';
            item.reason = 'TARGET_EXISTS';
          } else if (signal.aborted || item.checkpoint.partial || ['TRANSFER_CANCELLED', 'TRANSFER_TIMEOUT', 'CONNECTION_LOST'].includes(item.error.code)) {
            item.state = 'interrupted';
          } else item.state = 'failed';
          if (!job || ['CONNECTION_LOST', 'CONNECTION_NOT_FOUND'].includes(item.error.code)) break;
        } finally {
          delete batch.activeTransferId;
          this.notifyBatch(batch);
        }
      }
    } finally {
      const now = Date.now();
      batch.state = signal.aborted ? 'cancelled' : batch.items.some((item) => !['completed', 'skipped'].includes(item.state))
        ? 'completed_with_errors' : 'completed';
      batch.endedAt = now;
      batch.touched = now;
      delete batch.controller;
      delete batch.completion;
      const fields = { batchId: batch.id, connection: batch.options.connectionId, state: batch.state, durationMs: now - batch.runStartedAt! };
      if (batch.state === 'completed') this.logger?.info('sftp.batch.ended', fields);
      else this.logger?.warn('sftp.batch.ended', fields);
      this.notifyBatch(batch);
    }
  }

  private async prepareParents(batch: Batch, item: BatchItem, sftp: import('ssh2').SFTPWrapper, requestSignal: AbortSignal) {
    const { options } = batch;
    const parent = item.parts.slice(0, -1);
    const localParent = parent.length === 0 ? options.localRoot : localBatchFs.join(options.localRoot, ...parent);
    assertLocalPathAllowed(options.localRoot, this.config.localRoots);
    assertLocalPathAllowed(localParent, this.config.localRoots);
    const signal = AbortSignal.any([requestSignal, AbortSignal.timeout(PLAN_TIMEOUT_MS)]);
    const remote = remoteBatchFs(sftp, signal);
    try {
      const remoteParent = parent.length === 0 ? options.remoteRoot : remote.join(options.remoteRoot, ...parent);
      await assertRemoteRealPathAllowed(sftp, options.remoteRoot, this.config.remoteRoots, options.remotePathStyle, signal);
      await assertRemoteRealPathAllowed(sftp, remoteParent, this.config.remoteRoots, options.remotePathStyle, signal);
      if (options.direction === 'upload') {
        if (!(await directoryChain(localBatchFs, options.localRoot, parent))) throw new AppError('SOURCE_CHANGED', 'Batch source parent changed');
        await directoryChain(remote, options.remoteRoot, parent, true);
      } else {
        if (!(await directoryChain(remote, options.remoteRoot, parent))) throw new AppError('SOURCE_CHANGED', 'Batch source parent changed');
        await directoryChain(localBatchFs, options.localRoot, parent, true);
      }
      signal.throwIfAborted();
    } catch (error) {
      if (signal.reason?.name === 'TimeoutError') throw new AppError('TRANSFER_TIMEOUT', 'Batch directory operation timed out');
      throw error;
    }
  }

  status(id: string, offset: number, pageSize: number, onlyFailed = false) {
    const batch = this.get(id);
    batch.touched = Date.now();
    return this.describe(batch, offset, pageSize, onlyFailed);
  }

  async statusAfterUpdate(
    id: string,
    options: { waitMs: number; summaryOnly: boolean; offset: number; limit: number; onlyFailed: boolean },
    signal?: AbortSignal,
  ) {
    const batch = this.get(id);
    if (options.waitMs > 0) await this.waitForUpdate(batch, options.waitMs, signal);
    batch.touched = Date.now();
    if (!options.summaryOnly) return this.describe(batch, options.offset, options.limit, options.onlyFailed);
    const { files: _files, nextOffset: _nextOffset, ...summary } = this.describe(batch, 0, 0, false);
    const pendingConfirmations = batch.items.reduce((count, item) =>
      count + Number(item.state === 'unknown' && item.unknownVerification?.consumed === false), 0);
    return { ...summary, pendingConfirmations, needsConfirmation: pendingConfirmations > 0 };
  }

  stats() {
    this.prune();
    let active = 0;
    let unresolved = 0;
    for (const batch of this.batches.values()) {
      if (batch.controller) active += 1;
      if (batch.items.some(item => item.state === 'unknown')) unresolved += 1;
    }
    return { active, unresolved, planning: this.planning, retained: this.batches.size, max: MAX_BATCHES };
  }

  private describe(batch: Batch, offset: number, pageSize: number, onlyFailed: boolean) {
    const counts: Record<ItemState, number> = { pending: 0, running: 0, completed: 0, skipped: 0, failed: 0, interrupted: 0, unknown: 0 };
    let totalBytes = 0;
    let hasSafeRetryableItem = false;
    let incompleteCount = 0;
    let timedOutIncompleteCount = 0;
    for (const item of batch.items) {
      counts[item.state] += 1;
      if (item.state !== 'skipped') totalBytes += item.version.size;
      if (
        item.state === 'pending' ||
        ((item.state === 'failed' || item.state === 'interrupted') && item.error?.code !== 'SOURCE_CHANGED') ||
        (item.state === 'completed' && item.checkpoint.partial !== undefined && !isResumableCheckpoint(item.checkpoint.partial))
      ) {
        hasSafeRetryableItem = true;
      }
      if (!['completed', 'skipped'].includes(item.state)) {
        incompleteCount += 1;
        if (item.error?.code === 'TRANSFER_TIMEOUT') timedOutIncompleteCount += 1;
      }
    }
    const semantics = sftpBatchUnifiedSemantics({
      state: batch.state,
      counts,
      allIncompleteTimedOut: incompleteCount > 0 && timedOutIncompleteCount === incompleteCount,
      hasSafeRetryableItem,
      startedAt: batch.runStartedAt,
      endedAt: batch.endedAt,
    });
    const filtered = onlyFailed
      ? batch.items.filter((item) => item.state === 'failed' || item.state === 'interrupted' || item.state === 'unknown')
      : batch.items;
    const page = filtered.slice(offset, offset + pageSize);
    return {
      batchId: batch.id, connectionId: batch.options.connectionId, state: batch.state, ...semantics,
      direction: batch.options.direction,
      localRoot: batch.options.localRoot, remoteRoot: batch.options.remoteRoot, overwrite: batch.options.overwrite,
      ignored: batch.ignored, totalFiles: batch.items.length, totalBytes, counts,
      activeTransferId: batch.activeTransferId ?? null,
      nextOffset: pageSize > 0 && offset + pageSize < filtered.length ? offset + pageSize : null,
      files: page.map((item) => ({
        relativePath: item.relativePath, size: item.version.size,
        mtime: new Date(item.version.mtime * (item.version.localIdentity ? 1 : 1_000)).toISOString(),
        state: item.state, reason: item.reason, checkpointBytes: item.checkpoint.partial?.bytes ?? 0,
        checkpointKind: item.checkpoint.partial === undefined ? null
          : isResumableCheckpoint(item.checkpoint.partial) ? 'resumable' : 'cleanup',
        partialRetained: item.checkpoint.partial !== undefined, resumedBytes: item.checkpoint.resumedBytes,
        sha256: item.result?.sha256,
        ...(item.unknownVerification ? {
          unknownVerification: {
            checkedAt: item.unknownVerification.checkedAt,
            exists: item.unknownVerification.exists,
            ...(item.unknownVerification.targetSize !== undefined ? { targetSize: item.unknownVerification.targetSize } : {}),
            ...(item.unknownVerification.targetSha256 !== undefined ? { targetSha256: item.unknownVerification.targetSha256 } : {}),
            matched: item.unknownVerification.matched,
            reason: item.unknownVerification.reason,
            ...(!item.unknownVerification.consumed ? { verificationToken: item.unknownVerification.token } : {}),
          },
        } : {}),
        error: item.error,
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
      await this.withRemote(options.connectionId, signal, async (remote, sftpSignal, sftp) => {
        await assertRemoteRealPathAllowed(sftp, options.remoteRoot, this.config.remoteRoots, options.remotePathStyle, sftpSignal);
        await assertRemoteRealPathAllowed(sftp, filename, this.config.remoteRoots, options.remotePathStyle, sftpSignal);
        if (await directoryChain(remote, options.remoteRoot, parent)) await remote.unlink(filename);
      });
    } else {
      assertLocalPathAllowed(options.localRoot, this.config.localRoots);
      assertLocalPathAllowed(filename, this.config.localRoots);
      if (await directoryChain(localBatchFs, options.localRoot, parent)) await localBatchFs.unlink(filename);
    }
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

  private async withRemote<T>(
    connectionId: string,
    requestSignal: AbortSignal,
    run: (remote: BatchFs, signal: AbortSignal, sftp: import('ssh2').SFTPWrapper) => Promise<T>,
    timeoutMs = PLAN_TIMEOUT_MS,
  ): Promise<T> {
    const channel = new AbortController();
    const signal = AbortSignal.any([requestSignal, channel.signal, AbortSignal.timeout(timeoutMs)]);
    const { sftp, close } = await this.connections.openTransferSftp(connectionId, signal, true);
    const onClose = () => channel.abort(new AppError('CONNECTION_LOST', 'Batch SFTP channel closed'));
    sftp.once('close', onClose);
    sftp.on('error', onClose);
    try { return await run(remoteBatchFs(sftp, signal), signal, sftp); }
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

  private evictable(): Batch[] {
    return [...this.batches.values()].filter(batch =>
      batch.state === 'completed' && !batch.controller && !batch.discarding &&
      !batch.items.some(item => item.checkpoint.partial || item.state === 'unknown'));
  }

  private capacityError(): AppError {
    return new AppError('LIMIT_EXCEEDED', 'No completed, clean SFTP batch can be evicted.', {
      details: { resource: 'sftp_batches' },
      hint: this.config.toolset === 'full'
        ? 'Review a known batch with sftp_batch_status before using sftp_batch_discard.'
        : 'Use job_inspect(action="list", jobType="batch", activeOnly=false), review outstanding items and explicitly discard an unneeded batch.',
    });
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

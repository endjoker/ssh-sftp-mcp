/**
 * SFTP 文件操作：列目录、stat、流式上传/下载。
 *
 * 关键约束（按设计）：
 * - 真正流式：文件内容不进入 MCP 消息，也不整块读入内存；
 * - 不设产品级单文件字节上限；用并发上限、传输时限、可选限速保护资源；
 * - 默认不覆盖；overwrite=false 依赖“目标存在即失败”的原子发布会，
 *   远端用 hardlink@openssh.com、本地用硬链接；不支持时返回
 *   ATOMIC_NO_OVERWRITE_UNSUPPORTED，绝不降级成可能覆盖；
 * - 远端路径与本地路径都不做应用层范围限制（决策 3/6），只做语法与对象类型检查。
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { Readable, Transform, Writable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import type { FileEntryWithStats, Stats, SFTPWrapper } from 'ssh2';
import type { Config } from './config.js';
import type { ConnectionManager } from './connection-manager.js';
import {
  AppError,
  isSftpAlreadyExists,
  isSftpNoSuchFile,
  isSftpUnsupported,
} from './errors.js';
import type { Logger } from './logger.js';
import { RateLimitTransform } from './limiter.js';
import { abortable, cleanupWithin, type TransferAbort } from './transfer-abort.js';
import type { TransferProgress } from './transfer-manager.js';
import {
  assertLocalParentDirectory,
  assertLocalSourceFile,
  assertOverwritableTarget,
  formatMode,
  makeTempPath,
  normalizeLocalPath,
  publishNoOverwrite,
  publishOverwrite,
} from './safe-path.js';

export type RemoteEntryType = 'file' | 'directory' | 'symlink' | 'other';

export interface RemoteEntry {
  name: string;
  type: RemoteEntryType;
  size: number;
  mtime: string | null;
  mode: string;
  linkTarget?: string;
}

export interface ListResult {
  remotePath: string;
  entries: RemoteEntry[];
  pageSize: number;
  nextCursor: string | null;
  totalEntries: number;
  /** 服务端目录条目超过实现上限时为 true（不会无限缓存）。 */
  truncated: boolean;
}

export interface StatResult {
  remotePath: string;
  type: RemoteEntryType;
  size: number;
  mode: string;
  uid: number;
  gid: number;
  mtime: string | null;
  atime: string | null;
  followedSymlink: boolean;
  linkTarget?: string;
}

export interface ReadTextResult {
  remotePath: string;
  mode: 'tail' | 'range';
  encoding: 'utf8';
  content: string;
  startOffset: number;
  nextOffset: number;
  fileSize: number;
  snapshotSize: number | null;
  eof: boolean;
  truncated: boolean;
  mtime: string | null;
  note?: string;
}

export interface TransferResult {
  localPath: string;
  remotePath: string;
  bytes: number;
  sha256: string;
  durationMs: number;
  overwritten: boolean;
  atomicPublish: boolean;
  verified: boolean;
  expectedSha256Matched: boolean | null;
  tempCleaned: boolean;
}

const MAX_REMOTE_PATH_LENGTH = 4_096;
/** 单次目录列举最多缓存的条目数，防止异常大目录撑爆内存。 */
const MAX_LIST_ENTRIES = 20_000;

export function assertRemotePath(remotePath: string, style: 'posix' | 'windows' = 'posix'): string {
  if (typeof remotePath !== 'string' || remotePath === '') {
    throw new AppError('INVALID_ARGUMENT', 'remotePath 不能为空');
  }
  if (remotePath.length > MAX_REMOTE_PATH_LENGTH) {
    throw new AppError('INVALID_ARGUMENT', 'remotePath 过长');
  }
  if (/[\u0000-\u001f\u007f]/.test(remotePath)) {
    throw new AppError('INVALID_ARGUMENT', 'remotePath 不能包含控制字符');
  }
  if (style === 'windows') {
    remotePath = remotePath.replaceAll('\\', '/');
    if (remotePath.startsWith('//') || /^\/?[A-Za-z]:(?!\/)/.test(remotePath)) {
      throw new AppError('INVALID_ARGUMENT', 'Windows 远端路径需使用完整盘符路径，或普通相对路径');
    }
    if (/^[A-Za-z]:\//.test(remotePath)) remotePath = '/' + remotePath;
  }
  if (remotePath.includes('\\')) {
    throw new AppError('INVALID_ARGUMENT', 'remotePath 必须使用 POSIX 分隔符 /', {
      hint: '若远端是 Windows OpenSSH，可传 remotePathStyle=windows；本机路径应填在 localPath。',
    });
  }
  return remotePath;
}

function entryTypeOf(stats: Stats): RemoteEntryType {
  if (stats.isSymbolicLink()) return 'symlink';
  if (stats.isDirectory()) return 'directory';
  if (stats.isFile()) return 'file';
  return 'other';
}

function mtimeIso(stats: Stats): string | null {
  const seconds = stats.mtime;
  if (typeof seconds !== 'number' || !Number.isFinite(seconds) || seconds <= 0) return null;
  return new Date(seconds * 1_000).toISOString();
}

function atimeIso(stats: Stats): string | null {
  const seconds = stats.atime;
  if (typeof seconds !== 'number' || !Number.isFinite(seconds) || seconds <= 0) return null;
  return new Date(seconds * 1_000).toISOString();
}

function mapSftpError(error: unknown, action: string, remotePath: string): AppError {
  if (isSftpNoSuchFile(error)) {
    return new AppError('FILE_NOT_FOUND', `${action}：远端路径不存在`, { details: { remotePath }, cause: error });
  }
  if (isSftpUnsupported(error)) {
    return new AppError('SFTP_UNSUPPORTED', `${action}：服务器不支持该 SFTP 操作`, { details: { remotePath } });
  }
  const code = (error as { code?: unknown })?.code;
  if (code === 3) {
    return new AppError('TRANSFER_FAILED', `${action}：远端权限不足`, { details: { remotePath } });
  }
  return new AppError('TRANSFER_FAILED', `${action}：SFTP 操作失败`, { cause: error });
}

function encodeCursor(remotePath: string, offset: number): string {
  return Buffer.from(JSON.stringify({ p: remotePath, o: offset }), 'utf8').toString('base64url');
}

function decodeCursor(cursor: string, remotePath: string): number {
  let parsed: unknown;
  try {
    parsed = JSON.parse(Buffer.from(cursor, 'base64url').toString('utf8'));
  } catch {
    throw new AppError('INVALID_ARGUMENT', 'cursor 无效');
  }
  const record = parsed as { p?: unknown; o?: unknown };
  if (record.p !== remotePath || typeof record.o !== 'number' || !Number.isInteger(record.o) || record.o < 0) {
    throw new AppError('INVALID_ARGUMENT', 'cursor 与本次请求的 remotePath 不匹配', {
      hint: '游标只在当前进程内、且针对同一目录有效；目录或路径变化后请从第一页重新开始。',
    });
  }
  return record.o;
}

function sftpStat(sftp: SFTPWrapper, remotePath: string): Promise<Stats> {
  return new Promise((resolve, reject) => {
    sftp.stat(remotePath, (error, stats) => {
      if (error) reject(mapSftpError(error, 'stat', remotePath));
      else resolve(stats);
    });
  });
}

function sftpLstat(sftp: SFTPWrapper, remotePath: string): Promise<Stats> {
  return new Promise((resolve, reject) => {
    sftp.lstat(remotePath, (error, stats) => {
      if (error) reject(mapSftpError(error, 'lstat', remotePath));
      else resolve(stats);
    });
  });
}

function sftpReaddir(sftp: SFTPWrapper, remotePath: string): Promise<FileEntryWithStats[]> {
  return new Promise((resolve, reject) => {
    sftp.readdir(remotePath, (error, list) => {
      if (error) reject(mapSftpError(error, 'readdir', remotePath));
      else resolve(list);
    });
  });
}

function sftpReadlink(sftp: SFTPWrapper, remotePath: string): Promise<string> {
  return new Promise((resolve, reject) => {
    sftp.readlink(remotePath, (error, target) => {
      if (error) reject(mapSftpError(error, 'readlink', remotePath));
      else resolve(target);
    });
  });
}

function sftpRename(sftp: SFTPWrapper, from: string, to: string): Promise<void> {
  return new Promise((resolve, reject) => {
    sftp.rename(from, to, (error) => {
      if (error) reject(mapSftpError(error, 'rename', to));
      else resolve();
    });
  });
}

function sftpPosixRename(sftp: SFTPWrapper, from: string, to: string): Promise<void> {
  return new Promise((resolve, reject) => {
    sftp.ext_openssh_rename(from, to, (error) => {
      if (error) reject(error);
      else resolve();
    });
  });
}

function sftpHardlink(sftp: SFTPWrapper, from: string, to: string): Promise<void> {
  return new Promise((resolve, reject) => {
    sftp.ext_openssh_hardlink(from, to, (error) => {
      if (error) reject(error);
      else resolve();
    });
  });
}

function sftpUnlink(sftp: SFTPWrapper, remotePath: string): Promise<void> {
  return new Promise((resolve, reject) => {
    sftp.unlink(remotePath, (error) => {
      if (error) reject(error);
      else resolve();
    });
  });
}

/**
 * 远端发布：
 * - overwrite=false 用 hardlink@openssh.com（目标存在即失败，天然原子）；
 *   服务器不支持该扩展时返回 ATOMIC_NO_OVERWRITE_UNSUPPORTED，绝不降级成可能覆盖；
 * - overwrite=true 优先 posix-rename@openssh.com，否则普通 rename 并如实报告非原子。
 */
export async function publishRemoteFile(
  sftp: SFTPWrapper,
  tempRemote: string,
  remotePath: string,
  overwrite: boolean,
  signal?: AbortSignal,
): Promise<{ atomicPublish: boolean; overwritten: boolean }> {
  signal?.throwIfAborted();
  if (!overwrite) {
    try {
      await sftpHardlink(sftp, tempRemote, remotePath);
    } catch (error) {
      signal?.throwIfAborted();
      if (isSftpAlreadyExists(error) || ((error as { code?: unknown })?.code === 4 &&
        await sftpLstat(sftp, remotePath).then(() => true, () => false))) {
        throw new AppError('FILE_EXISTS', '远端目标已存在且 overwrite=false');
      }
      if (isSftpUnsupported(error)) {
        throw new AppError(
          'ATOMIC_NO_OVERWRITE_UNSUPPORTED',
          '远端服务器不支持原子“不覆盖发布”（缺少 hardlink@openssh.com 扩展）',
          {
            hint: '可显式设置 allowNonAtomicNoOverwrite=true 使用排他创建，或改用支持硬链接的服务器。',
          },
        );
      }
      throw mapSftpError(error, '发布远端文件', remotePath);
    }
    if (!signal) await sftpUnlink(sftp, tempRemote).catch(() => undefined);
    return { atomicPublish: true, overwritten: false };
  }

  try {
    await sftpPosixRename(sftp, tempRemote, remotePath);
    return { atomicPublish: true, overwritten: true };
  } catch (error) {
    if (!isSftpUnsupported(error)) {
      throw mapSftpError(error, '替换远端文件', remotePath);
    }
  }
  // 服务器没有 posix-rename：退化为普通 rename，并如实报告非原子。
  signal?.throwIfAborted();
  await sftpRename(sftp, tempRemote, remotePath);
  return { atomicPublish: false, overwritten: true };
}

/** 带字节计数与 SHA-256 的直通流。 */
function hashingTransform(hasher: crypto.Hash): Transform {
  return new Transform({
    transform(chunk: Buffer, _encoding, callback) {
      hasher.update(chunk);
      callback(null, chunk);
    },
  });
}

/**
 * 远端读取流：显式 open + 定长 read 循环，而不是 ssh2 的 createReadStream。
 *
 * 原因：在真实 OpenSSH + 高延迟链路上，ssh2 的 ReadStream 实测只有约 50 KB/s
 * （64 KiB 一次要 ~1s），而同样的显式 read 循环能到 ~0.4 MiB/s，相差 8 倍。
 * 这里按 256 KiB 分块、严格单请求在途，兼顾吞吐与内存。
 */
function createRemoteReadStream(sftp: SFTPWrapper, remotePath: string, start = 0, end = Infinity): Readable {
  const chunkSize = 256 * 1024;
  let handle: Buffer | undefined;
  let position = start;
  let opening = false;
  let reading = false;
  let finished = false;

  return new Readable({
    highWaterMark: chunkSize,
    read(this: Readable, size: number): void {
      if (finished || reading) return;
      const want = Math.min(end - position, chunkSize, Math.max(64 * 1024, size || chunkSize));
      if (want <= 0) { finished = true; this.push(null); return; }
      const stream = this;

      const doRead = (): void => {
        if (finished || handle === undefined) return;
        reading = true;
        const buffer = Buffer.allocUnsafe(want);
        sftp.read(handle, buffer, 0, want, position, (error, bytesRead) => {
          reading = false;
          if (finished) return;
          if (error) {
            stream.destroy(error);
            return;
          }
          if (!bytesRead) {
            finished = true;
            stream.push(null);
            return;
          }
          position += bytesRead;
          stream.push(buffer.subarray(0, bytesRead));
        });
      };

      if (handle !== undefined) {
        doRead();
        return;
      }
      if (opening) return;
      opening = true;
      sftp.open(remotePath, 'r', (error, opened) => {
        opening = false;
        if (finished) {
          if (!error && opened) sftp.close(opened, () => undefined);
          return;
        }
        if (error) {
          stream.destroy(error);
          return;
        }
        handle = opened;
        doRead();
      });
    },
    destroy(this: Readable, error: Error | null, callback: (error?: Error | null) => void): void {
      finished = true;
      const current = handle;
      handle = undefined;
      if (current !== undefined && !error) sftp.close(current, (closeError) => callback(closeError));
      else {
        if (current !== undefined) sftp.close(current, () => undefined);
        callback(error);
      }
    },
  });
}

function remoteTempPath(remotePath: string): string {
  const base = path.posix.basename(remotePath);
  if (base === '' || base === '/' || base === '.' || base === '..') {
    throw new AppError('INVALID_ARGUMENT', 'remotePath 必须指向一个文件');
  }
  const dir = path.posix.dirname(remotePath);
  const token = crypto.randomBytes(8).toString('hex');
  const separator = dir.endsWith('/') ? '' : '/';
  return dir + separator + '.' + base + '.' + token + '.part';
}

async function syncLocalFile(filePath: string): Promise<void> {
  try {
    const file = await fs.promises.open(filePath, 'r');
    try { await file.sync(); } finally { await file.close(); }
  } catch { /* 部分文件系统不支持 fsync，仅尽力同步 */ }
}

/** 统一用带 AbortSignal 的 pipeline 串起 source → transforms → destination。 */
async function pipeWithSignal(
  source: NodeJS.ReadableStream,
  transforms: Transform[],
  destination: NodeJS.WritableStream,
  signal: AbortSignal,
): Promise<void> {
  const streams: Array<NodeJS.ReadableStream | NodeJS.WritableStream> = [source, ...transforms, destination];
  await pipeline(streams, { signal });
}

async function readIntoHash(source: Readable, hash: crypto.Hash, signal: AbortSignal): Promise<void> {
  const sink = new Writable({
    write(chunk: Buffer, _encoding, callback) { hash.update(chunk); callback(); },
  });
  await abortable(pipeline(source, sink, { signal }), signal);
}

/** Count and hash only writes acknowledged by the destination without interposing a second stream. */
function checkpointDestination(destination: Writable, acknowledge: (chunk: Buffer) => void): Writable {
  const originalWrite = destination.write.bind(destination);
  const patched = destination as any;
  patched.write = (chunk: Buffer, encodingOrCallback?: BufferEncoding | ((error?: Error | null) => void), callback?: (error?: Error | null) => void) => {
    const encoding = typeof encodingOrCallback === 'string' ? encodingOrCallback : undefined;
    const done = typeof encodingOrCallback === 'function' ? encodingOrCallback : callback;
    const acknowledged = (error?: Error | null) => {
      if (!error) acknowledge(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
      done?.(error);
    };
    return originalWrite(chunk, encoding as BufferEncoding, acknowledged);
  };
  return destination;
}

export interface SourceVersion {
  size: number;
  mtime: number;
  localIdentity?: string;
}

export function localSourceVersion(stats: fs.Stats): SourceVersion {
  return { size: stats.size, mtime: stats.mtimeMs, localIdentity: [stats.dev, stats.ino, stats.ctimeMs].join(':') };
}

function assertSourceVersion(expected: SourceVersion, actual: SourceVersion): void {
  if (expected.size !== actual.size || expected.mtime !== actual.mtime || expected.localIdentity !== actual.localIdentity) {
    throw new AppError('SOURCE_CHANGED', 'Source changed since the batch preview. Create a new preview before retrying.');
  }
}

export interface TransferCheckpoint {
  partial?: { path: string; bytes: number; sha256: string };
  resumedBytes: number;
}

export interface TransferParams {
  connectionId: string;
  remotePath: string;
  remotePathStyle?: 'posix' | 'windows';
  localPath: string;
  overwrite: boolean;
  verifyAfterWrite: boolean;
  expectedSha256?: string;
  allowNonAtomicNoOverwrite?: boolean;
  sourceVersion?: SourceVersion;
  checkpoint?: TransferCheckpoint;
}

export class SftpService {
  constructor(
    private readonly config: Config,
    private readonly manager: ConnectionManager,
    private readonly logger: Logger,
  ) {}

  async list(connectionId: string, remotePath: string, pageSize: number, cursor?: string, style?: 'posix' | 'windows'): Promise<ListResult> {
    const target = assertRemotePath(remotePath, style);
    const size = Math.max(1, Math.min(500, Math.floor(pageSize)));
    const offset = cursor ? decodeCursor(cursor, target) : 0;

    const { entry, sftp } = await this.manager.getSftp(connectionId);
    this.manager.touch(entry);

    const list = await sftpReaddir(sftp, target);
    const all = list
      .filter((item) => item.filename !== '.' && item.filename !== '..')
      .sort((a, b) => (a.filename < b.filename ? -1 : a.filename > b.filename ? 1 : 0));

    if (all.length > MAX_LIST_ENTRIES) {
      throw new AppError('LIMIT_EXCEEDED', `目录条目数超过实现上限（${MAX_LIST_ENTRIES}）`, {
        hint: '请改用更具体的子目录，或在远端先用命令筛选。',
      });
    }

    const page = all.slice(offset, offset + size);
    const entries: RemoteEntry[] = [];
    for (const item of page) {
      entries.push({
        name: item.filename,
        type: entryTypeOf(item.attrs),
        size: item.attrs.size ?? 0,
        mtime: mtimeIso(item.attrs),
        mode: formatMode(item.attrs.mode ?? 0),
      });
    }

    const nextOffset = offset + page.length;
    return {
      remotePath: target,
      entries,
      pageSize: size,
      nextCursor: nextOffset < all.length ? encodeCursor(target, nextOffset) : null,
      totalEntries: all.length,
      truncated: false,
    };
  }

  async stat(connectionId: string, remotePath: string, followSymlink: boolean, style?: 'posix' | 'windows'): Promise<StatResult> {
    const target = assertRemotePath(remotePath, style);
    const { entry, sftp } = await this.manager.getSftp(connectionId);
    this.manager.touch(entry);

    let stats = followSymlink ? await sftpStat(sftp, target) : await sftpLstat(sftp, target);
    let followed = false;
    let linkTarget: string | undefined;

    if (!followSymlink && stats.isSymbolicLink()) {
      linkTarget = await sftpReadlink(sftp, target).catch(() => undefined);
      if (followSymlink === false) {
        // 保持 lstat 语义
      }
    }
    if (followSymlink) {
      followed = true;
      stats = await sftpStat(sftp, target);
    }

    const result: StatResult = {
      remotePath: target,
      type: entryTypeOf(stats),
      size: stats.size ?? 0,
      mode: formatMode(stats.mode ?? 0),
      uid: stats.uid ?? 0,
      gid: stats.gid ?? 0,
      mtime: mtimeIso(stats),
      atime: atimeIso(stats),
      followedSymlink: followed,
    };
    if (linkTarget !== undefined) result.linkTarget = linkTarget;
    return result;
  }

  /**
   * 读取远端普通文本文件的有限区间（日志尾/指定范围）。
   * 只读常规文件，拒绝符号链接；内容只放在结构化结果里，文本块由调用方给短摘要。
   */
  async readText(
    connectionId: string,
    params: {
      remotePath: string;
      style?: 'posix' | 'windows';
      mode: 'tail' | 'range';
      offset: number;
      length: number;
      expectedSize?: number;
    },
  ): Promise<ReadTextResult> {
    const target = assertRemotePath(params.remotePath, params.style);
    const { entry, sftp } = await this.manager.getSftp(connectionId);
    this.manager.touch(entry);

    const stats = await sftpLstat(sftp, target);
    if (stats.isSymbolicLink()) {
      throw new AppError('INVALID_ARGUMENT', 'Refusing to read a symbolic link; resolve the path first');
    }
    if (!stats.isFile()) {
      throw new AppError('INVALID_ARGUMENT', 'Only regular files can be read with sftp_read_text');
    }

    const fileSize = stats.size ?? 0;
    const mtime = mtimeIso(stats);
    if (params.expectedSize !== undefined && fileSize < params.expectedSize) {
      throw new AppError('SOURCE_CHANGED', 'File is smaller than the expected snapshot size', {
        hint: 'The file was truncated or rotated; take a new tail snapshot instead of joining old and new output.',
      });
    }

    const start = params.mode === 'tail'
      ? Math.max(0, fileSize - params.length)
      : Math.min(params.offset, fileSize);
    const wanted = Math.min(params.length, Math.max(0, fileSize - start));

    const raw = await new Promise<Buffer>((resolve, reject) => {
      sftp.open(target, 'r', (openError, handle) => {
        if (openError) {
          reject(new AppError(isSftpNoSuchFile(openError) ? 'FILE_NOT_FOUND' : 'SFTP_UNSUPPORTED',
            `Cannot open remote file: ${target}`, { cause: openError }));
          return;
        }
        const chunks: Buffer[] = [];
        let position = start;
        let remaining = wanted;
        const done = (error?: Error) => {
          sftp.close(handle, () => {
            if (error) reject(error);
            else resolve(Buffer.concat(chunks));
          });
        };
        const step = () => {
          if (remaining <= 0) {
            done();
            return;
          }
          const size = Math.min(65536, remaining);
          const buffer = Buffer.allocUnsafe(size);
          sftp.read(handle, buffer, 0, size, position, (readError, bytesRead) => {
            if (readError) {
              done(readError);
              return;
            }
            if (!bytesRead) {
              done();
              return;
            }
            chunks.push(Buffer.from(buffer.subarray(0, bytesRead)));
            position += bytesRead;
            remaining -= bytesRead;
            step();
          });
        };
        step();
      });
    });

    const content = raw.toString('utf8');
    const nextOffset = start + raw.length;
    return {
      remotePath: target,
      mode: params.mode,
      encoding: 'utf8',
      content,
      startOffset: start,
      nextOffset,
      fileSize,
      snapshotSize: params.mode === 'tail' ? fileSize : null,
      eof: nextOffset >= fileSize,
      truncated: raw.length < wanted || (params.mode === 'range' && wanted < params.length && nextOffset < fileSize) || nextOffset < fileSize,
      mtime,
      ...(params.expectedSize !== undefined && fileSize > params.expectedSize
        ? { note: 'File grew since the expected snapshot; content after the snapshot may be new.' }
        : {}),
    };
  }

  async transfer(
    direction: 'download' | 'upload',
    params: TransferParams,
    progress: TransferProgress,
    signal: AbortSignal,
    abort: TransferAbort,
  ): Promise<TransferResult> {
    const startedAt = Date.now();
    const remotePath = assertRemotePath(params.remotePath, params.remotePathStyle);
    const localPath = normalizeLocalPath(params.localPath);
    const upload = direction === 'upload';
    const checkpoint = params.checkpoint;
    const previous = checkpoint?.partial;
    const exclusive = upload && params.allowNonAtomicNoOverwrite === true;
    if (exclusive && params.overwrite) {
      throw new AppError('INVALID_ARGUMENT', 'allowNonAtomicNoOverwrite 与 overwrite=true 不能同时启用');
    }
    if (upload) {
      const stats = assertLocalSourceFile(localPath);
      progress.totalBytes = stats.size;
      if (params.sourceVersion) assertSourceVersion(params.sourceVersion, localSourceVersion(stats));
    } else {
      assertLocalParentDirectory(localPath);
      assertOverwritableTarget(localPath, params.overwrite);
    }

    const { sftp, close } = await this.manager.openTransferSftp(params.connectionId, signal);
    const onClose = () => abort(new AppError('CONNECTION_LOST', 'SFTP 传输通道已关闭'));
    sftp.once('close', onClose);
    sftp.on('error', onClose);
    let tempPath: string | undefined;
    let ownsTemp = false;
    let acknowledged = 0;
    let prefixValidated = false;
    const hasher = crypto.createHash('sha256');
    let acknowledgedHasher = crypto.createHash('sha256');
    let pendingPipe: Promise<void> | undefined;
    let publish = { atomicPublish: false, overwritten: false };
    let sha256 = '';
    try {
      if (upload) {
        const existing = await abortable(sftpLstat(sftp, remotePath).catch((error: unknown) => {
          if (error instanceof AppError && error.code === 'FILE_NOT_FOUND') return undefined;
          throw error;
        }), signal);
        if (existing && (existing.isDirectory() || existing.isSymbolicLink())) {
          throw new AppError('INVALID_ARGUMENT', '远端目标不能是目录或符号链接');
        }
        if (existing && !params.overwrite) throw new AppError('FILE_EXISTS', '远端目标已存在且 overwrite=false');
      } else {
        const lstat = await abortable(sftpLstat(sftp, remotePath), signal);
        if (params.sourceVersion && !lstat.isFile()) throw new AppError('SOURCE_CHANGED', 'Batch source is no longer a regular file');
        const stats = lstat.isSymbolicLink() ? await abortable(sftpStat(sftp, remotePath), signal) : lstat;
        if (stats.isDirectory()) throw new AppError('INVALID_ARGUMENT', '远端路径是目录，不能下载为文件');
        if (!stats.isFile()) throw new AppError('SFTP_UNSUPPORTED', '远端路径不是常规文件');
        if (params.sourceVersion) assertSourceVersion(params.sourceVersion, { size: stats.size, mtime: stats.mtime });
        progress.totalBytes = Number.isSafeInteger(stats.size) && stats.size >= 0 ? stats.size : null;
      }

      signal.throwIfAborted();
      if (!exclusive) {
        tempPath = previous?.path ?? (upload ? remoteTempPath(remotePath) : makeTempPath(localPath));
        progress.tempCleaned = false;
      } else {
        // 排他创建发出后如断线，可能已有空文件或部分内容。保留目标供调用者确认。
        progress.targetState = 'may_be_partial';
      }
      if (previous) {
        progress.phase = 'verifying';
        const partialStats = upload ? await abortable(sftpLstat(sftp, previous.path), signal) : await fs.promises.lstat(previous.path);
        if (!partialStats.isFile() || partialStats.size !== previous.bytes || previous.bytes > (progress.totalBytes ?? 0)) {
          throw new AppError('TRANSFER_FAILED', 'Partial file size or type changed. Retry with restart=true.');
        }
        const partialStream = upload ? createRemoteReadStream(sftp, previous.path, 0, previous.bytes)
          : fs.createReadStream(previous.path, { end: previous.bytes - 1 });
        const partialHash = crypto.createHash('sha256');
        await readIntoHash(partialStream, partialHash, signal);
        if (partialHash.copy().digest('hex') !== previous.sha256) {
          throw new AppError('TRANSFER_FAILED', 'Partial file checksum changed. Retry with restart=true.');
        }
        acknowledgedHasher = partialHash;
        if (upload) {
          await readIntoHash(fs.createReadStream(localPath, { end: previous.bytes - 1 }), hasher, signal);
          if (hasher.copy().digest('hex') !== previous.sha256) throw new AppError('SOURCE_CHANGED', 'Source prefix changed. Create a new preview.');
        }
        prefixValidated = true;
        if (!upload) await readIntoHash(fs.createReadStream(previous.path, { end: previous.bytes - 1 }), hasher, signal);
        acknowledged = previous.bytes;
        checkpoint!.resumedBytes = previous.bytes;
      }
      const startAt = acknowledged;
      const transforms: Transform[] = [hashingTransform(hasher)];
      if (this.config.transferRateLimitBps > 0) transforms.push(new RateLimitTransform(this.config.transferRateLimitBps));
      progress.phase = 'transferring';
      const source = upload ? fs.createReadStream(localPath, { start: startAt }) : createRemoteReadStream(sftp, remotePath, startAt);
      // ssh2 1.17.0 对每个成功的 SFTP WRITE 累加 bytesWritten，类型声明未暴露该属性。
      const destination = upload
        ? sftp.createWriteStream(tempPath ?? remotePath, { flags: startAt ? 'r+' : 'wx', start: startAt, mode: 0o600 }) as unknown as Writable & { bytesWritten: number }
        : fs.createWriteStream(tempPath!, { flags: startAt ? 'r+' : 'wx', start: startAt, mode: 0o600 });
      ownsTemp = Boolean(previous);
      destination.once('open', () => { ownsTemp = tempPath !== undefined; });
      const sink = checkpoint ? checkpointDestination(destination, (chunk) => { acknowledgedHasher.update(chunk); acknowledged += chunk.length; }) : destination;
      progress.measureBytes = () => checkpoint ? acknowledged : destination.bytesWritten;
      pendingPipe = pipeWithSignal(source, transforms, sink, signal);
      try {
        await abortable(pendingPipe, signal);
      } catch (error) {
        if (exclusive && isSftpAlreadyExists(error)) {
          progress.targetState = 'untouched';
          throw new AppError('FILE_EXISTS', '远端目标已存在，排他创建失败');
        }
        throw error;
      }
      pendingPipe = undefined;
      progress.bytesTransferred = progress.measureBytes();
      delete progress.measureBytes;
      if (progress.totalBytes !== null && progress.bytesTransferred !== progress.totalBytes) {
        throw new AppError('TRANSFER_FAILED', '文件大小在传输期间发生变化');
      }
      if (params.sourceVersion) {
        if (upload) assertSourceVersion(params.sourceVersion, localSourceVersion(assertLocalSourceFile(localPath)));
        else {
          const current = await abortable(sftpLstat(sftp, remotePath), signal);
          if (!current.isFile()) throw new AppError('SOURCE_CHANGED', 'Batch source is no longer a regular file');
          assertSourceVersion(params.sourceVersion, { size: current.size, mtime: current.mtime });
        }
      }
      sha256 = hasher.copy().digest('hex');
      if (params.expectedSha256 !== undefined && sha256 !== params.expectedSha256.toLowerCase()) {
        throw new AppError('TRANSFER_FAILED', '传输流 SHA-256 与 expectedSha256 不符');
      }

      if (params.verifyAfterWrite) {
        progress.phase = 'verifying';
        const verificationSource = upload
          ? createRemoteReadStream(sftp, tempPath ?? remotePath)
          : fs.createReadStream(tempPath!);
        const remoteHash = crypto.createHash('sha256');
        const sink = new Writable({
          write(chunk: Buffer, _encoding, callback) {
            remoteHash.update(chunk);
            progress.bytesVerified += chunk.length;
            callback();
          },
        });
        pendingPipe = pipeline(verificationSource, sink, { signal });
        await abortable(pendingPipe, signal);
        pendingPipe = undefined;
        if (remoteHash.digest('hex') !== sha256 || progress.bytesVerified !== progress.bytesTransferred) {
          throw new AppError('TRANSFER_FAILED', '回读校验失败：文件与传输流不一致');
        }
      }

      signal.throwIfAborted();
      if (tempPath && upload) {
        progress.phase = 'publishing';
        progress.targetState = 'unknown';
        try {
          publish = await abortable(publishRemoteFile(sftp, tempPath, remotePath, params.overwrite, signal), signal);
        } catch (error) {
          // 来自服务端的失败应答确认未发布。掉线/超时时发布结果可能已经生效。
          if (!signal.aborted && error instanceof AppError &&
              (error.code === 'FILE_EXISTS' || error.code === 'ATOMIC_NO_OVERWRITE_UNSUPPORTED' ||
               typeof (error.cause as { code?: unknown })?.code === 'number')) {
            progress.targetState = 'untouched';
          }
          throw error;
        }
      } else if (tempPath) {
        await abortable(syncLocalFile(tempPath), signal);
        signal.throwIfAborted();
        progress.phase = 'publishing';
        publish = params.overwrite ? publishOverwrite(tempPath, localPath) : publishNoOverwrite(tempPath, localPath);
      }
      progress.targetState = 'published';
    } catch (error) {
      if (signal.aborted) throw signal.reason;
      if (error instanceof AppError) throw error;
      this.logger.debug('sftp.transfer.error', { direction, code: (error as { code?: unknown })?.code });
      throw new AppError('TRANSFER_FAILED', upload ? '上传失败' : '下载失败', { cause: error });
    } finally {
      const interrupted = signal.aborted && ['TRANSFER_CANCELLED', 'TRANSFER_TIMEOUT', 'CONNECTION_LOST'].includes((signal.reason as AppError)?.code);
      const keepPartial = checkpoint && tempPath && ownsTemp && acknowledged > 0 && interrupted && progress.phase === 'transferring';
      const keepPrevious = previous && !prefixValidated && progress.targetState === 'untouched';
      progress.phase = 'cleaning';
      if (pendingPipe) await cleanupWithin(pendingPipe);
      if (keepPartial) {
        checkpoint.partial = { path: tempPath!, bytes: acknowledged, sha256: acknowledgedHasher.copy().digest('hex') };
      } else if (!keepPrevious && tempPath && upload && (!checkpoint || ownsTemp)) {
        progress.tempCleaned = await cleanupWithin(sftpUnlink(sftp, tempPath).catch((error: unknown) => {
          if (!isSftpNoSuchFile(error)) throw error;
        }));
      } else if (!keepPrevious && tempPath && (!checkpoint || ownsTemp)) {
        try {
          fs.unlinkSync(tempPath);
          progress.tempCleaned = true;
        } catch (error) {
          progress.tempCleaned = (error as NodeJS.ErrnoException).code === 'ENOENT';
        }
      }
      if (checkpoint && !keepPartial && !keepPrevious) {
        if (tempPath && ownsTemp && !progress.tempCleaned && progress.targetState === 'untouched') {
          // A failed unlink can be retried via batch discard. Zero bytes marks cleanup-only.
          checkpoint.partial = { path: tempPath, bytes: 0, sha256: '' };
        } else if (!tempPath || progress.tempCleaned || progress.targetState === 'published') delete checkpoint.partial;
      }
      if (progress.measureBytes) {
        progress.bytesTransferred = progress.measureBytes();
        delete progress.measureBytes;
      }
      sftp.removeListener('close', onClose);
      close();
    }

    return {
      localPath, remotePath, ...publish, sha256, bytes: progress.bytesTransferred,
      durationMs: Date.now() - startedAt, verified: params.verifyAfterWrite,
      expectedSha256Matched: params.expectedSha256 !== undefined ? true : null, tempCleaned: progress.tempCleaned,
    };
  }
}

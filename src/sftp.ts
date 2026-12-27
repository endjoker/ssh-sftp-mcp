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

import { isUtf8 } from 'node:buffer';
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
import { SharedOperations } from './shared-operation.js';
import { abortable, cleanupWithin, type TransferAbort } from './transfer-abort.js';
import type { TransferProgress } from './transfer-manager.js';
import { assertRemotePathAllowed } from './policy.js';
import {
  assertLocalPathAllowed,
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
  nextAnchor?: string;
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

interface DirSnapshot {
  id: string;
  connectionId: string;
  remotePath: string;
  style: 'posix' | 'windows';
  entries: RemoteEntry[];
  estimatedBytes: number;
  createdAt: number;
  expiresAt: number;
}

function estimateEntriesBytes(entries: readonly RemoteEntry[]): number {
  let bytes = 64;
  for (const entry of entries) {
    bytes += 96 + entry.name.length * 2 + (entry.mtime?.length ?? 0) + entry.mode.length;
  }
  return bytes;
}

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

function encodeCursor(snapshot: DirSnapshot, offset: number): string {
  const { id, connectionId, remotePath, style, expiresAt } = snapshot;
  return Buffer.from(
    JSON.stringify({ s: id, c: connectionId, p: remotePath, st: style, o: offset, e: expiresAt }),
    'utf8',
  ).toString('base64url');
}

function decodeCursor(
  cursor: string,
  connectionId: string,
  remotePath: string,
  style: 'posix' | 'windows',
): { snapshotId: string; offset: number; expiresAt?: number } {
  let parsed: unknown;
  try {
    parsed = JSON.parse(Buffer.from(cursor, 'base64url').toString('utf8'));
  } catch {
    throw new AppError('INVALID_ARGUMENT', 'cursor 无效');
  }
  const record = parsed as { s?: unknown; c?: unknown; p?: unknown; st?: unknown; o?: unknown; e?: unknown };
  if (
    !record || typeof record !== 'object' ||
    typeof record.s !== 'string' ||
    record.s === '' ||
    record.c !== connectionId ||
    record.p !== remotePath ||
    record.st !== style ||
    typeof record.o !== 'number' ||
    !Number.isSafeInteger(record.o) ||
    record.o < 0
  ) {
    throw new AppError('INVALID_ARGUMENT', 'cursor 与本次请求的连接、目录路径或路径风格不匹配', {
      hint: '游标仅在当前进程内针对同一连接与目录快照有效；请省略 cursor 或传 refresh=true 重新获取第一页。',
    });
  }
  // The cursor timestamp is diagnostic only. Only a live server-side snapshot can serve a page.
  return { snapshotId: record.s, offset: record.o, ...(typeof record.e === 'number' ? { expiresAt: record.e } : {}) };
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

function normalizeRemoteRealPath(raw: string): string {
  let normalized = raw.replaceAll('\\', '/');
  if (/^[A-Za-z]:\//.test(normalized)) normalized = `/${normalized}`;
  normalized = path.posix.normalize(normalized);
  if (normalized.length > 1 && normalized.endsWith('/')) {
    if (!/^\/[A-Za-z]:\/$/.test(normalized)) normalized = normalized.slice(0, -1);
  }
  return normalized;
}

function sftpRealpath(sftp: SFTPWrapper, target: string): Promise<string> {
  return new Promise((resolve, reject) => {
    sftp.realpath(target, (error, absPath) => {
      if (error) reject(error);
      else resolve(absPath);
    });
  });
}

function remoteParentOf(cursor: string, style: 'posix' | 'windows'): string {
  if (style === 'windows' && /^\/[A-Za-z]:\/?$/.test(cursor)) {
    return cursor;
  }
  const parent = path.posix.dirname(cursor);
  if (style === 'windows' && /^\/[A-Za-z]:$/.test(parent)) {
    return `${parent}/`;
  }
  return parent;
}

/**
 * 通过 SFTP REALPATH 校验远端真实物理路径（沿祖先目录回溯以支持尚未创建的上传目标），
 * 防止通过远端目录软链接逃逸出 SSH_MCP_REMOTE_ROOTS。
 */
export async function assertRemoteRealPathAllowed(
  sftp: SFTPWrapper,
  remotePath: string,
  remoteRoots: readonly string[],
  style: 'posix' | 'windows' = 'posix',
  signal?: AbortSignal,
): Promise<void> {
  if (remoteRoots.length === 0) return;
  assertRemotePathAllowed(remotePath, remoteRoots, style);

  const runRealpath = (candidate: string): Promise<string> =>
    signal ? abortable(sftpRealpath(sftp, candidate), signal) : sftpRealpath(sftp, candidate);

  let cursor = normalizeRemoteRealPath(remotePath);
  const tail: string[] = [];
  let resolvedTarget: string | undefined;

  while (true) {
    try {
      const realBase = normalizeRemoteRealPath(await runRealpath(cursor));
      resolvedTarget = tail.length === 0 ? realBase : normalizeRemoteRealPath(path.posix.join(realBase, ...tail.reverse()));
      break;
    } catch (error) {
      if (signal?.aborted) throw error;
      if (error instanceof AppError && (error.code === 'TRANSFER_TIMEOUT' || error.code === 'TRANSFER_CANCELLED')) {
        throw error;
      }
      if (!isSftpNoSuchFile(error)) {
        throw new AppError('POLICY_DENIED', `无法通过 SFTP realpath 确认远端路径真实位置：${remotePath}`, {
          cause: error,
          hint: '启用 SSH_MCP_REMOTE_ROOTS 时必须确认远端真实路径，防止通过软链接越权访问。',
        });
      }
      const parent = remoteParentOf(cursor, style);
      if (parent === cursor) {
        resolvedTarget = normalizeRemoteRealPath(remotePath);
        break;
      }
      tail.push(path.posix.basename(cursor));
      cursor = parent;
    }
  }

  const resolvedRoots: string[] = [];
  for (const root of remoteRoots) {
    try {
      resolvedRoots.push(normalizeRemoteRealPath(await runRealpath(root)));
    } catch (error) {
      if (signal?.aborted) throw error;
      if (error instanceof AppError && (error.code === 'TRANSFER_TIMEOUT' || error.code === 'TRANSFER_CANCELLED')) {
        throw error;
      }
      // 根目录尚不存在或不可解析时保留配置的规范化路径。
      resolvedRoots.push(normalizeRemoteRealPath(root));
    }
  }

  assertRemotePathAllowed(resolvedTarget, resolvedRoots, style);
}

/** 打开远端文件或目录句柄；取消/超时后到达的成功回调仍会关闭句柄。 */
function openSftpHandle(
  open: (callback: (error: Error | null | undefined, handle: Buffer) => void) => void,
  onError: (error: unknown) => AppError,
  signal: AbortSignal,
  closeLateHandle: (handle: Buffer) => Promise<HandleCloseResult>,
): Promise<Buffer> {
  signal.throwIfAborted();
  return new Promise((resolve, reject) => {
    let settled = false;
    const detach = () => signal.removeEventListener('abort', onAbort);
    const onAbort = () => {
      if (settled) return;
      settled = true;
      detach();
      reject(signal.reason);
    };
    signal.addEventListener('abort', onAbort, { once: true });
    open((error, handle) => {
      if (settled) {
        if (!error) void closeLateHandle(handle);
        return;
      }
      settled = true;
      detach();
      if (error) reject(onError(error));
      else resolve(handle);
    });
  });
}

type HandleCloseResult = 'closed' | 'failed' | 'timed_out';

/** Bound the wait even if the server drops the CLOSE response. */
function closeRemoteHandle(sftp: SFTPWrapper, handle: Buffer, timeoutMs: number): Promise<HandleCloseResult> {
  return new Promise((resolve) => {
    const finish = (result: HandleCloseResult): void => {
      clearTimeout(timer);
      resolve(result);
    };
    const timer = setTimeout(() => finish('timed_out'), timeoutMs);
    try {
      sftp.close(handle, (error) => finish(error ? 'failed' : 'closed'));
    } catch {
      finish('failed');
    }
  });
}

async function readRemoteRange(
  sftp: SFTPWrapper,
  handle: Buffer,
  start: number,
  wanted: number,
  signal: AbortSignal,
): Promise<Buffer> {
  const chunks: Buffer[] = [];
  let position = start;
  let remaining = wanted;
  while (remaining > 0) {
    signal.throwIfAborted();
    const size = Math.min(65_536, remaining);
    const buffer = Buffer.allocUnsafe(size);
    const bytesRead = await abortable(new Promise<number>((resolve, reject) => {
      sftp.read(handle, buffer, 0, size, position, (error, count) => {
        if (error) reject(error);
        else resolve(count);
      });
    }), signal);
    if (!bytesRead) break;
    chunks.push(Buffer.from(buffer.subarray(0, bytesRead)));
    position += bytesRead;
    remaining -= bytesRead;
  }
  return Buffer.concat(chunks);
}

/**
 * 返回 buffer 中“完整 UTF-8 字符前缀”的字节数。
 * 非法/被截断的序列不会卡住游标：非法首字节按 1 字节替换字符前进，
 * 末尾不完整的合法序列留给下一次读取。
 */
function utf8SequenceLength(lead: number): number {
  if (lead >= 0xc2 && lead <= 0xdf) return 2;
  if (lead >= 0xe0 && lead <= 0xef) return 3;
  if (lead >= 0xf0 && lead <= 0xf4) return 4;
  return 1;
}

export function utf8CompletePrefixLength(buffer: Buffer): number {
  let index = 0;
  while (index < buffer.length) {
    const lead = buffer[index]!;
    const width = utf8SequenceLength(lead);
    if (width === 1) {
      index += 1;
      continue;
    }
    let end = index + 1;
    while (end < Math.min(index + width, buffer.length)) {
      const byte = buffer[end]!;
      if (byte < 0x80 || byte > 0xbf) break;
      if (end === index + 1 && ((lead === 0xe0 && byte < 0xa0) || (lead === 0xed && byte > 0x9f) ||
        (lead === 0xf0 && byte < 0x90) || (lead === 0xf4 && byte > 0x8f))) break;
      end += 1;
    }
    if (end === buffer.length && end < index + width) break;
    // Advance over the same valid prefix that Buffer's decoder consumes for a replacement character.
    index = end;
  }
  return index;
}

// Hash only bytes returned to the caller. Checking them on the next request
// detects many same-size log rotations without an extra SFTP round trip.
function logAnchor(offset: number, content: Buffer): string {
  const suffix = content.subarray(-64);
  return [offset, suffix.length, crypto.createHash('sha256').update(suffix).digest('base64url')].join('.');
}

function logOverlap(mode: 'tail' | 'range', offset: number, expected?: string): number {
  if (expected === undefined) return 0;
  const match = /^(\d{1,16})\.([1-9]\d?)\.[A-Za-z0-9_-]{43}$/.exec(expected);
  const length = Number(match?.[2]);
  if (!match || mode !== 'range' || Number(match[1]) !== offset || length > 64 || length > offset) {
    throw new AppError('INVALID_ARGUMENT', 'Pass nextAnchor with its matching nextOffset in range mode');
  }
  return length;
}

/** Advance only when a complete, valid character straddles the requested start. */
function firstUtf8Boundary(buffer: Buffer, start: number): number {
  for (let first = start - 1; first >= Math.max(0, start - 3); first -= 1) {
    const width = utf8SequenceLength(buffer[first]!);
    const end = first + width;
    if (end > start && end <= buffer.length && isUtf8(buffer.subarray(first, end))) return end;
  }
  return start;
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
): Promise<{ atomicPublish: boolean; overwritten: boolean }> {
  if (!overwrite) {
    try {
      await sftpHardlink(sftp, tempRemote, remotePath);
    } catch (error) {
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
    // 临时文件的清理由调用方（transfer 的 finally）负责，避免同一路径出现两个清理者。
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
 * An ordered read-ahead window for downloads and read-back verification.
 * Pending and out-of-order blocks share the same limit. A slow first block or
 * a paused consumer cannot cause the rest of the file to accumulate in RAM.
 */
export function createRemoteReadStream(
  sftp: SFTPWrapper,
  remotePath: string,
  { start = 0, size = null, prefixOnly = false }: { start?: number; size?: number | null; prefixOnly?: boolean } = {},
): Readable {
  const chunkSize = 256 * 1024;
  const windowSize = size === null ? 1 : 8;
  const queue: Array<{ data?: Buffer; eof?: boolean }> = [];
  let handle: Buffer | undefined;
  let next = start;
  let opening = false;
  let demand = false;
  let finished = false;

  const stream = new Readable({
    highWaterMark: chunkSize,
    read() {
      demand = true;
      if (handle) return pump();
      if (opening || finished) return;
      opening = true;
      sftp.open(remotePath, 'r', (error, opened) => {
        opening = false;
        if (finished) {
          if (!error && opened) void closeRemoteHandle(sftp, opened, 2_000);
          return;
        }
        if (error) return void stream.destroy(error);
        handle = opened;
        pump();
      });
    },
    destroy(error, callback) {
      finished = true;
      queue.length = 0;
      if (!handle) return callback(error);
      const closing = closeRemoteHandle(sftp, handle, 2_000);
      handle = undefined;
      if (error) return callback(error);
      void closing.then(result => callback(result === 'closed' ? null
        : new AppError('TRANSFER_FAILED', '关闭远端读句柄失败或超时')));
    },
  });

  async function readBlock(offset: number, length: number, probe: boolean) {
    const buffer = Buffer.allocUnsafe(length);
    let filled = 0;
    while (filled < length && !finished) {
      const n = await new Promise<number>((resolve, reject) => {
        sftp.read(handle!, buffer, filled, length - filled, offset + filled, (error, count) => {
          if (error) reject(error);
          else resolve(count);
        });
      });
      if (!n) break;
      if (probe || n < 0 || n > length - filled) {
        throw new AppError('TRANSFER_FAILED', '文件大小在传输期间发生变化或远端读取长度异常');
      }
      filled += n;
    }
    if (!finished && size !== null && !probe && filled !== length) {
      throw new AppError('TRANSFER_FAILED', '文件大小在传输期间发生变化');
    }
    return { data: buffer.subarray(0, filled), eof: filled < length };
  }

  function pump(): void {
    if (finished || !demand) return;
    while (queue[0]?.data !== undefined && demand) {
      const block = queue.shift()!;
      if (block.data!.length && !stream.push(block.data!)) demand = false;
      if (block.eof) {
        finished = true;
        stream.push(null);
        return;
      }
    }
    while (demand && !finished && queue.length < windowSize) {
      const probe = size !== null && next >= size;
      if (probe && queue.length) break;
      if (probe && prefixOnly) {
        finished = true;
        stream.push(null);
        return;
      }
      // One EOF probe detects growth. Never read past a resume prefix.
      const amount = probe ? 1 : size === null ? chunkSize : Math.min(chunkSize, size - next);
      const block: (typeof queue)[number] = {};
      queue.push(block);
      const offset = next;
      next += amount;
      void readBlock(offset, amount, probe).then(result => {
        if (finished) return;
        Object.assign(block, result);
        pump();
      }).catch(error => stream.destroy(error));
      if (probe) break;
    }
  }
  return stream;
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

export async function hashLocalFile(filePath: string, signal: AbortSignal): Promise<string> {
  const hash = crypto.createHash('sha256');
  await readIntoHash(fs.createReadStream(filePath), hash, signal);
  return hash.digest('hex');
}

const HASH_CHUNK_SIZE = 32 * 1024;
const MAX_HASH_CONCURRENCY = 32;

/**
 * 根据目标文件预期大小动态计算远端 SHA-256 读取并发窗口：
 * - 小文件（<=32 KiB）或未知大小从单路起步，避免向小文件发出几十路越界无效 READ；
 * - 中等文件按块数适度并发（<=128 KiB 最多 4 路，<=1 MiB 最多 16 路）；
 * - 大文件（>1 MiB）直接启用 32 路流水线并发以维持高吞吐。
 */
export function resolveRemoteHashConcurrency(sizeHint?: number): {
  chunkSize: number;
  initialConcurrency: number;
  maxConcurrency: number;
} {
  const chunkSize = HASH_CHUNK_SIZE;
  const maxConcurrency = MAX_HASH_CONCURRENCY;
  if (sizeHint === undefined || !Number.isFinite(sizeHint) || sizeHint < 0) {
    return { chunkSize, initialConcurrency: 1, maxConcurrency };
  }
  if (sizeHint <= chunkSize) {
    return { chunkSize, initialConcurrency: 1, maxConcurrency };
  }
  const estimatedChunks = Math.ceil(sizeHint / chunkSize);
  if (sizeHint <= 128 * 1024) {
    return { chunkSize, initialConcurrency: Math.min(4, estimatedChunks), maxConcurrency };
  }
  if (sizeHint <= 1024 * 1024) {
    return { chunkSize, initialConcurrency: Math.min(16, estimatedChunks), maxConcurrency };
  }
  return { chunkSize, initialConcurrency: Math.min(maxConcurrency, estimatedChunks), maxConcurrency };
}

export async function hashRemoteFile(
  sftp: SFTPWrapper,
  remotePath: string,
  signal: AbortSignal,
  sizeHint?: number,
): Promise<string> {
  signal.throwIfAborted();
  const handle = await openSftpHandle(
    (cb) => sftp.open(remotePath, 'r', cb),
    (error) => mapSftpError(error, '打开远端文件', remotePath),
    signal,
    (lateHandle) => closeRemoteHandle(sftp, lateHandle, 2_000),
  );

  const hash = crypto.createHash('sha256');
  const { chunkSize, initialConcurrency, maxConcurrency } = resolveRemoteHashConcurrency(sizeHint);
  let currentWindow = initialConcurrency;
  const hasSizeHint = sizeHint !== undefined && Number.isFinite(sizeHint) && sizeHint >= 0;
  // 有大小提示时仅在 [0, sizeHint) 内预取，读完后单发一次尾部 EOF 探针；若文件在读取期增长则自动解除上界并倍增并发。
  let speculativeLimit = hasSizeHint ? sizeHint : Infinity;

  try {
    await new Promise<void>((resolve, reject) => {
      let settled = false;
      let nextReadPos = 0;
      let nextHashPos = 0;
      let eofPos = Infinity;
      let inflight = 0;
      const retryRanges: Array<{ offset: number; length: number }> = [];
      const completed = new Map<number, Buffer>();

      const fail = (error: unknown): void => {
        if (settled) return;
        settled = true;
        signal.removeEventListener('abort', onAbort);
        reject(error);
      };
      const succeed = (): void => {
        if (settled) return;
        settled = true;
        signal.removeEventListener('abort', onAbort);
        resolve();
      };
      const onAbort = (): void => {
        fail(signal.reason instanceof AppError
          ? signal.reason
          : new AppError('TRANSFER_CANCELLED', '远端文件哈希校验已取消'));
      };
      if (signal.aborted) {
        onAbort();
        return;
      }
      signal.addEventListener('abort', onAbort, { once: true });

      const flush = (): void => {
        while (completed.has(nextHashPos)) {
          const piece = completed.get(nextHashPos)!;
          completed.delete(nextHashPos);
          if (piece.length > 0) {
            hash.update(piece);
            nextHashPos += piece.length;
          }
        }
      };

      const issueRead = (offset: number, length: number): void => {
        inflight += 1;
        const buf = Buffer.allocUnsafe(length);
        sftp.read(handle, buf, 0, length, offset, (error, bytesRead) => {
          inflight -= 1;
          if (settled) return;
          if (error) {
            fail(error);
            return;
          }
          if (!bytesRead) {
            if (offset < eofPos) eofPos = offset;
            kick();
            return;
          }
          completed.set(offset, buf.subarray(0, bytesRead));
          if (offset + bytesRead > speculativeLimit) {
            // 文件实际体积已超出 stat 时的大小提示，切换为无界慢启动模式读至真实 EOF。
            speculativeLimit = Infinity;
          }
          if (bytesRead === length && !Number.isFinite(speculativeLimit) && currentWindow < maxConcurrency) {
            currentWindow = Math.min(maxConcurrency, currentWindow * 2);
          }
          if (bytesRead < length && offset + bytesRead < eofPos) {
            // 服务端单次返回少于请求长度（非 EOF），立即补读剩余区间防空洞死锁。
            retryRanges.push({ offset: offset + bytesRead, length: length - bytesRead });
          }
          kick();
        });
      };

      const kick = (): void => {
        if (settled) return;
        flush();
        if (Number.isFinite(eofPos) && nextHashPos >= eofPos && inflight === 0) {
          succeed();
          return;
        }
        const maxBufferedChunks = Math.max(8, currentWindow * 2);
        while (!settled && inflight < currentWindow) {
          if (retryRanges.length > 0) {
            const range = retryRanges.shift()!;
            if (range.offset < eofPos) {
              const clamped = Number.isFinite(eofPos) ? Math.min(range.length, eofPos - range.offset) : range.length;
              if (clamped > 0) {
                issueRead(range.offset, clamped);
                continue;
              }
            }
            continue;
          }
          if (completed.size >= maxBufferedChunks) break;
          if (nextReadPos >= eofPos) break;
          if (nextReadPos >= speculativeLimit) {
            // 已发出全部预期区间读取：待在途读取全部归位后，发 1 次尾部探针确认真实 EOF（若文件增长则继续读）。
            if (inflight === 0) {
              const probeOffset = nextHashPos;
              nextReadPos = Math.max(nextReadPos, probeOffset + chunkSize);
              issueRead(probeOffset, chunkSize);
            }
            break;
          }
          const offset = nextReadPos;
          nextReadPos += chunkSize;
          issueRead(offset, chunkSize);
        }
      };

      kick();
    });
    return hash.digest('hex');
  } finally {
    await closeRemoteHandle(sftp, handle, 2_000);
  }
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

export interface TransferPartial {
  path: string;
  bytes: number;
  sha256: string;
  /**
   * resumable: bytes/sha256 describe a validated prefix that may be resumed.
   * cleanup: the temporary file must only be deleted; its bytes are not a resume point.
   * Older records omit kind; zero bytes + empty hash is treated as cleanup.
   */
  kind?: 'resumable' | 'cleanup';
}

export interface TransferCheckpoint {
  partial?: TransferPartial;
  resumedBytes: number;
}

/** A record is resumable only when it carries a positive, hashed prefix. */
export function isResumableCheckpoint(partial: TransferPartial): boolean {
  return partial.kind !== 'cleanup' && partial.bytes > 0 && partial.sha256 !== '';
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
  /** Batch parent checks must run on this file's isolated channel, before any write. */
  prepareParents?: (sftp: SFTPWrapper, signal: AbortSignal) => Promise<void>;
  /** 可选发布前二次核验回调（复用当前传输 SFTP 通道），缩小核验与发布之间的竞态窗口。 */
  beforePublishCheck?: (sftp: SFTPWrapper, signal: AbortSignal) => Promise<void>;
}

export class SftpService {
  private readonly dirCache = new Map<string, DirSnapshot>();
  private readonly directoryScans = new SharedOperations<{ entries: RemoteEntry[]; snapshot?: DirSnapshot | null }>();
  private dirCacheBytes = 0;
  private dirCacheEntries = 0;

  constructor(
    private readonly config: Config,
    private readonly manager: ConnectionManager,
    private readonly logger: Logger,
  ) {
    if (typeof this.manager.on === 'function') {
      const invalidate = (connectionId: string): void => this.invalidateDirCache(connectionId);
      this.manager.on('lost', invalidate);
      this.manager.on('closed', invalidate);
    }
  }

  invalidateDirCache(connectionId?: string): void {
    this.directoryScans.cancel(new AppError('CONNECTION_LOST', 'Directory scan invalidated'),
      connectionId === undefined ? '' : connectionId + '\0');
    for (const [id, snap] of this.dirCache) {
      if (connectionId === undefined || snap.connectionId === connectionId) {
        this.dirCache.delete(id);
        this.dirCacheBytes = Math.max(0, this.dirCacheBytes - snap.estimatedBytes);
        this.dirCacheEntries = Math.max(0, this.dirCacheEntries - snap.entries.length);
      }
    }
  }

  dirCacheStats(): { snapshots: number; totalEntries: number; estimatedBytes: number; maxBytes: number; maxEntries: number } {
    this.pruneDirCache();
    return {
      snapshots: this.dirCache.size,
      totalEntries: this.dirCacheEntries,
      estimatedBytes: this.dirCacheBytes,
      maxBytes: this.config.dirCacheMaxBytes,
      maxEntries: this.config.dirCacheMaxEntries,
    };
  }

  private pruneDirCache(): void {
    const now = Date.now();
    for (const [id, snap] of this.dirCache) {
      if (snap.expiresAt <= now) {
        this.dirCache.delete(id);
        this.dirCacheBytes = Math.max(0, this.dirCacheBytes - snap.estimatedBytes);
        this.dirCacheEntries = Math.max(0, this.dirCacheEntries - snap.entries.length);
      }
    }
  }

  private storeDirSnapshot(
    connectionId: string,
    remotePath: string,
    style: 'posix' | 'windows',
    entries: RemoteEntry[],
  ): DirSnapshot | null {
    this.pruneDirCache();
    const estimatedBytes = estimateEntriesBytes(entries);
    // A new reader must not invalidate an existing cursor. Each generation
    // remains addressable until expiry, disconnect or actual budget pressure.
    if (estimatedBytes > this.config.dirCacheMaxBytes || entries.length > this.config.dirCacheMaxEntries) {
      // 超出单快照缓存上限时不写入缓存并返回 null；调用方在需要分页时将直接返回 LIMIT_EXCEEDED（绝不返回悬空 snapshotId）。
      return null;
    }
    const id = `ds_${crypto.randomBytes(12).toString('hex')}`;
    const now = Date.now();
    const snap: DirSnapshot = {
      id,
      connectionId,
      remotePath,
      style,
      entries,
      estimatedBytes,
      createdAt: now,
      expiresAt: now + this.config.dirCacheTtlMs,
    };
    for (const [oldId, existing] of this.dirCache) {
      if (
        this.dirCacheBytes + estimatedBytes <= this.config.dirCacheMaxBytes &&
        this.dirCacheEntries + entries.length <= this.config.dirCacheMaxEntries
      ) {
        break;
      }
      this.dirCache.delete(oldId);
      this.dirCacheBytes = Math.max(0, this.dirCacheBytes - existing.estimatedBytes);
      this.dirCacheEntries = Math.max(0, this.dirCacheEntries - existing.entries.length);
    }
    this.dirCache.set(id, snap);
    this.dirCacheBytes += estimatedBytes;
    this.dirCacheEntries += entries.length;
    return snap;
  }

  private async withTimeout<T>(
    connectionId: string,
    timeoutMs: number,
    label: string,
    requestSignal: AbortSignal | undefined,
    run: (sftp: SFTPWrapper, signal: AbortSignal, deadlineAt: number, closeHandle: (handle: Buffer, budgetMs?: number) => Promise<HandleCloseResult>) => Promise<T>,
  ): Promise<T> {
    const deadlineAt = Date.now() + timeoutMs;
    let signal: AbortSignal | undefined = requestSignal;
    let releaseLease: (() => void) | undefined;
    try {
      signal?.throwIfAborted();
      const openBudgetMs = Math.max(1, deadlineAt - Date.now());
      const leased = await this.manager.getSftp(connectionId, openBudgetMs, requestSignal);
      const { entry, sftp } = leased;
      releaseLease = (leased as { release?: () => void }).release;
      const remainingMs = deadlineAt - Date.now();
      if (remainingMs <= 0) {
        throw new AppError('TRANSFER_TIMEOUT', `${label} timed out after ${timeoutMs}ms`);
      }
      const timeoutSignal = AbortSignal.timeout(remainingMs);
      signal = requestSignal ? AbortSignal.any([requestSignal, timeoutSignal]) : timeoutSignal;
      signal.throwIfAborted();
      this.manager.touch(entry);
      const closeHandle = async (handle: Buffer, budgetMs = 2_000): Promise<HandleCloseResult> => {
        const result = await closeRemoteHandle(sftp, handle, budgetMs);
        if (result !== 'closed') this.manager.destroyUnresponsive(connectionId, 'SFTP handle close unconfirmed');
        return result;
      };
      return await run(sftp, signal, deadlineAt, closeHandle);
    } catch (error) {
      if (error instanceof AppError && error.code === 'TRANSFER_TIMEOUT') throw error;
      if (signal?.aborted) {
        const reason = signal.reason as { name?: string } | undefined;
        if (reason?.name === 'TimeoutError') {
          throw new AppError('TRANSFER_TIMEOUT', `${label} timed out after ${timeoutMs}ms`);
        }
        throw signal.reason instanceof AppError
          ? signal.reason
          : new AppError('TRANSFER_CANCELLED', `${label} was cancelled`);
      }
      if (error instanceof AppError) throw error;
      throw new AppError('TRANSFER_FAILED', `${label} failed`, { cause: error });
    } finally {
      releaseLease?.();
    }
  }

  async list(
    connectionId: string,
    remotePath: string,
    pageSize: number,
    cursor?: string,
    style?: 'posix' | 'windows',
    requestSignal?: AbortSignal,
    refresh = false,
  ): Promise<ListResult> {
    const effectiveStyle = style ?? 'posix';
    const target = assertRemotePath(remotePath, effectiveStyle);
    assertRemotePathAllowed(target, this.config.remoteRoots, effectiveStyle);
    const size = Math.max(1, Math.min(500, Math.floor(pageSize)));
    if (requestSignal?.aborted) throw new AppError('TRANSFER_CANCELLED', 'sftp_list was cancelled');
    this.pruneDirCache();

    if (cursor && !refresh) {
      const { snapshotId, offset, expiresAt } = decodeCursor(cursor, connectionId, target, effectiveStyle);
      const entry = typeof this.manager.get === 'function' ? this.manager.get(connectionId) : undefined;
      const snapshot = this.dirCache.get(snapshotId);
      if (!snapshot || snapshot.expiresAt <= Date.now()) {
        const expired = (snapshot?.expiresAt ?? expiresAt ?? Infinity) <= Date.now();
        throw new AppError('INVALID_ARGUMENT', expired ? '目录分页快照已过期' : '目录分页快照已被缓存回收', {
          hint: '省略 cursor 或传入 refresh=true 重新扫描目录。',
        });
      }
      if (snapshot.connectionId !== connectionId || snapshot.remotePath !== target ||
          snapshot.style !== effectiveStyle || offset > snapshot.entries.length) {
        throw new AppError('INVALID_ARGUMENT', '目录游标与缓存的连接、路径、风格或范围不匹配');
      }
      if (this.config.remoteRoots.length > 0) {
        await this.withTimeout(connectionId, this.config.execTimeoutMs, 'sftp_list', requestSignal, async (sftp, signal) => {
          await assertRemoteRealPathAllowed(sftp, target, this.config.remoteRoots, effectiveStyle, signal);
        });
      } else if (entry && typeof this.manager.touch === 'function') {
        this.manager.touch(entry);
      }
      if (this.dirCache.get(snapshotId) !== snapshot || snapshot.expiresAt <= Date.now()) {
        throw new AppError('INVALID_ARGUMENT', snapshot.expiresAt <= Date.now()
          ? '目录分页快照已过期，请重新获取第一页' : '目录分页快照已被缓存回收，请重新获取第一页');
      }
      // Refresh LRU order without extending the snapshot's absolute TTL.
      this.dirCache.delete(snapshotId);
      this.dirCache.set(snapshotId, snapshot);
      const entries = snapshot.entries.slice(offset, offset + size);
      const nextOffset = offset + entries.length;
      return {
        remotePath: target,
        entries,
        pageSize: size,
        nextCursor: nextOffset < snapshot.entries.length
          ? encodeCursor(snapshot, nextOffset)
          : null,
        totalEntries: snapshot.entries.length,
        truncated: false,
      };
    }

    const key = connectionId + '\0' + effectiveStyle + '\0' + target + (refresh ? '\0' + crypto.randomUUID() : '');
    const { value: scan } = await this.directoryScans.run(key, async signal => ({
      entries: await this.scanDirectory(connectionId, target, effectiveStyle, signal),
    }), requestSignal);
    const entries = scan.entries.slice(0, size);
    let nextCursor: string | null = null;
    if (entries.length < scan.entries.length) {
      if (scan.snapshot === undefined) {
        scan.snapshot = this.storeDirSnapshot(connectionId, target, effectiveStyle, scan.entries);
      }
      if (scan.snapshot === null) {
        throw new AppError(
          'LIMIT_EXCEEDED',
          `目录分页快照占用超过 SSH_MCP_DIR_CACHE_MAX_BYTES（${this.config.dirCacheMaxBytes} 字节），无法建立一致分页快照`,
          { hint: '可调大 SSH_MCP_DIR_CACHE_MAX_BYTES、增大 pageSize 以单页读取，或改列更具体的子目录。' },
        );
      }
      nextCursor = encodeCursor(scan.snapshot, entries.length);
    }
    return { remotePath: target, entries, pageSize: size, nextCursor, totalEntries: scan.entries.length, truncated: false };
  }

  private scanDirectory(
    connectionId: string, target: string, effectiveStyle: 'posix' | 'windows', requestSignal: AbortSignal,
  ): Promise<RemoteEntry[]> {
    const maxEntries = this.config.dirCacheMaxEntries;
    return this.withTimeout(connectionId, this.config.execTimeoutMs, 'sftp_list', requestSignal, async (sftp, signal, deadlineAt, closeHandle) => {
      await assertRemoteRealPathAllowed(sftp, target, this.config.remoteRoots, effectiveStyle, signal);
      const handle = await openSftpHandle(
        (cb) => sftp.opendir(target, cb),
        (error) => mapSftpError(error, 'opendir', target),
        signal,
        closeHandle,
      );
      const all: FileEntryWithStats[] = [];
      let readCompleted = false;
      let closeResult: HandleCloseResult;
      try {
        while (true) {
          signal.throwIfAborted();
          let batch: FileEntryWithStats[];
          try {
            batch = await abortable(new Promise<FileEntryWithStats[]>((resolve, reject) => {
              sftp.readdir(handle, (error, items) => {
                if (error) reject(error);
                else resolve(items);
              });
            }), signal);
          } catch (error) {
            if ((error as { code?: number })?.code === 1) break;
            if (signal.aborted) throw error;
            throw mapSftpError(error, 'readdir', target);
          }
          if (!batch.length) break;
          for (const item of batch) {
            if (item.filename === '.' || item.filename === '..') continue;
            all.push(item);
            if (all.length > maxEntries) {
              throw new AppError('LIMIT_EXCEEDED', `目录条目数超过实现上限（${maxEntries}）`, {
                hint: '请改用更具体的子目录，或在远端先用命令筛选。',
              });
            }
          }
        }
        readCompleted = true;
      } finally {
        const budget = readCompleted ? Math.max(1, Math.min(2_000, deadlineAt - Date.now())) : 2_000;
        closeResult = await closeHandle(handle, budget);
      }
      if (closeResult !== 'closed') {
        throw new AppError(closeResult === 'timed_out' ? 'TRANSFER_TIMEOUT' : 'TRANSFER_FAILED',
          'Remote directory handle closure was not confirmed. Reconnect before listing again.');
      }
      signal.throwIfAborted();

      all.sort((a, b) => (a.filename < b.filename ? -1 : a.filename > b.filename ? 1 : 0));
      return all.map((item) => ({
        name: item.filename,
        type: entryTypeOf(item.attrs),
        size: item.attrs.size ?? 0,
        mtime: mtimeIso(item.attrs),
        mode: formatMode(item.attrs.mode ?? 0),
      }));
    });
  }

  async stat(
    connectionId: string,
    remotePath: string,
    followSymlink: boolean,
    style?: 'posix' | 'windows',
    requestSignal?: AbortSignal,
  ): Promise<StatResult> {
    const target = assertRemotePath(remotePath, style);
    assertRemotePathAllowed(target, this.config.remoteRoots, style);
    return this.withTimeout(connectionId, this.config.execTimeoutMs, 'sftp_stat', requestSignal, async (sftp, signal) => {
      await assertRemoteRealPathAllowed(sftp, target, this.config.remoteRoots, style, signal);
      const stats = await abortable(followSymlink ? sftpStat(sftp, target) : sftpLstat(sftp, target), signal);
      let followed = false;
      let linkTarget: string | undefined;

      if (!followSymlink && stats.isSymbolicLink()) {
        try {
          linkTarget = await abortable(sftpReadlink(sftp, target), signal);
        } catch (error) {
          if (signal.aborted || (error instanceof AppError && (error.code === 'TRANSFER_TIMEOUT' || error.code === 'TRANSFER_CANCELLED'))) {
            throw error;
          }
          linkTarget = undefined;
        }
      }
      if (followSymlink) {
        // sftpStat already followed the link; reuse that result instead of issuing
        // a second identical STAT request.
        followed = true;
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
    });
  }

  /**
   * 读取远端普通文本文件的有限区间（日志尾/指定范围）。
   * 只读常规文件，拒绝符号链接。
   *
   * 偏移语义：startOffset / nextOffset / length 都是 UTF-8 字节偏移。
   * - tail 从窗口内第一个完整字符开始；
   * - range 的 nextOffset 指向第一个未返回的完整字符；
   * - 手填偏移落在字符中间时跳到该字符末尾，并通过 startOffset 回报实际起点；
   * - length 是请求的字节窗口；最多向前和向后各探查 3 字节以确认字符边界。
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
      expectedAnchor?: string;
    },
    requestSignal?: AbortSignal,
  ): Promise<ReadTextResult> {
    const overlap = logOverlap(params.mode, params.offset, params.expectedAnchor);
    const target = assertRemotePath(params.remotePath, params.style);
    assertRemotePathAllowed(target, this.config.remoteRoots, params.style);
    try {
      return await this.withTimeout(connectionId, this.config.readTextTimeoutMs, 'sftp_read_text', requestSignal,
        async (sftp, signal, deadlineAt, closeHandle) => {
          await assertRemoteRealPathAllowed(sftp, target, this.config.remoteRoots, params.style, signal);
          const stats = await abortable(sftpLstat(sftp, target), signal);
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

          const requestedStart = params.mode === 'tail'
            ? Math.max(0, fileSize - params.length)
            : Math.min(params.offset, fileSize);
          const readStart = Math.max(0, requestedStart - Math.max(3, overlap));
          const readEnd = Math.min(requestedStart + params.length + 3, fileSize);
          const handle = await openSftpHandle(
            (cb) => sftp.open(target, 'r', cb),
            (error) => mapSftpError(error, '打开远端文件', target),
            signal,
            closeHandle,
          );
          let raw: Buffer;
          let readCompleted = false;
          let closeResult: HandleCloseResult;
          try {
            raw = await readRemoteRange(sftp, handle, readStart, readEnd - readStart, signal);
            readCompleted = true;
          } finally {
            // An already cancelled read still needs a bounded attempt to close its handle.
            const budget = readCompleted ? Math.max(1, Math.min(2_000, deadlineAt - Date.now())) : 2_000;
            closeResult = await closeHandle(handle, budget);
          }
          if (closeResult !== 'closed') {
            throw new AppError(closeResult === 'timed_out' ? 'TRANSFER_TIMEOUT' : 'TRANSFER_FAILED',
              'Remote file handle closure was not confirmed. Reconnect before reading again.');
          }
          signal.throwIfAborted();

          const offsetInBuffer = Math.min(requestedStart - readStart, raw.length);
          if (overlap && (requestedStart !== params.offset || offsetInBuffer !== requestedStart - readStart ||
            logAnchor(params.offset, raw.subarray(offsetInBuffer - overlap, offsetInBuffer)) !== params.expectedAnchor)) {
            throw new AppError('SOURCE_CHANGED', 'Log content before the continuation offset changed', {
              hint: 'Take a new tail snapshot before joining more output.',
            });
          }
          const start = firstUtf8Boundary(raw, offsetInBuffer);
          const body = raw.subarray(start);
          const available = Math.min(params.length, body.length);
          const atEof = readStart + start + available >= fileSize || raw.length < readEnd - readStart;
          let completeBytes = atEof && available === body.length
            ? available : utf8CompletePrefixLength(body.subarray(0, available));
          if (completeBytes === 0 && body.length > 0) {
            const width = utf8SequenceLength(body[0]!);
            if (width > available && width <= body.length && isUtf8(body.subarray(0, width))) {
              throw new AppError('INVALID_ARGUMENT', 'length is too small for the next UTF-8 character', {
                hint: 'Retry at the same offset with length >= 4.',
              });
            }
            completeBytes = available;
          }
          const content = body.subarray(0, completeBytes).toString('utf8');
          const startOffset = Math.max(requestedStart, readStart + start);
          const nextOffset = startOffset + completeBytes;
          const nextAnchor = completeBytes > 0 ? logAnchor(nextOffset, body.subarray(0, completeBytes))
            : nextOffset === params.offset ? params.expectedAnchor : undefined;
          const moreBytes = raw.length > offsetInBuffer && nextOffset < fileSize;
          return {
            remotePath: target,
            mode: params.mode,
            encoding: 'utf8',
            content,
            startOffset,
            nextOffset,
            fileSize,
            snapshotSize: params.mode === 'tail' ? fileSize : null,
            ...(nextAnchor ? { nextAnchor } : {}),
            eof: !moreBytes,
            truncated: moreBytes,
            mtime,
            ...(params.expectedSize !== undefined && fileSize > params.expectedSize
              ? { note: 'File grew since the expected snapshot; content after the snapshot may be new.' }
              : {}),
          };
        });
    } catch (error) {
      if (error instanceof AppError && error.code === 'TRANSFER_TIMEOUT' && !error.hint) {
        throw new AppError('TRANSFER_TIMEOUT', `sftp_read_text timed out after ${this.config.readTextTimeoutMs}ms`, {
          hint: 'Retry with a smaller length, or increase SSH_MCP_READ_TEXT_TIMEOUT_MS.',
        });
      }
      throw error;
    }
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
    assertRemotePathAllowed(remotePath, this.config.remoteRoots, params.remotePathStyle);
    assertLocalPathAllowed(localPath, this.config.localRoots);
    const upload = direction === 'upload';
    const checkpoint = params.checkpoint;
    const previousRecord = checkpoint?.partial;
    const previous = previousRecord && isResumableCheckpoint(previousRecord) ? previousRecord : undefined;
    const cleanupOnly = previousRecord && !previous ? previousRecord : undefined;
    const exclusive = upload && params.allowNonAtomicNoOverwrite === true;
    if (exclusive && params.overwrite) {
      throw new AppError('INVALID_ARGUMENT', 'allowNonAtomicNoOverwrite 与 overwrite=true 不能同时启用');
    }
    const checkLocal = () => {
      if (upload) {
        const stats = assertLocalSourceFile(localPath);
        progress.totalBytes = stats.size;
        if (params.sourceVersion) assertSourceVersion(params.sourceVersion, localSourceVersion(stats));
      } else {
        assertLocalParentDirectory(localPath);
        assertOverwritableTarget(localPath, params.overwrite);
      }
    };
    if (!params.prepareParents) checkLocal();

    const { sftp, close } = await this.manager.openTransferSftp(params.connectionId, signal, !!params.prepareParents);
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
    let cleanupPending = cleanupOnly !== undefined;
    try {
      if (params.prepareParents) {
        await params.prepareParents(sftp, signal);
        signal.throwIfAborted();
        assertLocalPathAllowed(localPath, this.config.localRoots);
        checkLocal();
      }
      await assertRemoteRealPathAllowed(sftp, remotePath, this.config.remoteRoots, params.remotePathStyle, signal);
      if (cleanupOnly) {
        if (upload) {
          await assertRemoteRealPathAllowed(sftp, cleanupOnly.path, this.config.remoteRoots, params.remotePathStyle, signal);
        } else {
          assertLocalPathAllowed(cleanupOnly.path, this.config.localRoots);
        }
        // A cleanup-only record has no resumable prefix. Delete the leftover
        // before starting from zero; keep the record if deletion cannot be confirmed.
        const cleaned = await cleanupWithin(upload
          ? sftpUnlink(sftp, cleanupOnly.path).catch((error: unknown) => {
              if (!isSftpNoSuchFile(error)) throw error;
            })
          : fs.promises.unlink(cleanupOnly.path).catch((error: unknown) => {
              if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
            }));
        if (!cleaned) {
          progress.tempCleaned = false;
          throw new AppError('TRANSFER_FAILED', 'Previous temporary file could not be removed; retry or discard the checkpoint', {
            hint: 'The transfer was not started. Check destination permissions and retry.',
          });
        }
        cleanupPending = false;
        progress.tempCleaned = true;
        delete checkpoint!.partial;
      }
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
        const partialStream = upload ? createRemoteReadStream(sftp, previous.path, { size: previous.bytes, prefixOnly: true })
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
      let streamedBytes = startAt;
      const progressTransform = new Transform({
        transform(chunk: Buffer, _encoding, callback) {
          streamedBytes += chunk.length;
          if (!checkpoint) {
            progress.bytesTransferred = destination.bytesWritten > 0 ? destination.bytesWritten : streamedBytes;
          }
          callback(null, chunk);
        },
      });
      const transforms: Transform[] = [hashingTransform(hasher)];
      if (this.config.transferRateLimitBps > 0) transforms.push(new RateLimitTransform(this.config.transferRateLimitBps));
      transforms.push(progressTransform);
      progress.phase = 'transferring';
      const source = upload ? fs.createReadStream(localPath, { start: startAt })
        : createRemoteReadStream(sftp, remotePath, { start: startAt, size: progress.totalBytes });
      // ssh2 1.17.0 对每个成功的 SFTP WRITE 累加 bytesWritten，类型声明未暴露该属性。
      const destination = upload
        ? sftp.createWriteStream(tempPath ?? remotePath, { flags: startAt ? 'r+' : 'wx', start: startAt, mode: 0o600 }) as unknown as Writable & { bytesWritten: number }
        : fs.createWriteStream(tempPath!, { flags: startAt ? 'r+' : 'wx', start: startAt, mode: 0o600 });
      ownsTemp = Boolean(previous);
      destination.once('open', () => { ownsTemp = tempPath !== undefined; });
      const sink = checkpoint
        ? checkpointDestination(destination, (chunk) => {
            acknowledgedHasher.update(chunk);
            acknowledged += chunk.length;
            progress.bytesTransferred = acknowledged;
          })
        : destination;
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
      progress.computedSha256 = sha256;
      if (params.expectedSha256 !== undefined && sha256 !== params.expectedSha256.toLowerCase()) {
        throw new AppError('TRANSFER_FAILED', '传输流 SHA-256 与 expectedSha256 不符');
      }

      if (params.verifyAfterWrite) {
        progress.phase = 'verifying';
        const verificationSource = upload
          ? createRemoteReadStream(sftp, tempPath ?? remotePath, { size: progress.bytesTransferred })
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
      if (params.beforePublishCheck) {
        await params.beforePublishCheck(sftp, signal);
        signal.throwIfAborted();
      }
      if (tempPath && upload) {
        progress.phase = 'publishing';
        progress.targetState = 'unknown';
        try {
          publish = await abortable(publishRemoteFile(sftp, tempPath, remotePath, params.overwrite), signal);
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
        checkpoint.partial = {
          path: tempPath!, bytes: acknowledged, sha256: acknowledgedHasher.copy().digest('hex'), kind: 'resumable',
        };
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
        const needsCleanup = !cleanupPending && tempPath !== undefined && ownsTemp && !progress.tempCleaned;
        if (cleanupPending) {
          // The pre-transfer cleanup failed or timed out; keep the record so the
          // caller can retry or discard it explicitly.
        } else if (needsCleanup) {
          // Published/unknown/untouched: the leftover temp is never a resume point.
          // Keep a cleanup-only record so a later retry or discard can remove it
          // without rewriting a confirmed published target.
          checkpoint.partial = { path: tempPath!, bytes: 0, sha256: '', kind: 'cleanup' };
        } else if (!tempPath || progress.tempCleaned || progress.targetState === 'published') {
          delete checkpoint.partial;
        }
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

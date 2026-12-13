/**
 * 本地文件路径处理。
 *
 * 重要：这里做的是“语法与对象类型”检查（拒绝 NUL、目录、设备等），
 * **不是授权边界**。按已确认决策，工具可访问运行 OS 账号有权访问的任意路径；
 * 真正的权限边界是 OS 账户与 ACL。
 *
 * 发布（publish）语义：
 * - overwrite=false 使用同目录临时文件 + 硬链接发布，硬链接天然具备“目标存在即失败”的
 *   原子性；文件系统不支持时返回 ATOMIC_NO_OVERWRITE_UNSUPPORTED，绝不降级为可能覆盖。
 * - overwrite=true 使用同目录 rename（同文件系统内为原子替换）。
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { AppError } from './errors.js';

const CONTROL_CHARS = /[\u0000-\u001f\u007f]/;

/**
 * Expand only this machine's home directory forms: `~`, `~/...`, `~\...`.
 * Remote paths intentionally keep POSIX rules and never pass through here.
 */
export function expandHomePath(input: string): string {
  if (input === '~') return os.homedir();
  if (input.startsWith('~/')) return path.join(os.homedir(), input.slice(2));
  // `~\...` is a Windows-style home prefix; normalize its separators so the
  // same input also works on POSIX hosts (where backslash is a filename char).
  if (input.startsWith('~\\')) return path.join(os.homedir(), input.slice(2).replaceAll('\\', '/'));
  return input;
}

export function normalizeLocalPath(input: string): string {
  if (typeof input !== 'string' || input.trim() === '') {
    throw new AppError('INVALID_ARGUMENT', '本地路径不能为空');
  }
  if (CONTROL_CHARS.test(input)) {
    throw new AppError('INVALID_ARGUMENT', '本地路径不能包含控制字符');
  }
  const resolved = path.resolve(input);
  if (resolved.trim() === '') {
    throw new AppError('INVALID_ARGUMENT', '本地路径无法解析为绝对路径');
  }
  return resolved;
}

/**
 * 将路径解析为真实物理路径（逐级回溯到最近存在的祖先目录再 realpath），
 * 用于阻止通过软链接目录逃逸出本地根目录白名单。
 * 遇到 EACCES/ELOOP/EPERM 等非 ENOENT/ENOTDIR 错误时按 fail-closed 拒绝，避免放行未知符号链接。
 */
function resolveRealPathWithTail(target: string): string {
  const abs = path.resolve(target);
  const tail: string[] = [];
  let cursor = abs;
  while (true) {
    try {
      const realBase = fs.realpathSync(cursor);
      return tail.length === 0 ? realBase : path.join(realBase, ...tail.reverse());
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code;
      if (code !== 'ENOENT' && code !== 'ENOTDIR') {
        throw new AppError('POLICY_DENIED', `无法安全解析本地路径真实位置（${code ?? 'UNKNOWN'}）：${target}`, {
          cause: error,
          hint: '检查目录权限或符号链接循环；为防止越权逃逸，无法确认真实路径时默认拒绝。',
        });
      }
      const parent = path.dirname(cursor);
      if (parent === cursor) return abs;
      tail.push(path.basename(cursor));
      cursor = parent;
    }
  }
}

function isWithinLocalRoot(targetReal: string, rootReal: string): boolean {
  const normTarget = process.platform === 'win32' ? targetReal.toLowerCase() : targetReal;
  const normRoot = process.platform === 'win32' ? rootReal.toLowerCase() : rootReal;
  const rel = path.relative(normRoot, normTarget);
  if (rel === '') return true;
  return !rel.startsWith(`..${path.sep}`) && rel !== '..' && !path.isAbsolute(rel);
}

/** 可选本地 SFTP 路径白名单校验（含软链接逃逸防护）。 */
export function assertLocalPathAllowed(localPath: string, localRoots: readonly string[]): void {
  if (localRoots.length === 0) return;
  const targetReal = resolveRealPathWithTail(localPath);
  for (const root of localRoots) {
    const rootReal = resolveRealPathWithTail(root);
    if (isWithinLocalRoot(targetReal, rootReal)) return;
  }
  throw new AppError('POLICY_DENIED', `本地路径超出 SSH_MCP_LOCAL_ROOTS 允许范围：${localPath}`, {
    hint: '仅允许访问配置在 SSH_MCP_LOCAL_ROOTS 下的本地路径（禁止软链接逃逸）。',
  });
}

export interface TargetState {
  exists: boolean;
  isSymlink: boolean;
  isDirectory: boolean;
  isFile: boolean;
  size?: number;
}

export function inspectLocalTarget(target: string): TargetState {
  let stats: fs.Stats;
  try {
    stats = fs.lstatSync(target);
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code === 'ENOENT') {
      return { exists: false, isSymlink: false, isDirectory: false, isFile: false };
    }
    throw new AppError('LOCAL_IO_ERROR', `无法检查本地目标：${path.basename(target)}`, {
      hint: '检查父目录权限与路径拼写。',
    });
  }
  return {
    exists: true,
    isSymlink: stats.isSymbolicLink(),
    isDirectory: stats.isDirectory(),
    isFile: stats.isFile(),
    size: stats.size,
  };
}

/** 上传源文件校验：必须是常规文件，且不是链接（链接目标存在歧义）。 */
export function assertLocalSourceFile(source: string): fs.Stats {
  let stats: fs.Stats;
  try {
    stats = fs.lstatSync(source);
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    throw new AppError(code === 'ENOENT' ? 'FILE_NOT_FOUND' : 'LOCAL_IO_ERROR', `本地源文件不可用：${source}`, {
      hint: code === 'ENOENT' ? '确认路径存在且服务进程账号可访问。' : '检查文件权限。',
    });
  }
  if (stats.isSymbolicLink()) {
    throw new AppError('INVALID_ARGUMENT', '本地源路径是符号链接，首版不支持链接源', {
      hint: '请传入链接指向的真实文件路径。',
    });
  }
  if (stats.isDirectory()) {
    throw new AppError('INVALID_ARGUMENT', '本地源路径是目录；首版不支持目录上传');
  }
  if (!stats.isFile()) {
    throw new AppError('INVALID_ARGUMENT', '本地源路径不是常规文件（可能是设备、管道或套接字）');
  }
  return stats;
}

/** 下载目标父目录必须已存在；首版不隐式创建目录。 */
export function assertLocalParentDirectory(target: string): string {
  const parent = path.dirname(target);
  let stats: fs.Stats;
  try {
    stats = fs.statSync(parent);
  } catch {
    throw new AppError('LOCAL_IO_ERROR', '本地目标父目录不存在或不可访问', {
      hint: '先创建父目录，或改用已存在的目录。',
    });
  }
  if (!stats.isDirectory()) {
    throw new AppError('LOCAL_IO_ERROR', '本地目标父路径不是目录');
  }
  return parent;
}

/** 覆盖前的目标检查：拒绝链接与目录，避免意外跟随或覆盖目录。 */
export function assertOverwritableTarget(target: string, overwrite: boolean): TargetState {
  const state = inspectLocalTarget(target);
  if (!state.exists) return state;
  if (state.isSymlink) {
    throw new AppError('INVALID_ARGUMENT', '本地目标是符号链接，拒绝写入', {
      hint: '首版拒绝通过链接发布文件；请先自行确认并替换为真实路径。',
    });
  }
  if (state.isDirectory) {
    throw new AppError('INVALID_ARGUMENT', '本地目标是目录，不能作为文件目标');
  }
  if (!overwrite) {
    throw new AppError('FILE_EXISTS', '本地目标已存在且 overwrite=false');
  }
  return state;
}

export function makeTempPath(target: string): string {
  const dir = path.dirname(target);
  const base = path.basename(target);
  const token = crypto.randomBytes(8).toString('hex');
  return path.join(dir, `.${base}.${token}.part`);
}

export function createExclusiveFile(filePath: string): number {
  try {
    return fs.openSync(filePath, 'wx', 0o600);
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code === 'EEXIST') {
      throw new AppError('LOCAL_IO_ERROR', '临时文件已存在，重试本次传输');
    }
    throw new AppError('LOCAL_IO_ERROR', '无法创建本地临时文件', { hint: '检查目录写权限与磁盘空间。' });
  }
}

/** 尽力 fsync；部分平台/文件系统不支持时忽略，不影响正确性判断。 */
export function fsyncQuietly(filePath: string): void {
  let fd: number | undefined;
  try {
    fd = fs.openSync(filePath, 'r');
    fs.fsyncSync(fd);
  } catch {
    // 尽力而为
  } finally {
    if (fd !== undefined) {
      try {
        fs.closeSync(fd);
      } catch {
        // 忽略
      }
    }
  }
}

export function removeQuietly(filePath: string): void {
  try {
    fs.unlinkSync(filePath);
  } catch {
    // 忽略清理失败
  }
}

export interface PublishResult {
  atomicPublish: boolean;
  overwritten: boolean;
}

/** overwrite=false：同目录硬链接实现原子“不覆盖发布会”。 */
export function publishNoOverwrite(tempPath: string, target: string): PublishResult {
  try {
    fs.linkSync(tempPath, target);
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code === 'EEXIST') {
      throw new AppError('FILE_EXISTS', '目标文件已存在且 overwrite=false');
    }
    throw new AppError(
      'ATOMIC_NO_OVERWRITE_UNSUPPORTED',
      '当前文件系统不支持原子“不覆盖发布”（硬链接失败）',
      {
        hint: '可显式设置 overwrite=true 承担替换语义，或改用支持硬链接的路径（同文件系统、NTFS/ext4）。',
        details: { reason: code ?? 'unknown' },
      },
    );
  }
  removeQuietly(tempPath);
  return { atomicPublish: true, overwritten: false };
}

/** overwrite=true：同目录 rename 替换。 */
export function publishOverwrite(tempPath: string, target: string): PublishResult {
  try {
    fs.renameSync(tempPath, target);
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    throw new AppError('LOCAL_IO_ERROR', '无法发布本地文件', {
      hint: '检查目标是否被占用、是否有写权限。',
      details: { reason: code ?? 'unknown' },
    });
  }
  return { atomicPublish: true, overwritten: true };
}

export async function sha256OfFile(filePath: string): Promise<{ sha256: string; bytes: number }> {
  const hash = crypto.createHash('sha256');
  let bytes = 0;
  await new Promise<void>((resolve, reject) => {
    const stream = fs.createReadStream(filePath);
    stream.on('data', (chunk) => {
      hash.update(chunk);
      bytes += chunk.length;
    });
    stream.on('error', (error) => reject(error));
    stream.on('end', () => resolve());
  });
  return { sha256: hash.digest('hex'), bytes };
}

export function formatMode(mode: number): string {
  const bits = mode & 0o7777;
  const chars = ['-', '-', '-', '-', '-', '-', '-', '-', '-'];
  const map: Array<[number, string]> = [
    [0o400, 'r'],
    [0o200, 'w'],
    [0o100, 'x'],
    [0o040, 'r'],
    [0o020, 'w'],
    [0o010, 'x'],
    [0o004, 'r'],
    [0o002, 'w'],
    [0o001, 'x'],
  ];
  for (let index = 0; index < map.length; index += 1) {
    const entry = map[index];
    if (entry && (bits & entry[0]) !== 0) chars[index] = entry[1];
  }
  return chars.join('');
}
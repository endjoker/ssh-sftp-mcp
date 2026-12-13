/**
 * OpenSSH known_hosts 解析与主机密钥校验。
 *
 * 设计约束：
 * - 必须在发送认证材料**之前**完成校验，未知/变更密钥一律 fail closed；
 * - 端口必须参与匹配：非 22 端口只接受 `[host]:port` 形式，不能回落到裸主机名，
 *   避免“换了端口就绕过 known_hosts”；
 * - 支持 OpenSSH 的 hashed host（|1|salt|hash）、通配符与 `!` 否定、`@revoked`；
 * - `@cert-authority` 需要证书校验能力，首版不实现，按不支持处理（fail closed）。
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import type { CipherAlgorithm, KexAlgorithm, MacAlgorithm, ServerHostKeyAlgorithm } from 'ssh2';
import { AppError } from './errors.js';
import { normalizeHost, normalizePort } from './policy.js';

export type KnownHostsVerdict =
  | { result: 'match'; line: number }
  | { result: 'key-mismatch'; line: number }
  | { result: 'revoked'; line: number }
  | { result: 'ca-unsupported'; line: number }
  | { result: 'unknown' };

export function defaultKnownHostsPath(): string {
  return path.join(os.homedir(), '.ssh', 'known_hosts');
}

/** 读取 known_hosts 文本；文件不存在视为配置问题，直接 fail closed。 */
export function readKnownHosts(filePath: string, allowMissing = false, firstUseHint?: string): string {
  try {
    return fs.readFileSync(filePath, 'utf8');
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code === 'ENOENT') {
      if (allowMissing) return '';
      throw new AppError('HOST_KEY_NOT_TRUSTED', `known_hosts 文件不存在：${filePath}`, {
        hint: firstUseHint ?? '先通过可信渠道把目标主机公钥写入 known_hosts，或设置 SSH_MCP_KNOWN_HOSTS 指向已有文件。',
      });
    }
    throw new AppError('HOST_KEY_NOT_TRUSTED', `无法读取 known_hosts：${filePath}`, {
      hint: '检查文件权限；服务进程的 OS 账号必须可读该文件。',
    });
  }
}

/** 从 SSH 公钥 blob 读取密钥类型（第一段 length-prefixed 字符串）。 */
export function keyTypeOf(blob: Buffer): string {
  if (blob.length < 4) return '';
  const length = blob.readUInt32BE(0);
  if (length <= 0 || length > 64 || 4 + length > blob.length) return '';
  const type = blob.subarray(4, 4 + length).toString('latin1');
  return /^[a-zA-Z0-9@._-]+$/.test(type) ? type : '';
}

/** OpenSSH 风格指纹：SHA256:base64url(无填充)。 */
export function fingerprintOf(blob: Buffer): string {
  return `SHA256:${crypto.createHash('sha256').update(blob).digest('base64').replace(/=+$/, '')}`;
}

function globToRegExp(pattern: string): RegExp {
  const escaped = pattern.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.');
  return new RegExp(`^${escaped}$`, 'i');
}

function matchHashed(pattern: string, lookup: string): boolean {
  const parts = pattern.split('|');
  if (parts.length !== 4 || parts[1] !== '1') return false;
  const salt = Buffer.from(parts[2] ?? '', 'base64');
  const expected = parts[3] ?? '';
  const digest = crypto.createHmac('sha1', salt).update(lookup).digest('base64').replace(/=+$/, '');
  const actual = expected.replace(/=+$/, '');
  if (digest.length !== actual.length) return false;
  return crypto.timingSafeEqual(Buffer.from(digest), Buffer.from(actual));
}

interface HostLine {
  marker?: string;
  patterns: string[];
  keyType: string;
  keyBase64: string;
  line: number;
}

function parseLines(content: string): HostLine[] {
  const result: HostLine[] = [];
  const lines = content.split(/\r?\n/);
  for (let index = 0; index < lines.length; index += 1) {
    const raw = lines[index] ?? '';
    const trimmed = raw.trim();
    if (trimmed === '' || trimmed.startsWith('#')) continue;
    const tokens = trimmed.split(/\s+/);
    let marker: string | undefined;
    if (tokens[0]?.startsWith('@')) {
      marker = tokens.shift();
    }
    const [patternsField, keyType, keyBase64] = tokens;
    if (!patternsField || !keyType || !keyBase64) continue;
    result.push({
      ...(marker ? { marker } : {}),
      patterns: patternsField.split(',').filter((item) => item !== ''),
      keyType,
      keyBase64,
      line: index + 1,
    });
  }
  return result;
}

function hostLookupNames(host: string, port: number): string[] {
  return port === 22 ? [host, `[${host}]:22`] : [`[${host}]:${port}`];
}

const LOCK_WAIT_MS = 1500;
const STALE_LOCK_MS = 30_000;
const WRITABLE_KEY_TYPES = new Set(['ssh-ed25519', 'ssh-rsa', 'ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp521']);

function reclaimStaleLock(lockPath: string): void {
  const recoveryPath = `${lockPath}.recover`;
  let guard: number | undefined;
  try {
    const stat = fs.lstatSync(lockPath);
    if (!stat.isFile() || Date.now() - stat.mtimeMs < STALE_LOCK_MS) return;
    // 若残留的 .recover 自身也超过陈旧阈值，先回收 .recover 避免永久死锁。
    try {
      const recStat = fs.lstatSync(recoveryPath);
      if (recStat.isFile() && Date.now() - recStat.mtimeMs >= STALE_LOCK_MS) {
        fs.unlinkSync(recoveryPath);
      }
    } catch {
      // 忽略 ENOENT 或竞态
    }
    guard = fs.openSync(recoveryPath, 'wx', 0o600);
    // A different writer may have replaced the lock before we acquired the recovery guard.
    const current = fs.lstatSync(lockPath);
    if (!current.isFile() || Date.now() - current.mtimeMs < STALE_LOCK_MS || current.size > 256) return;
    const contents = fs.readFileSync(lockPath, 'utf8');
    if (contents !== '') {
      let owner: { pid?: number; createdAt?: number } | null = null;
      try {
        owner = JSON.parse(contents) as { pid?: number; createdAt?: number } | null;
      } catch {
        // 已超过 STALE_LOCK_MS 且内容截断损坏的陈旧锁视为失效，直接回收。
        owner = null;
      }
      if (owner && typeof owner === 'object') {
        const { pid, createdAt } = owner;
        if (typeof createdAt === 'number' && Number.isFinite(createdAt) && Date.now() - createdAt < STALE_LOCK_MS) {
          return;
        }
        if (typeof pid === 'number' && Number.isSafeInteger(pid) && pid >= 1) {
          try {
            process.kill(pid, 0);
            return;
          } catch (error) {
            if ((error as NodeJS.ErrnoException).code !== 'ESRCH') return;
          }
        }
      }
    }
    fs.unlinkSync(lockPath);
  } catch (error) {
    if (!['EEXIST', 'ENOENT'].includes((error as NodeJS.ErrnoException).code ?? '')) throw error;
  } finally {
    if (guard !== undefined) {
      try { fs.closeSync(guard); }
      finally {
        try { fs.unlinkSync(recoveryPath); } catch { /* 忽略竞态删除 */ }
      }
    }
  }
}

async function acquireHostLock(lockPath: string, signal?: AbortSignal): Promise<number> {
  const deadline = performance.now() + LOCK_WAIT_MS;
  let backoff = 20;
  for (;;) {
    signal?.throwIfAborted();
    let lock: number;
    try {
      lock = fs.openSync(lockPath, 'wx', 0o600);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error;
      reclaimStaleLock(lockPath);
      const left = deadline - performance.now();
      if (left <= 0) {
        const blockingPath = fs.existsSync(`${lockPath}.recover`) ? `${lockPath}.recover` : lockPath;
        throw new AppError('LOCAL_IO_ERROR', `等待 known_hosts 写锁超时：${blockingPath}`);
      }
      await delay(Math.min(backoff, left), undefined, { signal });
      backoff = Math.min(backoff * 2, 160);
      continue;
    }
    try {
      fs.writeFileSync(lock, JSON.stringify({ pid: process.pid, createdAt: Date.now() }));
      return lock;
    } catch (error) {
      try { fs.closeSync(lock); }
      finally { fs.unlinkSync(lockPath); }
      throw error;
    }
  }
}

/** Commit only an already authenticated host key, preserving existing lines. */
export async function rememberHostKey(
  filePath: string, allowMissing: boolean, host: string, port: number, key: Buffer, signal?: AbortSignal,
): Promise<void> {
  const type = keyTypeOf(key);
  if (!WRITABLE_KEY_TYPES.has(type)) throw new AppError('HOST_KEY_NOT_TRUSTED', '无法识别已核验的主机公钥类型');
  host = normalizeHost(host).host;
  port = normalizePort(port);
  signal?.throwIfAborted();
  if (allowMissing) fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
  const lockPath = `${filePath}.ssh-mcp.lock`;
  const lock = await acquireHostLock(lockPath, signal);
  try {
    signal?.throwIfAborted();
    const content = readKnownHosts(filePath, allowMissing);
    const verdict = verifyHostKey(content, host, port, key);
    if (verdict.result === 'match') return;
    if (verdict.result !== 'unknown') throw verdictToError(verdict, host, port, filePath, fingerprintOf(key));
    const name = hostLookupNames(host, port)[0];
    const separator = content && !content.endsWith('\n') ? '\n' : '';
    fs.appendFileSync(filePath, `${separator}${name} ${type} ${key.toString('base64')}\n`, { mode: 0o600, flush: true });
  } finally {
    try {
      fs.closeSync(lock);
    } finally {
      fs.unlinkSync(lockPath);
    }
  }
}

/** Host-key algorithms offered to the server by default; legacy ssh-rsa (SHA-1) is excluded. */
export const ALLOWED_HOST_KEY_ALGORITHMS: readonly ServerHostKeyAlgorithm[] = [
  'ssh-ed25519',
  'ecdsa-sha2-nistp256',
  'ecdsa-sha2-nistp384',
  'ecdsa-sha2-nistp521',
  'rsa-sha2-512',
  'rsa-sha2-256',
];
const ALLOWED_HOST_KEY_SET: ReadonlySet<string> = new Set(ALLOWED_HOST_KEY_ALGORITHMS);

export const ALLOWED_HMAC_ALGORITHMS: readonly MacAlgorithm[] = [
  'hmac-sha2-256-etm@openssh.com',
  'hmac-sha2-512-etm@openssh.com',
  'hmac-sha2-256',
  'hmac-sha2-512',
];

/** Legacy algorithms appended only when explicit opt-in is enabled. */
export const LEGACY_HOST_KEY_ALGORITHMS: readonly ServerHostKeyAlgorithm[] = ['ssh-rsa'];
export const LEGACY_KEX_ALGORITHMS: readonly KexAlgorithm[] = [
  'diffie-hellman-group-exchange-sha1',
  'diffie-hellman-group14-sha1',
  'diffie-hellman-group1-sha1',
];
export const LEGACY_CIPHER_ALGORITHMS: readonly CipherAlgorithm[] = [
  'aes256-cbc',
  'aes192-cbc',
  'aes128-cbc',
];
export const LEGACY_HMAC_ALGORITHMS: readonly MacAlgorithm[] = [
  'hmac-sha1-etm@openssh.com',
  'hmac-sha1',
];

/**
 * Prefer the key types actually recorded for this host. An ssh-rsa record maps
 * to the SHA-2 RSA signature algorithms while still matching the stored
 * ssh-rsa public-key blob.
 */
export function preferredHostKeyAlgorithms(content: string, host: string, port: number): ServerHostKeyAlgorithm[] {
  const lookupNames = hostLookupNames(host, port);
  const preferred: ServerHostKeyAlgorithm[] = [];
  const add = (algorithm: ServerHostKeyAlgorithm): void => {
    if (preferred.includes(algorithm)) return;
    preferred.push(algorithm);
  };
  for (const entry of parseLines(content)) {
    if (entry.marker !== undefined) continue;
    if (!lineMatchesHost(entry.patterns, lookupNames)) continue;
    if (entry.keyType === 'ssh-rsa') {
      add('rsa-sha2-512');
      add('rsa-sha2-256');
    } else if (ALLOWED_HOST_KEY_SET.has(entry.keyType)) {
      add(entry.keyType as ServerHostKeyAlgorithm);
    }
  }
  return preferred;
}

function lineMatchesHost(patterns: string[], lookupNames: string[]): boolean {
  let positive = false;
  for (const pattern of patterns) {
    const negated = pattern.startsWith('!');
    const body = negated ? pattern.slice(1) : pattern;
    if (body === '') continue;
    const matched = body.startsWith('|1|')
      ? lookupNames.some((name) => matchHashed(body, name))
      : lookupNames.some((name) => globToRegExp(body).test(name));
    if (matched && negated) return false;
    if (matched && !negated) positive = true;
  }
  return positive;
}

/** 判断目标是否命中 SSH_MCP_LEGACY_HOSTS 白名单；列表为空表示未限制具体主机。 */
export function matchesLegacyHostAllowlist(patterns: readonly string[], host: string, port: number): boolean {
  if (patterns.length === 0) return true;
  return lineMatchesHost([...patterns], hostLookupNames(host, port));
}

/** 构造本次握手的 serverHostKey 列表；即便允许旧算法，ssh-rsa 也永远排在所有现代算法之后。 */
export function resolveHostKeyAlgorithms(
  knownHostsContent: string,
  host: string,
  port: number,
  allowLegacy: boolean,
): ServerHostKeyAlgorithm[] {
  const preferred = preferredHostKeyAlgorithms(knownHostsContent, host, port);
  const modern = [
    ...preferred,
    ...ALLOWED_HOST_KEY_ALGORITHMS.filter((algorithm) => !preferred.includes(algorithm)),
  ];
  return allowLegacy ? [...modern, ...LEGACY_HOST_KEY_ALGORITHMS] : modern;
}

/**
 * 校验 host key。
 * @param content known_hosts 文本
 * @param host 规范化主机名（IPv6 不含方括号）
 * @param port 端口
 * @param keyBlob 服务器提供的公钥 blob
 */
export function verifyHostKey(
  content: string,
  host: string,
  port: number,
  keyBlob: Buffer,
): KnownHostsVerdict {
  const lookupNames = hostLookupNames(host, port);
  const keyType = keyTypeOf(keyBlob);
  const keyBase64 = keyBlob.toString('base64');

  let sawHost = false;
  let sawMismatchLine = -1;
  let trustedLine = -1;
  let unsupportedCaLine = -1;

  for (const entry of parseLines(content)) {
    if (!lineMatchesHost(entry.patterns, lookupNames)) continue;
    sawHost = true;

    const keyMatches = entry.keyBase64.replace(/=+$/, '') === keyBase64.replace(/=+$/, '');

    // Revocation is global for a matching host/key and must win regardless of
    // where the revoked marker appears relative to ordinary trust entries.
    if (entry.marker === '@revoked') {
      if (keyMatches) return { result: 'revoked', line: entry.line };
      continue;
    }
    if (entry.marker === '@cert-authority') {
      if (keyMatches && unsupportedCaLine === -1) unsupportedCaLine = entry.line;
      continue;
    }
    if (keyMatches && (keyType === '' || entry.keyType === keyType)) {
      if (trustedLine === -1) trustedLine = entry.line;
      continue;
    }
    if (sawMismatchLine === -1) sawMismatchLine = entry.line;
  }

  if (!sawHost) return { result: 'unknown' };
  if (trustedLine !== -1) return { result: 'match', line: trustedLine };
  if (sawMismatchLine !== -1) return { result: 'key-mismatch', line: sawMismatchLine };
  if (unsupportedCaLine !== -1) return { result: 'ca-unsupported', line: unsupportedCaLine };
  return { result: 'unknown' };
}

/** 校验结果 → 面向调用方的错误（不含密钥内容）。 */
export function verdictToError(
  verdict: KnownHostsVerdict,
  host: string,
  port: number,
  knownHostsPath: string,
  offeredFingerprint?: string,
  firstUseHint?: string,
): AppError {
  const target = port === 22 ? host : `${host}:${port}`;
  const offered = offeredFingerprint
    ? `本次对端出示 ${offeredFingerprint}（待独立核验）`
    : '';
  const details = (line?: number) => ({
    verdict: verdict.result,
    ...(line !== undefined ? { knownHostsLine: line } : {}),
    ...(offeredFingerprint ? { serverFingerprint: offeredFingerprint } : {}),
  });
  switch (verdict.result) {
    case 'key-mismatch':
      return new AppError('HOST_KEY_NOT_TRUSTED', `主机密钥与 known_hosts 记录不一致：${target}${offered ? `；${offered}` : ''}`, {
        hint: `可能是中间人攻击或服务器更换了密钥。请通过独立可信渠道核验指纹后再更新 ${knownHostsPath}。`,
        details: details(verdict.line),
      });
    case 'revoked':
      return new AppError('HOST_KEY_NOT_TRUSTED', `主机密钥在 known_hosts 中被标记为 @revoked：${target}${offered ? `；${offered}` : ''}`, {
        hint: '该密钥已被声明撤销，拒绝连接。',
        details: details(verdict.line),
      });
    case 'ca-unsupported':
      return new AppError('HOST_KEY_NOT_TRUSTED', `known_hosts 中的 @cert-authority 记录需要证书校验，首版不支持：${target}${offered ? `；${offered}` : ''}`, {
        hint: '请改用显式主机公钥条目，或等待该能力实现。',
        details: details(verdict.line),
      });
    case 'unknown':
    default:
      return new AppError('HOST_KEY_NOT_TRUSTED', `目标主机不在 known_hosts 中：${target}${offered ? `；${offered}` : ''}`, {
        hint: [firstUseHint, `非交互连接需通过独立可信渠道核验服务器指纹后写入 ${knownHostsPath}。`].filter(Boolean).join(' '),
        details: details(),
      });
  }
}

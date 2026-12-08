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
import type { ServerHostKeyAlgorithm } from 'ssh2';
import { AppError } from './errors.js';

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
export function readKnownHosts(filePath: string): string {
  try {
    return fs.readFileSync(filePath, 'utf8');
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code === 'ENOENT') {
      throw new AppError('HOST_KEY_NOT_TRUSTED', `known_hosts 文件不存在：${filePath}`, {
        hint: '先通过可信渠道把目标主机公钥写入 known_hosts，或设置 SSH_MCP_KNOWN_HOSTS 指向已有文件。',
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
  return blob.subarray(4, 4 + length).toString('ascii');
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

/** Host-key algorithms offered to the server; legacy ssh-rsa (SHA-1) is excluded. */
export const ALLOWED_HOST_KEY_ALGORITHMS: readonly ServerHostKeyAlgorithm[] = [
  'ssh-ed25519',
  'ecdsa-sha2-nistp256',
  'ecdsa-sha2-nistp384',
  'ecdsa-sha2-nistp521',
  'rsa-sha2-512',
  'rsa-sha2-256',
];
const ALLOWED_HOST_KEY_SET: ReadonlySet<string> = new Set(ALLOWED_HOST_KEY_ALGORITHMS);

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
): AppError {
  const target = port === 22 ? host : `${host}:${port}`;
  const offered = offeredFingerprint
    ? `本次对端出示 ${offeredFingerprint}（待独立核验）`
    : '';
  const details = (line?: number) => ({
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
        hint: `不会自动信任首次连接。请通过独立可信渠道核验服务器指纹后写入 ${knownHostsPath}。`,
        details: details(),
      });
  }
}
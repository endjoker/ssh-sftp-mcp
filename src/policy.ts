/**
 * 输入策略：主机/端口语法、超时取值边界。
 *
 * 注意（按设计决策）：这里**不做**主机 allowlist，也不做本地路径范围限制。
 * 这些校验只防止畸形输入与协议层误用，不构成授权控制，不能被宣传成沙箱。
 */

import net from 'node:net';
import path from 'node:path';
import { domainToASCII } from 'node:url';
import { AppError } from './errors.js';

export interface NormalizedHost {
  /** 供 DNS/连接使用的规范化主机名（小写，去掉末尾点，IPv6 去掉方括号）。 */
  host: string;
  /** 调用方原始输入的展示形式。 */
  display: string;
  kind: 'dns' | 'ipv4' | 'ipv6';
}

const CONTROL_OR_SPACE = /[\u0000-\u0020\u007f]/;
const FORBIDDEN_CHARS = /[/\\@#?%,;'"`|&$<>[\]{}()*!~^=\s]/;
const HOSTNAME_LABEL = /^[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?$/;

export function normalizeHost(raw: string): NormalizedHost {
  if (typeof raw !== 'string') {
    throw new AppError('INVALID_ARGUMENT', 'host 必须是字符串');
  }
  const display = raw.trim();
  if (display === '') {
    throw new AppError('INVALID_ARGUMENT', 'host 不能为空');
  }
  if (display.length > 300) {
    throw new AppError('INVALID_ARGUMENT', 'host 过长');
  }
  if (CONTROL_OR_SPACE.test(display)) {
    throw new AppError('INVALID_ARGUMENT', 'host 不能包含空白或控制字符');
  }

  // IPv6 允许 [::1] 写法
  let candidate = display;
  if (candidate.startsWith('[') || candidate.endsWith(']')) {
    if (!(candidate.startsWith('[') && candidate.endsWith(']'))) {
      throw new AppError('INVALID_ARGUMENT', 'host 的 IPv6 方括号不配对');
    }
    candidate = candidate.slice(1, -1);
    if (!net.isIPv6(candidate)) {
      throw new AppError('INVALID_ARGUMENT', 'host 不是合法的 IPv6 地址');
    }
    return { host: candidate.toLowerCase(), display, kind: 'ipv6' };
  }

  if (net.isIPv4(candidate)) {
    return { host: candidate, display, kind: 'ipv4' };
  }
  if (net.isIPv6(candidate)) {
    return { host: candidate.toLowerCase(), display, kind: 'ipv6' };
  }

  if (FORBIDDEN_CHARS.test(candidate)) {
    throw new AppError('INVALID_ARGUMENT', 'host 含不允许的字符');
  }

  // IDN：非 ASCII 域名转 Punycode 后按标签校验。
  let ascii = candidate;
  if (/[^\u0000-\u007f]/.test(candidate)) {
    ascii = domainToASCII(candidate);
    if (ascii === '') {
      throw new AppError('INVALID_ARGUMENT', 'host 无法转换为合法的 IDN 域名');
    }
  }

  const withoutTrailingDot = ascii.replace(/\.$/, '');
  if (withoutTrailingDot === '') {
    throw new AppError('INVALID_ARGUMENT', 'host 不能只有根点');
  }
  if (withoutTrailingDot.length > 253) {
    throw new AppError('INVALID_ARGUMENT', 'host 超过 DNS 名称长度上限');
  }
  for (const label of withoutTrailingDot.split('.')) {
    if (!HOSTNAME_LABEL.test(label)) {
      throw new AppError('INVALID_ARGUMENT', 'host 不是合法的域名');
    }
  }

  return { host: withoutTrailingDot.toLowerCase(), display, kind: 'dns' };
}

export function normalizePort(raw: unknown): number {
  if (raw === undefined || raw === null) return 22;
  if (typeof raw !== 'number' || !Number.isInteger(raw)) {
    throw new AppError('INVALID_ARGUMENT', 'port 必须是整数');
  }
  if (raw < 1 || raw > 65_535) {
    throw new AppError('INVALID_ARGUMENT', 'port 必须在 1..65535 之间');
  }
  return raw;
}

export function normalizeUsername(raw: string): string {
  if (typeof raw !== 'string') {
    throw new AppError('INVALID_ARGUMENT', 'username 必须是字符串');
  }
  const value = raw.trim();
  if (value === '' || value.length > 128) {
    throw new AppError('INVALID_ARGUMENT', 'username 长度必须在 1..128 之间');
  }
  if (/[\u0000-\u001f\u007f]/.test(value)) {
    throw new AppError('INVALID_ARGUMENT', 'username 不能包含控制字符');
  }
  return value;
}

/** 超时参数：小于下限按默认值处理，超过上限直接拒绝，避免静默截断造成误解。 */
export function resolveTimeoutMs(raw: unknown, fallback: number, max: number, label: string): number {
  if (raw === undefined || raw === null) return fallback;
  if (typeof raw !== 'number' || !Number.isFinite(raw) || !Number.isInteger(raw)) {
    throw new AppError('INVALID_ARGUMENT', `${label} 必须是整数毫秒`);
  }
  if (raw < 1_000) {
    throw new AppError('INVALID_ARGUMENT', `${label} 不能小于 1000 毫秒`);
  }
  if (raw > max) {
    throw new AppError('LIMIT_EXCEEDED', `${label} 不能超过 ${max} 毫秒`, {
      hint: '请缩短请求的时限，或调大 SSH_MCP_MAX_EXEC_TIMEOUT_MS。',
    });
  }
  return raw;
}

function wildcardToRegExp(pattern: string): RegExp {
  const escaped = pattern.replace(/[.+^${}()|[\]\\]/g, '\\$&').replaceAll('*', '.*').replaceAll('?', '.');
  return new RegExp(`^${escaped}$`, 'i');
}

/**
 * 可选主机白名单校验：allowlist 为空时不拦截；非空时支持精确匹配和 * / ? 通配符。
 */
export function assertHostAllowed(normalizedHost: string, allowlist: readonly string[]): void {
  if (allowlist.length === 0) return;
  const candidate = normalizedHost.toLowerCase();
  for (const rawPattern of allowlist) {
    const pattern = rawPattern.trim().toLowerCase().replace(/^\[(.+)\]$/, '$1');
    if (pattern === '') continue;
    if (pattern === candidate || wildcardToRegExp(pattern).test(candidate)) return;
  }
  throw new AppError('POLICY_DENIED', `主机 ${normalizedHost} 不在 SSH_MCP_HOST_ALLOWLIST 允许范围内`, {
    hint: '将目标主机加入 SSH_MCP_HOST_ALLOWLIST 或留空以关闭主机白名单。',
  });
}

/**
 * 可选远端 SFTP 路径白名单校验：
 * - remoteRoots 为空时不拦截；
 * - 启用时拒绝相对路径，按 POSIX 规范化消解 `..` 后检查目录边界。
 */
export function assertRemotePathAllowed(
  remotePath: string,
  remoteRoots: readonly string[],
  style: 'posix' | 'windows' = 'posix',
): void {
  if (remoteRoots.length === 0) return;
  if (!remotePath.startsWith('/')) {
    throw new AppError('POLICY_DENIED', '启用 SSH_MCP_REMOTE_ROOTS 后必须传入远端绝对路径', {
      hint: '请改用允许根目录下的绝对路径。',
    });
  }
  const normalizedTarget = path.posix.normalize(remotePath);
  const cmpTarget = style === 'windows' ? normalizedTarget.toLowerCase() : normalizedTarget;

  for (const rawRoot of remoteRoots) {
    const normalizedRoot = path.posix.normalize(rawRoot);
    const cmpRoot = style === 'windows' ? normalizedRoot.toLowerCase() : normalizedRoot;
    if (cmpRoot === '/') return;
    const trimmedRoot = cmpRoot.endsWith('/') ? cmpRoot.slice(0, -1) : cmpRoot;
    if (cmpTarget === trimmedRoot || cmpTarget.startsWith(`${trimmedRoot}/`)) return;
  }

  throw new AppError('POLICY_DENIED', `远端路径超出 SSH_MCP_REMOTE_ROOTS 允许范围：${normalizedTarget}`, {
    hint: '仅允许访问配置在 SSH_MCP_REMOTE_ROOTS 下的路径。',
  });
}

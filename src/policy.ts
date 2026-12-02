/**
 * 输入策略：主机/端口语法、超时取值边界。
 *
 * 注意（按设计决策）：这里**不做**主机 allowlist，也不做本地路径范围限制。
 * 这些校验只防止畸形输入与协议层误用，不构成授权控制，不能被宣传成沙箱。
 */

import net from 'node:net';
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
      hint: '可调大 SSH_MCP_MAX_EXEC_TIMEOUT_MS，或改用 ssh_exec_start 长任务。',
    });
  }
  return raw;
}
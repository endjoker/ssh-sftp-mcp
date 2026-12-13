/**
 * 启动配置：只从进程环境变量读取，敏感值不由工具参数提供。
 * 所有数值边界在启动时校验，非法配置直接失败而不是静默降级。
 */

import path from 'node:path';
import { ConfigError } from './errors.js';
import type { LogLevel } from './logger.js';
import { expandHomePath } from './safe-path.js';

export type ToolsetMode = 'full' | 'compact' | 'core' | 'readonly';

export interface Config {
  /** 工具暴露模式：full(34) / compact(9) / core(8) / readonly(4)。 */
  toolset: ToolsetMode;
  /** known_hosts 文件；缺省时回落到当前 OS 用户的 ~/.ssh/known_hosts。 */
  knownHostsPath?: string;
  /** 可选 SSH 客户端配置文件路径（缺省为 ~/.ssh/config，仅在别名解析时按需读取）。 */
  sshConfigPath?: string;
  /** 可选主机白名单（支持精确匹配及 * / ? 通配符）；为空时不限制。 */
  hostAllowlist: string[];
  /** 可选本地 SFTP 根目录白名单；为空时不限制。 */
  localRoots: string[];
  /** 可选远端 SFTP 根目录白名单；为空时不限制。 */
  remoteRoots: string[];
  enablePasswordAuth: boolean;
  allowPlaintextPassword: boolean;
  passwordEnvPrefix: string;
  maxConnections: number;
  maxChannelsPerConnection: number;
  maxActiveTransfers: number;
  maxTasks: number;
  maxShells: number;
  maxRetainedTasks: number;
  maxRetainedShells: number;
  totalOutputBufferBytes: number;
  idleTimeoutMs: number;
  sftpIdleTimeoutMs: number;
  dirCacheTtlMs: number;
  dirCacheMaxEntries: number;
  dirCacheMaxBytes: number;
  shellIdleTimeoutMs: number;
  connectTimeoutMs: number;
  execTimeoutMs: number;
  /** 自动转后台的 ssh_exec 默认总时限（未显式传 timeoutMs 时生效）。 */
  bgTaskTimeoutMs: number;
  maxExecTimeoutMs: number;
  taskMaxLifetimeMs: number;
  taskOutputBufferBytes: number;
  shellOutputBufferBytes: number;
  maxBatches: number;
  batchMaxSteps: number;
  batchMaxDurationMs: number;
  batchStepCommandChars: number;
  batchCommandChars: number;
  readTextMaxBytes: number;
  /** sftp_read_text 从路径检查、打开、读取到关闭的总时限。 */
  readTextTimeoutMs: number;
  maxOutputBytes: number;
  transferTimeoutMs: number;
  transferRateLimitBps: number;
  allowLegacyAlgorithms: boolean;
  legacyHosts: string[];
  logLevel: LogLevel;
}

const LOG_LEVELS = new Set(['debug', 'info', 'warn', 'error', 'silent']);
const TOOLSET_MODES = new Set<ToolsetMode>(['full', 'compact', 'core', 'readonly']);

function readList(env: NodeJS.ProcessEnv, name: string): string[] {
  const raw = env[name];
  if (raw === undefined || raw.trim() === '') return [];
  return raw.split(',').map((item) => item.trim()).filter((item) => item !== '');
}

function readHostPatterns(env: NodeJS.ProcessEnv, name: string): string[] {
  const raw = env[name];
  if (raw === undefined || raw.trim() === '') return [];
  const patterns: string[] = [];
  for (const part of raw.split(',')) {
    const trimmed = part.trim();
    if (trimmed === '') continue;
    if (/[\s\u0000-\u001f\u007f]/.test(trimmed)) {
      throw new ConfigError(`${name} 包含非法空白或控制字符`);
    }
    patterns.push(trimmed);
  }
  return patterns;
}

function normalizeConfiguredRemoteRoot(raw: string): string {
  if (/[\u0000-\u001f\u007f]/.test(raw)) {
    throw new ConfigError(`SSH_MCP_REMOTE_ROOTS 包含控制字符: ${JSON.stringify(raw)}`);
  }
  let normalized = raw.replaceAll('\\', '/');
  if (/^[A-Za-z]:\//.test(normalized)) normalized = '/' + normalized;
  if (!normalized.startsWith('/')) {
    throw new ConfigError(`SSH_MCP_REMOTE_ROOTS 必须是绝对路径（POSIX /... 或 Windows 盘符路径），当前值为 ${JSON.stringify(raw)}`);
  }
  normalized = path.posix.normalize(normalized);
  if (normalized.length > 1 && normalized.endsWith('/')) {
    if (!/^\/[A-Za-z]:\/$/.test(normalized)) normalized = normalized.slice(0, -1);
  }
  return normalized;
}

function readInt(
  env: NodeJS.ProcessEnv,
  name: string,
  fallback: number,
  min: number,
  max: number,
): number {
  const raw = env[name];
  if (raw === undefined || raw.trim() === '') return fallback;
  const trimmed = raw.trim();
  if (!/^-?\d+$/.test(trimmed)) {
    throw new ConfigError(`${name} 必须是整数，当前值为 ${JSON.stringify(raw)}`);
  }
  const value = Number(trimmed);
  if (!Number.isSafeInteger(value) || value < min || value > max) {
    throw new ConfigError(`${name} 必须在 ${min}..${max} 之间，当前值为 ${value}`);
  }
  return value;
}

function readBool(env: NodeJS.ProcessEnv, name: string, fallback: boolean): boolean {
  const raw = env[name];
  if (raw === undefined || raw.trim() === '') return fallback;
  const normalized = raw.trim().toLowerCase();
  if (['1', 'true', 'yes', 'on'].includes(normalized)) return true;
  if (['0', 'false', 'no', 'off'].includes(normalized)) return false;
  throw new ConfigError(`${name} 必须是 true/false，当前值为 ${JSON.stringify(raw)}`);
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): Config {
  const rawLevel = (env['SSH_MCP_LOG_LEVEL'] ?? 'warn').trim().toLowerCase();
  if (!LOG_LEVELS.has(rawLevel)) {
    throw new ConfigError(`SSH_MCP_LOG_LEVEL 必须是 debug/info/warn/error/silent，当前值为 ${rawLevel}`);
  }

  const rawToolset = (env['SSH_MCP_TOOLSET'] ?? 'compact').trim().toLowerCase();
  if (!TOOLSET_MODES.has(rawToolset as ToolsetMode)) {
    throw new ConfigError(`SSH_MCP_TOOLSET 必须是 full/compact/core/readonly，当前值为 ${rawToolset}`);
  }

  const passwordEnvPrefix = (env['SSH_MCP_PASSWORD_ENV_PREFIX'] ?? 'SSH_MCP_PASSWORD_').trim();
  if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(passwordEnvPrefix)) {
    throw new ConfigError('SSH_MCP_PASSWORD_ENV_PREFIX 必须是合法的环境变量名前缀（字母/数字/下划线）');
  }

  const knownHostsRaw = env['SSH_MCP_KNOWN_HOSTS']?.trim();
  const sshConfigRaw = env['SSH_MCP_SSH_CONFIG']?.trim();
  const hostAllowlist = readList(env, 'SSH_MCP_HOST_ALLOWLIST').map((entry) => entry.toLowerCase());
  const localRoots = readList(env, 'SSH_MCP_LOCAL_ROOTS').map((entry) => path.resolve(expandHomePath(entry)));
  const remoteRoots = readList(env, 'SSH_MCP_REMOTE_ROOTS').map(normalizeConfiguredRemoteRoot);

  const execTimeoutMs = readInt(env, 'SSH_MCP_EXEC_TIMEOUT_MS', 30_000, 1_000, 3_600_000);
  const maxExecTimeoutMs = readInt(env, 'SSH_MCP_MAX_EXEC_TIMEOUT_MS', 600_000, 1_000, 3_600_000);
  if (execTimeoutMs > maxExecTimeoutMs) {
    throw new ConfigError('SSH_MCP_EXEC_TIMEOUT_MS 不能大于 SSH_MCP_MAX_EXEC_TIMEOUT_MS');
  }
  const defaultBgTimeout = Math.min(300_000, maxExecTimeoutMs);
  const bgTaskTimeoutMs = readInt(env, 'SSH_MCP_BG_TASK_TIMEOUT_MS', defaultBgTimeout, 1_000, 3_600_000);
  if (bgTaskTimeoutMs > maxExecTimeoutMs) {
    throw new ConfigError('SSH_MCP_BG_TASK_TIMEOUT_MS 不能大于 SSH_MCP_MAX_EXEC_TIMEOUT_MS');
  }

  const idleTimeoutMs = readInt(env, 'SSH_MCP_IDLE_TIMEOUT_MS', 600_000, 1_000, 86_400_000);

  return {
    toolset: rawToolset as ToolsetMode,
    ...(knownHostsRaw ? { knownHostsPath: expandHomePath(knownHostsRaw) } : {}),
    ...(sshConfigRaw ? { sshConfigPath: expandHomePath(sshConfigRaw) } : {}),
    hostAllowlist,
    localRoots,
    remoteRoots,
    enablePasswordAuth: readBool(env, 'SSH_MCP_ENABLE_PASSWORD_AUTH', true),
    allowPlaintextPassword: readBool(env, 'SSH_MCP_ALLOW_PLAINTEXT_PASSWORD', false),
    passwordEnvPrefix,
    maxConnections: readInt(env, 'SSH_MCP_MAX_CONNECTIONS', 8, 1, 128),
    maxChannelsPerConnection: readInt(env, 'SSH_MCP_MAX_CHANNELS_PER_CONNECTION', 4, 1, 64),
    maxActiveTransfers: readInt(env, 'SSH_MCP_MAX_ACTIVE_TRANSFERS', 2, 1, 32),
    maxTasks: readInt(env, 'SSH_MCP_MAX_TASKS', 16, 1, 256),
    maxShells: readInt(env, 'SSH_MCP_MAX_SHELLS', 4, 1, 32),
    maxRetainedTasks: readInt(env, 'SSH_MCP_MAX_RETAINED_TASKS', 128, 4, 4096),
    maxRetainedShells: readInt(env, 'SSH_MCP_MAX_RETAINED_SHELLS', 32, 2, 512),
    totalOutputBufferBytes: readInt(env, 'SSH_MCP_TOTAL_OUTPUT_BUFFER_BYTES', 134_217_728, 65_536, 1_073_741_824),
    idleTimeoutMs,
    sftpIdleTimeoutMs: readInt(env, 'SSH_MCP_SFTP_IDLE_TIMEOUT_MS', 30_000, 1_000, 86_400_000),
    dirCacheTtlMs: readInt(env, 'SSH_MCP_DIR_CACHE_TTL_MS', 30_000, 1_000, 3_600_000),
    dirCacheMaxEntries: readInt(env, 'SSH_MCP_DIR_CACHE_MAX_ENTRIES', 20_000, 100, 200_000),
    dirCacheMaxBytes: readInt(env, 'SSH_MCP_DIR_CACHE_MAX_BYTES', 16_777_216, 65_536, 268_435_456),
    shellIdleTimeoutMs: readInt(env, 'SSH_MCP_SHELL_IDLE_TIMEOUT_MS', 300_000, 5_000, 86_400_000),
    connectTimeoutMs: readInt(env, 'SSH_MCP_CONNECT_TIMEOUT_MS', 15_000, 1_000, 120_000),
    execTimeoutMs,
    bgTaskTimeoutMs,
    maxExecTimeoutMs,
    taskMaxLifetimeMs: readInt(env, 'SSH_MCP_TASK_MAX_LIFETIME_MS', 3_600_000, 1_000, 86_400_000),
    taskOutputBufferBytes: readInt(env, 'SSH_MCP_TASK_OUTPUT_BUFFER_BYTES', 4_194_304, 4_096, 268_435_456),
    shellOutputBufferBytes: readInt(env, 'SSH_MCP_SHELL_OUTPUT_BUFFER_BYTES', 1_048_576, 4_096, 67_108_864),
    maxBatches: readInt(env, 'SSH_MCP_MAX_BATCHES', 8, 1, 64),
    batchMaxSteps: readInt(env, 'SSH_MCP_BATCH_MAX_STEPS', 20, 1, 100),
    batchMaxDurationMs: readInt(env, 'SSH_MCP_BATCH_MAX_DURATION_MS', 600_000, 1_000, 86_400_000),
    batchStepCommandChars: readInt(env, 'SSH_MCP_BATCH_STEP_COMMAND_CHARS', 16_384, 256, 100_000),
    batchCommandChars: readInt(env, 'SSH_MCP_BATCH_COMMAND_CHARS', 65_536, 256, 1_000_000),
    readTextMaxBytes: readInt(env, 'SSH_MCP_READ_TEXT_MAX_BYTES', 262_144, 1_024, 4_194_304),
    readTextTimeoutMs: readInt(env, 'SSH_MCP_READ_TEXT_TIMEOUT_MS', 15_000, 1_000, 300_000),
    maxOutputBytes: readInt(env, 'SSH_MCP_MAX_OUTPUT_BYTES', 1_048_576, 1_024, 268_435_456),
    // 传输时限必须为正：不设总时限会让磁盘满/对端假死时长期占用资源。
    transferTimeoutMs: readInt(env, 'SSH_MCP_TRANSFER_TIMEOUT_MS', 3_600_000, 1_000, 86_400_000),
    transferRateLimitBps: readInt(env, 'SSH_MCP_TRANSFER_RATE_LIMIT_BPS', 0, 0, 10_000_000_000),
    allowLegacyAlgorithms: readBool(env, 'SSH_MCP_ALLOW_LEGACY_ALGORITHMS', false),
    legacyHosts: readHostPatterns(env, 'SSH_MCP_LEGACY_HOSTS'),
    logLevel: rawLevel as LogLevel,
  };
}

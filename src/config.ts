/**
 * 启动配置：只从进程环境变量读取，敏感值不由工具参数提供。
 * 所有数值边界在启动时校验，非法配置直接失败而不是静默降级。
 */

import { ConfigError } from './errors.js';
import type { LogLevel } from './logger.js';
import { expandHomePath } from './safe-path.js';

export interface Config {
  /** known_hosts 文件；缺省时回落到当前 OS 用户的 ~/.ssh/known_hosts。 */
  knownHostsPath?: string;
  enablePasswordAuth: boolean;
  passwordEnvPrefix: string;
  maxConnections: number;
  maxChannelsPerConnection: number;
  maxActiveTransfers: number;
  maxTasks: number;
  idleTimeoutMs: number;
  connectTimeoutMs: number;
  execTimeoutMs: number;
  maxExecTimeoutMs: number;
  taskMaxLifetimeMs: number;
  taskOutputBufferBytes: number;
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
  logLevel: LogLevel;
}

const LOG_LEVELS = new Set(['debug', 'info', 'warn', 'error', 'silent']);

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

  const passwordEnvPrefix = (env['SSH_MCP_PASSWORD_ENV_PREFIX'] ?? 'SSH_MCP_PASSWORD_').trim();
  if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(passwordEnvPrefix)) {
    throw new ConfigError('SSH_MCP_PASSWORD_ENV_PREFIX 必须是合法的环境变量名前缀（字母/数字/下划线）');
  }

  const knownHostsRaw = env['SSH_MCP_KNOWN_HOSTS']?.trim();

  const execTimeoutMs = readInt(env, 'SSH_MCP_EXEC_TIMEOUT_MS', 30_000, 1_000, 3_600_000);
  const maxExecTimeoutMs = readInt(env, 'SSH_MCP_MAX_EXEC_TIMEOUT_MS', 600_000, 1_000, 3_600_000);
  if (execTimeoutMs > maxExecTimeoutMs) {
    throw new ConfigError('SSH_MCP_EXEC_TIMEOUT_MS 不能大于 SSH_MCP_MAX_EXEC_TIMEOUT_MS');
  }

  const idleTimeoutMs = readInt(env, 'SSH_MCP_IDLE_TIMEOUT_MS', 600_000, 1_000, 86_400_000);

  return {
    ...(knownHostsRaw ? { knownHostsPath: expandHomePath(knownHostsRaw) } : {}),
    enablePasswordAuth: readBool(env, 'SSH_MCP_ENABLE_PASSWORD_AUTH', true),
    passwordEnvPrefix,
    maxConnections: readInt(env, 'SSH_MCP_MAX_CONNECTIONS', 8, 1, 128),
    maxChannelsPerConnection: readInt(env, 'SSH_MCP_MAX_CHANNELS_PER_CONNECTION', 4, 1, 64),
    maxActiveTransfers: readInt(env, 'SSH_MCP_MAX_ACTIVE_TRANSFERS', 2, 1, 32),
    maxTasks: readInt(env, 'SSH_MCP_MAX_TASKS', 16, 1, 256),
    idleTimeoutMs,
    connectTimeoutMs: readInt(env, 'SSH_MCP_CONNECT_TIMEOUT_MS', 15_000, 1_000, 120_000),
    execTimeoutMs,
    maxExecTimeoutMs,
    taskMaxLifetimeMs: readInt(env, 'SSH_MCP_TASK_MAX_LIFETIME_MS', 3_600_000, 1_000, 86_400_000),
    taskOutputBufferBytes: readInt(env, 'SSH_MCP_TASK_OUTPUT_BUFFER_BYTES', 4_194_304, 4_096, 268_435_456),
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
    logLevel: rawLevel as LogLevel,
  };
}
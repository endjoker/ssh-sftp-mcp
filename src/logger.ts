/**
 * stderr 结构化日志（单行 JSON）。
 * 协议要求 stdout 只承载 MCP 消息，因此这里绝不写 stdout。
 */

export type LogLevel = 'debug' | 'info' | 'warn' | 'error' | 'silent';

const LEVEL_WEIGHT: Record<LogLevel, number> = {
  debug: 10,
  info: 20,
  warn: 30,
  error: 40,
  silent: 100,
};

export interface Logger {
  debug(event: string, fields?: Record<string, unknown>): void;
  info(event: string, fields?: Record<string, unknown>): void;
  warn(event: string, fields?: Record<string, unknown>): void;
  error(event: string, fields?: Record<string, unknown>): void;
  child(fields: Record<string, unknown>): Logger;
}

/** 需要从日志中剔除的敏感字段名（小写比较）。 */
const SENSITIVE_KEYS = new Set([
  'password',
  'passphrase',
  'privatekey',
  'private_key',
  'secret',
  'token',
  'command',
  'stdout',
  'stderr',
  'content',
  'body',
  'passwordenv',
  'passphraseenv',
]);

function scrub(value: unknown, depth = 0): unknown {
  if (depth > 4) return '[depth-limited]';
  if (value === null || typeof value !== 'object') return value;
  if (Array.isArray(value)) return value.slice(0, 50).map((item) => scrub(item, depth + 1));
  const output: Record<string, unknown> = {};
  for (const [key, raw] of Object.entries(value as Record<string, unknown>)) {
    if (SENSITIVE_KEYS.has(key.toLowerCase())) {
      output[key] = '[redacted]';
      continue;
    }
    output[key] = scrub(raw, depth + 1);
  }
  return output;
}

export function createLogger(level: LogLevel, base: Record<string, unknown> = {}): Logger {
  const threshold = LEVEL_WEIGHT[level];

  const emit = (entryLevel: LogLevel, event: string, fields?: Record<string, unknown>): void => {
    if (LEVEL_WEIGHT[entryLevel] < threshold) return;
    const record: Record<string, unknown> = {
      ts: new Date().toISOString(),
      level: entryLevel,
      event,
      ...base,
      ...(fields ? (scrub(fields) as Record<string, unknown>) : {}),
    };
    try {
      process.stderr.write(`${JSON.stringify(record)}\n`);
    } catch {
      // 日志失败不得影响协议主流程。
    }
  };

  const logger: Logger = {
    debug: (event, fields) => emit('debug', event, fields),
    info: (event, fields) => emit('info', event, fields),
    warn: (event, fields) => emit('warn', event, fields),
    error: (event, fields) => emit('error', event, fields),
    child: (fields) => createLogger(level, { ...base, ...fields }),
  };

  return logger;
}

/** 生成可用于日志关联的短标识：只暴露前缀，无法反推出原值。 */
export function shortId(id: string): string {
  return id.length <= 10 ? id : `${id.slice(0, 10)}…`;
}
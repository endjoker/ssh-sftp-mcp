import type { Logger } from './logger.js';

const safeFields = [
  'connection', 'viaConnection', 'legacyAlgorithms', 'transferId', 'direction', 'state',
  'bytesTransferred', 'targetState', 'tempCleaned', 'code', 'durationMs', 'batchId',
  'step', 'attempt', 'phase', 'retry', 'stage', 'task',
];
type Level = 'debug' | 'info' | 'warn' | 'error';
type RecordValue = string | number | boolean;

export interface DiagnosticsFilter {
  level?: Level;
  transferId?: string;
  batchId?: string;
  connectionId?: string;
  taskId?: string;
}

function matchesId(actual: unknown, expected: string): boolean {
  if (typeof actual !== 'string') return false;
  if (actual === expected) return true;
  // 统一支持完整 ID、至少 6 字符的前缀以及带 '…' 的短 ID 互相匹配。
  const actualPrefix = actual.endsWith('…') ? actual.slice(0, -1) : actual;
  const expectedPrefix = expected.endsWith('…') ? expected.slice(0, -1) : expected;
  if (actualPrefix.length < 6 || expectedPrefix.length < 6) return false;
  return actualPrefix.startsWith(expectedPrefix) || expectedPrefix.startsWith(actualPrefix);
}

export class Diagnostics {
  private readonly events: Array<{
    seq: number; ts: string; level: Level; event: string; fields: Record<string, RecordValue>;
  }> = [];
  private seq = 0;

  wrap(logger: Logger, base: Record<string, unknown> = {}): Logger {
    const log = (level: Level, event: string, fields?: Record<string, unknown>) => {
      logger[level](event, fields);
      const data = { ...base, ...fields };
      const safe: Record<string, RecordValue> = {};
      for (const key of safeFields) {
        const value = data[key];
        if ((typeof value === 'number' && Number.isFinite(value)) || typeof value === 'boolean' ||
            (typeof value === 'string' && /^[\w.:…-]{1,64}$/.test(value))) safe[key] = value;
      }
      this.events.push({ seq: ++this.seq, ts: new Date().toISOString(), level, event, fields: safe });
      if (this.events.length > 200) this.events.shift();
    };
    return {
      debug: (event, fields) => log('debug', event, fields),
      info: (event, fields) => log('info', event, fields),
      warn: (event, fields) => log('warn', event, fields),
      error: (event, fields) => log('error', event, fields),
      child: (fields) => this.wrap(logger.child(fields), { ...base, ...fields }),
    };
  }

  recent(limit: number, filter?: string | DiagnosticsFilter) {
    return this.page(limit, 0, filter).events;
  }

  /** Offset counts matching events backwards from the newest. Keep each page chronological. */
  page(limit: number, offset: number, filter?: string | DiagnosticsFilter) {
    const normalized: DiagnosticsFilter = typeof filter === 'string' ? { transferId: filter } : (filter ?? {});
    const matching = this.events.filter((entry) => {
      if (normalized.level !== undefined && entry.level !== normalized.level) return false;
      if (normalized.transferId !== undefined && !matchesId(entry.fields['transferId'], normalized.transferId)) return false;
      if (normalized.batchId !== undefined && !matchesId(entry.fields['batchId'], normalized.batchId)) return false;
      if (normalized.connectionId !== undefined && !matchesId(entry.fields['connection'], normalized.connectionId)) return false;
      if (normalized.taskId !== undefined && !matchesId(entry.fields['task'], normalized.taskId)) return false;
      return true;
    });
    const end = Math.max(0, matching.length - offset);
    const start = Math.max(0, end - limit);
    return { events: matching.slice(start, end), nextOffset: start > 0 ? offset + limit : null, total: matching.length };
  }
}

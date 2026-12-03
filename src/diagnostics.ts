import type { Logger } from './logger.js';

const safeFields = ['connection', 'transferId', 'direction', 'state', 'bytesTransferred', 'targetState', 'tempCleaned', 'code', 'durationMs', 'batchId', 'step', 'attempt', 'phase', 'retry', 'stage', 'task'];
type Level = 'debug' | 'info' | 'warn' | 'error';
type RecordValue = string | number | boolean;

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
            (typeof value === 'string' && /^[\w.…-]{1,64}$/.test(value))) safe[key] = value;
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

  recent(limit: number, transferId?: string) {
    return this.events.filter((entry) => transferId === undefined || entry.fields['transferId'] === transferId).slice(-limit);
  }
}

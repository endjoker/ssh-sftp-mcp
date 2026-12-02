/**
 * 并发与速率控制工具。
 * 注意：并发上限只保护本进程资源，不是文件大小限制。
 */

import { Transform, type TransformCallback } from 'node:stream';

export class Semaphore {
  private active = 0;
  private readonly waiters: Array<() => void> = [];

  constructor(
    private readonly limit: number,
    private readonly label: string,
  ) {}

  get activeCount(): number {
    return this.active;
  }

  async acquire(): Promise<() => void> {
    if (this.active >= this.limit) {
      await new Promise<void>((resolve) => {
        this.waiters.push(resolve);
      });
    }
    this.active += 1;
    let released = false;
    return () => {
      if (released) return;
      released = true;
      this.active -= 1;
      const next = this.waiters.shift();
      if (next) next();
    };
  }

  /** 非阻塞获取；用于“直接报错”而不是排队的场景。 */
  tryAcquire(): (() => void) | null {
    if (this.active >= this.limit) return null;
    this.active += 1;
    let released = false;
    return () => {
      if (released) return;
      released = true;
      this.active -= 1;
      const next = this.waiters.shift();
      if (next) next();
    };
  }

  snapshot(): { label: string; limit: number; active: number; waiting: number } {
    return { label: this.label, limit: this.limit, active: this.active, waiting: this.waiters.length };
  }
}

/**
 * 平均速率限制流：按“已发送字节 / 速率”推进节拍，避免瞬间打满链路。
 * 只在配置了 SSH_MCP_TRANSFER_RATE_LIMIT_BPS > 0 时插入管道。
 */
export class RateLimitTransform extends Transform {
  private readonly bytesPerSecond: number;
  private sentBytes = 0;
  private startedAt = 0;
  private timer?: NodeJS.Timeout;

  constructor(bytesPerSecond: number) {
    super();
    this.bytesPerSecond = Math.max(1, Math.floor(bytesPerSecond));
  }

  override _transform(chunk: Buffer, _encoding: BufferEncoding, callback: TransformCallback): void {
    if (this.startedAt === 0) this.startedAt = Date.now();
    this.sentBytes += chunk.length;
    const targetElapsedMs = (this.sentBytes / this.bytesPerSecond) * 1_000;
    const actualElapsedMs = Date.now() - this.startedAt;
    const waitMs = Math.max(0, targetElapsedMs - actualElapsedMs);
    if (waitMs < 1) {
      callback(null, chunk);
      return;
    }
    this.timer = setTimeout(() => callback(null, chunk), waitMs);
  }

  override _destroy(error: Error | null, callback: (error: Error | null) => void): void {
    clearTimeout(this.timer);
    callback(error);
  }
}
/**
 * 并发与速率控制工具。
 * 注意：并发上限只保护本进程资源，不是文件大小限制。
 */

import { Transform, type TransformCallback } from 'node:stream';

/** A notification does not reserve capacity. Callers recheck before claiming a slot. */
export class Availability {
  private readonly waiters = new Set<() => void>();

  get size(): number { return this.waiters.size; }

  wait(signal: AbortSignal): Promise<void> {
    signal.throwIfAborted();
    return new Promise<void>((resolve) => {
      const wake = () => {
        this.waiters.delete(wake);
        signal.removeEventListener('abort', wake);
        resolve();
      };
      this.waiters.add(wake);
      signal.addEventListener('abort', wake, { once: true });
    }).then(() => signal.throwIfAborted());
  }

  notify(): void {
    for (const wake of this.waiters) wake();
  }
}

export class Semaphore {
  private active = 0;
  private readonly available = new Availability();

  constructor(
    private readonly limit: number,
    private readonly label: string,
  ) {}

  get activeCount(): number {
    return this.active;
  }

  async waitForSlot(signal: AbortSignal): Promise<void> {
    while (this.active >= this.limit) await this.available.wait(signal);
    signal.throwIfAborted();
  }

  async acquire(signal = new AbortController().signal): Promise<() => void> {
    for (;;) {
      signal.throwIfAborted();
      const release = this.tryAcquire();
      if (release) return release;
      await this.available.wait(signal);
    }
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
      this.available.notify();
    };
  }

  snapshot(): { label: string; limit: number; active: number; waiting: number } {
    return { label: this.label, limit: this.limit, active: this.active, waiting: this.available.size };
  }
}

/**
 * 平滑平均速率限制流：按“已发送字节 / 速率”推进节拍。
 *
 * 大块不再一次性延迟（256 KiB @ 4 KiB/s 曾要等 64 秒），而是按约 100ms
 * 的预算分片发送，进度与数据都能持续前进；同一时刻只保留一个输入块，
 * 背压由上游流的 highWaterMark 与本 transform 的 callback 控制。
 */
export class RateLimitTransform extends Transform {
  private readonly bytesPerSecond: number;
  /** 每次推进约 100ms 的数据量，至少 1 字节。 */
  private readonly quantum: number;
  private sentBytes = 0;
  private startedAt = 0;
  private pending?: Buffer;
  private pendingCallback?: TransformCallback;
  private timer?: NodeJS.Timeout;

  constructor(bytesPerSecond: number) {
    super();
    this.bytesPerSecond = Math.max(1, Math.floor(bytesPerSecond));
    this.quantum = Math.max(1, Math.min(256 * 1024, Math.floor(this.bytesPerSecond / 10)));
  }

  override _transform(chunk: Buffer, _encoding: BufferEncoding, callback: TransformCallback): void {
    this.pending = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    this.pendingCallback = callback;
    this.pump();
  }

  private readonly pump = (): void => {
    this.timer = undefined;
    const pending = this.pending;
    if (!pending) {
      const callback = this.pendingCallback;
      this.pendingCallback = undefined;
      callback?.();
      return;
    }
    if (this.destroyed) {
      this.pending = undefined;
      this.pendingCallback = undefined;
      return;
    }

    const now = Date.now();
    if (this.startedAt === 0) this.startedAt = now;
    const allowed = Math.floor(((now - this.startedAt) * this.bytesPerSecond) / 1_000);
    const sendBytes = Math.min(pending.length, Math.max(0, allowed - this.sentBytes));
    if (sendBytes > 0) {
      this.sentBytes += sendBytes;
      this.pending = sendBytes === pending.length ? undefined : pending.subarray(sendBytes);
      this.push(pending.subarray(0, sendBytes));
      if (!this.pending) {
        const callback = this.pendingCallback;
        this.pendingCallback = undefined;
        callback?.();
        return;
      }
    }

    // Wait until at least one quantum (about 100ms of data) is affordable.
    const targetMs = ((this.sentBytes + this.quantum) * 1_000) / this.bytesPerSecond;
    const waitMs = Math.max(1, Math.ceil(this.startedAt + targetMs - now));
    this.timer = setTimeout(this.pump, waitMs);
  };

  override _flush(callback: TransformCallback): void {
    if (this.timer) {
      clearTimeout(this.timer);
      this.timer = undefined;
    }
    callback();
  }

  override _destroy(error: Error | null, callback: (error: Error | null) => void): void {
    if (this.timer) {
      clearTimeout(this.timer);
      this.timer = undefined;
    }
    this.pending = undefined;
    this.pendingCallback = undefined;
    callback(error);
  }
}

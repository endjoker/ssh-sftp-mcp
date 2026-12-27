/**
 * 长任务输出缓冲：按字节偏移分页读取，超出上限时从前部回收并报告缺口。
 *
 * 偏移语义：以“该流自任务开始以来累计写入的字节数”为绝对偏移。
 * 被回收的旧输出会体现在 droppedBeforeOffset，调用方据此判断是否发生截断。
 */

export interface BufferSlice {
  text: string;
  fromOffset: number;
  nextOffset: number;
  /** 请求的 afterOffset 早于当前保留窗口时，旧输出已回收的边界。 */
  droppedBeforeOffset: number;
  /** 相对调用方请求的 afterOffset 实际缺失的字节数；已读过的淘汰历史不计入。 */
  droppedBytes: number;
  /** 本次读取相对请求偏移是否发生数据丢失。 */
  dataLost: boolean;
  /** 本次返回的文本是否因为 maxBytes 而被切短。 */
  truncatedInSlice: boolean;
}

/** 生成统一的文本截断/丢失告警（未发生丢失时返回空字符串）。 */
export function formatDataLostWarning(
  streamLabel: string,
  slice: Pick<BufferSlice, 'droppedBytes' | 'dataLost' | 'droppedBeforeOffset'>,
  endOffset: number,
): string {
  if (!slice.dataLost) return '';
  return `[WARNING: Earlier ${streamLabel} is unavailable.\n${slice.droppedBytes} bytes were dropped.\nRetained range: ${slice.droppedBeforeOffset}..${endOffset}.]`;
}

/** A lazily grown byte ring. Absolute offsets never depend on SSH packet boundaries. */
export class OffsetBuffer {
  private storage = Buffer.alloc(0);
  private head = 0;
  private totalBytes = 0;
  private retainedBytes = 0;

  constructor(private readonly maxBytes: number) {}

  get endOffset(): number { return this.totalBytes; }
  get startOffset(): number { return this.totalBytes - this.retainedBytes; }
  get retainedSize(): number { return this.retainedBytes; }

  private copyRange(dest: Buffer, start: number, length: number): void {
    if (length === 0) return;
    const pos = (this.head + start) % this.storage.length;
    const first = Math.min(length, this.storage.length - pos);
    this.storage.copy(dest, 0, pos, pos + first);
    if (first < length) this.storage.copy(dest, first, 0, length - first);
  }

  private resize(capacity: number): void {
    // Avoid pinning a large shared pool after the output budget evicts most of a stream.
    const next = Buffer.allocUnsafeSlow(capacity);
    this.copyRange(next, 0, this.retainedBytes);
    this.storage = next;
    this.head = 0;
  }

  private continuation(relative: number): boolean {
    return (this.storage[(this.head + relative) % this.storage.length]! & 0xc0) === 0x80;
  }

  private discard(bytes: number): number {
    let cut = Math.min(bytes, this.retainedBytes);
    while (cut < this.retainedBytes && this.continuation(cut)) cut++;
    this.head = cut === this.retainedBytes ? 0 : (this.head + cut) % this.storage.length;
    this.retainedBytes -= cut;
    return cut;
  }

  push(text: string): void {
    if (!text) return;
    const bytes = Buffer.byteLength(text, 'utf8');
    this.totalBytes += bytes;
    if (this.maxBytes <= 0) return;
    if (bytes >= this.maxBytes) {
      const input = Buffer.from(text, 'utf8');
      let start = bytes - this.maxBytes;
      while (start < bytes && (input[start]! & 0xc0) === 0x80) start++;
      if (this.storage.length !== this.maxBytes) this.storage = Buffer.allocUnsafeSlow(this.maxBytes);
      this.head = 0;
      this.retainedBytes = input.copy(this.storage, 0, start);
      return;
    }
    const excess = this.retainedBytes + bytes - this.maxBytes;
    if (excess > 0) this.discard(excess);
    const needed = this.retainedBytes + bytes;
    if (this.storage.length < needed) {
      this.resize(Math.min(this.maxBytes, Math.max(256, needed, this.storage.length * 2)));
    }
    const tail = (this.head + this.retainedBytes) % this.storage.length;
    const room = this.storage.length - tail;
    if (bytes <= room) {
      this.storage.write(text, tail, bytes, 'utf8');
    } else {
      // The physical wrap point can split a UTF-8 code point.
      const input = Buffer.from(text, 'utf8');
      input.copy(this.storage, tail, 0, room);
      input.copy(this.storage, 0, room);
    }
    this.retainedBytes = needed;
  }

  evictOldest(bytesToFree: number): number {
    if (bytesToFree <= 0 || this.retainedBytes === 0) return 0;
    if (bytesToFree >= this.retainedBytes) return this.clearRetained();
    const freed = this.discard(Math.ceil(bytesToFree));
    if (!this.retainedBytes) this.clearRetained();
    else if (this.storage.length > Math.max(256, 4 * this.retainedBytes)) this.resize(2 * this.retainedBytes);
    return freed;
  }

  clearRetained(): number {
    const freed = this.retainedBytes;
    this.storage = Buffer.alloc(0);
    this.head = this.retainedBytes = 0;
    return freed;
  }

  /** Rewind an offset inside a code point. A metadata-only read consumes no output. */
  slice(afterOffset: number, maxBytes: number, metadataOnly = false): BufferSlice {
    const requested = Math.max(0, Math.floor(afterOffset));
    const droppedBeforeOffset = this.startOffset;
    const droppedBytes = Math.max(0, droppedBeforeOffset - requested);
    let from = Math.min(this.retainedBytes, Math.max(0, requested - droppedBeforeOffset));
    while (from > 0 && from < this.retainedBytes && this.continuation(from)) from--;
    let to = metadataOnly ? from : Math.min(this.retainedBytes, from + Math.max(1, Math.floor(maxBytes)));
    while (to > from && to < this.retainedBytes && this.continuation(to)) to--;
    let text = '';
    if (to > from) {
      const pos = (this.head + from) % this.storage.length;
      if (pos + to - from <= this.storage.length) {
        text = this.storage.toString('utf8', pos, pos + to - from);
      } else {
        const both = Buffer.allocUnsafe(to - from);
        this.copyRange(both, from, to - from);
        text = both.toString('utf8');
      }
    }
    return {
      text,
      fromOffset: droppedBeforeOffset + from,
      nextOffset: droppedBeforeOffset + to,
      droppedBeforeOffset, droppedBytes, dataLost: droppedBytes > 0,
      truncatedInSlice: to < this.retainedBytes,
    };
  }

  snapshot(): { endOffset: number; startOffset: number; retainedBytes: number } {
    return { endOffset: this.totalBytes, startOffset: this.startOffset, retainedBytes: this.retainedBytes };
  }
}

/** 从 UTF-8 字符串中切掉前 n 个字节（不切断多字节字符）。 */
export function sliceByBytes(text: string, bytes: number): string {
  if (bytes <= 0) return text;
  const buffer = Buffer.from(text, 'utf8');
  if (buffer.length <= bytes) return '';
  let start = Math.min(bytes, buffer.length);
  // 回退到字符起始字节（UTF-8 续字节形如 10xxxxxx）。
  while (start > 0 && start < buffer.length && (buffer[start]! & 0xc0) === 0x80) {
    start -= 1;
  }
  return buffer.subarray(start).toString('utf8');
}

/** 只保留前 n 个字节（不切断多字节字符）。 */
export function takeByBytes(text: string, bytes: number): string {
  if (bytes <= 0) return '';
  const buffer = Buffer.from(text, 'utf8');
  if (buffer.length <= bytes) return text;
  let end = Math.min(bytes, buffer.length);
  while (end > 0 && (buffer[end]! & 0xc0) === 0x80) {
    end -= 1;
  }
  return buffer.subarray(0, end).toString('utf8');
}

export interface OutputBufferParticipant {
  retainedOutputBytes(): number;
  /** 释放已结束/已关闭历史项的输出缓冲（不得删除运行中项），返回实际释放字节数。 */
  evictFinishedOutput(bytesToFree: number, protectId?: string): number;
  /** 从活跃项缓冲头部按字节裁剪以严守全局上限，返回实际释放字节数。 */
  trimActiveOutput(bytesToFree: number): number;
}

/** 跨 TaskManager / ShellManager 共享的全局输出缓冲预算协调器。 */
export class OutputBufferBudget {
  private readonly participants: OutputBufferParticipant[] = [];

  constructor(private readonly maxTotalBytes: number) {}

  get limitBytes(): number {
    return this.maxTotalBytes;
  }

  register(participant: OutputBufferParticipant): void {
    if (!this.participants.includes(participant)) {
      this.participants.push(participant);
    }
  }

  totalRetainedBytes(): number {
    let total = 0;
    for (const p of this.participants) total += p.retainedOutputBytes();
    return total;
  }

  enforce(protectId?: string): void {
    let total = this.totalRetainedBytes();
    if (total <= this.maxTotalBytes) return;

    // 1) 优先清理所有参与者的已完成/已关闭历史缓冲
    for (const p of this.participants) {
      if (total <= this.maxTotalBytes) return;
      total -= p.evictFinishedOutput(total - this.maxTotalBytes, protectId);
    }

    // 2) 若活跃项总占用仍超出全局预算，从活跃缓冲头部精确裁剪（保留运行中项并触发 dataLost 标记）
    for (const p of this.participants) {
      if (total <= this.maxTotalBytes) return;
      total -= p.trimActiveOutput(total - this.maxTotalBytes);
    }

    // 3) 兜底：若受保护刚结束项本身仍超出全局预算，允许裁剪其缓冲头部以保证严守全局上限
    if (total > this.maxTotalBytes && protectId !== undefined) {
      for (const p of this.participants) {
        if (total <= this.maxTotalBytes) return;
        total -= p.evictFinishedOutput(total - this.maxTotalBytes);
      }
    }
  }
}

/**
 * 长任务输出缓冲：按字节偏移分页读取，超出上限时从前部回收并报告缺口。
 *
 * 偏移语义：以“该流自任务开始以来累计写入的字节数”为绝对偏移。
 * 被回收的旧输出会体现在 droppedBeforeOffset，调用方据此判断是否发生截断。
 */

export interface OffsetChunk {
  /** 本片段在流中的起始字节偏移。 */
  start: number;
  /** 本片段文本。 */
  text: string;
  /** 本片段字节数（UTF-8）。 */
  bytes: number;
}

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

export class OffsetBuffer {
  private readonly chunks: OffsetChunk[] = [];
  private totalBytes = 0;
  private retainedBytes = 0;

  constructor(private readonly maxBytes: number) {}

  /** 累计写入的总字节数（含已回收部分）。 */
  get endOffset(): number {
    return this.totalBytes;
  }

  /** 当前仍可读取的最早偏移。 */
  get startOffset(): number {
    return this.totalBytes - this.retainedBytes;
  }

  push(text: string): void {
    if (text === '') return;
    const bytes = Buffer.byteLength(text, 'utf8');
    this.totalBytes += bytes;

    if (bytes >= this.maxBytes) {
      // A single stream event may exceed the entire retention budget. Keep
      // only the largest UTF-8-safe suffix that fits the configured cap.
      const buffer = Buffer.from(text, 'utf8');
      let start = Math.max(0, buffer.length - this.maxBytes);
      while (start < buffer.length && (buffer[start]! & 0xc0) === 0x80) start += 1;
      const retained = buffer.subarray(start).toString('utf8');
      const retainedBytes = Buffer.byteLength(retained, 'utf8');
      this.chunks.length = 0;
      this.chunks.push({ start: this.totalBytes - retainedBytes, text: retained, bytes: retainedBytes });
      this.retainedBytes = retainedBytes;
      return;
    }

    this.chunks.push({ start: this.totalBytes - bytes, text, bytes });
    this.retainedBytes += bytes;
    while (this.retainedBytes > this.maxBytes && this.chunks.length > 0) {
      const dropped = this.chunks.shift();
      if (!dropped) break;
      this.retainedBytes -= dropped.bytes;
    }
  }

  /** 当前仍保留在内存中的字节数。 */
  get retainedSize(): number {
    return this.retainedBytes;
  }

  /** 按全局缓冲预算主动淘汰最旧片段（必要时按 UTF-8 字符边界裁剪首块），返回实际释放字节数。 */
  evictOldest(bytesToFree: number): number {
    if (bytesToFree <= 0 || this.retainedBytes === 0) return 0;
    let freed = 0;
    while (freed < bytesToFree && this.chunks.length > 0) {
      const head = this.chunks[0]!;
      const remainingNeed = bytesToFree - freed;
      if (head.bytes <= remainingNeed) {
        this.chunks.shift();
        this.retainedBytes -= head.bytes;
        freed += head.bytes;
        continue;
      }
      // 仅裁剪首块前部，按 UTF-8 字符边界向前跳过至少 remainingNeed 字节（避免切碎多字节字符）。
      const buf = Buffer.from(head.text, 'utf8');
      let cut = Math.min(remainingNeed, buf.length);
      while (cut < buf.length && (buf[cut]! & 0xc0) === 0x80) cut += 1;
      if (cut >= buf.length) {
        this.chunks.shift();
        this.retainedBytes -= head.bytes;
        freed += head.bytes;
        continue;
      }
      const keptText = buf.subarray(cut).toString('utf8');
      const keptBytes = Buffer.byteLength(keptText, 'utf8');
      const droppedBytes = head.bytes - keptBytes;
      head.start += droppedBytes;
      head.text = keptText;
      head.bytes = keptBytes;
      this.retainedBytes -= droppedBytes;
      freed += droppedBytes;
      break;
    }
    return freed;
  }

  /** 清空全部保留内容（推进 startOffset 至 endOffset，保留总写入计数）。 */
  clearRetained(): number {
    const freed = this.retainedBytes;
    this.chunks.length = 0;
    this.retainedBytes = 0;
    return freed;
  }

  /** 读取 [afterOffset, afterOffset + maxBytes) 的文本。 */
  slice(afterOffset: number, maxBytes: number): BufferSlice {
    const requested = Math.max(0, Math.floor(afterOffset));
    const droppedBeforeOffset = this.startOffset;
    const droppedBytes = Math.max(0, droppedBeforeOffset - requested);
    const dataLost = droppedBytes > 0;
    let cursor = Math.max(requested, this.startOffset);
    let budget = Math.max(1, Math.floor(maxBytes));
    const parts: string[] = [];

    for (const chunk of this.chunks) {
      const chunkEnd = chunk.start + chunk.bytes;
      if (chunkEnd <= cursor) continue;
      if (budget <= 0) break;

      // 需要从片段中间开始时，按字符边界切分；偏移按字节推进。
      let text = chunk.text;
      if (cursor > chunk.start) {
        const skipBytes = cursor - chunk.start;
        text = sliceByBytes(text, skipBytes);
      }
      const textBytes = Buffer.byteLength(text, 'utf8');
      if (textBytes <= budget) {
        parts.push(text);
        budget -= textBytes;
        cursor += textBytes;
        continue;
      }
      const clipped = takeByBytes(text, budget);
      parts.push(clipped);
      const clippedBytes = Buffer.byteLength(clipped, 'utf8');
      cursor += clippedBytes;
      budget = 0;
      break;
    }

    const text = parts.join('');
    return {
      text,
      fromOffset: Math.max(requested, droppedBeforeOffset),
      nextOffset: cursor,
      droppedBeforeOffset,
      droppedBytes,
      dataLost,
      truncatedInSlice: cursor < this.totalBytes && budget <= 0,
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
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
  /** 本次返回的文本是否因为 maxBytes 而被切短。 */
  truncatedInSlice: boolean;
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

  /** 读取 [afterOffset, afterOffset + maxBytes) 的文本。 */
  slice(afterOffset: number, maxBytes: number): BufferSlice {
    const requested = Math.max(0, Math.floor(afterOffset));
    const droppedBeforeOffset = this.startOffset;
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
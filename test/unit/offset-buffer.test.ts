import assert from 'node:assert/strict';
import { test } from 'node:test';
import { OffsetBuffer, sliceByBytes } from '../../src/offset-buffer.js';

test('按偏移增量读取', () => {
  const buffer = new OffsetBuffer(1024);
  buffer.push('hello ');
  buffer.push('world');

  const first = buffer.slice(0, 1024);
  assert.equal(first.text, 'hello world');
  assert.equal(first.nextOffset, 11);
  assert.equal(first.droppedBeforeOffset, 0);

  buffer.push('!');
  const second = buffer.slice(first.nextOffset, 1024);
  assert.equal(second.text, '!');
  assert.equal(second.nextOffset, 12);

  const empty = buffer.slice(12, 1024);
  assert.equal(empty.text, '');
  assert.equal(empty.nextOffset, 12);
});

test('超出缓冲上限时回收旧输出并报告缺口', () => {
  const buffer = new OffsetBuffer(10);
  buffer.push('AAAAAAAAAA'); // 10 字节
  buffer.push('BBBBBBBBBB'); // 再 10 字节
  // 只保留最新一段（实现至少保留最后一个片段）
  const slice = buffer.slice(0, 1024);
  assert.equal(slice.droppedBeforeOffset, 10);
  assert.equal(slice.text, 'BBBBBBBBBB');
  assert.equal(slice.fromOffset, 10);
  assert.equal(slice.nextOffset, 20);
});

test('单个超大 UTF-8 chunk 不会突破缓冲上限', () => {
  const buffer = new OffsetBuffer(5);
  buffer.push('a中文bc'); // 9 bytes；最大尾部完整字符后缀为“文bc”（5 bytes）

  const snapshot = buffer.snapshot();
  assert.equal(snapshot.endOffset, 9);
  assert.equal(snapshot.startOffset, 4);
  assert.equal(snapshot.retainedBytes, 5);
  const slice = buffer.slice(0, 100);
  assert.equal(slice.text, '文bc');
  assert.equal(slice.fromOffset, 4);
  assert.equal(slice.nextOffset, 9);
  assert.equal(slice.droppedBeforeOffset, 4);
});

test('maxBytes 截断本次返回', () => {
  const buffer = new OffsetBuffer(1024);
  buffer.push('0123456789');
  const slice = buffer.slice(0, 4);
  assert.equal(slice.text, '0123');
  assert.equal(slice.nextOffset, 4);
  assert.equal(slice.truncatedInSlice, true);
});

test('sliceByBytes 不切断多字节字符', () => {
  const text = '中文abc'; // 中=3B 文=3B a=1B
  assert.equal(sliceByBytes(text, 0), text);
  assert.equal(sliceByBytes(text, 3), '文abc');
  // 切在字符中间时回退到字符起点
  assert.equal(sliceByBytes(text, 2), '中文abc');
  assert.equal(sliceByBytes(text, 6), 'abc');
  assert.equal(sliceByBytes(text, 100), '');
});

test('环形缓冲按完整字符保留最长尾部，非对齐游标回退且摘要不消费正文', () => {
  const buffer = new OffsetBuffer(32 * 1024);
  buffer.push('x'.repeat(32 * 1024));
  buffer.push('y');
  assert.equal(buffer.startOffset, 1);
  assert.equal(buffer.retainedSize, 32 * 1024);
  assert.equal(buffer.slice(0, 65536).droppedBytes, 1);
  buffer.clearRetained();
  const start = buffer.endOffset;
  buffer.push('中😀ab');
  for (const [offset, expected] of [[1, 0], [2, 0], [4, 3], [5, 3], [6, 3]] as const) {
    const page = buffer.slice(start + offset, 32);
    assert.equal(page.fromOffset, start + expected);
    assert.equal(page.text, expected === 0 ? '中😀ab' : '😀ab');
    assert.equal(page.nextOffset, start + 9);
    const meta = buffer.slice(start + offset, 32, true);
    assert.equal(meta.nextOffset, page.fromOffset);
    assert.equal(meta.text, '');
    assert.ok(meta.truncatedInSlice);
  }
});

test('环形缓冲与线性 UTF-8 参考窗口一致，覆盖回绕、扩容、主动回收和重置', () => {
  const chunks = ['a', '中', '😀', 'bcd', 'あ𐍈尾', 'x'.repeat(89), '华'.repeat(157)];
  let seed = 581;
  const next = (n: number) => (seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0) % n;
  for (const capacity of [1, 3, 7, 64, 509, 2049]) {
    const ring = new OffsetBuffer(capacity);
    let retained = Buffer.alloc(0);
    let total = 0;
    for (let i = 0; i < 600; i++) {
      const text = chunks[next(chunks.length)]!;
      ring.push(text);
      retained = Buffer.concat([retained, Buffer.from(text)]);
      total += Buffer.byteLength(text);
      let cut = Math.max(0, retained.length - capacity);
      while (cut < retained.length && (retained[cut]! & 0xc0) === 0x80) cut++;
      retained = retained.subarray(cut);
      if (i % 17 === 0) {
        const amount = next(capacity + 1);
        let freed = Math.min(amount, retained.length);
        while (freed < retained.length && (retained[freed]! & 0xc0) === 0x80) freed++;
        assert.equal(ring.evictOldest(amount), freed);
        retained = retained.subarray(freed);
      }
      if (i % 111 === 0) {
        assert.equal(ring.clearRetained(), retained.length);
        retained = Buffer.alloc(0);
      }
      assert.equal(ring.startOffset, total - retained.length);
      assert.equal(ring.endOffset, total);
      assert.equal(ring.slice(0, capacity).text, retained.toString());
      const start = next(retained.length + 1);
      const page = ring.slice(ring.startOffset + start, 11);
      const original = retained.subarray(page.fromOffset - ring.startOffset, page.nextOffset - ring.startOffset);
      assert.ok(page.fromOffset <= ring.startOffset + start && original.length <= 11);
      assert.deepEqual(Buffer.from(page.text), original);
    }
  }
});

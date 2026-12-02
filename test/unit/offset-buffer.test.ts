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
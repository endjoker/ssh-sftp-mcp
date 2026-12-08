import assert from 'node:assert/strict';
import { test } from 'node:test';
import { utf8CompletePrefixLength } from '../../src/sftp.js';

test('ASCII, Chinese and four-byte characters count complete prefixes', () => {
  const text = 'a中文😀';
  const buffer = Buffer.from(text, 'utf8');
  assert.equal(utf8CompletePrefixLength(buffer), buffer.length);
});

test('a truncated multi-byte tail is left for the next page', () => {
  const buffer = Buffer.from('中文', 'utf8'); // 6 bytes
  assert.equal(utf8CompletePrefixLength(buffer.subarray(0, 4)), 3);
  assert.equal(utf8CompletePrefixLength(buffer.subarray(0, 2)), 0);
  assert.equal(utf8CompletePrefixLength(buffer.subarray(0, 5)), 3);
});

test('invalid bytes advance by one instead of stalling the cursor', () => {
  const buffer = Buffer.from([0xff, 0x41, 0xe4, 0xb8]); // invalid, 'A', truncated 中
  assert.equal(utf8CompletePrefixLength(buffer), 2);
});

test('a four-byte character split across a window is not partially returned', () => {
  const buffer = Buffer.from('😀x', 'utf8');
  assert.equal(utf8CompletePrefixLength(buffer.subarray(0, 3)), 0);
  assert.equal(utf8CompletePrefixLength(buffer.subarray(0, 4)), 4);
});
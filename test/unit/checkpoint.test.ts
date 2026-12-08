import assert from 'node:assert/strict';
import { test } from 'node:test';
import { isResumableCheckpoint } from '../../src/sftp.js';

test('resumable checkpoints require a positive hashed prefix', () => {
  assert.equal(isResumableCheckpoint({ path: '/tmp/.a.part', bytes: 128, sha256: 'abc' }), true);
  assert.equal(isResumableCheckpoint({ path: '/tmp/.a.part', bytes: 128, sha256: 'abc', kind: 'resumable' }), true);
});

test('cleanup-only and legacy zero-byte markers are never resumed', () => {
  assert.equal(isResumableCheckpoint({ path: '/tmp/.a.part', bytes: 0, sha256: '' }), false);
  assert.equal(isResumableCheckpoint({ path: '/tmp/.a.part', bytes: 0, sha256: '', kind: 'cleanup' }), false);
  assert.equal(isResumableCheckpoint({ path: '/tmp/.a.part', bytes: 512, sha256: 'abc', kind: 'cleanup' }), false);
});
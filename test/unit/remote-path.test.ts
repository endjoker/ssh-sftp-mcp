import assert from 'node:assert/strict';
import { test } from 'node:test';
import { assertRemotePath } from '../../src/sftp.js';

test('Windows 远端路径按显式配置转换，POSIX 模式语义保持一致', () => {
  assert.equal(assertRemotePath('C:\\Data\\test.bin', 'windows'), '/C:/Data/test.bin');
  assert.equal(assertRemotePath('C:/Data/test.bin', 'windows'), '/C:/Data/test.bin');
  assert.equal(assertRemotePath('/C:/Data/test.bin', 'windows'), '/C:/Data/test.bin');
  assert.equal(assertRemotePath('data\\test.bin', 'windows'), 'data/test.bin');
  assert.throws(() => assertRemotePath('C:\\Data\\test.bin'), { code: 'INVALID_ARGUMENT' });
  assert.throws(() => assertRemotePath('C:relative.bin', 'windows'), { code: 'INVALID_ARGUMENT' });
  assert.throws(() => assertRemotePath('\\\\server\\share', 'windows'), { code: 'INVALID_ARGUMENT' });
});

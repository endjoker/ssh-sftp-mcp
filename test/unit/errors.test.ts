import assert from 'node:assert/strict';
import { test } from 'node:test';
import { AppError, toToolError } from '../../src/errors.js';

test('AppError keeps typed codes', () => {
  const error = new AppError('COMMAND_RESULT_UNKNOWN', 'outcome unknown');
  assert.deepEqual(toToolError(error), { code: 'COMMAND_RESULT_UNKNOWN', message: 'outcome unknown' });
});

test('plain Error strings use the same known-code mapping', () => {
  assert.deepEqual(toToolError(new Error('COMMAND_RESULT_UNKNOWN: no exit status')), {
    code: 'COMMAND_RESULT_UNKNOWN',
    message: 'no exit status',
  });
  assert.deepEqual(toToolError(new Error('RETRY_NOT_ALLOWED: already replayed')), {
    code: 'RETRY_NOT_ALLOWED',
    message: 'already replayed',
  });
});

test('unknown prefixes never leak through as codes', () => {
  assert.deepEqual(toToolError(new Error('SOMETHING_UNLISTED: detail')), {
    code: 'INTERNAL_ERROR',
    message: '内部错误；细节已写入服务端 stderr 日志。',
  });
});
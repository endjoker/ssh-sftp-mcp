import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { AppError } from '../../src/errors.js';
import {
  assertLocalSourceFile,
  assertOverwritableTarget,
  inspectLocalTarget,
  makeTempPath,
  normalizeLocalPath,
  publishNoOverwrite,
  publishOverwrite,
} from '../../src/safe-path.js';

function tempDir(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'ssh-mcp-test-'));
}

test('本地路径规范化：拒绝空值与控制字符', () => {
  assert.throws(() => normalizeLocalPath(''), /不能为空/);
  assert.throws(() => normalizeLocalPath('   '), /不能为空/);
  assert.throws(() => normalizeLocalPath('a\u0000b'), /控制字符/);
});

test('本地路径规范化：相对路径转为绝对路径', () => {
  const result = normalizeLocalPath('./foo.txt');
  assert.equal(path.isAbsolute(result), true);
  assert.equal(result.endsWith('foo.txt'), true);
});

test('上传源必须是常规文件', () => {
  const dir = tempDir();
  const file = path.join(dir, 'a.txt');
  fs.writeFileSync(file, 'hello');
  assertLocalSourceFile(file);
  assert.throws(
    () => assertLocalSourceFile(dir),
    (error: unknown) => error instanceof AppError && error.code === 'INVALID_ARGUMENT',
  );
  assert.throws(
    () => assertLocalSourceFile(path.join(dir, 'missing.txt')),
    (error: unknown) => error instanceof AppError && error.code === 'FILE_NOT_FOUND',
  );
});

test('临时文件与目标同目录且名称唯一', () => {
  const dir = tempDir();
  const target = path.join(dir, 'report.log');
  const first = makeTempPath(target);
  const second = makeTempPath(target);
  assert.equal(path.dirname(first), dir);
  assert.notEqual(first, second);
  assert.match(path.basename(first), /^\.report\.log\.[0-9a-f]+\.part$/);
});

test('overwrite=false：硬链接发布成功且不覆盖既有文件', () => {
  const dir = tempDir();
  const target = path.join(dir, 'result.bin');
  const temp = makeTempPath(target);
  fs.writeFileSync(temp, 'payload');

  const published = publishNoOverwrite(temp, target);
  assert.equal(published.overwritten, false);
  assert.equal(published.atomicPublish, true);
  assert.equal(fs.readFileSync(target, 'utf8'), 'payload');
  assert.equal(fs.existsSync(temp), false);

  const second = makeTempPath(target);
  fs.writeFileSync(second, 'other');
  assert.throws(
    () => publishNoOverwrite(second, target),
    (error: unknown) => error instanceof AppError && error.code === 'FILE_EXISTS',
  );
  assert.equal(fs.readFileSync(target, 'utf8'), 'payload');
  fs.rmSync(second, { force: true });
});

test('overwrite=true：rename 替换既有文件', () => {
  const dir = tempDir();
  const target = path.join(dir, 'result.bin');
  fs.writeFileSync(target, 'old');
  const temp = makeTempPath(target);
  fs.writeFileSync(temp, 'new');

  const published = publishOverwrite(temp, target);
  assert.equal(published.overwritten, true);
  assert.equal(published.atomicPublish, true);
  assert.equal(fs.readFileSync(target, 'utf8'), 'new');
  assert.equal(fs.existsSync(temp), false);
});

test('inspectLocalTarget 识别目录与不存在', () => {
  const dir = tempDir();
  assert.equal(inspectLocalTarget(path.join(dir, 'nope')).exists, false);
  const dirState = inspectLocalTarget(dir);
  assert.equal(dirState.isDirectory, true);
});

test('拒绝符号链接作为发布目标（平台支持时）', () => {
  const dir = tempDir();
  const real = path.join(dir, 'real.txt');
  fs.writeFileSync(real, 'x');
  const link = path.join(dir, 'link.txt');
  try {
    fs.symlinkSync(real, link);
  } catch {
    return; // 平台/权限不支持创建符号链接时跳过
  }
  assert.throws(
    () => assertOverwritableTarget(link, true),
    (error: unknown) => error instanceof AppError && error.code === 'INVALID_ARGUMENT',
  );
});
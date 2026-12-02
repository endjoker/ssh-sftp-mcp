import assert from 'node:assert/strict';
import { test } from 'node:test';
import { normalizeHost, normalizePort, normalizeUsername, resolveTimeoutMs } from '../../src/policy.js';
import { AppError } from '../../src/errors.js';

test('主机名规范化：域名小写并去掉末尾点', () => {
  const result = normalizeHost('Example.COM.');
  assert.equal(result.host, 'example.com');
  assert.equal(result.kind, 'dns');
});

test('主机名规范化：IPv4 与 IPv6 均可接受', () => {
  assert.deepEqual(normalizeHost('127.0.0.1'), { host: '127.0.0.1', display: '127.0.0.1', kind: 'ipv4' });
  assert.equal(normalizeHost('::1').kind, 'ipv6');
  assert.equal(normalizeHost('[2001:DB8::1]').host, '2001:db8::1');
  assert.equal(normalizeHost('[::1]').kind, 'ipv6');
});

test('主机名规范化：IDN 转 Punycode', () => {
  const result = normalizeHost('例子.测试');
  assert.equal(result.host, 'xn--fsqu00a.xn--0zwm56d');
});

test('主机名规范化：拒绝控制字符、空白与危险字符', () => {
  for (const bad of ['', '   ', 'a b', 'host\u0000', 'host/path', 'user@host', 'host:22', '[::1', '::1]']) {
    assert.throws(
      () => normalizeHost(bad),
      (error: unknown) => error instanceof AppError && error.code === 'INVALID_ARGUMENT',
      `应拒绝：${JSON.stringify(bad)}`,
    );
  }
});

test('主机名规范化：拒绝非法标签', () => {
  for (const bad of ['-bad.example.com', 'bad-.example.com', 'a..b', 'a'.repeat(64) + '.com']) {
    assert.throws(
      () => normalizeHost(bad),
      (error: unknown) => error instanceof AppError && error.code === 'INVALID_ARGUMENT',
      `应拒绝：${bad}`,
    );
  }
});

test('端口边界', () => {
  assert.equal(normalizePort(undefined), 22);
  assert.equal(normalizePort(65001), 65001);
  for (const bad of [0, 65536, -1, 1.5, '22']) {
    assert.throws(
      () => normalizePort(bad),
      (error: unknown) => error instanceof AppError && error.code === 'INVALID_ARGUMENT',
      `应拒绝端口：${String(bad)}`,
    );
  }
});

test('用户名边界', () => {
  assert.equal(normalizeUsername(' ops '), 'ops');
  assert.throws(() => normalizeUsername(''), /username/);
  assert.throws(() => normalizeUsername('a\u0000b'), /控制字符/);
});

test('超时解析：默认值、越界拒绝', () => {
  assert.equal(resolveTimeoutMs(undefined, 30_000, 600_000, 'timeoutMs'), 30_000);
  assert.equal(resolveTimeoutMs(60_000, 30_000, 600_000, 'timeoutMs'), 60_000);
  assert.throws(
    () => resolveTimeoutMs(1, 30_000, 600_000, 'timeoutMs'),
    (error: unknown) => error instanceof AppError && error.code === 'INVALID_ARGUMENT',
  );
  assert.throws(
    () => resolveTimeoutMs(900_000, 30_000, 600_000, 'timeoutMs'),
    (error: unknown) => error instanceof AppError && error.code === 'LIMIT_EXCEEDED',
  );
});
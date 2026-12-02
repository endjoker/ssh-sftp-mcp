import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { loadConfig } from '../../src/config.js';
import { resolveAuth } from '../../src/credentials.js';
import { AppError } from '../../src/errors.js';

const baseConfig = loadConfig({});

function envWith(values: Record<string, string>): NodeJS.ProcessEnv {
  return { ...values };
}

function isAppError(code: string) {
  return (error: unknown): boolean => error instanceof AppError && error.code === code;
}

test('password：只接受带允许前缀的环境变量名', () => {
  const env = envWith({ SSH_MCP_PASSWORD_OK: 'secret' });
  const resolved = resolveAuth(
    { type: 'password', passwordEnv: 'SSH_MCP_PASSWORD_OK' },
    baseConfig,
    env,
  );
  assert.equal(resolved.authType, 'password');
  assert.equal(resolved.ssh.password, 'secret');

  assert.throws(
    () => resolveAuth({ type: 'password', passwordEnv: 'OTHER_SECRET' }, baseConfig, env),
    isAppError('INVALID_ARGUMENT'),
  );
});

test('password：变量未设置或为空必须失败', () => {
  assert.throws(
    () => resolveAuth({ type: 'password', passwordEnv: 'SSH_MCP_PASSWORD_MISSING' }, baseConfig, {}),
    isAppError('AUTH_FAILED'),
  );
  assert.throws(
    () => resolveAuth({ type: 'password', passwordEnv: 'SSH_MCP_PASSWORD_EMPTY' }, baseConfig, {
      SSH_MCP_PASSWORD_EMPTY: '',
    }),
    isAppError('AUTH_FAILED'),
  );
});

test('password：配置禁用时即使变量存在也拒绝', () => {
  const config = loadConfig({ SSH_MCP_ENABLE_PASSWORD_AUTH: 'false' });
  assert.throws(
    () =>
      resolveAuth({ type: 'password', passwordEnv: 'SSH_MCP_PASSWORD_OK' }, config, {
        SSH_MCP_PASSWORD_OK: 'secret',
      }),
    isAppError('AUTH_FAILED'),
  );
});

test('keyPath：读取私钥并拒绝不存在的路径', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ssh-mcp-key-'));
  const keyPath = path.join(dir, 'id_test');
  fs.writeFileSync(keyPath, '-----BEGIN OPENSSH PRIVATE KEY-----\n');
  const resolved = resolveAuth({ type: 'keyPath', keyPath }, baseConfig, {});
  assert.equal(resolved.authType, 'keyPath');
  assert.ok(Buffer.isBuffer(resolved.ssh.privateKey));

  assert.throws(
    () => resolveAuth({ type: 'keyPath', keyPath: path.join(dir, 'missing') }, baseConfig, {}),
    isAppError('AUTH_FAILED'),
  );
});

test('keyPath：口令只从环境变量读取，缺失即失败', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ssh-mcp-key-'));
  const keyPath = path.join(dir, 'id_test');
  fs.writeFileSync(keyPath, 'key-material');

  const resolved = resolveAuth(
    { type: 'keyPath', keyPath, passphraseEnv: 'SSH_MCP_PASSPHRASE_TEST' },
    baseConfig,
    { SSH_MCP_PASSPHRASE_TEST: 'passphrase' },
  );
  assert.equal(resolved.ssh.passphrase, 'passphrase');

  assert.throws(
    () =>
      resolveAuth({ type: 'keyPath', keyPath, passphraseEnv: 'SSH_MCP_PASSPHRASE_MISSING' }, baseConfig, {}),
    isAppError('AUTH_FAILED'),
  );
});

test('agent：无 SSH_AUTH_SOCK 时按平台处理', () => {
  const previous = process.env['SSH_AUTH_SOCK'];
  delete process.env['SSH_AUTH_SOCK'];
  try {
    if (process.platform === 'win32') {
      const resolved = resolveAuth({ type: 'agent' }, baseConfig, {});
      assert.equal(resolved.ssh.agent, 'pageant');
    } else {
      assert.throws(() => resolveAuth({ type: 'agent' }, baseConfig, {}), isAppError('AUTH_FAILED'));
    }
  } finally {
    if (previous !== undefined) process.env['SSH_AUTH_SOCK'] = previous;
  }
});
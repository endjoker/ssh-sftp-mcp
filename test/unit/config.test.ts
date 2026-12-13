import assert from 'node:assert/strict';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { loadConfig } from '../../src/config.js';
import { ConfigError } from '../../src/errors.js';

test('默认配置符合设计文档', () => {
  const config = loadConfig({});
  assert.equal(config.toolset, 'compact');
  assert.equal(config.enablePasswordAuth, true);
  assert.equal(config.allowPlaintextPassword, false);
  assert.equal(config.passwordEnvPrefix, 'SSH_MCP_PASSWORD_');
  assert.equal(config.maxConnections, 8);
  assert.equal(config.maxChannelsPerConnection, 4);
  assert.equal(config.maxActiveTransfers, 2);
  assert.equal(config.maxTasks, 16);
  assert.equal(config.maxShells, 4);
  assert.equal(config.idleTimeoutMs, 600_000);
  assert.equal(config.shellIdleTimeoutMs, 300_000);
  assert.equal(config.connectTimeoutMs, 15_000);
  assert.equal(config.execTimeoutMs, 30_000);
  assert.equal(config.bgTaskTimeoutMs, 300_000);
  assert.equal(config.maxExecTimeoutMs, 600_000);
  assert.equal(config.taskOutputBufferBytes, 4_194_304);
  assert.equal(config.shellOutputBufferBytes, 1_048_576);
  assert.equal(config.maxOutputBytes, 1_048_576);
  assert.equal(config.transferTimeoutMs, 3_600_000);
  assert.equal(config.transferRateLimitBps, 0);
  assert.equal(config.readTextTimeoutMs, 15_000);
  assert.equal(config.allowLegacyAlgorithms, false);
  assert.deepEqual(config.legacyHosts, []);
  assert.deepEqual(config.hostAllowlist, []);
  assert.deepEqual(config.localRoots, []);
  assert.deepEqual(config.remoteRoots, []);
  assert.equal(config.logLevel, 'warn');
  assert.equal(config.knownHostsPath, undefined);
});

test('known_hosts 路径展开本机家目录前缀', () => {
  assert.equal(loadConfig({ SSH_MCP_KNOWN_HOSTS: '~/.ssh/known_hosts' }).knownHostsPath,
    path.join(os.homedir(), '.ssh', 'known_hosts'));
  assert.equal(loadConfig({ SSH_MCP_KNOWN_HOSTS: '~\\.ssh\\known_hosts' }).knownHostsPath,
    path.join(os.homedir(), '.ssh', 'known_hosts'));
});

test('环境变量覆盖数值与布尔值', () => {
  const config = loadConfig({
    SSH_MCP_TOOLSET: 'full',
    SSH_MCP_MAX_CONNECTIONS: '3',
    SSH_MCP_ENABLE_PASSWORD_AUTH: 'false',
    SSH_MCP_ALLOW_PLAINTEXT_PASSWORD: 'true',
    SSH_MCP_KNOWN_HOSTS: 'D:/keys/known_hosts',
    SSH_MCP_TRANSFER_TIMEOUT_MS: '120000',
    SSH_MCP_ALLOW_LEGACY_ALGORITHMS: 'true',
    SSH_MCP_LEGACY_HOSTS: ' 10.0.0.8 , [10.0.0.9]:2222 ,, !10.0.0.10 ',
    SSH_MCP_LOG_LEVEL: 'debug',
  });
  assert.equal(config.toolset, 'full');
  assert.equal(config.maxConnections, 3);
  assert.equal(config.enablePasswordAuth, false);
  assert.equal(config.allowPlaintextPassword, true);
  assert.equal(config.knownHostsPath, 'D:/keys/known_hosts');
  assert.equal(config.transferTimeoutMs, 120_000);
  assert.equal(config.allowLegacyAlgorithms, true);
  assert.deepEqual(config.legacyHosts, ['10.0.0.8', '[10.0.0.9]:2222', '!10.0.0.10']);
  assert.equal(config.logLevel, 'debug');
});

test('非法配置直接失败', () => {
  assert.throws(() => loadConfig({ SSH_MCP_MAX_CONNECTIONS: 'abc' }), ConfigError);
  assert.throws(() => loadConfig({ SSH_MCP_MAX_CONNECTIONS: '0' }), ConfigError);
  assert.throws(() => loadConfig({ SSH_MCP_ENABLE_PASSWORD_AUTH: 'maybe' }), ConfigError);
  assert.throws(() => loadConfig({ SSH_MCP_ALLOW_PLAINTEXT_PASSWORD: 'maybe' }), ConfigError);
  assert.throws(() => loadConfig({ SSH_MCP_ALLOW_LEGACY_ALGORITHMS: 'yes-maybe' }), ConfigError);
  assert.throws(() => loadConfig({ SSH_MCP_LEGACY_HOSTS: '10.0.0.1 10.0.0.2' }), ConfigError);
  assert.throws(() => loadConfig({ SSH_MCP_MAX_SHELLS: '0' }), ConfigError);
  assert.throws(() => loadConfig({ SSH_MCP_SHELL_IDLE_TIMEOUT_MS: '100' }), ConfigError);
  assert.throws(() => loadConfig({ SSH_MCP_TOOLSET: 'minimal' }), ConfigError);
  assert.throws(() => loadConfig({ SSH_MCP_LOG_LEVEL: 'verbose' }), ConfigError);
  assert.throws(() => loadConfig({ SSH_MCP_TRANSFER_TIMEOUT_MS: '0' }), ConfigError);
  assert.throws(() => loadConfig({ SSH_MCP_PASSWORD_ENV_PREFIX: '1bad' }), ConfigError);
});

test('执行默认超时不能大于上限', () => {
  assert.throws(
    () => loadConfig({ SSH_MCP_EXEC_TIMEOUT_MS: '700000', SSH_MCP_MAX_EXEC_TIMEOUT_MS: '600000' }),
    ConfigError,
  );
});

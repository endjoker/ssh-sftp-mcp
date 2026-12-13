import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { loadConfig } from '../../src/config.js';
import { AppError, ConfigError } from '../../src/errors.js';
import { assertHostAllowed, assertRemotePathAllowed } from '../../src/policy.js';
import { assertLocalPathAllowed } from '../../src/safe-path.js';
import { listSshConfigAliases, pickIdentityFile, resolveSshConfigAlias } from '../../src/ssh-config.js';

test('config：四档 SSH_MCP_TOOLSET、bgTaskTimeoutMs 与白名单加载', () => {
  const def = loadConfig({});
  assert.equal(def.toolset, 'compact');
  assert.equal(def.bgTaskTimeoutMs, 300_000);
  assert.deepEqual(def.hostAllowlist, []);
  assert.deepEqual(def.localRoots, []);
  assert.deepEqual(def.remoteRoots, []);

  for (const mode of ['full', 'compact', 'core', 'readonly'] as const) {
    assert.equal(loadConfig({ SSH_MCP_TOOLSET: mode }).toolset, mode);
  }
  assert.throws(() => loadConfig({ SSH_MCP_TOOLSET: 'invalid' }), ConfigError);

  const custom = loadConfig({
    SSH_MCP_TOOLSET: 'compact',
    SSH_MCP_BG_TASK_TIMEOUT_MS: '120000',
    SSH_MCP_MAX_EXEC_TIMEOUT_MS: '240000',
    SSH_MCP_HOST_ALLOWLIST: '10.0.0.8, *.internal , [::1]',
    SSH_MCP_REMOTE_ROOTS: '/home/ops/, C:\\deploy\\app\\',
    SSH_MCP_SSH_CONFIG: '~/custom_ssh_config',
  });
  assert.equal(custom.bgTaskTimeoutMs, 120_000);
  assert.deepEqual(custom.hostAllowlist, ['10.0.0.8', '*.internal', '[::1]']);
  assert.deepEqual(custom.remoteRoots, ['/home/ops', '/C:/deploy/app']);
  assert.equal(custom.sshConfigPath, path.join(os.homedir(), 'custom_ssh_config'));

  assert.throws(
    () => loadConfig({ SSH_MCP_BG_TASK_TIMEOUT_MS: '700000', SSH_MCP_MAX_EXEC_TIMEOUT_MS: '600000' }),
    ConfigError,
  );
  assert.throws(() => loadConfig({ SSH_MCP_REMOTE_ROOTS: 'relative/path' }), ConfigError);
});

test('policy：assertHostAllowed 精确匹配、通配符与 IPv6 方括号归一', () => {
  assertHostAllowed('anything.example.com', []);
  assertHostAllowed('10.0.0.8', ['10.0.0.8']);
  assertHostAllowed('db-01.internal', ['*.internal']);
  assertHostAllowed('::1', ['[::1]']);
  assert.throws(
    () => assertHostAllowed('10.0.0.9', ['10.0.0.8', '*.internal']),
    (err: unknown) => err instanceof AppError && err.code === 'POLICY_DENIED',
  );
});

test('policy：assertRemotePathAllowed 目录边界、路径穿越拦截与 Windows 大小写', () => {
  assertRemotePathAllowed('/any/path', []);
  assertRemotePathAllowed('/home/ops/app.log', ['/home/ops']);
  assertRemotePathAllowed('/home/ops', ['/home/ops']);
  assertRemotePathAllowed('/c:/Deploy/App/run.ps1', ['/C:/deploy/app'], 'windows');

  assert.throws(
    () => assertRemotePathAllowed('/home/ops2/secret', ['/home/ops']),
    (err: unknown) => err instanceof AppError && err.code === 'POLICY_DENIED',
  );
  assert.throws(
    () => assertRemotePathAllowed('/home/ops/../../etc/passwd', ['/home/ops']),
    (err: unknown) => err instanceof AppError && err.code === 'POLICY_DENIED',
  );
  assert.throws(
    () => assertRemotePathAllowed('sub/file.txt', ['/home/ops']),
    (err: unknown) => err instanceof AppError && err.code === 'POLICY_DENIED',
  );
});

test('safe-path：assertLocalPathAllowed 目录边界与软链接逃逸防护（跨 Windows/POSIX）', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ssh-mcp-localroot-'));
  try {
    const allowed = path.join(tmp, 'allowed');
    const outside = path.join(tmp, 'outside');
    fs.mkdirSync(allowed);
    fs.mkdirSync(outside);
    const okFile = path.join(allowed, 'sub', 'ok.txt');
    const outFile = path.join(outside, 'secret.txt');
    fs.writeFileSync(outFile, 'secret');

    assertLocalPathAllowed(okFile, [allowed]);
    assert.throws(
      () => assertLocalPathAllowed(outFile, [allowed]),
      (err: unknown) => err instanceof AppError && err.code === 'POLICY_DENIED',
    );

    // Windows 非管理员不支持普通目录 symlink，使用 junction（同样触发 realpath 解析）
    const escapeLink = path.join(allowed, 'escape');
    fs.symlinkSync(outside, escapeLink, process.platform === 'win32' ? 'junction' : 'dir');
    assert.throws(
      () => assertLocalPathAllowed(path.join(escapeLink, 'secret.txt'), [allowed]),
      (err: unknown) => err instanceof AppError && err.code === 'POLICY_DENIED',
    );
    assert.throws(
      () => assertLocalPathAllowed(path.join(escapeLink, 'new-file.txt'), [allowed]),
      (err: unknown) => err instanceof AppError && err.code === 'POLICY_DENIED',
    );
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('ssh-config：顶层全局指令、首次匹配优先、token 展开、Match 忽略与隐私收敛别名列举', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ssh-mcp-cfg-'));
  try {
    const key1 = path.join(tmp, 'id_missing');
    const key2 = path.join(tmp, 'id_real');
    fs.writeFileSync(key2, 'dummy-key');
    const cfgPath = path.join(tmp, 'config');
    fs.writeFileSync(
      cfgPath,
      [
        '# 顶层全局默认指令（在首个 Host 之前）',
        'Port 2201',
        '',
        'Host prod-box',
        '  HostName 100.88.137.84',
        '  Port 2222',
        '  User ops',
        `  IdentityFile "${key1}"`,
        `  IdentityFile "${key2}"`,
        '  StrictHostKeyChecking no',
        '',
        'Match host prod-box',
        '  User should-be-ignored',
        '  Port 9999',
        '',
        'Host *.lab !blocked.lab',
        '  HostName %h.internal',
        '  User labuser',
        `  IdentityFile "${path.join(tmp, 'id_%r_%p')}"`,
        '',
        'Host *',
        '  User fallback-user',
        '  Port 2200',
      ].join('\n'),
      'utf8',
    );

    const prod = resolveSshConfigAlias('prod-box', cfgPath);
    assert.ok(prod);
    assert.equal(prod.hostName, '100.88.137.84');
    // 顶层全局 Port 2201 遵循首次匹配优先（比后续 Host 块更早出现）
    assert.equal(prod.port, 2201);
    assert.equal(prod.user, 'ops');
    assert.equal(pickIdentityFile(prod.identityFiles), key2);

    const lab = resolveSshConfigAlias('node1.lab', cfgPath);
    assert.ok(lab);
    assert.equal(lab.hostName, 'node1.lab.internal');
    assert.equal(lab.user, 'labuser');
    assert.equal(lab.port, 2201);
    assert.ok(lab.identityFiles.some((f) => f.endsWith('id_labuser_2201')));

    // 显式覆盖 user / port 后，IdentityFile 中的 %r 与 %p 必须按最终覆盖值展开
    const labOverride = resolveSshConfigAlias('node1.lab', cfgPath, { user: 'customop', port: 2299 });
    assert.ok(labOverride);
    assert.ok(labOverride.identityFiles.some((f) => f.endsWith('id_customop_2299')));
    assert.equal(labOverride.identityFiles.some((f) => f.endsWith('id_labuser_2201')), false);

    const blocked = resolveSshConfigAlias('blocked.lab', cfgPath);
    assert.ok(blocked);
    assert.equal(blocked.hostName, undefined);
    assert.equal(blocked.user, 'fallback-user');

    const aliases = listSshConfigAliases(cfgPath);
    assert.deepEqual(aliases.map((a) => a.alias), ['prod-box']);
    assert.equal(aliases[0]?.hasIdentityFile, true);
    assert.equal('identityFile' in (aliases[0] ?? {}), false);

    fs.writeFileSync(cfgPath, [
      'Host *.lab !skip.lab', '  User shared',
      'Host one.lab DUP dup', '  Port 2203',
      'Host literal *.internal', '  HostName %n.example',
      'Host skip.lab ONE.lab', '  User exact',
      'Host *', '  User fallback',
    ].join('\n'));
    const indexed = listSshConfigAliases(cfgPath);
    assert.deepEqual(indexed.map(item => item.alias), ['one.lab', 'DUP', 'dup', 'literal', 'skip.lab', 'ONE.lab']);
    for (const item of indexed) {
      const match = resolveSshConfigAlias(item.alias, cfgPath);
      assert.equal(item.user, match?.user);
      assert.equal(item.port, match?.port);
      assert.equal(item.hostName, match?.hostName);
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

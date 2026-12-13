import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test, type TestContext } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { loadConfig } from '../../src/config.js';
import { takePlaintextPassword } from '../../src/credentials.js';
import { InteractiveConnections } from '../../src/interactive-connect.js';
import { fingerprintOf } from '../../src/known-hosts.js';
import { createLogger } from '../../src/logger.js';
import type { CredentialPrompt } from '../../src/password-dialog.js';
import { buildServer } from '../../src/server.js';
import { startTestSshServer } from '../fixtures/ssh-test-server.js';

async function harness(
  t: TestContext, credentialPrompt: CredentialPrompt, timeoutMs?: number, env: NodeJS.ProcessEnv = {},
) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ssh-mcp-interactive-'));
  const knownHosts = path.join(dir, '.ssh', 'known_hosts');
  t.mock.method(os, 'homedir', () => dir);
  const built = buildServer({ config: loadConfig({ SSH_MCP_TOOLSET: 'full', ...env }), logger: createLogger('silent'), credentialPrompt,
    interactiveTimeoutMs: timeoutMs });
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: 'interactive-test', version: '1' });
  t.after(async () => {
    try { await client.close(); }
    finally {
      await built.shutdown();
      fs.rmSync(knownHosts, { force: true });
      if (fs.existsSync(path.dirname(knownHosts))) fs.rmdirSync(path.dirname(knownHosts));
      fs.rmdirSync(dir);
    }
  });
  await built.server.connect(serverTransport);
  await client.connect(clientTransport);
  async function call(name: string, args: Record<string, unknown>) {
    const result = await client.callTool({ name, arguments: args });
    assert.notEqual(result.isError, true, JSON.stringify(result.content));
    assert.ok(result.structuredContent);
    return result.structuredContent as Record<string, unknown>;
  }
  async function connect(port: number) {
    const result = await call('ssh_connect', {
      host: '127.0.0.1', port, username: 'tester', auth: { type: 'interactivePassword' },
    });
    assert.equal(result['state'], 'probing');
    assert.equal(result['connectionId'], undefined);
    assert.equal(typeof result['requestId'], 'string');
    return String(result['requestId']);
  }
  function writeKnownHosts(content: string) {
    fs.mkdirSync(path.dirname(knownHosts), { recursive: true });
    fs.writeFileSync(knownHosts, content);
  }
  async function status(requestId: string, states: string[]) {
    const expires = Date.now() + 5000;
    do {
      const current = await call('ssh_connect_status', { requestId });
      if (states.includes(String(current['state']))) return current;
      await delay(15);
    } while (Date.now() < expires);
    assert.fail(`Timed out waiting for ${states.join(', ')}`);
  }
  return { call, connect, status, knownHosts, writeKnownHosts, client, manager: built.manager };
}

const plaintextEnabled = { SSH_MCP_ALLOW_PLAINTEXT_PASSWORD: 'true' };

function loginArgs(port: number, password: string) {
  return { host: '127.0.0.1', port, username: 'tester', auth: { type: 'plaintextPassword', password } };
}

test('initial login can remember a host and resume the original MCP operation', async (t) => {
  const password = randomBytes(24).toString('hex') + ' 测试';
  let attempts = 0;
  let prompts = 0;
  let copiedPassword: Buffer | undefined;
  const ssh = await startTestSshServer({ password, onPasswordAttempt: () => attempts++ });
  t.after(() => ssh.close());
  const app = await harness(t, async (target, _signal, verified) => {
    assert.equal(attempts, prompts, 'probe must not send any password');
    assert.equal(target.known, prompts > 0);
    assert.equal(target.fingerprint, fingerprintOf(ssh.hostKeyBlob));
    if (!target.known) verified(fingerprintOf(ssh.hostKeyBlob));
    prompts++;
    copiedPassword = Buffer.from(password);
    return { password: copiedPassword, remember: true };
  });
  const first = await app.status(await app.connect(ssh.port), ['ready', 'failed']);
  assert.equal(first['state'], 'ready', JSON.stringify(first));
  assert.equal(first['trustScope'], 'known_hosts');
  assert.equal(attempts, 1);
  assert.ok(copiedPassword?.every((byte) => byte === 0));
  assert.equal(fs.readFileSync(app.knownHosts, 'utf8'), ssh.knownHostsLine() + '\n');
  const result = await app.call('ssh_exec', { connectionId: first['connectionId'], command: 'test:echo' });
  assert.equal(result['exitCode'], 0);
  assert.ok(!JSON.stringify([first, result]).includes(password));
  await app.call('ssh_disconnect', { connectionId: first['connectionId'] });
  const second = await app.status(await app.connect(ssh.port), ['ready', 'failed']);
  assert.equal(second['state'], 'ready', JSON.stringify(second));
  assert.equal(attempts, 2);
  assert.equal(prompts, 2);
  assert.equal(fs.readFileSync(app.knownHosts, 'utf8'), ssh.knownHostsLine() + '\n');
  const diagnostic = await app.call('diagnostics_recent', {});
  assert.ok(!JSON.stringify(diagnostic).includes(password));
});

test('unverified fingerprint and revoked key cause no password attempt', async (t) => {
  let attempts = 0;
  let prompts = 0;
  const ssh = await startTestSshServer({ onPasswordAttempt: () => attempts++ });
  t.after(() => ssh.close());
  const app = await harness(t, async (_target, _signal, verified) => {
    prompts++;
    verified('SHA256:invalid-test-fingerprint');
    assert.fail('Invalid fingerprint must be rejected');
  });
  const failed = await app.status(await app.connect(ssh.port), ['failed', 'ready']);
  assert.equal(failed['state'], 'failed');
  assert.equal((failed['error'] as Record<string, unknown>)['code'], 'HOST_KEY_NOT_TRUSTED');
  assert.equal(prompts, 1);
  fs.mkdirSync(path.dirname(app.knownHosts));
  fs.writeFileSync(app.knownHosts, `@revoked ${ssh.knownHostsLine()}\n`);
  const revoked = await app.status(await app.connect(ssh.port), ['failed', 'ready']);
  assert.match(JSON.stringify(revoked['error']), /@revoked/);
  assert.equal(prompts, 1);
  assert.equal(attempts, 0);
});

test('a changed key between probe and login receives no password', async (t) => {
  let replacementAttempts = 0;
  let ssh = await startTestSshServer();
  t.after(() => ssh.close());
  const app = await harness(t, async (target, _signal, verified) => {
    verified(target.fingerprint);
    await ssh.close();
    ssh = await startTestSshServer({ listenPort: target.port, onPasswordAttempt: () => replacementAttempts++ });
    return { password: Buffer.from('test-password'), remember: true };
  });
  const failed = await app.status(await app.connect(ssh.port), ['failed', 'ready']);
  assert.equal(failed['state'], 'failed');
  assert.match(JSON.stringify(failed['error']), /HOST_KEY_NOT_TRUSTED.*发生变化/);
  assert.equal(replacementAttempts, 0);
  assert.equal(fs.existsSync(app.knownHosts), false);
});

test('cancel closes the pending prompt without authenticating', async (t) => {
  let attempts = 0;
  let aborted = false;
  const ssh = await startTestSshServer({ onPasswordAttempt: () => attempts++ });
  t.after(() => ssh.close());
  const app = await harness(t, async (_target, signal) => new Promise((resolve) => {
    signal.addEventListener('abort', () => { aborted = true; resolve(undefined); }, { once: true });
  }));
  const id = await app.connect(ssh.port);
  const waiting = await app.status(id, ['awaiting_user']);
  assert.equal(waiting['stage'], 'host_verification');
  const cancelled = await app.call('ssh_connect_cancel', { requestId: id });
  assert.equal(cancelled['state'], 'cancelled');
  assert.equal(aborted, true);
  assert.equal(attempts, 0);
});

test('expiry and wrong passwords produce bounded terminal states', async (t) => {
  let attempts = 0;
  let prompts = 0;
  const ssh = await startTestSshServer({ onPasswordAttempt: () => attempts++ });
  t.after(() => ssh.close());
  const app = await harness(t, async (target, signal, verified) => {
    if (++prompts === 1) return new Promise((resolve) => {
      signal.addEventListener('abort', () => resolve(undefined), { once: true });
    });
    verified(target.fingerprint);
    return { password: Buffer.from('incorrect-fixture-password'), remember: true };
  }, 100);
  const expired = await app.status(await app.connect(ssh.port), ['expired']);
  assert.equal(expired['connectionId'], undefined);
  const failed = await app.status(await app.connect(ssh.port), ['failed', 'ready']);
  assert.equal(failed['state'], 'failed');
  assert.equal((failed['error'] as Record<string, unknown>)['code'], 'AUTH_FAILED');
  assert.equal(attempts, 1);
  assert.equal(fs.existsSync(app.knownHosts), false);
  const invalid = await app.client.callTool({ name: 'ssh_connect', arguments: {
    host: '127.0.0.1', port: ssh.port, username: 'tester',
    auth: { type: 'interactivePassword', password: 'unused-fixture-value' },
  } });
  assert.equal(invalid.isError, true);
});

test('public-key-only host reports its authentication policy without receiving a password', async (t) => {
  let attempts = 0;
  const ssh = await startTestSshServer({ passwordEnabled: false, onPasswordAttempt: () => attempts++ });
  t.after(() => ssh.close());
  const app = await harness(t, async (target, _signal, verified) => {
    verified(target.fingerprint);
    return { password: Buffer.from('test-password'), remember: false };
  });
  const failed = await app.status(await app.connect(ssh.port), ['failed', 'ready']);
  assert.equal(failed['state'], 'failed');
  assert.match(JSON.stringify(failed['error']), /AUTH_FAILED.*未提供 password/);
  assert.equal(attempts, 0);
});

test('plaintext requires both switches and enforces the UTF-8 byte limit', async (t) => {
  let probes = 0;
  const ssh = await startTestSshServer({ onConnection: () => probes++ });
  t.after(() => ssh.close());
  const password = 'opaque-fixture-' + randomBytes(16).toString('hex');
  const app = await harness(t, async () => assert.fail('disabled login opened a prompt'));
  const response = await app.client.callTool({ name: 'ssh_connect', arguments: loginArgs(ssh.port, password) });
  assert.equal(response.isError, true);
  assert.match(JSON.stringify(response), /AUTH_FAILED.*SSH_MCP_ALLOW_PLAINTEXT_PASSWORD/);
  assert.ok(!JSON.stringify(response).includes(password));
  const disabledConfig = loadConfig({ ...plaintextEnabled, SSH_MCP_ENABLE_PASSWORD_AUTH: 'false' });
  const input = { password };
  assert.throws(() => takePlaintextPassword(input, disabledConfig), { code: 'AUTH_FAILED' });
  assert.equal(input.password, '');
  for (const invalid of ['', '测'.repeat(1366)]) {
    assert.throws(() => takePlaintextPassword({ password: invalid }, loadConfig(plaintextEnabled)), { code: 'INVALID_ARGUMENT' });
  }
  const buffer = takePlaintextPassword({ password: 'a'.repeat(4096) }, loadConfig(plaintextEnabled));
  assert.equal(buffer.length, 4096);
  buffer.fill(0);
  assert.equal(probes, 0);
});

test('plaintext trusted host returns a ready connection without prompting', async (t) => {
  const password = randomBytes(20).toString('hex') + ' 测试';
  let attempts = 0;
  let connections = 0;
  const ssh = await startTestSshServer({ password, onPasswordAttempt: () => attempts++, onConnection: () => connections++ });
  t.after(() => ssh.close());
  const app = await harness(t, async () => assert.fail('trusted host opened a prompt'), undefined, plaintextEnabled);
  app.writeKnownHosts(ssh.knownHostsLine() + '\n');
  const result = await app.call('ssh_connect', loginArgs(ssh.port, password));
  assert.equal(result['state'], 'ready');
  assert.equal(typeof result['connectionId'], 'string');
  assert.equal(result['requestId'], undefined);
  assert.equal(attempts, 1);
  assert.equal(connections, 1);
  const diagnostic = await app.call('diagnostics_recent', {});
  assert.ok(!JSON.stringify([result, diagnostic]).includes(password));
  await app.call('ssh_disconnect', { connectionId: result['connectionId'] });
});

for (const remember of [false, true]) {
  test('plaintext unknown host confirms only, remember=' + remember, async (t) => {
    const password = randomBytes(24).toString('hex');
    let attempts = 0;
    const ssh = await startTestSshServer({ password, onPasswordAttempt: () => attempts++ });
    t.after(() => ssh.close());
    let approve!: () => void;
    const userConfirmation = new Promise<void>((resolve) => { approve = resolve; });
    const app = await harness(t, async (target, signal, verified) => {
      assert.equal(target.mode, 'host_confirm_only');
      assert.equal(target.knownHostsPath, app.knownHosts);
      assert.equal(target.fingerprint, fingerprintOf(ssh.hostKeyBlob));
      assert.equal(attempts, 0);
      assert.ok(!JSON.stringify(target).includes(password));
      await Promise.race([userConfirmation, new Promise((resolve) => signal.addEventListener('abort', resolve, { once: true }))]);
      if (signal.aborted) return;
      verified(target.fingerprint);
      return { remember };
    }, undefined, plaintextEnabled);
    const started = await app.call('ssh_connect', loginArgs(ssh.port, password));
    assert.equal(started['state'], 'probing');
    const id = String(started['requestId']);
    const pending = await app.status(id, ['awaiting_user', 'failed']);
    assert.equal(pending['stage'], 'host_verification');
    assert.equal(pending['promptMode'], 'host_confirm_only');
    approve();
    const ready = await app.status(id, ['ready', 'failed']);
    assert.equal(ready['state'], 'ready', JSON.stringify(ready));
    assert.equal(ready['trustScope'], remember ? 'known_hosts' : 'once');
    assert.equal(attempts, 1);
    if (remember) assert.equal(fs.readFileSync(app.knownHosts, 'utf8'), ssh.knownHostsLine() + '\n');
    else assert.equal(fs.existsSync(app.knownHosts), false);
    const diagnostics = await app.call('diagnostics_recent', {});
    assert.ok(!JSON.stringify([started, pending, ready, diagnostics]).includes(password));
    await app.call('ssh_disconnect', { connectionId: ready['connectionId'] });
  });
}

test('interactive password remains compatible with temporary trust', async (t) => {
  const ssh = await startTestSshServer();
  t.after(() => ssh.close());
  const app = await harness(t, async (target, _signal, verified) => {
    assert.equal(target.mode, 'password_and_host');
    verified(target.fingerprint);
    return { password: Buffer.from('test-password'), remember: false };
  });
  const ready = await app.status(await app.connect(ssh.port), ['ready', 'failed']);
  assert.equal(ready['state'], 'ready');
  assert.equal(ready['trustScope'], 'once');
  assert.equal(fs.existsSync(app.knownHosts), false);
  await app.call('ssh_disconnect', { connectionId: ready['connectionId'] });
});

for (const terminal of ['cancelled', 'expired'] as const) {
  test('immediate retry waits for the previous dialog after ' + terminal, async (t) => {
    let attempts = 0;
    let openDialogs = 0;
    let calls = 0;
    const ssh = await startTestSshServer({ onPasswordAttempt: () => attempts++ });
    t.after(() => ssh.close());
    const app = await harness(t, async (target, signal, verified) => {
      assert.equal(++openDialogs, 1);
      try {
        if (++calls === 1) {
          await new Promise<void>((resolve) => signal.addEventListener('abort', () => resolve(), { once: true }));
          await delay(230);
          return;
        }
        verified(target.fingerprint);
        return { password: Buffer.from('test-password'), remember: false };
      } finally {
        --openDialogs;
      }
    }, terminal === 'expired' ? 100 : undefined);
    const first = await app.connect(ssh.port);
    await app.status(first, ['awaiting_user']);
    if (terminal === 'cancelled') {
      assert.equal((await app.call('ssh_connect_cancel', { requestId: first }))['state'], terminal);
    } else {
      await app.status(first, [terminal]);
    }
    assert.equal(openDialogs, 1);
    const retry = await app.connect(ssh.port);
    const ready = await app.status(retry, ['ready', 'failed']);
    assert.equal(ready['state'], 'ready', JSON.stringify(ready));
    assert.equal(attempts, 1);
    await app.call('ssh_disconnect', { connectionId: ready['connectionId'] });
  });
}

test('cancel and expiry wipe a pending plaintext Buffer before the dialog exits', async (t) => {
  let attempts = 0;
  const ssh = await startTestSshServer({ onPasswordAttempt: () => attempts++ });
  t.after(() => ssh.close());
  const app = await harness(t, async () => assert.fail('unused MCP dialog'), undefined, plaintextEnabled);
  const logger = createLogger('silent');
  for (const terminal of ['cancelled', 'expired'] as const) {
    const plaintext = Buffer.from('test-password');
    const interactive = new InteractiveConnections(app.manager, async (_target, signal) => {
      await new Promise<void>((resolve) => signal.addEventListener('abort', () => resolve(), { once: true }));
      await delay(100);
      return undefined;
    }, logger, 100);
    try {
      const started = await interactive.startWithPassword({ host: ssh.host, port: ssh.port, username: 'tester' },
        plaintext, new AbortController().signal);
      assert.ok('requestId' in started);
      while (interactive.get(started.requestId).state === 'probing') await delay(5);
      if (terminal === 'cancelled') assert.equal(interactive.cancel(started.requestId).state, terminal);
      else while (interactive.get(started.requestId).state === 'awaiting_user') await delay(5);
      assert.equal(interactive.get(started.requestId).state, terminal);
      assert.ok(plaintext.every((byte) => byte === 0));
    } finally {
      await interactive.shutdown();
    }
  }
  assert.equal(attempts, 0);
  assert.equal(fs.existsSync(app.knownHosts), false);
});

test('a full SSH connection pool rejects interactive login before probing', async (t) => {
  let probes = 0;
  const ssh = await startTestSshServer({ onConnection: () => probes++ });
  t.after(() => ssh.close());
  const app = await harness(t, async () => assert.fail('full connection pool opened a prompt'), undefined,
    { ...plaintextEnabled, SSH_MCP_MAX_CONNECTIONS: '1' });
  app.writeKnownHosts(ssh.knownHostsLine() + '\n');
  const connected = await app.call('ssh_connect', loginArgs(ssh.port, 'test-password'));
  const before = probes;
  for (const args of [loginArgs(ssh.port, 'test-password'),
    { ...loginArgs(ssh.port, ''), auth: { type: 'interactivePassword' } }]) {
    const result = await app.client.callTool({ name: 'ssh_connect', arguments: args });
    assert.equal(result.isError, true);
    assert.match(JSON.stringify(result), /LIMIT_EXCEEDED/);
  }
  assert.equal(probes, before);
  await app.call('ssh_disconnect', { connectionId: connected['connectionId'] });
});

test('the password switch and an explicitly missing known_hosts prevent any probe or prompt', async (t) => {
  let probes = 0;
  const ssh = await startTestSshServer({ onConnection: () => probes++ });
  t.after(() => ssh.close());
  const disabled = await harness(t, async () => assert.fail('disabled password login opened a prompt'), undefined,
    { ...plaintextEnabled, SSH_MCP_ENABLE_PASSWORD_AUTH: 'false' });
  const password = 'unprinted-fixture-password';
  for (const args of [loginArgs(ssh.port, password),
    { ...loginArgs(ssh.port, ''), auth: { type: 'interactivePassword' } }]) {
    const result = await disabled.client.callTool({ name: 'ssh_connect', arguments: args });
    assert.equal(result.isError, true);
    assert.match(JSON.stringify(result), /AUTH_FAILED/);
  }
  const missingPath = path.join(path.dirname(disabled.knownHosts), 'explicit-missing');
  const missing = await harness(t, async () => assert.fail('missing known_hosts opened a prompt'), undefined,
    { ...plaintextEnabled, SSH_MCP_KNOWN_HOSTS: missingPath });
  const direct = await missing.client.callTool({ name: 'ssh_connect', arguments: loginArgs(ssh.port, password) });
  assert.equal(direct.isError, true);
  assert.match(JSON.stringify(direct), /HOST_KEY_NOT_TRUSTED/);
  const interactive = await missing.status(await missing.connect(ssh.port), ['failed']);
  assert.match(JSON.stringify(interactive), /HOST_KEY_NOT_TRUSTED/);
  assert.equal(probes, 0);
});

test('known_hosts write failure returns once with a reproducible path', async (t) => {
  const ssh = await startTestSshServer();
  t.after(() => ssh.close());
  const app = await harness(t, async (target, _signal, verified) => {
    verified(target.fingerprint);
    return { remember: true };
  }, undefined, plaintextEnabled);
  const append = fs.appendFileSync;
  t.mock.method(fs, 'appendFileSync', (...args: Parameters<typeof append>) => {
    if (args[0] === app.knownHosts) throw Object.assign(new Error('fixture write blocked'), { code: 'EACCES' });
    return append(...args);
  });
  const started = await app.call('ssh_connect', loginArgs(ssh.port, 'test-password'));
  const ready = await app.status(String(started['requestId']), ['ready', 'failed']);
  assert.equal(ready['state'], 'ready');
  assert.equal(ready['trustScope'], 'once');
  assert.ok(String(ready['trustWarning']).includes(app.knownHosts));
  assert.equal(fs.existsSync(app.knownHosts), false);
  await app.call('ssh_disconnect', { connectionId: ready['connectionId'] });
});

for (const marker of ['conflict', '@revoked']) {
  test('trust changed before persistence closes the unpublished SSH connection: ' + marker, async (t) => {
    let setupChangedTrust!: () => void;
    const ssh = await startTestSshServer({ onPasswordAttempt: () => setupChangedTrust() });
    t.after(() => ssh.close());
    const app = await harness(t, async (target, _signal, verified) => {
      verified(target.fingerprint);
      return { remember: true };
    }, undefined, { ...plaintextEnabled, SSH_MCP_MAX_CONNECTIONS: '1' });
    const authenticKey = ssh.knownHostsLine();
    const changed = marker === '@revoked' ? '@revoked ' + authenticKey :
      authenticKey.split(' ').slice(0, 2).join(' ') + ' AAAA';
    setupChangedTrust = () => app.writeKnownHosts(changed + '\n');
    const connectReal = app.manager.connectInteractive.bind(app.manager);
    let unpublishedId: string | undefined;
    t.mock.method(app.manager, 'connectInteractive', async (...args: Parameters<typeof connectReal>) => {
      const result = await connectReal(...args);
      unpublishedId = result.connectionId;
      assert.equal(app.manager.list().length, 0);
      return result;
    });
    const started = await app.call('ssh_connect', loginArgs(ssh.port, 'test-password'));
    const failed = await app.status(String(started['requestId']), ['ready', 'failed']);
    assert.equal(failed['state'], 'failed');
    assert.match(JSON.stringify(failed['error']), /HOST_KEY_NOT_TRUSTED/);
    assert.equal(failed['connectionId'], undefined);
    assert.equal(fs.readFileSync(app.knownHosts, 'utf8'), changed + '\n');
    assert.ok(unpublishedId);
    while (app.manager.stateOf(unpublishedId) === 'closing') await delay(10);
    assert.equal(app.manager.stateOf(unpublishedId), 'closed');
    assert.equal(app.manager.list().length, 0);
  });
}

test('plaintext rejects a conflicting or revoked key before opening the dialog', async (t) => {
  let attempts = 0;
  const ssh = await startTestSshServer({ onPasswordAttempt: () => attempts++ });
  t.after(() => ssh.close());
  const app = await harness(t, async () => assert.fail('untrusted host opened a prompt'), undefined, plaintextEnabled);
  const [name, keyType] = ssh.knownHostsLine().split(' ');
  for (const record of [name + ' ' + keyType + ' AAAA', '@revoked ' + ssh.knownHostsLine()]) {
    app.writeKnownHosts(record + '\n');
    const password = Buffer.from('test-password');
    const interactive = new InteractiveConnections(app.manager, async () => assert.fail('unexpected prompt'), createLogger('silent'));
    try {
      await assert.rejects(interactive.startWithPassword({ host: ssh.host, port: ssh.port, username: 'tester' },
        password, new AbortController().signal), { code: 'HOST_KEY_NOT_TRUSTED' });
      assert.ok(password.every((byte) => byte === 0));
    } finally {
      await interactive.shutdown();
    }
  }
  assert.equal(attempts, 0);
});

for (const failure of ['key_changed', 'publickey_only']) {
  test('confirmed plaintext is cleared without a password attempt: ' + failure, async (t) => {
    let attempts = 0;
    let ssh = await startTestSshServer({ passwordEnabled: failure !== 'publickey_only', onPasswordAttempt: () => attempts++ });
    t.after(() => ssh.close());
    const app = await harness(t, async () => assert.fail('unused MCP dialog'), undefined, plaintextEnabled);
    const password = Buffer.from('test-password');
    const interactive = new InteractiveConnections(app.manager, async (target, _signal, verified) => {
      verified(target.fingerprint);
      if (failure === 'key_changed') {
        await ssh.close();
        ssh = await startTestSshServer({ listenPort: target.port, onPasswordAttempt: () => attempts++ });
      }
      return { remember: true };
    }, createLogger('silent'));
    try {
      const started = await interactive.startWithPassword({ host: ssh.host, port: ssh.port, username: 'tester' },
        password, new AbortController().signal);
      assert.ok('requestId' in started);
      const deadline = Date.now() + 5000;
      let status = interactive.get(started.requestId);
      while (!['failed', 'ready'].includes(status.state) && Date.now() < deadline) {
        await delay(10);
        status = interactive.get(started.requestId);
      }
      assert.equal(status.state, 'failed');
      assert.equal(status.error.code, failure === 'key_changed' ? 'HOST_KEY_NOT_TRUSTED' : 'AUTH_FAILED');
      assert.equal(attempts, 0);
      assert.ok(password.every((byte) => byte === 0));
      assert.equal(fs.existsSync(app.knownHosts), false);
    } finally {
      await interactive.shutdown();
    }
  });
}

test('startWithPassword rejects and wipes buffer when SSH_MCP_ALLOW_PLAINTEXT_PASSWORD is false', async (t) => {
  const ssh = await startTestSshServer();
  t.after(() => ssh.close());
  const app = await harness(t, async () => assert.fail('unexpected prompt'));
  const password = Buffer.from('test-password');
  const interactive = new InteractiveConnections(app.manager, async () => assert.fail('unexpected prompt'), createLogger('silent'));
  try {
    await assert.rejects(
      interactive.startWithPassword({ host: ssh.host, port: ssh.port, username: 'tester' }, password, new AbortController().signal),
      { code: 'AUTH_FAILED' },
    );
    assert.ok(password.every((byte) => byte === 0));
  } finally {
    await interactive.shutdown();
  }
});

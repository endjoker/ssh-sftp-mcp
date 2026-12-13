import assert from 'node:assert/strict';
import type { ChildProcessWithoutNullStreams } from 'node:child_process';
import { EventEmitter } from 'node:events';
import { PassThrough } from 'node:stream';
import { test } from 'node:test';
import { createLogger } from '../../src/logger.js';
import { readPasswordDialog, type PromptTarget } from '../../src/password-dialog.js';

const target: PromptTarget = {
  host: 'example.com', port: 22, username: 'ops', fingerprint: 'SHA256:fixture',
  known: false, knownHostsPath: 'C:/fixture/.ssh/known_hosts', mode: 'password_and_host',
};

function childFixture() {
  let killed = 0;
  const process = new EventEmitter();
  const stdin = new PassThrough();
  const stdout = new PassThrough();
  const stderr = new PassThrough();
  const child = Object.assign(process, { stdin, stdout, stderr, kill: () => { killed++; return true; } });
  return { child: child as unknown as ChildProcessWithoutNullStreams, stdout, stderr,
    kills: () => killed, close: (code: number) => child.emit('close', code, null) };
}

test('dialog handles split JSON lines and UTF-8 while clearing the input chunks', async () => {
  const fixture = childFixture();
  const verified: string[] = [];
  const result = readPasswordDialog(fixture.child, target, new AbortController().signal, (fingerprint) => verified.push(fingerprint));
  const text = JSON.stringify({ type: 'verified', fingerprint: target.fingerprint }) + '\r\n' +
    JSON.stringify({ type: 'submit', password: '密码', remember: true }) + '\r\n';
  const raw = Buffer.from(text);
  const split = raw.indexOf(Buffer.from('密')) + 1;
  const chunks = [Buffer.from(raw.subarray(0, 13)), Buffer.from(raw.subarray(13, split)), Buffer.from(raw.subarray(split))];
  for (const chunk of chunks) {
    fixture.stdout.write(chunk);
    assert.ok(chunk.every((byte) => byte === 0));
  }
  fixture.close(0);
  const response = await result;
  assert.deepEqual(verified, [target.fingerprint]);
  assert.equal(response?.remember, true);
  assert.equal(response?.password?.toString(), '密码');
  response?.password?.fill(0);
  raw.fill(0);
});

test('host confirmation accepts only the probed fingerprint and produces no password', async () => {
  for (const correct of [true, false]) {
    const fixture = childFixture();
    let confirmed = 0;
    const result = readPasswordDialog(fixture.child, { ...target, mode: 'host_confirm_only' },
      new AbortController().signal, () => confirmed++);
    fixture.stdout.write(Buffer.from(JSON.stringify({
      type: 'confirm_host', fingerprint: correct ? target.fingerprint : 'SHA256:different', remember: true,
    }) + '\n'));
    fixture.close(0);
    if (correct) assert.deepEqual(await result, { remember: true });
    else await assert.rejects(result, { code: 'HOST_KEY_NOT_TRUSTED' });
    assert.equal(confirmed, Number(correct));
  }
});

test('oversized private output clears its buffer and waits for the killed dialog to close', async () => {
  const fixture = childFixture();
  const result = readPasswordDialog(fixture.child, target, new AbortController().signal, () => {});
  const raw = Buffer.alloc(65_537, 42);
  fixture.stdout.write(raw);
  assert.equal(fixture.kills(), 1);
  assert.ok(raw.every((byte) => byte === 0));
  fixture.close(1);
  await assert.rejects(result, { code: 'INTERACTION_UNAVAILABLE' });
});

test('failed native dialog erases its parsed password and logs only bounded diagnostic categories', async (t) => {
  const fixture = childFixture();
  const logger = createLogger('silent');
  const events = t.mock.method(logger, 'warn');
  const password = 'private-fixture-value';
  let parsed: Buffer | undefined;
  const originalFrom = Buffer.from;
  t.mock.method(Buffer, 'from', (...args: unknown[]) => {
    const created = Reflect.apply(originalFrom, Buffer, args) as Buffer;
    if (args[0] === password) parsed = created;
    return created;
  });
  const result = readPasswordDialog(fixture.child, { ...target, known: true }, new AbortController().signal, () => {}, logger);
  fixture.stdout.write(Buffer.from(JSON.stringify({ type: 'submit', password, remember: false }) + '\n'));
  const error = Buffer.from('Add-Type blocked running script ' + password + 'x'.repeat(6000));
  fixture.stderr.write(error);
  fixture.close(1);
  await assert.rejects(result, { code: 'INTERACTION_UNAVAILABLE' });
  assert.ok(parsed);
  assert.ok(parsed.every((byte) => byte === 0));
  assert.ok(error.every((byte) => byte === 0));
  assert.deepEqual(events.mock.calls[0]?.arguments, ['ssh.dialog.failed',
    { reason: 'policy_or_access', exitCode: 1, exitSignal: null, diagnosticBytes: 4096 }]);
  assert.ok(!JSON.stringify(events.mock.calls).includes(password));
});

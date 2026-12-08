import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { test } from 'node:test';
import type { ClientChannel } from 'ssh2';
import type { ConnectionManager } from '../../src/connection-manager.js';
import { loadConfig } from '../../src/config.js';
import { runExecAttempt } from '../../src/exec-attempt.js';
import { createLogger } from '../../src/logger.js';
import { execCommand, openExecChannelWithRetry } from '../../src/ssh-exec.js';
import { TaskManager } from '../../src/task-manager.js';

function fakeManager(replies: Array<Error | null>) {
  let attempts = 0;
  let releases = 0;
  const manager = {
    acquireChannel: () => ({
      entry: {
        client: {
          exec: (_command: string, _options: unknown, callback: (error: Error | undefined, channel?: ClientChannel) => void) => {
            assert.ok(attempts < replies.length, 'unexpected additional exec attempt');
            const reply = replies[attempts++];
            if (reply) callback(reply);
            else callback(undefined, new EventEmitter() as ClientChannel);
          },
        },
      },
      release: () => { releases += 1; },
    }),
    stateOf: () => 'ready',
    touch: () => undefined,
  } as unknown as ConnectionManager;
  return { manager, attempts: () => attempts, releases: () => releases };
}

const logger = createLogger('silent');
const resourceShortage = () => Object.assign(new Error('Channel open failure'), { reason: 4 });

test('before-dispatch retries a confirmed session resource shortage at most once', async () => {
  const recovering = fakeManager([resourceShortage(), null]);
  const result = await openExecChannelWithRetry(recovering.manager, 'c_test', 'test', 'test', logger, 'before-dispatch');
  assert.equal(result.attempt, 2);
  result.handle.release();
  assert.equal(recovering.releases(), 2);

  const exhausted = fakeManager([resourceShortage(), resourceShortage()]);
  await assert.rejects(openExecChannelWithRetry(exhausted.manager, 'c_test', 'test', 'test', logger, 'before-dispatch'), {
    code: 'LIMIT_EXCEEDED',
  });
  assert.equal(exhausted.attempts(), 2);
  assert.equal(exhausted.releases(), 2);
});

test('exec opening does not retry an ambiguous result or when retry is disabled', async () => {
  const ambiguous = fakeManager([new Error('Unable to exec')]);
  await assert.rejects(openExecChannelWithRetry(ambiguous.manager, 'c_test', 'test', 'test', logger, 'before-dispatch'), {
    code: 'COMMAND_RESULT_UNKNOWN',
  });
  assert.equal(ambiguous.attempts(), 1);
  assert.equal(ambiguous.releases(), 1);

  const disabled = fakeManager([resourceShortage()]);
  await assert.rejects(openExecChannelWithRetry(disabled.manager, 'c_test', 'test', 'test', logger, 'never'), {
    code: 'LIMIT_EXCEEDED',
  });
  assert.equal(disabled.attempts(), 1);
  assert.equal(disabled.releases(), 1);
});

function unresponsiveManager(exitOnTerm: boolean) {
  const calls: string[] = [];
  const channel = Object.assign(new EventEmitter(), {
    stderr: new EventEmitter(),
    signal(name: string) {
      calls.push(name);
      if (exitOnTerm) channel.emit('exit', undefined, name);
    },
    close() { calls.push('close'); },
  }) as unknown as ClientChannel;
  const events = new EventEmitter();
  let ready = true;
  const manager = Object.assign(events, {
    acquireChannel: () => ({
      entry: { client: { exec(_command: string, _options: unknown, callback: (error: undefined, channel: ClientChannel) => void) {
        callback(undefined, channel);
      } } },
      release: () => { calls.push('release'); },
    }),
    stateOf: () => ready ? 'ready' : 'lost',
    touch: () => undefined,
    destroyUnresponsive: () => { ready = false; calls.push('isolate'); },
    onConnectionLost: (listener: (id: string) => void) => events.on('lost', listener),
  }) as unknown as ConnectionManager;
  return { manager, channel, calls };
}

test('sync and batch exec isolate channels after exit without close, retaining the exit status', async () => {
  const keepAlive = setInterval(() => {}, 1000);
  try {
    await Promise.all(['sync', 'batch'].map(async (mode) => {
      const { manager, channel, calls } = unresponsiveManager(true);
      const result = mode === 'sync'
        ? await execCommand(manager, 'c_test', 'test', 25, 1024, logger)
        : await runExecAttempt(manager, logger, {
          connectionId: 'c_test', command: 'test', timeoutMs: 25,
          maxBytesPerStream: 1024, retry: 'never', label: 'step',
        });
      assert.equal(result.outcome, 'timed_out');
      assert.equal(result.signal, 'TERM');
      assert.deepEqual(calls, ['TERM', 'close', 'isolate', 'release']);
      assert.equal(channel.listenerCount('data'), 0);
      assert.equal(channel.stderr.listenerCount('data'), 0);
    }));
  } finally { clearInterval(keepAlive); }
});

test('background cancellation finalizes within the close grace period without a peer reply', async () => {
  const keepAlive = setInterval(() => {}, 1000);
  const { manager, channel, calls } = unresponsiveManager(false);
  const tasks = new TaskManager(loadConfig({}), manager, logger);
  try {
    const task = await tasks.start('c_test', 'test', 30_000);
    const cancelled = await tasks.cancel(task.taskId);
    assert.equal(cancelled.state, 'unknown_after_disconnect');
    assert.equal(cancelled.channelCloseConfirmed, false);
    assert.deepEqual(calls, ['TERM', 'close', 'isolate', 'release']);
    assert.equal(tasks.listActive().length, 0);
    channel.emit('close');
    assert.deepEqual(await tasks.cancel(task.taskId), cancelled);
  } finally {
    clearInterval(keepAlive);
    await tasks.shutdown();
  }
});

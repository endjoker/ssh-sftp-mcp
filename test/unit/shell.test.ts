import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { test } from 'node:test';
import type { ClientChannel } from 'ssh2';
import { loadConfig } from '../../src/config.js';
import type { ConnectionManager } from '../../src/connection-manager.js';
import { AppError } from '../../src/errors.js';
import { createLogger } from '../../src/logger.js';
import { cleanTerminalText, ShellManager } from '../../src/shell-manager.js';
import { resolveExecStdin, writeAndCloseExecStdin } from '../../src/ssh-exec.js';

const logger = createLogger('silent');

test('cleanTerminalText：正确剥离 ANSI 控制序列、保留中文并处理跨包转义截断', () => {
  const first = cleanTerminalText('\x1b[2J\x1b[32m欢迎菜单\x1b[0m\r\n选择: \x1b[3', '', false, true);
  assert.equal(first.text, '欢迎菜单\n选择: ');
  assert.equal(first.pendingEscape, '\x1b[3');

  const second = cleanTerminalText('6m1) 主机A\x1b[0m\r进度50%\r100%\r\n', first.pendingEscape, false, true);
  assert.equal(second.text, '1) 主机A\n进度50%\n100%\n');
  assert.equal(second.pendingEscape, '');

  const raw = cleanTerminalText('\x1b[31mred\x1b[0m', '', true, false);
  assert.equal(raw.text, '\x1b[31mred\x1b[0m');
});

test('cleanTerminalText：跨包 CRLF 与流结束收尾与整块输入字节偏移完全一致', () => {
  const whole = cleanTerminalText('line\r\nnext', '', true, true).text;
  const p1 = cleanTerminalText('line\r', '', false, true);
  assert.equal(p1.text, 'line');
  assert.equal(p1.pendingEscape, '\r');
  const p2 = cleanTerminalText('\nnext', p1.pendingEscape, false, true);
  assert.equal(p2.text, '\nnext');
  assert.equal(p2.pendingEscape, '');
  assert.equal(p1.text + p2.text, whole);
  assert.equal(Buffer.byteLength(p1.text + p2.text), Buffer.byteLength(whole));

  // '\r' 后紧跟跨包 ANSI 转义再接 '\n'，同样归一化为单个 '\n'
  const a1 = cleanTerminalText('a\r\x1b[3', '', false, true);
  const a2 = cleanTerminalText('6m\nnext', a1.pendingEscape, false, true);
  assert.equal(a1.text + a2.text, 'a\nnext');

  // 连续 '\r\r' 跨 '\n' 应与整块 '\r\r\n' 一致
  const d1 = cleanTerminalText('hello\r\r', '', false, true);
  const d2 = cleanTerminalText('\nworld', d1.pendingEscape, true, true);
  assert.equal(d1.text + d2.text, cleanTerminalText('hello\r\r\nworld', '', true, true).text);

  // 流结束时孤立尾部 '\r' 正常刷出为 '\n'
  const tail1 = cleanTerminalText('last\r', '', false, true);
  const tail2 = cleanTerminalText('', tail1.pendingEscape, true, true);
  assert.equal(tail1.text + tail2.text, 'last\n');
  assert.equal(tail2.pendingEscape, '');
});

test('writeAndCloseExecStdin：写入排队延迟消费时保留原始字节直到回调后再清零并发送 EOF', async () => {
  // 1) 正常延迟消费：write 返回时尚未清零，20ms 后读取完整 8 字节并触发回调，随后才清零和 end()
  const events: string[] = [];
  let savedRef: Buffer | undefined;
  let capturedHex = '';
  const ch1 = Object.assign(new EventEmitter(), {
    write(buf: Buffer, cb?: (err?: Error | null) => void) {
      savedRef = buf;
      events.push('write_queued');
      setTimeout(() => {
        capturedHex = buf.toString('utf8');
        events.push('consumed');
        cb?.(null);
      }, 20);
      return false;
    },
    end() {
      events.push('end');
    },
  }) as unknown as ClientChannel;

  const secret1 = Buffer.from('S3cr3t!8', 'utf8');
  writeAndCloseExecStdin(ch1, secret1);
  // 刚调用 write 时绝不能清零，也不应提前调用 end()
  assert.equal(secret1.toString('utf8'), 'S3cr3t!8');
  assert.deepEqual(events, ['write_queued']);

  await new Promise<void>((r) => setTimeout(r, 40));
  assert.equal(capturedHex, 'S3cr3t!8');
  assert.deepEqual(savedRef, Buffer.alloc(8, 0));
  assert.deepEqual(events, ['write_queued', 'consumed', 'end']);

  // 2) 写入回调失败：清零且不发送 end()
  let endCalledOnErr = false;
  const ch2 = Object.assign(new EventEmitter(), {
    write(_buf: Buffer, cb?: (err?: Error | null) => void) {
      setTimeout(() => cb?.(new Error('write boom')), 10);
      return false;
    },
    end() {
      endCalledOnErr = true;
    },
  }) as unknown as ClientChannel;
  const secret2 = Buffer.from('ErrByte8', 'utf8');
  writeAndCloseExecStdin(ch2, secret2);
  await new Promise<void>((r) => setTimeout(r, 25));
  assert.deepEqual(secret2, Buffer.alloc(8, 0));
  assert.equal(endCalledOnErr, false);

  // 3) 排队期间通道提前关闭：立即清零并解绑监听
  const ch3 = Object.assign(new EventEmitter(), {
    write(_buf: Buffer) {
      return false;
    },
    end() {
      throw new Error('should not end');
    },
  }) as unknown as ClientChannel;
  const secret3 = Buffer.from('CloseCh8', 'utf8');
  writeAndCloseExecStdin(ch3, secret3);
  assert.equal(secret3.toString('utf8'), 'CloseCh8');
  ch3.emit('close');
  assert.deepEqual(secret3, Buffer.alloc(8, 0));
  assert.equal(ch3.listenerCount('close'), 0);
  assert.equal(ch3.listenerCount('error'), 0);

  // 4) 排队期间 AbortSignal 取消：不提前污染已入队缓冲且迟到回调不发送 end()，直到回调完成或通道关闭才清零
  let endCalledOnAbort = false;
  let lateCb: ((err?: Error | null) => void) | undefined;
  const ch4 = Object.assign(new EventEmitter(), {
    write(_buf: Buffer, cb?: (err?: Error | null) => void) {
      lateCb = cb;
      return false;
    },
    end() {
      endCalledOnAbort = true;
    },
  }) as unknown as ClientChannel;
  const ac = new AbortController();
  const secret4 = Buffer.from('AbortMe8', 'utf8');
  writeAndCloseExecStdin(ch4, secret4, ac.signal);
  ac.abort();
  assert.equal(secret4.toString('utf8'), 'AbortMe8');
  lateCb?.(null);
  assert.deepEqual(secret4, Buffer.alloc(8, 0));
  assert.equal(endCalledOnAbort, false);
});

test('resolveExecStdin：验证互斥、前缀限制、自动换行与大小上限', () => {
  const cfg = loadConfig({});
  assert.throws(() => resolveExecStdin({ stdin: 'a', stdinEnv: 'SSH_MCP_PASSWORD_A' }, cfg), { code: 'INVALID_ARGUMENT' });
  assert.throws(() => resolveExecStdin({ stdinEnv: 'BAD_PREFIX' }, cfg, { BAD_PREFIX: 'x' }), { code: 'INVALID_ARGUMENT' });
  assert.throws(() => resolveExecStdin({ stdin: 'x'.repeat(65_537) }, cfg), { code: 'INVALID_ARGUMENT' });

  const buf1 = resolveExecStdin({ stdin: 'hello' }, cfg);
  assert.equal(buf1?.toString('utf8'), 'hello');

  const buf2 = resolveExecStdin({ stdinEnv: 'SSH_MCP_PASSWORD_SUDO' }, cfg, { SSH_MCP_PASSWORD_SUDO: 'p@ss' });
  assert.equal(buf2?.toString('utf8'), 'p@ss\n');

  const buf3 = resolveExecStdin(
    { stdinEnv: 'SSH_MCP_PASSWORD_SUDO', stdinAppendNewline: false },
    cfg,
    { SSH_MCP_PASSWORD_SUDO: 'p@ss' },
  );
  assert.equal(buf3?.toString('utf8'), 'p@ss');
});

test('ShellManager：数量上限、参数校验与无响应关闭宽限隔离连接', async () => {
  let released = 0;
  let destroyedReason: string | undefined;
  let state: 'ready' | 'lost' = 'ready';

  const makeChannel = () => {
    const ch = Object.assign(new EventEmitter(), {
      stderr: new EventEmitter(),
      write() { return true; },
      end() {
        // 模拟对端不响应关闭
      },
      close() {
        // 模拟对端不响应关闭
      },
    });
    return ch as unknown as ClientChannel;
  };

  const fakeClient = Object.assign(new EventEmitter(), {
    shell(_pty: unknown, cb: (err?: Error | null, ch?: ClientChannel) => void) {
      const ch = makeChannel();
      cb(null, ch);
      setTimeout(() => ch.emit('data', Buffer.from('Prompt> ')), 10);
    },
  });

  const fakeManager = Object.assign(new EventEmitter(), {
    onConnectionLost(this: EventEmitter, listener: (id: string) => void) {
      this.on('lost', listener);
    },
    stateOf: () => state,
    touch: () => undefined,
    acquireChannel: () => ({
      entry: { client: fakeClient },
      release: () => { released += 1; },
    }),
    destroyUnresponsive(_id: string, reason: string) {
      destroyedReason = reason;
      state = 'lost';
    },
  }) as unknown as ConnectionManager;

  const shells = new ShellManager(loadConfig({ SSH_MCP_MAX_SHELLS: '1' }), fakeManager, logger);

  // 非法 waitForRegex 直接拒绝
  await assert.rejects(
    shells.open({ connectionId: 'c_1', waitForRegex: '[' }),
    (err: unknown) => err instanceof AppError && err.code === 'INVALID_ARGUMENT',
  );

  const opened = await shells.open({ connectionId: 'c_1', waitForRegex: 'Prompt>' });
  assert.equal(opened.matched, true);
  assert.equal(opened.output, 'Prompt> ');

  // 超过 maxShells=1 拒绝新打开
  await assert.rejects(
    shells.open({ connectionId: 'c_1' }),
    { code: 'LIMIT_EXCEEDED' },
  );

  // input / inputEnv 互斥
  await assert.rejects(
    shells.send({ shellId: opened.shellId }),
    { code: 'INVALID_ARGUMENT' },
  );
  await assert.rejects(
    shells.send({ shellId: opened.shellId, input: 'ls', inputEnv: 'SSH_MCP_PASSWORD_A' }),
    { code: 'INVALID_ARGUMENT' },
  );

  // 关闭通道对端不响应时，应在关闭宽限期后隔离连接并释放通道槽位
  const closed = await shells.close(opened.shellId);
  assert.equal(closed.channelCloseConfirmed, false);
  assert.equal(closed.state, 'lost');
  assert.equal(released, 1);
  assert.match(destroyedReason ?? '', /PTY shell channel close unconfirmed/);
});

test('ShellManager：写入排队延迟消费保留输入、提前关闭失败与并发打开不突破 maxShells', async () => {
  let released = 0;
  let openMode: 'ok' | 'fail' = 'ok';
  const writtenSnapshots: string[] = [];
  const writtenBuffers: Buffer[] = [];
  let holdCloseBeforeWriteDone = false;

  const makeChannel = () => {
    const ch = Object.assign(new EventEmitter(), {
      stderr: new EventEmitter(),
      write(buf: Buffer, cb?: (err?: Error | null) => void) {
        writtenBuffers.push(buf);
        if (holdCloseBeforeWriteDone) {
          setTimeout(() => {
            ch.emit('close');
          }, 10);
          return false;
        }
        setTimeout(() => {
          writtenSnapshots.push(buf.toString('utf8'));
          cb?.(null);
          ch.emit('data', Buffer.from('ECHO_OK\r\nPrompt> '));
        }, 20);
        return false;
      },
      end() {
        ch.emit('close');
      },
      close() {
        ch.emit('close');
      },
    });
    return ch as unknown as ClientChannel;
  };

  const fakeClient = Object.assign(new EventEmitter(), {
    shell(_pty: unknown, cb: (err?: Error | null, ch?: ClientChannel) => void) {
      setTimeout(() => {
        if (openMode === 'fail') {
          cb(new Error('open rejected'));
          return;
        }
        const ch = makeChannel();
        cb(null, ch);
        setTimeout(() => ch.emit('data', Buffer.from('Prompt> ')), 5);
      }, 20);
    },
  });

  const fakeManager = Object.assign(new EventEmitter(), {
    onConnectionLost(this: EventEmitter, listener: (id: string) => void) {
      this.on('lost', listener);
    },
    stateOf: () => 'ready' as const,
    touch: () => undefined,
    acquireChannel: () => ({
      entry: { client: fakeClient },
      release: () => { released += 1; },
    }),
    destroyUnresponsive: () => undefined,
  }) as unknown as ConnectionManager;

  const shells = new ShellManager(loadConfig({ SSH_MCP_MAX_SHELLS: '1' }), fakeManager, logger);

  try {
    // 1) 并发两次 open（maxShells=1），在异步 openChannel 返回前即拒绝第二个
    const settled = await Promise.allSettled([
      shells.open({ connectionId: 'c_1', waitForRegex: 'Prompt>' }),
      shells.open({ connectionId: 'c_1', waitForRegex: 'Prompt>' }),
    ]);
    const okOpens = settled.filter((r) => r.status === 'fulfilled');
    const errOpens = settled.filter((r) => r.status === 'rejected');
    assert.equal(okOpens.length, 1);
    assert.equal(errOpens.length, 1);
    assert.ok(errOpens[0]!.status === 'rejected' && (errOpens[0]!.reason as AppError).code === 'LIMIT_EXCEEDED');

    const shellId = (okOpens[0] as PromiseFulfilledResult<Awaited<ReturnType<ShellManager['open']>>>).value.shellId;

    // 2) 延迟消费 8 字节输入（appendNewline=false）：收到完整字节，随后缓冲清零
    const sent = await shells.send({
      shellId,
      input: '12345678',
      appendNewline: false,
      waitForRegex: 'ECHO_OK',
    });
    assert.equal(sent.matched, true);
    assert.deepEqual(writtenSnapshots, ['12345678']);
    assert.deepEqual(writtenBuffers[0], Buffer.alloc(8, 0));

    // 3) 写入排队期间通道提前关闭：抛 CONNECTION_LOST 且清零缓冲
    holdCloseBeforeWriteDone = true;
    await assert.rejects(
      shells.send({ shellId, input: 'abcdefgh', appendNewline: false }),
      { code: 'CONNECTION_LOST' },
    );
    assert.deepEqual(writtenBuffers[1], Buffer.alloc(8, 0));
    holdCloseBeforeWriteDone = false;

    // 4) 关闭（或已关闭）释放名额 -> 先试一次打开失败（验证归还）-> 再成功打开
    await shells.close(shellId);
    openMode = 'fail';
    await assert.rejects(shells.open({ connectionId: 'c_1' }), { code: 'CONNECTION_LOST' });

    openMode = 'ok';
    const reopened = await shells.open({ connectionId: 'c_1', waitForRegex: 'Prompt>' });
    assert.equal(reopened.state, 'running');
    await shells.close(reopened.shellId);
    assert.ok(released >= 2);
  } finally {
    await shells.shutdown();
  }
});

test('ShellManager：写入排队超时或取消时转入关闭、拒绝后续发送且恢复队列不发出 NUL', async () => {
  interface QueuedWrite {
    buf: Buffer;
    cb?: (err?: Error | null) => void;
    ch: EventEmitter & { close: () => void };
  }
  const queuedWrites: QueuedWrite[] = [];

  const makeDeferredChannel = () => {
    const ch = Object.assign(new EventEmitter(), {
      stderr: new EventEmitter(),
      write(buf: Buffer, cb?: (err?: Error | null) => void) {
        queuedWrites.push({ buf, ...(cb ? { cb } : {}), ch });
        return false;
      },
      end() {
        // 模拟远端关闭异步延迟，允许写入队列在这期间恢复消费而不提前销毁缓冲
      },
      close() {
        ch.emit('close');
      },
    });
    return ch as unknown as ClientChannel;
  };

  const fakeClient = Object.assign(new EventEmitter(), {
    shell(_pty: unknown, cb: (err?: Error | null, ch?: ClientChannel) => void) {
      const ch = makeDeferredChannel();
      cb(null, ch);
      setTimeout(() => ch.emit('data', Buffer.from('Prompt> ')), 5);
    },
  });

  const fakeManager = Object.assign(new EventEmitter(), {
    onConnectionLost(this: EventEmitter, listener: (id: string) => void) {
      this.on('lost', listener);
    },
    stateOf: () => 'ready' as const,
    touch: () => undefined,
    acquireChannel: () => ({
      entry: { client: fakeClient },
      release: () => undefined,
    }),
    destroyUnresponsive: () => undefined,
  }) as unknown as ConnectionManager;

  const shells = new ShellManager(loadConfig({ SSH_MCP_MAX_SHELLS: '4' }), fakeManager, logger);

  try {
    // 场景 A：写入排队期间发生超时
    const openedTimeout = await shells.open({ connectionId: 'c_1', waitForRegex: 'Prompt>' });
    await assert.rejects(
      shells.send({
        shellId: openedTimeout.shellId,
        input: 'TimeOut8',
        appendNewline: false,
        timeoutMs: 30,
      }),
      { code: 'EXEC_TIMEOUT' },
    );

    // 超时后会话立即转入 closing，后续发送必须被拒绝，防止交错
    await assert.rejects(
      shells.send({ shellId: openedTimeout.shellId, input: 'Second!8', appendNewline: false }),
      { code: 'INVALID_ARGUMENT' },
    );
    assert.equal(queuedWrites.length, 1);

    // 模拟超时后底层恢复消费队列：应保留原始 8 字节（零 NUL），回调完成后再清零
    const q1 = queuedWrites[0]!;
    assert.equal(q1.buf.toString('utf8'), 'TimeOut8');
    q1.cb?.(null);
    assert.deepEqual(q1.buf, Buffer.alloc(8, 0));
    q1.ch.close();

    // 场景 B：写入排队期间主动取消
    const openedAbort = await shells.open({ connectionId: 'c_1', waitForRegex: 'Prompt>' });
    const ac = new AbortController();
    const sendPromise = shells.send(
      {
        shellId: openedAbort.shellId,
        input: 'CancelM8',
        appendNewline: false,
        timeoutMs: 2_000,
      },
      ac.signal,
    );
    setTimeout(() => ac.abort(), 15);
    await assert.rejects(sendPromise, { code: 'TRANSFER_CANCELLED' });

    // 取消后会话已转入 closing，再发送第二条输入直接拒绝
    await assert.rejects(
      shells.send({ shellId: openedAbort.shellId, input: 'NextCmd8', appendNewline: false }),
      { code: 'INVALID_ARGUMENT' },
    );
    assert.equal(queuedWrites.length, 2);

    // 恢复消费时原始 8 字节仍完整无 NUL，完成后才清零
    const q2 = queuedWrites[1]!;
    assert.equal(q2.buf.toString('utf8'), 'CancelM8');
    q2.cb?.(null);
    assert.deepEqual(q2.buf, Buffer.alloc(8, 0));
    q2.ch.close();

    // 场景 C：排队超时后未等回调即收到通道 close，也能安全清零
    const openedClose = await shells.open({ connectionId: 'c_1', waitForRegex: 'Prompt>' });
    await assert.rejects(
      shells.send({
        shellId: openedClose.shellId,
        input: 'CloseIt8',
        appendNewline: false,
        timeoutMs: 30,
      }),
      { code: 'EXEC_TIMEOUT' },
    );
    const q3 = queuedWrites[2]!;
    assert.equal(q3.buf.toString('utf8'), 'CloseIt8');
    q3.ch.close();
    assert.deepEqual(q3.buf, Buffer.alloc(8, 0));
  } finally {
    await shells.shutdown();
  }
});

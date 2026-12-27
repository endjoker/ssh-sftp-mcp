/**
 * 受控 PTY 交互式 Shell 会话管理：
 * - 显式打开 / 发送 / 按偏移读取 / 关闭，复用 ConnectionManager 通道槽位与关闭宽限期；
 * - 默认剥离 ANSI/VT100 控制符，支持跨包转义截断拼接，适合堡垒机菜单交互；
 * - 支持 inputEnv 从受限环境变量注入密码，不落明文日志；断联或关闭时绝不自动重放。
 */

import crypto from 'node:crypto';
import { StringDecoder } from 'node:string_decoder';
import type { ClientChannel } from 'ssh2';
import type { Config } from './config.js';
import type { ConnectionManager } from './connection-manager.js';
import { resolvePrefixedEnvSecret } from './credentials.js';
import { AppError } from './errors.js';
import type { Logger } from './logger.js';
import { OffsetBuffer, OutputBufferBudget } from './offset-buffer.js';
import { CHANNEL_CLOSE_GRACE_MS, CHANNEL_OPEN_WATCHDOG_MS, safeClose } from './ssh-exec.js';

export type ShellState = 'running' | 'closing' | 'closed' | 'lost';

const MAX_SHELL_INPUT_BYTES = 16_384;
const MAX_REGEX_CHARS = 256;
const RETAIN_CLOSED_MS = 5 * 60_000;

export interface ShellOpenParams {
  connectionId: string;
  term?: string;
  cols?: number;
  rows?: number;
  stripAnsi?: boolean;
  waitForRegex?: string;
  quietMs?: number;
  timeoutMs?: number;
  maxBytes?: number;
}

export interface ShellSendParams {
  shellId: string;
  input?: string;
  inputEnv?: string;
  appendNewline?: boolean;
  waitForRegex?: string;
  quietMs?: number;
  timeoutMs?: number;
  maxBytes?: number;
}

export interface ShellOpenResult {
  shellId: string;
  connectionId: string;
  state: ShellState;
  term: string;
  cols: number;
  rows: number;
  stripAnsi: boolean;
  startedAt: string;
  output: string;
  fromOffset: number;
  nextOffset: number;
  droppedBeforeOffset: number;
  droppedBytes: number;
  dataLost: boolean;
  endOffset: number;
  outputComplete: boolean;
  matched: boolean;
  timedOut: boolean;
  eof: boolean;
  exitCode: number | null;
  signal: string | null;
}

export interface ShellSendResult {
  shellId: string;
  connectionId: string;
  state: ShellState;
  output: string;
  fromOffset: number;
  nextOffset: number;
  droppedBeforeOffset: number;
  droppedBytes: number;
  dataLost: boolean;
  endOffset: number;
  outputComplete: boolean;
  truncatedInSlice: boolean;
  matched: boolean;
  timedOut: boolean;
  eof: boolean;
  exitCode: number | null;
  signal: string | null;
}

export interface ShellReadResult {
  shellId: string;
  connectionId: string;
  state: ShellState;
  output: string;
  fromOffset: number;
  nextOffset: number;
  droppedBeforeOffset: number;
  droppedBytes: number;
  dataLost: boolean;
  endOffset: number;
  outputComplete: boolean;
  truncatedInSlice: boolean;
  eof: boolean;
  exitCode: number | null;
  signal: string | null;
}

export interface ShellCloseResult {
  shellId: string;
  connectionId: string;
  state: ShellState;
  channelCloseConfirmed: boolean;
  exitCode: number | null;
  signal: string | null;
}

export interface ShellSummary {
  shellId: string;
  connectionId: string;
  state: ShellState;
  term: string;
  cols: number;
  rows: number;
  startedAt: string;
  lastActivityAt: string;
  nextOffset: number;
  exitCode: number | null;
  signal: string | null;
}

interface ShellSession {
  id: string;
  connectionId: string;
  term: string;
  cols: number;
  rows: number;
  stripAnsi: boolean;
  state: ShellState;
  createdAt: number;
  lastActivityAt: number;
  endedAt: number | null;
  exitCode: number | null;
  signal: string | null;
  closeConfirmed: boolean;
  busy: boolean;
  channel: ClientChannel;
  release: () => void;
  buffer: OffsetBuffer;
  decoder: StringDecoder;
  pendingEscape: string;
  listeners: Set<() => void>;
  closePromise?: Promise<void>;
  cleanupTimer?: NodeJS.Timeout;
  finalize?: (confirmed: boolean) => void;
  closed: boolean;
}

const ANSI_COMPLETE_RE =
  /\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[P^_][^\x1b]*\x1b\\|\x1b[()#%*+\-/][A-Za-z0-9]|\x1b[@-Z\\-_]/g;
const CTRL_CLEANUP_RE = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g;

/** 剥离完整 ANSI/VT100 控制序列，并按需缓存尾部未闭合转义前缀避免跨包截断泄露。 */
export function cleanTerminalText(
  chunk: string,
  previousEscape: string,
  flush: boolean,
  stripAnsi: boolean,
): { text: string; pendingEscape: string } {
  if (!stripAnsi) {
    return { text: previousEscape + chunk, pendingEscape: '' };
  }
  const combined = (previousEscape + chunk).replace(ANSI_COMPLETE_RE, '');
  let body = combined;
  let pendingEscape = '';
  if (!flush) {
    const lastEsc = combined.lastIndexOf('\x1b');
    if (lastEsc >= 0 && combined.length - lastEsc <= 64) {
      body = combined.slice(0, lastEsc);
      pendingEscape = combined.slice(lastEsc);
    }
    // 块末单个 '\r' 可能与下一块开头的 '\n' 组成 CRLF，先暂存待下一块或流结束再归一化。
    if (body.endsWith('\r')) {
      body = body.slice(0, -1);
      pendingEscape = `\r${pendingEscape}`;
    }
  }
  const normalized = body
    .replace(/\r\n/g, '\n')
    .replace(/\r/g, '\n')
    .replace(CTRL_CLEANUP_RE, '');
  return { text: normalized, pendingEscape };
}

function compileWaitRegex(pattern?: string): RegExp | undefined {
  if (pattern === undefined) return undefined;
  if (pattern === '') {
    throw new AppError('INVALID_ARGUMENT', 'waitForRegex 不能为空字符串');
  }
  if (pattern.length > MAX_REGEX_CHARS) {
    throw new AppError('INVALID_ARGUMENT', `waitForRegex 长度不能超过 ${MAX_REGEX_CHARS} 字符`);
  }
  try {
    return new RegExp(pattern, 'm');
  } catch (error) {
    throw new AppError('INVALID_ARGUMENT', `waitForRegex 语法无效：${pattern}`, { cause: error });
  }
}

export class ShellManager {
  private readonly shells = new Map<string, ShellSession>();
  private readonly unsubscribe: () => void;
  private readonly outputBudget: OutputBufferBudget;
  private reaper?: NodeJS.Timeout;
  private pendingOpens = 0;
  private closing = false;

  constructor(
    private readonly config: Config,
    private readonly manager: ConnectionManager,
    private readonly logger: Logger,
    outputBudget?: OutputBufferBudget,
  ) {
    this.outputBudget = outputBudget ?? new OutputBufferBudget(this.config.totalOutputBufferBytes);
    this.outputBudget.register(this);
    const handler = (connectionId: string): void => this.handleConnectionLost(connectionId);
    this.manager.onConnectionLost(handler);
    this.unsubscribe = () => this.manager.off('lost', handler);

    const interval = Math.max(5_000, Math.min(30_000, Math.floor(this.config.shellIdleTimeoutMs / 4)));
    this.reaper = setInterval(() => this.sweepIdle(), interval);
    this.reaper.unref?.();
  }

  private activeCount(): number {
    let count = this.pendingOpens;
    for (const shell of this.shells.values()) {
      if (shell.state === 'running' || shell.state === 'closing') count += 1;
    }
    return count;
  }

  /** 在异步打开通道前预留 PTY 名额，避免并发请求突破 maxShells。 */
  private reserveShellSlot(): () => void {
    if (this.closing) {
      throw new AppError('INTERNAL_ERROR', '服务正在关闭，不再打开新的交互式 Shell');
    }
    if (this.activeCount() >= this.config.maxShells) {
      throw new AppError('LIMIT_EXCEEDED', `活跃 PTY 会话数已达上限（${this.config.maxShells}）`, {
        hint: '先关闭闲置 PTY 会话，或调大 SSH_MCP_MAX_SHELLS。',
      });
    }
    this.pendingOpens += 1;
    let released = false;
    return () => {
      if (released) return;
      released = true;
      this.pendingOpens = Math.max(0, this.pendingOpens - 1);
    };
  }

  async open(params: ShellOpenParams, requestSignal?: AbortSignal): Promise<ShellOpenResult> {
    if (requestSignal?.aborted) {
      throw requestSignal.reason instanceof AppError
        ? requestSignal.reason
        : new AppError('TRANSFER_CANCELLED', '打开 PTY 会话已取消');
    }

    const waitRegex = compileWaitRegex(params.waitForRegex);
    const term = params.term ?? 'xterm-256color';
    const cols = params.cols ?? 120;
    const rows = params.rows ?? 40;
    const stripAnsi = params.stripAnsi ?? true;
    const quietMs = params.quietMs ?? 300;
    const timeoutMs = params.timeoutMs ?? Math.min(10_000, this.config.execTimeoutMs);
    const maxBytes = params.maxBytes ?? 65_536;

    const releaseSlot = this.reserveShellSlot();
    let channel: ClientChannel;
    let release: () => void;
    let id: string;
    let shell: ShellSession;
    try {
      ({ channel, release } = await this.openChannel(
        params.connectionId,
        { term, cols, rows },
        timeoutMs,
        requestSignal,
      ));
      if (this.closing) {
        safeClose(channel);
        release();
        throw new AppError('INTERNAL_ERROR', '服务正在关闭，不再打开新的交互式 Shell');
      }

      id = `sh_${crypto.randomBytes(16).toString('hex')}`;
      const now = Date.now();
      shell = {
        id,
        connectionId: params.connectionId,
        term,
        cols,
        rows,
        stripAnsi,
        state: 'running',
        createdAt: now,
        lastActivityAt: now,
        endedAt: null,
        exitCode: null,
        signal: null,
        closeConfirmed: false,
        busy: false,
        channel,
        release,
        buffer: new OffsetBuffer(Math.min(this.config.shellOutputBufferBytes, this.config.totalOutputBufferBytes)),
        decoder: new StringDecoder('utf8'),
        pendingEscape: '',
        listeners: new Set(),
        closed: false,
      };
      this.shells.set(id, shell);
      releaseSlot();
    } finally {
      releaseSlot();
    }

    const notifyWaiters = (): void => {
      for (const listener of [...shell.listeners]) listener();
    };
    const pushRaw = (chunk: Buffer): void => {
      const decoded = shell.decoder.write(chunk);
      if (decoded === '') return;
      const cleaned = cleanTerminalText(decoded, shell.pendingEscape, false, shell.stripAnsi);
      shell.pendingEscape = cleaned.pendingEscape;
      if (cleaned.text !== '') {
        shell.buffer.push(cleaned.text);
        this.outputBudget.enforce(shell.id);
      }
      shell.lastActivityAt = Date.now();
      notifyWaiters();
    };
    const onStdout = (chunk: Buffer): void => pushRaw(chunk);
    const onStderr = (chunk: Buffer): void => pushRaw(chunk);
    const onExit = (code: number | undefined, sig?: string): void => {
      shell.exitCode = typeof code === 'number' ? code : null;
      shell.signal = sig ?? null;
    };
    const onError = (error: Error): void => {
      this.logger.warn('ssh.shell.channel_error', { shell: id.slice(0, 10), message: error.message });
    };
    const finalize = (confirmed: boolean): void => {
      if (shell.closed) return;
      shell.closed = true;
      shell.closeConfirmed = confirmed;
      channel.off('data', onStdout);
      channel.stderr.off('data', onStderr);
      channel.off('exit', onExit);
      channel.off('error', onError);
      const tail = shell.decoder.end();
      const flushed = cleanTerminalText(tail, shell.pendingEscape, true, shell.stripAnsi);
      shell.pendingEscape = '';
      if (flushed.text !== '') {
        shell.buffer.push(flushed.text);
        this.outputBudget.enforce(shell.id);
      }

      const connLost = !confirmed || this.manager.stateOf(shell.connectionId) !== 'ready';
      if (shell.state !== 'lost') {
        shell.state = connLost && shell.state !== 'closing' ? 'lost' : 'closed';
      }
      shell.endedAt = Date.now();
      shell.lastActivityAt = shell.endedAt;
      shell.release();
      delete shell.finalize;
      notifyWaiters();
      this.logger.info('ssh.shell.closed', {
        shell: id.slice(0, 10),
        connection: shell.connectionId.slice(0, 10),
        state: shell.state,
      });
      if (!this.closing) {
        shell.cleanupTimer = setTimeout(() => this.shells.delete(id), RETAIN_CLOSED_MS);
        shell.cleanupTimer.unref?.();
        this.pruneRetained();
      }
    };
    shell.finalize = finalize;
    channel.on('data', onStdout);
    channel.stderr.on('data', onStderr);
    channel.on('exit', onExit);
    channel.on('error', onError);
    channel.once('close', () => finalize(true));

    this.logger.info('ssh.shell.opened', {
      shell: id.slice(0, 10),
      connection: params.connectionId.slice(0, 10),
      term,
      cols,
      rows,
    });

    try {
      const wait = await this.waitForOutput(shell, 0, {
        ...(waitRegex ? { waitForRegex: waitRegex } : {}),
        quietMs,
        timeoutMs,
        maxBytes,
        ...(requestSignal ? { signal: requestSignal } : {}),
      });
      return {
        shellId: id,
        connectionId: shell.connectionId,
        state: shell.state,
        term,
        cols,
        rows,
        stripAnsi,
        startedAt: new Date(shell.createdAt).toISOString(),
        output: wait.output,
        fromOffset: wait.fromOffset,
        nextOffset: wait.nextOffset,
        droppedBeforeOffset: wait.droppedBeforeOffset,
        droppedBytes: wait.droppedBytes,
        dataLost: wait.dataLost,
        endOffset: wait.endOffset,
        outputComplete: wait.outputComplete,
        matched: wait.matched,
        timedOut: wait.timedOut,
        eof: wait.eof,
        exitCode: shell.exitCode,
        signal: shell.signal,
      };
    } catch (error) {
      await this.close(id).catch(() => undefined);
      throw error;
    }
  }

  async send(params: ShellSendParams, requestSignal?: AbortSignal): Promise<ShellSendResult> {
    if (requestSignal?.aborted) {
      throw new AppError('TRANSFER_CANCELLED', 'PTY 发送等待已取消');
    }
    const shell = this.get(params.shellId);
    if (shell.state !== 'running') {
      throw new AppError(
        shell.state === 'lost' ? 'CONNECTION_LOST' : 'INVALID_ARGUMENT',
        `交互式 Shell 已不可用（state=${shell.state}）`,
      );
    }
    if (shell.busy) {
      throw new AppError('LIMIT_EXCEEDED', '该 PTY 会话上一条输入仍在等待响应，请等待完成或先读取');
    }

    if ((params.input === undefined) === (params.inputEnv === undefined)) {
      throw new AppError('INVALID_ARGUMENT', 'input 与 inputEnv 必须二选一传入');
    }
    const waitRegex = compileWaitRegex(params.waitForRegex);
    const quietMs = params.quietMs ?? 300;
    const timeoutMs = params.timeoutMs ?? Math.min(10_000, this.config.execTimeoutMs);
    const maxBytes = params.maxBytes ?? 65_536;
    const appendNewline = params.appendNewline ?? true;

    let rawInput = params.inputEnv !== undefined
      ? resolvePrefixedEnvSecret(params.inputEnv, this.config, process.env, 'inputEnv', 'PTY 敏感输入')
      : params.input!;
    if (appendNewline && !rawInput.endsWith('\n') && !rawInput.endsWith('\r')) {
      rawInput += '\r';
    }
    const payload = Buffer.from(rawInput, 'utf8');
    rawInput = '';
    if (payload.length > MAX_SHELL_INPUT_BYTES) {
      payload.fill(0);
      throw new AppError('INVALID_ARGUMENT', `单次输入长度不能超过 ${MAX_SHELL_INPUT_BYTES} 字节`);
    }

    const fromOffset = shell.buffer.endOffset;
    const deadlineAt = Date.now() + timeoutMs;
    shell.busy = true;
    shell.lastActivityAt = Date.now();
    try {
      await this.writePayload(shell, payload, deadlineAt, requestSignal);
      const wait = await this.waitForOutput(shell, fromOffset, {
        ...(waitRegex ? { waitForRegex: waitRegex } : {}),
        quietMs,
        timeoutMs: Math.max(1, deadlineAt - Date.now()),
        maxBytes,
        ...(requestSignal ? { signal: requestSignal } : {}),
      });
      return {
        shellId: shell.id,
        connectionId: shell.connectionId,
        state: shell.state,
        output: wait.output,
        fromOffset: wait.fromOffset,
        nextOffset: wait.nextOffset,
        droppedBeforeOffset: wait.droppedBeforeOffset,
        droppedBytes: wait.droppedBytes,
        dataLost: wait.dataLost,
        endOffset: wait.endOffset,
        outputComplete: wait.outputComplete,
        truncatedInSlice: wait.truncatedInSlice,
        matched: wait.matched,
        timedOut: wait.timedOut,
        eof: wait.eof,
        exitCode: shell.exitCode,
        signal: shell.signal,
      };
    } finally {
      shell.busy = false;
      shell.lastActivityAt = Date.now();
    }
  }

  read(shellId: string, afterOffset: number, maxBytes: number): ShellReadResult {
    return this.readSession(this.get(shellId), afterOffset, maxBytes, false);
  }

  async readAfterUpdate(
    shellId: string, afterOffset: number, maxBytes: number, waitMs: number, signal?: AbortSignal, summaryOnly = false,
  ): Promise<ShellReadResult> {
    const shell = this.get(shellId);
    if (waitMs > 0) await this.waitForUpdate(shell, afterOffset, waitMs, signal);
    return this.readSession(shell, afterOffset, maxBytes, summaryOnly);
  }

  private readSession(shell: ShellSession, afterOffset: number, maxBytes: number, summaryOnly: boolean): ShellReadResult {
    const slice = shell.buffer.slice(afterOffset, maxBytes, summaryOnly);
    const finished = shell.state === 'closed' || shell.state === 'lost';
    const eof = finished && slice.nextOffset >= shell.buffer.endOffset;
    const outputComplete = !slice.dataLost && !slice.truncatedInSlice && shell.state !== 'lost';
    return {
      shellId: shell.id,
      connectionId: shell.connectionId,
      state: shell.state,
      output: slice.text,
      fromOffset: slice.fromOffset,
      nextOffset: slice.nextOffset,
      droppedBeforeOffset: slice.droppedBeforeOffset,
      droppedBytes: slice.droppedBytes,
      dataLost: slice.dataLost,
      endOffset: shell.buffer.endOffset,
      outputComplete,
      truncatedInSlice: slice.truncatedInSlice,
      eof,
      exitCode: shell.exitCode,
      signal: shell.signal,
    };
  }

  async close(shellId: string): Promise<ShellCloseResult> {
    const shell = this.get(shellId);
    if (!shell.closed) {
      shell.closePromise ??= this.closeSession(shell);
      await shell.closePromise;
    }
    return {
      shellId: shell.id,
      connectionId: shell.connectionId,
      state: shell.state,
      channelCloseConfirmed: shell.closeConfirmed,
      exitCode: shell.exitCode,
      signal: shell.signal,
    };
  }

  private async waitForUpdate(
    shell: ShellSession,
    afterOffset: number,
    waitMs: number,
    signal?: AbortSignal,
  ): Promise<void> {
    if (waitMs <= 0) return;
    const hasUpdate = (): boolean =>
      shell.state === 'closed' || shell.state === 'lost' ||
      shell.buffer.endOffset > afterOffset ||
      shell.buffer.startOffset > afterOffset;
    if (hasUpdate() || signal?.aborted) return;
    await new Promise<void>((resolve) => {
      let settled = false;
      let timer: NodeJS.Timeout | undefined;
      const done = (): void => {
        if (settled) return;
        settled = true;
        if (timer) clearTimeout(timer);
        shell.listeners.delete(check);
        signal?.removeEventListener('abort', done);
        resolve();
      };
      const check = (): void => {
        if (hasUpdate()) done();
      };
      shell.listeners.add(check);
      signal?.addEventListener('abort', done, { once: true });
      timer = setTimeout(done, waitMs);
      timer.unref?.();
      check();
    });
  }

  activeCountFor(connectionId: string): number {
    let count = 0;
    for (const shell of this.shells.values()) {
      if (!shell.closed && shell.connectionId === connectionId) count += 1;
    }
    return count;
  }

  retainedOutputBytes(): number {
    let total = 0;
    for (const shell of this.shells.values()) total += shell.buffer.retainedSize;
    return total;
  }

  evictFinishedOutput(bytesToFree: number, protectId?: string): number {
    if (bytesToFree <= 0) return 0;
    const closed = [...this.shells.values()]
      .filter((shell) => shell.closed && shell.id !== protectId)
      .sort((a, b) => (a.endedAt ?? a.lastActivityAt) - (b.endedAt ?? b.lastActivityAt));
    let freed = 0;
    for (const victim of closed) {
      if (freed >= bytesToFree) break;
      if (protectId === undefined) {
        freed += victim.buffer.evictOldest(bytesToFree - freed);
      } else {
        const size = victim.buffer.retainedSize;
        if (size === 0) continue;
        freed += victim.buffer.clearRetained();
      }
    }
    return freed;
  }

  trimActiveOutput(bytesToFree: number): number {
    if (bytesToFree <= 0) return 0;
    const active = [...this.shells.values()]
      .filter((shell) => !shell.closed)
      .sort((a, b) => a.createdAt - b.createdAt);
    let freed = 0;
    for (const shell of active) {
      if (freed >= bytesToFree) break;
      freed += shell.buffer.evictOldest(bytesToFree - freed);
    }
    return freed;
  }

  stats(): {
    activeShells: number;
    pendingShells: number;
    retainedShells: number;
    maxShells: number;
    maxRetainedShells: number;
    outputBufferBytes: number;
  } {
    let activeShells = 0;
    let outputBufferBytes = 0;
    for (const shell of this.shells.values()) {
      if (!shell.closed) activeShells += 1;
      outputBufferBytes += shell.buffer.retainedSize;
    }
    return {
      activeShells,
      pendingShells: this.pendingOpens,
      retainedShells: this.shells.size,
      maxShells: this.config.maxShells,
      maxRetainedShells: this.config.maxRetainedShells,
      outputBufferBytes,
    };
  }

  private pruneRetained(): void {
    const closed: ShellSession[] = [];
    for (const shell of this.shells.values()) {
      if (shell.closed) closed.push(shell);
    }
    if (closed.length <= this.config.maxRetainedShells) return;
    closed.sort((a, b) => (a.endedAt ?? a.lastActivityAt) - (b.endedAt ?? b.lastActivityAt));
    const excess = closed.length - this.config.maxRetainedShells;
    for (let i = 0; i < excess; i += 1) {
      const victim = closed[i]!;
      if (victim.cleanupTimer) clearTimeout(victim.cleanupTimer);
      this.shells.delete(victim.id);
    }
  }

  list(activeOnly = false, connectionId?: string): ShellSummary[] {
    return [...this.shells.values()]
      .filter((shell) => {
        if (activeOnly && shell.closed) return false;
        if (connectionId !== undefined && shell.connectionId !== connectionId) return false;
        return true;
      })
      .reverse()
      .map((shell) => ({
        shellId: shell.id,
        connectionId: shell.connectionId,
        state: shell.state,
        term: shell.term,
        cols: shell.cols,
        rows: shell.rows,
        startedAt: new Date(shell.createdAt).toISOString(),
        lastActivityAt: new Date(shell.lastActivityAt).toISOString(),
        nextOffset: shell.buffer.endOffset,
        exitCode: shell.exitCode,
        signal: shell.signal,
      }));
  }

  async shutdown(): Promise<void> {
    this.closing = true;
    if (this.reaper) clearInterval(this.reaper);
    this.unsubscribe();
    for (const shell of this.shells.values()) {
      if (shell.cleanupTimer) clearTimeout(shell.cleanupTimer);
    }
    const active = [...this.shells.values()].filter((shell) => !shell.closed);
    await Promise.allSettled(active.map((shell) => this.close(shell.id)));
    this.shells.clear();
  }

  private async closeSession(shell: ShellSession): Promise<void> {
    if (shell.closed) return;
    shell.state = 'closing';
    await new Promise<void>((resolve) => {
      let resolved = false;
      let forceTimer: NodeJS.Timeout | undefined;
      let watchdog: NodeJS.Timeout | undefined;
      const done = (confirmed: boolean): void => {
        if (resolved) return;
        resolved = true;
        if (forceTimer) clearTimeout(forceTimer);
        if (watchdog) clearTimeout(watchdog);
        shell.listeners.delete(onNotify);
        if (!shell.closed) {
          shell.closed = true;
          shell.closeConfirmed = confirmed;
          shell.state = confirmed ? 'closed' : 'lost';
          shell.endedAt = Date.now();
          shell.release();
          for (const listener of [...shell.listeners]) listener();
        }
        resolve();
      };
      const onNotify = (): void => {
        if (shell.closed) done(shell.closeConfirmed);
      };
      shell.listeners.add(onNotify);

      watchdog = setTimeout(() => {
        this.manager.destroyUnresponsive(shell.connectionId, 'PTY shell channel close unconfirmed');
        done(false);
      }, CHANNEL_CLOSE_GRACE_MS);
      watchdog.unref?.();

      try {
        shell.channel.end();
      } catch {
        // 忽略
      }
      forceTimer = setTimeout(() => safeClose(shell.channel), 300);
      forceTimer.unref?.();
    });
  }

  private get(shellId: string): ShellSession {
    const shell = this.shells.get(shellId);
    if (!shell) {
      throw new AppError('SHELL_NOT_FOUND', 'shellId 不存在（已过期清理或服务已重启）', {
        hint: '请先打开交互式 PTY 会话，使用返回的 shellId。',
      });
    }
    return shell;
  }

  private openChannel(
    connectionId: string,
    pty: { term: string; cols: number; rows: number },
    timeoutMs: number,
    requestSignal?: AbortSignal,
  ): Promise<{ channel: ClientChannel; release: () => void }> {
    if (requestSignal?.aborted) {
      return Promise.reject(
        requestSignal.reason instanceof AppError
          ? requestSignal.reason
          : new AppError('TRANSFER_CANCELLED', '打开 PTY 会话已取消'),
      );
    }
    const { entry, release } = this.manager.acquireChannel(connectionId);
    this.manager.touch(entry);

    return new Promise((resolve, reject) => {
      let settled = false;
      let timer: NodeJS.Timeout | undefined;
      let watchdog: NodeJS.Timeout | undefined;

      const clearTimers = (): void => {
        if (timer) clearTimeout(timer);
        timer = undefined;
        if (watchdog) clearTimeout(watchdog);
        watchdog = undefined;
      };
      const detach = (): void => {
        requestSignal?.removeEventListener('abort', onAbort);
        entry.client.removeListener('close', onConnClose);
      };
      const watchLateOpen = (): void => {
        watchdog = setTimeout(() => {
          watchdog = undefined;
          entry.client.removeListener('close', onConnClose);
          this.manager.destroyUnresponsive(connectionId, 'PTY shell open unconfirmed');
        }, CHANNEL_OPEN_WATCHDOG_MS);
        watchdog.unref?.();
      };
      const onAbort = (): void => {
        if (settled) return;
        settled = true;
        if (timer) clearTimeout(timer);
        timer = undefined;
        requestSignal?.removeEventListener('abort', onAbort);
        release();
        watchLateOpen();
        reject(
          requestSignal?.reason instanceof AppError
            ? requestSignal.reason
            : new AppError('TRANSFER_CANCELLED', '打开 PTY 会话已取消'),
        );
      };
      const onConnClose = (): void => {
        clearTimers();
        if (settled) return;
        settled = true;
        detach();
        release();
        reject(new AppError('CONNECTION_LOST', 'SSH 连接在打开 PTY 会话时断开'));
      };

      requestSignal?.addEventListener('abort', onAbort, { once: true });
      entry.client.once('close', onConnClose);

      timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        timer = undefined;
        requestSignal?.removeEventListener('abort', onAbort);
        release();
        watchLateOpen();
        reject(new AppError('EXEC_TIMEOUT', `打开 PTY 交互式会话超时（${timeoutMs}ms）`));
      }, timeoutMs);
      timer.unref?.();

      try {
        entry.client.shell(pty, (error, channel) => {
          clearTimers();
          entry.client.removeListener('close', onConnClose);
          if (settled) {
            if (!error && channel) {
              let closeTimer: NodeJS.Timeout;
              channel.once('close', () => clearTimeout(closeTimer));
              channel.on('error', () => undefined);
              closeTimer = setTimeout(
                () => this.manager.destroyUnresponsive(connectionId, 'late PTY shell close unconfirmed'),
                CHANNEL_CLOSE_GRACE_MS,
              );
              closeTimer.unref?.();
              safeClose(channel);
            }
            return;
          }
          settled = true;
          detach();
          if (error || !channel) {
            release();
            const reason = (error as { reason?: unknown } | undefined)?.reason;
            if (reason === 4) {
              reject(new AppError('LIMIT_EXCEEDED', '远端拒绝打开 PTY 会话通道（资源不足）'));
            } else {
              reject(new AppError('CONNECTION_LOST', '无法打开 PTY 交互式会话', { cause: error }));
            }
            return;
          }
          resolve({ channel, release });
        });
      } catch (error) {
        clearTimers();
        detach();
        if (!settled) {
          settled = true;
          release();
          reject(new AppError('CONNECTION_LOST', '无法打开 PTY 交互式会话', { cause: error }));
        }
      }
    });
  }

  private writePayload(
    shell: ShellSession,
    payload: Buffer,
    deadlineAt: number,
    signal?: AbortSignal,
  ): Promise<void> {
    if (payload.length === 0) return Promise.resolve();
    return new Promise<void>((resolve, reject) => {
      let settled = false;
      let wiped = false;
      let timer: NodeJS.Timeout | undefined;

      // 仅在写入回调完成或通道关闭/出错后清零，避免排队期间提前清零发送 NUL。
      const wipe = (): void => {
        if (wiped) return;
        wiped = true;
        shell.channel.off('close', onChannelClose);
        shell.channel.off('error', onChannelError);
        shell.listeners.delete(onShellClosed);
        payload.fill(0);
      };
      const detachPending = (): void => {
        if (timer) clearTimeout(timer);
        timer = undefined;
        signal?.removeEventListener('abort', onAbort);
      };
      const abortOrTimeout = (error: AppError): void => {
        if (settled) return;
        settled = true;
        detachPending();
        // 无法撤销已排队的写入：立刻转入关闭流程并拒绝后续发送；
        // 不在此提前清零，待写入回调或通道关闭确认后再清零。
        if (!shell.closed && shell.state === 'running') {
          shell.closePromise ??= this.closeSession(shell);
          void shell.closePromise.catch(() => undefined);
        }
        reject(error);
      };
      const onChannelClose = (): void => {
        wipe();
        if (settled) return;
        settled = true;
        detachPending();
        reject(new AppError('CONNECTION_LOST', '交互式 Shell 通道在写入完成前已关闭'));
      };
      const onChannelError = (error: Error): void => {
        wipe();
        if (settled) return;
        settled = true;
        detachPending();
        reject(new AppError('CONNECTION_LOST', '向交互式 Shell 写入失败', { cause: error }));
      };
      const onShellClosed = (): void => {
        if (shell.closed) onChannelClose();
      };
      const onAbort = (): void => {
        abortOrTimeout(
          signal?.reason instanceof AppError
            ? signal.reason
            : new AppError('TRANSFER_CANCELLED', 'PTY 发送等待已取消'),
        );
      };

      if (signal?.aborted) {
        settled = true;
        wipe();
        reject(
          signal.reason instanceof AppError
            ? signal.reason
            : new AppError('TRANSFER_CANCELLED', 'PTY 发送等待已取消'),
        );
        return;
      }

      const remainingMs = deadlineAt - Date.now();
      if (remainingMs <= 0) {
        settled = true;
        wipe();
        reject(new AppError('EXEC_TIMEOUT', '向交互式 Shell 写入超时'));
        return;
      }

      shell.channel.once('close', onChannelClose);
      shell.channel.once('error', onChannelError);
      shell.listeners.add(onShellClosed);
      signal?.addEventListener('abort', onAbort, { once: true });

      let queued = false;
      try {
        timer = setTimeout(() => {
          abortOrTimeout(new AppError('EXEC_TIMEOUT', '向交互式 Shell 写入超时'));
        }, remainingMs);
        timer.unref?.();

        shell.channel.write(payload, (error?: Error | null) => {
          wipe();
          if (settled) return;
          settled = true;
          detachPending();
          if (error) {
            reject(new AppError('CONNECTION_LOST', '向交互式 Shell 写入失败', { cause: error }));
          } else {
            resolve();
          }
        });
        queued = true;
      } catch (error) {
        if (!settled) {
          settled = true;
          detachPending();
          if (!queued) wipe();
          reject(new AppError('CONNECTION_LOST', '向交互式 Shell 写入失败', { cause: error }));
        }
      }
    });
  }

  private waitForOutput(
    shell: ShellSession,
    fromOffset: number,
    options: {
      waitForRegex?: RegExp;
      quietMs: number;
      timeoutMs: number;
      maxBytes: number;
      signal?: AbortSignal;
    },
  ): Promise<{
    output: string;
    fromOffset: number;
    nextOffset: number;
    droppedBeforeOffset: number;
    droppedBytes: number;
    dataLost: boolean;
    endOffset: number;
    outputComplete: boolean;
    truncatedInSlice: boolean;
    matched: boolean;
    timedOut: boolean;
    eof: boolean;
  }> {
    return new Promise((resolve, reject) => {
      let settled = false;
      let totalTimer: NodeJS.Timeout | undefined;
      let quietTimer: NodeJS.Timeout | undefined;
      let lastEndOffset = shell.buffer.endOffset;

      const finish = (timedOut: boolean, matched: boolean): void => {
        if (settled) return;
        settled = true;
        if (totalTimer) clearTimeout(totalTimer);
        if (quietTimer) clearTimeout(quietTimer);
        shell.listeners.delete(evaluate);
        options.signal?.removeEventListener('abort', onAbort);

        const slice = shell.buffer.slice(fromOffset, options.maxBytes);
        const finished = shell.state !== 'running';
        const eof = finished && slice.nextOffset >= shell.buffer.endOffset;
        resolve({
          output: slice.text,
          fromOffset: slice.fromOffset,
          nextOffset: slice.nextOffset,
          droppedBeforeOffset: slice.droppedBeforeOffset,
          droppedBytes: slice.droppedBytes,
          dataLost: slice.dataLost,
          endOffset: shell.buffer.endOffset,
          outputComplete: !slice.dataLost && !slice.truncatedInSlice && shell.state !== 'lost',
          truncatedInSlice: slice.truncatedInSlice,
          matched,
          timedOut,
          eof,
        });
      };

      const onAbort = (): void => {
        if (settled) return;
        settled = true;
        if (totalTimer) clearTimeout(totalTimer);
        if (quietTimer) clearTimeout(quietTimer);
        shell.listeners.delete(evaluate);
        reject(
          options.signal?.reason instanceof AppError
            ? options.signal.reason
            : new AppError('TRANSFER_CANCELLED', '等待 PTY 输出已取消'),
        );
      };

      const armQuietTimer = (): void => {
        if (options.waitForRegex) return;
        if (quietTimer) clearTimeout(quietTimer);
        quietTimer = setTimeout(() => finish(false, false), options.quietMs);
        quietTimer.unref?.();
      };

      const evaluate = (): void => {
        if (settled) return;
        const currentEnd = shell.buffer.endOffset;
        if (options.waitForRegex && currentEnd > fromOffset) {
          // 在当前新输出窗口（受限于已有保留缓冲）内匹配目标提示符
          const windowText = shell.buffer.slice(fromOffset, this.config.shellOutputBufferBytes).text;
          if (options.waitForRegex.test(windowText)) {
            finish(false, true);
            return;
          }
        }
        if (shell.state !== 'running') {
          finish(false, false);
          return;
        }
        if (!options.waitForRegex && currentEnd > lastEndOffset) {
          lastEndOffset = currentEnd;
          armQuietTimer();
        }
      };

      if (options.signal) {
        if (options.signal.aborted) {
          onAbort();
          return;
        }
        options.signal.addEventListener('abort', onAbort, { once: true });
      }

      totalTimer = setTimeout(() => finish(true, false), options.timeoutMs);
      totalTimer.unref?.();

      shell.listeners.add(evaluate);
      // 检查调用时是否已经有满足条件的数据或通道已提前结束
      evaluate();
      if (!settled && !options.waitForRegex && lastEndOffset > fromOffset) {
        armQuietTimer();
      }
    });
  }

  private handleConnectionLost(connectionId: string): void {
    for (const shell of this.shells.values()) {
      if (shell.connectionId !== connectionId || shell.closed) continue;
      shell.state = 'lost';
      safeClose(shell.channel);
      shell.finalize?.(false);
    }
  }

  private sweepIdle(): void {
    const now = Date.now();
    for (const shell of this.shells.values()) {
      if (shell.closed || shell.state !== 'running' || shell.busy) continue;
      if (now - shell.lastActivityAt < this.config.shellIdleTimeoutMs) continue;
      this.logger.info('ssh.shell.idle_reaped', { shell: shell.id.slice(0, 10) });
      void this.close(shell.id).catch(() => undefined);
    }
  }
}

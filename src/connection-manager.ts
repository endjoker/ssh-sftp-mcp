/**
 * SSH 连接管理：显式 connectionId、生命周期状态、并发上限、空闲回收、SFTP 会话复用。
 *
 * 决策：同一 endpoint 的重复 ssh_connect 仍创建独立连接，绝不按 host/user/auth 静默合并。
 */

import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';
import { Client, type SFTPWrapper } from 'ssh2';
import type { Config } from './config.js';
import { resolveAuth, type AuthInput } from './credentials.js';
import { AppError } from './errors.js';
import {
  defaultKnownHostsPath,
  fingerprintOf,
  readKnownHosts,
  verdictToError,
  verifyHostKey,
  type KnownHostsVerdict,
} from './known-hosts.js';
import type { Logger } from './logger.js';
import { shortId } from './logger.js';
import { normalizeHost, normalizePort, normalizeUsername } from './policy.js';

export type ConnectionState = 'connecting' | 'ready' | 'closing' | 'closed' | 'lost';

export interface ConnectParams {
  host: string;
  port?: number;
  username: string;
  auth: AuthInput;
  connectTimeoutMs?: number;
}

export interface ConnectionInfo {
  connectionId: string;
  host: string;
  port: number;
  username: string;
  state: ConnectionState;
  authType: 'keyPath' | 'agent' | 'password';
  connectedAt: string;
  lastActivityAt: string;
  operationCount: number;
  activeChannels: number;
}

export interface ConnectionEntry {
  id: string;
  host: string;
  port: number;
  username: string;
  state: ConnectionState;
  authType: 'keyPath' | 'agent' | 'password';
  client: Client;
  connectedAt: number;
  lastActivityAt: number;
  operationCount: number;
  activeChannels: number;
  serverFingerprint: string;
  sftp?: SFTPWrapper;
  sftpRelease?: () => void;
}

interface PendingSftp {
  promise: Promise<SFTPWrapper>;
}

export class ConnectionManager extends EventEmitter {
  private readonly connections = new Map<string, ConnectionEntry>();
  private readonly pendingSftp = new Map<string, PendingSftp>();
  private reaper?: NodeJS.Timeout;
  private closing = false;

  constructor(
    private readonly config: Config,
    private readonly logger: Logger,
  ) {
    super();
  }

  start(): void {
    const interval = Math.max(5_000, Math.min(30_000, Math.floor(this.config.idleTimeoutMs / 4)));
    this.reaper = setInterval(() => this.sweepIdle(), interval);
    this.reaper.unref?.();
  }

  /** 供任务管理器在连接断开时收到通知。 */
  onConnectionLost(listener: (connectionId: string) => void): void {
    this.on('lost', listener);
  }

  private aliveCount(): number {
    let count = 0;
    for (const entry of this.connections.values()) {
      if (entry.state === 'ready' || entry.state === 'connecting') count += 1;
    }
    return count;
  }

  async connect(params: ConnectParams): Promise<ConnectionInfo & { serverFingerprint: string; reused: boolean }> {
    if (this.closing) {
      throw new AppError('INTERNAL_ERROR', '服务正在关闭，不再接受新连接');
    }
    if (this.aliveCount() >= this.config.maxConnections) {
      throw new AppError('LIMIT_EXCEEDED', `同时存在的 SSH 连接数已达上限（${this.config.maxConnections}）`, {
        hint: '先 ssh_disconnect 释放闲置连接，或调大 SSH_MCP_MAX_CONNECTIONS。',
      });
    }

    const { host } = normalizeHost(params.host);
    const port = normalizePort(params.port);
    const username = normalizeUsername(params.username);
    const timeoutMs = params.connectTimeoutMs ?? this.config.connectTimeoutMs;
    if (!Number.isInteger(timeoutMs) || timeoutMs < 1_000 || timeoutMs > 120_000) {
      throw new AppError('INVALID_ARGUMENT', 'connectTimeoutMs 必须在 1000..120000 之间');
    }

    // 认证解析可能失败（缺变量、私钥不可读），此时尚未发起网络连接。
    const auth = resolveAuth(params.auth, this.config);
    const knownHostsPath = this.config.knownHostsPath ?? defaultKnownHostsPath();
    const knownHostsContent = readKnownHosts(knownHostsPath);

    const id = `c_${crypto.randomBytes(16).toString('hex')}`;
    const client = new Client();
    const startedAt = Date.now();

    let hostKeyVerdict: KnownHostsVerdict | undefined;
    let serverFingerprint = '';
    let settled = false;
    let connectTimer: NodeJS.Timeout | undefined;

    const entry: ConnectionEntry = {
      id,
      host,
      port,
      username,
      state: 'connecting',
      authType: auth.authType,
      client,
      connectedAt: startedAt,
      lastActivityAt: startedAt,
      operationCount: 0,
      activeChannels: 0,
      serverFingerprint: '',
    };
    this.connections.set(id, entry);

    try {
      await new Promise<void>((resolve, reject) => {
        const fail = (error: AppError): void => {
          if (settled) return;
          settled = true;
          if (connectTimer) clearTimeout(connectTimer);
          entry.state = 'closed';
          this.connections.delete(id);
          reject(error);
        };

        connectTimer = setTimeout(() => {
          fail(new AppError('CONNECT_TIMEOUT', `SSH 建连超时（${timeoutMs}ms）`, {
            hint: '检查目标地址、端口、防火墙与网络可达性。',
          }));
          client.destroy();
        }, timeoutMs);
        connectTimer.unref?.();

        client.on('ready', () => {
          if (settled) return;
          settled = true;
          if (connectTimer) clearTimeout(connectTimer);
          entry.state = 'ready';
          entry.serverFingerprint = serverFingerprint;
          entry.lastActivityAt = Date.now();
          this.logger.info('ssh.connected', {
            connection: shortId(id),
            host,
            port,
            durationMs: Date.now() - startedAt,
            authType: auth.authType,
          });
          resolve();
        });

        client.on('error', (rawError: Error & { level?: string }) => {
          const mapped = this.mapConnectError(rawError, hostKeyVerdict, knownHostsPath, host, port);
          if (!settled) {
            fail(mapped);
            return;
          }
          this.logger.warn('ssh.error', {
            connection: shortId(id),
            code: mapped.code,
          });
        });

        client.on('close', () => {
          if (!settled) {
            fail(new AppError('CONNECTION_LOST', 'SSH 连接在建连阶段被关闭', {
              hint: '目标可能拒绝连接或网络中断。',
            }));
            return;
          }
          const wasReady = entry.state === 'ready';
          entry.state = entry.state === 'closing' ? 'closed' : 'lost';
          entry.sftp = undefined;
          entry.sftpRelease?.();
          entry.sftpRelease = undefined;
          this.pendingSftp.delete(id);
          if (wasReady || entry.state === 'lost') {
            this.logger.info('ssh.closed', { connection: shortId(id), state: entry.state });
            this.emit('lost', id);
          }
        });

        client.on('keyboard-interactive', (_name, _instructions, _lang, prompts, finish) => {
          // 不实现键盘交互认证：直接取消，避免卡在未知交互上。
          finish(prompts.map(() => ''));
        });

        try {
          client.connect({
            host,
            port,
            username,
            readyTimeout: timeoutMs,
            keepaliveInterval: 15_000,
            keepaliveCountMax: 3,
            // 只使用显式认证：不做“先试 agent 再试密码”的隐式回退。
            ...auth.ssh,
            hostVerifier: (key: Buffer, verified?: (ok: boolean) => void): void => {
              serverFingerprint = fingerprintOf(key);
              hostKeyVerdict = verifyHostKey(knownHostsContent, host, port, key);
              if (verified) verified(hostKeyVerdict.result === 'match');
            },
          });
        } catch (error) {
          fail(new AppError('CONNECTION_LOST', '发起 SSH 连接失败', { cause: error }));
        }
      });
    } finally {
      // 认证材料用完即弃，避免长期驻留内存引用。
      if (auth.ssh.password !== undefined) delete auth.ssh.password;
      if (auth.ssh.passphrase !== undefined) delete auth.ssh.passphrase;
      if (auth.ssh.privateKey !== undefined) delete auth.ssh.privateKey;
    }

    return { ...this.toInfo(entry), serverFingerprint: entry.serverFingerprint, reused: false };
  }

  private mapConnectError(
    rawError: Error & { level?: string },
    verdict: KnownHostsVerdict | undefined,
    knownHostsPath: string,
    host: string,
    port: number,
  ): AppError {
    if (verdict && verdict.result !== 'match') {
      return verdictToError(verdict, host, port, knownHostsPath);
    }
    if (rawError.level === 'client-authentication') {
      return new AppError('AUTH_FAILED', 'SSH 认证失败', {
        hint: '检查用户名、认证方式与凭据来源；服务不会在失败时自动改用其他认证方式。',
      });
    }
    const message = rawError.message ?? '';
    if (/timed? ?out/i.test(message) || rawError.level === 'client-timeout') {
      return new AppError('CONNECT_TIMEOUT', 'SSH 建连超时', {
        hint: '检查目标地址、端口、防火墙与网络可达性。',
      });
    }
    const code = (rawError as NodeJS.ErrnoException).code;
    if (code === 'ECONNREFUSED') {
      return new AppError('CONNECTION_LOST', '目标拒绝连接（端口未开放或被防火墙拦截）');
    }
    if (code === 'ENOTFOUND' || code === 'EAI_AGAIN') {
      return new AppError('CONNECTION_LOST', '目标主机名无法解析');
    }
    if (code === 'EHOSTUNREACH' || code === 'ENETUNREACH' || code === 'ETIMEDOUT') {
      return new AppError('CONNECTION_LOST', '目标主机不可达');
    }
    return new AppError('CONNECTION_LOST', 'SSH 连接失败', { cause: rawError });
  }

  /** 读取连接状态；连接记录不存在时返回 undefined（供任务层判断断线语义）。 */
  stateOf(connectionId: string): ConnectionState | undefined {
    return this.connections.get(connectionId)?.state;
  }

  get(connectionId: string): ConnectionEntry {
    const entry = this.connections.get(connectionId);
    if (!entry) {
      throw new AppError('CONNECTION_NOT_FOUND', 'connectionId 不存在（可能已被关闭或服务已重启）', {
        hint: '用 ssh_connection_list 查看当前进程持有的连接。',
      });
    }
    if (entry.state === 'ready') return entry;
    if (entry.state === 'lost') {
      throw new AppError('CONNECTION_LOST', 'SSH 连接已断开，请重新 ssh_connect', {
        hint: '断线不会自动重放命令；请重新建立连接后重试。',
      });
    }
    throw new AppError('CONNECTION_NOT_FOUND', `连接当前不可用（state=${entry.state}）`);
  }

  /** 占用一个活动通道名额；超过每连接上限时报 LIMIT_EXCEEDED。 */
  acquireChannel(connectionId: string): { entry: ConnectionEntry; release: () => void } {
    const entry = this.get(connectionId);
    if (entry.activeChannels >= this.config.maxChannelsPerConnection) {
      throw new AppError('LIMIT_EXCEEDED', `该连接的活动通道数已达上限（${this.config.maxChannelsPerConnection}）`, {
        hint: '等待现有命令/传输结束，或调大 SSH_MCP_MAX_CHANNELS_PER_CONNECTION。',
      });
    }
    entry.activeChannels += 1;
    entry.lastActivityAt = Date.now();
    let released = false;
    return {
      entry,
      release: () => {
        if (released) return;
        released = true;
        entry.activeChannels = Math.max(0, entry.activeChannels - 1);
        entry.lastActivityAt = Date.now();
      },
    };
  }

  touch(entry: ConnectionEntry): void {
    entry.lastActivityAt = Date.now();
    entry.operationCount += 1;
  }

  /** 获取（或按需打开）该连接上的 SFTP 子系统；同连接复用同一个 SFTP 会话。 */
  async getSftp(connectionId: string): Promise<{ entry: ConnectionEntry; sftp: SFTPWrapper }> {
    const entry = this.get(connectionId);
    if (entry.sftp) {
      this.touch(entry);
      return { entry, sftp: entry.sftp };
    }
    const pending = this.pendingSftp.get(connectionId);
    if (pending) {
      const sftp = await pending.promise;
      return { entry, sftp };
    }

    const { release } = this.acquireChannel(connectionId);
    const promise = new Promise<SFTPWrapper>((resolve, reject) => {
      entry.client.sftp((error, sftp) => {
        if (error) {
          release();
          this.pendingSftp.delete(connectionId);
          reject(
            new AppError('SFTP_UNSUPPORTED', '无法打开 SFTP 子系统', {
              hint: '目标 SSH 服务可能未启用 SFTP subsystem（检查 sshd_config 的 Subsystem 配置）。',
            }),
          );
          return;
        }
        entry.sftp = sftp;
        entry.sftpRelease = release;
        sftp.on('close', () => {
          if (entry.sftp === sftp) {
            entry.sftp = undefined;
            entry.sftpRelease?.();
            entry.sftpRelease = undefined;
          }
        });
        resolve(sftp);
      });
    });

    this.pendingSftp.set(connectionId, { promise });
    try {
      const sftp = await promise;
      return { entry, sftp };
    } finally {
      this.pendingSftp.delete(connectionId);
    }
  }

  /** 每次传输使用独立子系统，取消不会关闭同一连接上的其他操作。 */
  openTransferSftp(connectionId: string, signal: AbortSignal): Promise<{ sftp: SFTPWrapper; close: () => void }> {
    signal.throwIfAborted();
    const { entry, release } = this.acquireChannel(connectionId);
    this.touch(entry);
    return new Promise((resolve, reject) => {
      const onAbort = () => reject(signal.reason);
      const onConnectionClose = () => {
        signal.removeEventListener('abort', onAbort);
        release();
        reject(new AppError('CONNECTION_LOST', 'SSH 连接在打开传输通道时断开'));
      };
      signal.addEventListener('abort', onAbort, { once: true });
      entry.client.once('close', onConnectionClose);
      const finish = (error?: Error | null, sftp?: SFTPWrapper) => {
        signal.removeEventListener('abort', onAbort);
        entry.client.removeListener('close', onConnectionClose);
        if (error || !sftp) {
          release();
          reject(new AppError('SFTP_UNSUPPORTED', '无法打开独立 SFTP 传输通道', { cause: error }));
          return;
        }
        const close = () => {
          try { sftp.end(); } catch { /* 连接可能已经关闭 */ }
          release();
        };
        sftp.once('close', release);
        if (signal.aborted) {
          close();
          return;
        }
        resolve({ sftp, close });
      };
      try { entry.client.sftp(finish); } catch (error) { finish(error as Error); }
    });
  }

  list(): ConnectionInfo[] {
    return [...this.connections.values()]
      .filter((entry) => entry.state !== 'closed')
      .map((entry) => this.toInfo(entry));
  }

  toInfo(entry: ConnectionEntry): ConnectionInfo {
    return {
      connectionId: entry.id,
      host: entry.host,
      port: entry.port,
      username: entry.username,
      state: entry.state,
      authType: entry.authType,
      connectedAt: new Date(entry.connectedAt).toISOString(),
      lastActivityAt: new Date(entry.lastActivityAt).toISOString(),
      operationCount: entry.operationCount,
      activeChannels: entry.activeChannels,
    };
  }

  /** 幂等关闭：已关闭/不存在的连接返回 closed=false，而不是报错，便于安全重试。 */
  async disconnect(connectionId: string): Promise<{ closed: boolean; alreadyClosed: boolean }> {
    const entry = this.connections.get(connectionId);
    if (!entry) return { closed: false, alreadyClosed: true };
    if (entry.state === 'closed') return { closed: false, alreadyClosed: true };

    entry.state = 'closing';
    this.pendingSftp.delete(connectionId);
    try {
      entry.sftp?.end();
    } catch {
      // 忽略
    }
    try {
      entry.client.end();
    } catch {
      // 忽略
    }
    // 给 SSH 一个优雅关闭窗口，超时则强制销毁。
    await new Promise<void>((resolve) => {
      const timer = setTimeout(() => {
        try {
          entry.client.destroy();
        } catch {
          // 忽略
        }
        resolve();
      }, 2_000);
      timer.unref?.();
      entry.client.once('close', () => {
        clearTimeout(timer);
        resolve();
      });
    });
    entry.state = 'closed';
    this.logger.info('ssh.disconnected', { connection: shortId(connectionId) });
    return { closed: true, alreadyClosed: false };
  }

  private sweepIdle(): void {
    const now = Date.now();
    for (const entry of this.connections.values()) {
      if (entry.state === 'closed') {
        if (now - entry.lastActivityAt > 60_000) this.connections.delete(entry.id);
        continue;
      }
      if (entry.state !== 'ready') continue;
      // SFTP 子系统会长期占用一个通道名额；它本身不算“正在忙”，
      // 否则打开过 SFTP 的连接永远不会被空闲回收。
      const heldBySftp = entry.sftp ? 1 : 0;
      if (entry.activeChannels - heldBySftp > 0) continue;
      if (now - entry.lastActivityAt < this.config.idleTimeoutMs) continue;
      this.logger.info('ssh.idle_reaped', { connection: shortId(entry.id) });
      void this.disconnect(entry.id).catch(() => undefined);
    }
  }

  async shutdown(): Promise<void> {
    this.closing = true;
    if (this.reaper) clearInterval(this.reaper);
    const ids = [...this.connections.keys()];
    await Promise.all(ids.map((id) => this.disconnect(id).catch(() => undefined)));
  }
}
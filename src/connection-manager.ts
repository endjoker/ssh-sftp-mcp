/**
 * SSH 连接管理：显式 connectionId、生命周期状态、并发上限、空闲回收、SFTP 会话复用。
 *
 * 默认创建独立连接。显式 reuseExisting 才会复用就绪连接或共享相同范围的非交互握手。
 */

import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';
import { resolve } from 'node:path';
import { Client, type Algorithms, type ClientChannel, type KeyboardInteractiveAuthMethod, type PasswordAuthMethod, type SFTPWrapper } from 'ssh2';
import type { Config } from './config.js';
import { interactivePasswordHint, resolveAuth, windowsOpenSshAgentAvailable, type AuthInput } from './credentials.js';
import { AppError } from './errors.js';
import { SharedOperations } from './shared-operation.js';
import { Availability } from './limiter.js';
import {
  ALLOWED_HMAC_ALGORITHMS,
  defaultKnownHostsPath,
  fingerprintOf,
  LEGACY_CIPHER_ALGORITHMS,
  LEGACY_HMAC_ALGORITHMS,
  LEGACY_KEX_ALGORITHMS,
  matchesLegacyHostAllowlist,
  readKnownHosts,
  rememberHostKey,
  resolveHostKeyAlgorithms,
  verdictToError,
  verifyHostKey,
  type KnownHostsVerdict,
} from './known-hosts.js';
import type { Logger } from './logger.js';
import { shortId } from './logger.js';
import { assertHostAllowed, normalizeHost, normalizePort, normalizeUsername } from './policy.js';
import { expandHomePath } from './safe-path.js';
import { CHANNEL_CLOSE_GRACE_MS, CHANNEL_OPEN_WATCHDOG_MS } from './ssh-exec.js';

function abortError(signal: AbortSignal, fallback: string): AppError {
  return signal.reason instanceof AppError ? signal.reason : new AppError('TRANSFER_CANCELLED', fallback);
}

export type ConnectionState = 'connecting' | 'ready' | 'closing' | 'closed' | 'lost';

const MAX_JUMP_DEPTH = 4;

export interface ConnectTarget {
  host: string;
  port?: number;
  username: string;
  connectTimeoutMs?: number;
  viaConnectionId?: string;
  allowLegacyAlgorithms?: boolean;
  reuseExisting?: boolean;
}

export interface NormalizedConnectTarget {
  host: string;
  port: number;
  username: string;
  connectTimeoutMs: number;
  viaConnectionId?: string;
  allowLegacyAlgorithms: boolean;
}

export interface ConnectParams extends ConnectTarget {
  auth: AuthInput;
}

export interface ProbedHost extends NormalizedConnectTarget {
  key: Buffer;
  fingerprint: string;
  known: boolean;
  knownHostsPath: string;
}

export type ConnectResult = ConnectionInfo & {
  serverFingerprint: string;
  reused: boolean;
  trustScope?: 'once' | 'known_hosts';
};

interface ApprovedPassword {
  type: 'approvedPassword';
  key?: Buffer;
  password: Buffer;
  known: boolean;
  scope: 'interactive' | 'plaintext';
}

function authScopeOf(auth: AuthInput | ApprovedPassword): string {
  switch (auth.type) {
    case 'keyPath':
      return `keyPath:${resolve(expandHomePath(auth.keyPath.trim()))}:${auth.passphraseEnv ?? ''}`;
    case 'agent':
      return 'agent';
    case 'password':
      return `password:${auth.passwordEnv}:${auth.allowKeyboardInteractive !== false}`;
    case 'approvedPassword':
      return auth.scope;
  }
}

class UnknownPlaintextHost extends AppError {
  constructor(readonly host: ProbedHost) {
    super('HOST_KEY_NOT_TRUSTED', '首次连接需要核验主机指纹');
  }
}

function buildHandshakeAlgorithms(
  content: string,
  host: string,
  port: number,
  allowLegacy: boolean,
): Algorithms {
  const hostKeyAlgorithms = resolveHostKeyAlgorithms(content, host, port, allowLegacy);
  return allowLegacy
    ? {
        serverHostKey: hostKeyAlgorithms,
        kex: { append: [...LEGACY_KEX_ALGORITHMS], prepend: [], remove: [] },
        cipher: { append: [...LEGACY_CIPHER_ALGORITHMS], prepend: [], remove: [] },
        hmac: [...ALLOWED_HMAC_ALGORITHMS, ...LEGACY_HMAC_ALGORITHMS],
      }
    : {
        serverHostKey: hostKeyAlgorithms,
        hmac: [...ALLOWED_HMAC_ALGORITHMS],
      };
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
  viaConnectionId?: string;
  legacyAlgorithms?: boolean;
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
  endedAt?: number;
  operationCount: number;
  activeChannels: number;
  serverFingerprint: string;
  /** 握手阶段对端提供的原始主机公钥字节，用于 reuseExisting 时复验 known_hosts 信任状态。 */
  serverKey?: Buffer;
  /** 非敏感认证作用域标识，防止跨凭据上下文静默复用连接。 */
  authScope?: string;
  /** 目标主机及所有跳板父连接的身份链（建连就绪时固化，防跨主机或跨跳板链误重试）。 */
  identityChain?: Array<[string, number, string, string]>;
  /** 本次连接的主机信任范围（once 不可升级为持久信任）。 */
  trustScope?: 'once' | 'known_hosts';
  unpublished?: boolean;
  viaConnectionId?: string;
  legacyAlgorithms?: boolean;
  forwardChannel?: ClientChannel;
  forwardRelease?: () => void;
  sftp?: SFTPWrapper;
  sftpRelease?: () => void;
  /** 当前正在使用共享 SFTP 通道的操作数。 */
  sftpLeases?: number;
  /** 共享 SFTP 通道最后一次使用时间。 */
  sftpLastUsedAt?: number;
  /** Batch files waiting to start, woken on release, disconnect or cancellation. */
  channelWaiters?: Availability;
}

interface PendingSftp {
  promise: Promise<SFTPWrapper>;
  waiters: Set<symbol>;
  abandon: () => void;
}

export interface ConnectionManagerOptions {
  channelOpenWatchdogMs?: number;
  channelCloseGraceMs?: number;
  sftpOpenTimeoutMs?: number;
}

export class ConnectionManager extends EventEmitter {
  private readonly connections = new Map<string, ConnectionEntry>();
  private readonly pendingSftp = new Map<string, PendingSftp>();
  private readonly handshakes = new SharedOperations<ConnectResult>();
  private readonly channelOpenWatchdogMs: number;
  private readonly channelCloseGraceMs: number;
  private readonly sftpOpenTimeoutMs?: number;
  private pendingConnections = 0;
  private reaper?: NodeJS.Timeout;
  private closing = false;

  constructor(
    private readonly config: Config,
    private readonly logger: Logger,
    options?: ConnectionManagerOptions,
  ) {
    super();
    this.channelOpenWatchdogMs = options?.channelOpenWatchdogMs ?? CHANNEL_OPEN_WATCHDOG_MS;
    this.channelCloseGraceMs = options?.channelCloseGraceMs ?? CHANNEL_CLOSE_GRACE_MS;
    if (options?.sftpOpenTimeoutMs !== undefined) {
      this.sftpOpenTimeoutMs = options.sftpOpenTimeoutMs;
    }
  }

  start(): void {
    const minIdle = Math.min(this.config.idleTimeoutMs, this.config.sftpIdleTimeoutMs);
    const interval = Math.max(500, Math.min(30_000, Math.floor(minIdle / 4)));
    this.reaper = setInterval(() => this.sweepIdle(), interval);
    this.reaper.unref?.();
  }

  /** 供任务管理器在连接断开时收到通知。 */
  onConnectionLost(listener: (connectionId: string) => void): void {
    this.on('lost', listener);
  }

  private aliveCount(): number {
    let count = this.pendingConnections;
    for (const entry of this.connections.values()) {
      if (entry.state === 'ready' || entry.state === 'connecting') count += 1;
    }
    return count;
  }

  private assertConnectionCapacity(): void {
    if (this.closing) throw new AppError('INTERNAL_ERROR', '服务正在关闭，不再接受新连接');
    if (this.aliveCount() >= this.config.maxConnections) {
      throw new AppError('LIMIT_EXCEEDED', `同时存在的 SSH 连接数已达上限（${this.config.maxConnections}）`, {
        hint: '先断开闲置连接，或调大 SSH_MCP_MAX_CONNECTIONS。',
      });
    }
  }

  /** 在异步建连（如跳板 forwardOut）前原子预留一个连接名额，防止并发突破 maxConnections。 */
  private reserveConnectionSlot(): () => void {
    this.assertConnectionCapacity();
    this.pendingConnections += 1;
    let released = false;
    return () => {
      if (released) return;
      released = true;
      this.pendingConnections = Math.max(0, this.pendingConnections - 1);
    };
  }

  private assertLegacyAlgorithmsPolicy(host: string, port: number, allowLegacy: boolean): void {
    if (!allowLegacy) return;
    if (!this.config.allowLegacyAlgorithms) {
      throw new AppError('INVALID_ARGUMENT', '服务未开启老旧 SSH 算法兼容', {
        hint: '设置环境变量 SSH_MCP_ALLOW_LEGACY_ALGORITHMS=true 后再按需传入 allowLegacyAlgorithms=true。',
      });
    }
    if (!matchesLegacyHostAllowlist(this.config.legacyHosts, host, port)) {
      const target = port === 22 ? host : `${host}:${port}`;
      throw new AppError('INVALID_ARGUMENT', `目标主机不在 SSH_MCP_LEGACY_HOSTS 白名单中，拒绝启用老旧算法：${target}`);
    }
  }

  passwordAuthEnabled(): boolean {
    return this.config.enablePasswordAuth;
  }

  assertPlaintextPasswordEnabled(): void {
    if (!this.config.enablePasswordAuth || !this.config.allowPlaintextPassword) {
      throw new AppError('AUTH_FAILED', '当前服务配置未启用会话密码认证', {
        hint: this.config.enablePasswordAuth
          ? '设置 SSH_MCP_ALLOW_PLAINTEXT_PASSWORD=true 后重启服务，或使用 interactivePassword、passwordEnv、keyPath 或 agent。'
          : '密码认证已关闭。请使用 keyPath 或 agent，或同时启用两个密码认证开关。',
      });
    }
  }

  prepareInteractiveTarget(params: ConnectTarget): NormalizedConnectTarget {
    if (!this.config.enablePasswordAuth) throw new AppError('AUTH_FAILED', '密码认证已被服务配置禁用');
    this.assertConnectionCapacity();
    const connectTimeoutMs = params.connectTimeoutMs ?? this.config.connectTimeoutMs;
    if (!Number.isInteger(connectTimeoutMs) || connectTimeoutMs < 1_000 || connectTimeoutMs > 120_000) {
      throw new AppError('INVALID_ARGUMENT', 'connectTimeoutMs 必须在 1000..120000 之间');
    }
    const host = normalizeHost(params.host).host;
    assertHostAllowed(host, this.config.hostAllowlist);
    const port = normalizePort(params.port);
    const username = normalizeUsername(params.username);
    const allowLegacyAlgorithms = params.allowLegacyAlgorithms === true;
    this.assertLegacyAlgorithmsPolicy(host, port, allowLegacyAlgorithms);
    if (params.viaConnectionId !== undefined) {
      this.assertJumpHostEligible(params.viaConnectionId);
    }
    return {
      host,
      port,
      username,
      connectTimeoutMs,
      ...(params.viaConnectionId !== undefined ? { viaConnectionId: params.viaConnectionId } : {}),
      allowLegacyAlgorithms,
    };
  }

  async probeInteractiveHost(
    target: NormalizedConnectTarget, signal: AbortSignal,
  ): Promise<ProbedHost> {
    if (signal.aborted) throw abortError(signal, 'SSH 主机探测已取消');
    this.assertConnectionCapacity();
    const { host, port, username, connectTimeoutMs, viaConnectionId, allowLegacyAlgorithms } = target;
    assertHostAllowed(host, this.config.hostAllowlist);
    this.assertLegacyAlgorithmsPolicy(host, port, allowLegacyAlgorithms);
    if (viaConnectionId !== undefined) {
      this.assertJumpHostEligible(viaConnectionId);
    }
    const knownHostsPath = resolve(this.config.knownHostsPath ?? defaultKnownHostsPath());
    const content = readKnownHosts(knownHostsPath, this.config.knownHostsPath === undefined);
    const startedAt = Date.now();
    const deadlineAt = startedAt + connectTimeoutMs;
    let forwardChannel: ClientChannel | undefined;
    let forwardRelease: (() => void) | undefined;
    const cleanupForward = (): void => {
      const ch = forwardChannel;
      const rel = forwardRelease;
      forwardChannel = undefined;
      forwardRelease = undefined;
      if (ch) {
        try { ch.destroy(); } catch { /* 忽略 */ }
      }
      rel?.();
    };

    try {
      if (viaConnectionId !== undefined) {
        const opened = await this.openJumpChannel(
          viaConnectionId,
          host,
          port,
          deadlineAt,
          connectTimeoutMs,
          signal,
        );
        forwardChannel = opened.stream;
        forwardRelease = opened.release;
      }

      const remainingMs = deadlineAt - Date.now();
      if (remainingMs <= 0) {
        throw new AppError('CONNECT_TIMEOUT', 'SSH 主机密钥探测超时');
      }

      const client = new Client();
      const key = await new Promise<Buffer>((resolveKey, rejectKey) => {
        let settled = false;
        const finish = (error: AppError | undefined, offered?: Buffer): void => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          signal.removeEventListener('abort', onAbort);
          // Let ssh2 finish its verifier callback before closing its socket.
          queueMicrotask(() => {
            try { client.destroy(); } catch { /* 忽略 */ }
            cleanupForward();
          });
          if (error) rejectKey(error);
          else resolveKey(offered!);
        };
        const onAbort = () => finish(abortError(signal, 'SSH 主机探测已取消'));
        const timer = setTimeout(() => finish(new AppError('CONNECT_TIMEOUT', 'SSH 主机密钥探测超时')), remainingMs);
        timer.unref();
        signal.addEventListener('abort', onAbort, { once: true });
        client.on('error', (error) => finish(this.mapConnectError(error, undefined, knownHostsPath, host, port)));
        client.on('close', () => finish(new AppError('CONNECTION_LOST', '获取 SSH 主机密钥前连接已关闭')));
        try {
          client.connect({
            ...(forwardChannel ? { sock: forwardChannel } : { host, port }),
            username,
            readyTimeout: Math.max(1, remainingMs),
            algorithms: buildHandshakeAlgorithms(content, host, port, allowLegacyAlgorithms),
            authHandler: () => false,
            hostVerifier: (offered: Buffer, verify: (trusted: boolean) => void) => {
              finish(undefined, Buffer.from(offered));
              verify(false);
            },
          });
        } catch (error) {
          finish(new AppError('CONNECTION_LOST', '无法探测 SSH 主机密钥', { cause: error }));
        }
      });
      const fingerprint = fingerprintOf(key);
      const verdict = verifyHostKey(content, host, port, key);
      if (verdict.result !== 'match' && verdict.result !== 'unknown') {
        throw verdictToError(verdict, host, port, knownHostsPath, fingerprint);
      }
      this.assertConnectionCapacity();
      return { ...target, key, fingerprint, known: verdict.result === 'match', knownHostsPath };
    } catch (error) {
      cleanupForward();
      throw error;
    }
  }

  rememberInteractiveHost(approved: ProbedHost, signal?: AbortSignal): Promise<void> {
    return rememberHostKey(approved.knownHostsPath, this.config.knownHostsPath === undefined,
      approved.host, approved.port, approved.key, signal);
  }

  connectInteractive(approved: ProbedHost, password: Buffer, signal: AbortSignal): Promise<ConnectResult> {
    return this.connectUsing({ ...approved,
      auth: { type: 'approvedPassword', key: approved.key, password, known: approved.known, scope: 'interactive' },
    }, signal);
  }

  async connectPlaintext(target: NormalizedConnectTarget, password: Buffer, signal: AbortSignal): Promise<ConnectResult | ProbedHost> {
    try {
      return await this.connectUsing({ ...target, auth: { type: 'approvedPassword', password, known: true, scope: 'plaintext' } }, signal);
    } catch (error) {
      if (error instanceof UnknownPlaintextHost) return error.host;
      throw error;
    }
  }

  publishInteractive(connectionId: string, trustScope?: 'once' | 'known_hosts'): void {
    const entry = this.connections.get(connectionId);
    if (entry?.state !== 'ready') throw new AppError('CONNECTION_LOST', 'SSH 连接在完成主机信任处理前断开');
    if (trustScope !== undefined) entry.trustScope = trustScope;
    delete entry.unpublished;
  }

  /**
   * 在显式开启 reuseExisting=true 时查找严格匹配的现有 ready 连接。
   * 校验：目标主机/端口/账号、跳板链、老旧算法范围、认证作用域、以及当前 known_hosts 未冲突/未撤销。
   * 仅本次信任（once）绝不升级为持久信任；存在多条匹配连接时拒绝隐式选择。
   */
  tryReuseConnection(
    target: ConnectTarget,
    authScope: string,
    allowTemporaryTrust: boolean,
  ): ConnectResult | undefined {
    const { host } = normalizeHost(target.host);
    assertHostAllowed(host, this.config.hostAllowlist);
    const port = normalizePort(target.port);
    const username = normalizeUsername(target.username);
    const allowLegacy = target.allowLegacyAlgorithms === true;
    this.assertLegacyAlgorithmsPolicy(host, port, allowLegacy);

    let expectedJumpChain = '[]';
    if (target.viaConnectionId !== undefined) {
      this.assertJumpHostEligible(target.viaConnectionId);
      expectedJumpChain = this.connectionIdentity(target.viaConnectionId);
    }

    const candidates: ConnectionEntry[] = [];
    for (const entry of this.connections.values()) {
      if (entry.state !== 'ready' || entry.unpublished) continue;
      if (entry.host !== host || entry.port !== port || entry.username !== username) continue;
      if (Boolean(entry.legacyAlgorithms) !== allowLegacy) continue;
      if (entry.authScope !== authScope) continue;
      const entryJumpChain = JSON.stringify((entry.identityChain ?? this.buildIdentityChain(entry)).slice(1));
      if (entryJumpChain !== expectedJumpChain) continue;
      candidates.push(entry);
    }
    if (candidates.length === 0) return undefined;

    const knownHostsPath = resolve(this.config.knownHostsPath ?? defaultKnownHostsPath());
    const knownHostsContent = readKnownHosts(knownHostsPath, allowTemporaryTrust && this.config.knownHostsPath === undefined);
    const valid: ConnectionEntry[] = [];
    for (const entry of candidates) {
      if (this.verifyConnectionChainTrust(entry, knownHostsContent, knownHostsPath, allowTemporaryTrust)) {
        valid.push(entry);
      }
    }

    if (valid.length === 0) return undefined;
    if (valid.length > 1) {
      throw new AppError('INVALID_ARGUMENT', '存在多个符合条件的活动 SSH 连接，请显式指定 connectionId 或将 reuseExisting 设为 false', {
        details: { candidateConnectionIds: valid.map((item) => item.id) },
        hint: `可选连接：${valid.map((item) => item.id).join(', ')}`,
      });
    }

    const chosen = valid[0]!;
    chosen.lastActivityAt = Date.now();
    this.logger.info('ssh.reused', { connection: shortId(chosen.id), host, port, authType: chosen.authType });
    return {
      ...this.toInfo(chosen),
      serverFingerprint: chosen.serverFingerprint,
      reused: true,
      ...(chosen.trustScope ? { trustScope: chosen.trustScope } : {}),
    };
  }

  /**
   * 递归复核目标连接及跳板链路中每一跳在当前 known_hosts 中的信任状态。
   * 任意一跳若出现密钥冲突、被撤销或不支持的 CA 记录，立即抛出 HOST_KEY_NOT_TRUSTED；
   * 若任意一跳不可用或不再受信任则返回 false（禁止复用）。
   */
  private verifyConnectionChainTrust(
    entry: ConnectionEntry,
    knownHostsContent: string,
    knownHostsPath: string,
    allowTemporaryTrust: boolean,
  ): boolean {
    const visited = new Set<string>();
    let current: ConnectionEntry | undefined = entry;
    while (current) {
      if (visited.has(current.id)) return false;
      visited.add(current.id);
      if (current.state !== 'ready' || current.unpublished || !current.serverKey) return false;
      const verdict = verifyHostKey(knownHostsContent, current.host, current.port, current.serverKey);
      if (verdict.result === 'revoked' || verdict.result === 'key-mismatch' || verdict.result === 'ca-unsupported') {
        throw verdictToError(verdict, current.host, current.port, knownHostsPath, current.serverFingerprint);
      }
      if (verdict.result !== 'match') {
        const temporaryOk = verdict.result === 'unknown' && allowTemporaryTrust && current.trustScope === 'once';
        if (!temporaryOk) return false;
      }
      if (!current.viaConnectionId) break;
      current = this.connections.get(current.viaConnectionId);
      if (!current) return false;
    }
    return true;
  }

  async connect(params: ConnectParams, requestSignal?: AbortSignal): Promise<ConnectResult> {
    if (params.reuseExisting === true) {
      if (requestSignal?.aborted) throw abortError(requestSignal, 'SSH 连接请求已取消');
      if (params.auth.type === 'password' && !this.config.enablePasswordAuth) {
        throw new AppError('AUTH_FAILED', '密码认证已被服务配置禁用', {
          hint: '设置 SSH_MCP_ENABLE_PASSWORD_AUTH=true 后重启服务，或改用 keyPath/agent。',
        });
      }
      const scope = authScopeOf(params.auth);
      const reused = this.tryReuseConnection(params, scope, false);
      if (reused) return reused;
      // Keep different jump sessions, credentials, legacy opt-ins and timeouts independent.
      // Interactive/approved password flows have their own authorization lifecycle.
      const key = JSON.stringify([
        normalizeHost(params.host).host, normalizePort(params.port), normalizeUsername(params.username),
        params.viaConnectionId, scope, params.allowLegacyAlgorithms === true,
        params.connectTimeoutMs ?? this.config.connectTimeoutMs,
      ]);
      const { value, joined } = await this.handshakes.run(key, async signal => {
        const connected = await this.connectUsing(params, signal);
        if (signal.aborted) {
          await this.disconnect(connected.connectionId);
          throw abortError(signal, 'SSH 连接请求已取消');
        }
        return connected;
      }, requestSignal);
      if (!joined) return value;
      const ready = this.tryReuseConnection(params, scope, false);
      if (!ready || ready.connectionId !== value.connectionId) {
        throw new AppError('CONNECTION_LOST', '共享握手完成后连接或主机信任状态已改变');
      }
      return ready;
    }
    return this.connectUsing(params, requestSignal);
  }

  private async connectUsing(
    params: ConnectTarget & { auth: AuthInput | ApprovedPassword }, requestSignal?: AbortSignal,
  ): Promise<ConnectResult> {
    if (requestSignal?.aborted) {
      throw abortError(requestSignal, 'SSH 连接请求已取消');
    }
    this.assertConnectionCapacity();

    const { host } = normalizeHost(params.host);
    assertHostAllowed(host, this.config.hostAllowlist);
    const port = normalizePort(params.port);
    const username = normalizeUsername(params.username);
    const timeoutMs = params.connectTimeoutMs ?? this.config.connectTimeoutMs;
    if (!Number.isInteger(timeoutMs) || timeoutMs < 1_000 || timeoutMs > 120_000) {
      throw new AppError('INVALID_ARGUMENT', 'connectTimeoutMs 必须在 1000..120000 之间');
    }

    const allowLegacy = params.allowLegacyAlgorithms === true;
    this.assertLegacyAlgorithmsPolicy(host, port, allowLegacy);
    if (params.viaConnectionId !== undefined) {
      this.assertJumpHostEligible(params.viaConnectionId);
    }

    // 认证解析可能失败（缺变量、私钥不可读），此时尚未发起网络连接。
    // Windows 且未显式设置 SSH_AUTH_SOCK 时，先用短时探测决定用
    // OpenSSH Agent 命名管道还是 Pageant。
    const probeWindowsAgent = params.auth.type === 'agent' && process.platform === 'win32' &&
      !(process.env['SSH_AUTH_SOCK'] ?? '');
    const windowsOpenSshAgent = probeWindowsAgent ? await windowsOpenSshAgentAvailable() : false;
    if (requestSignal?.aborted) {
      throw abortError(requestSignal, 'SSH 连接请求已取消');
    }
    // 异步探测期间可能有其他并发建连占满名额、跳板关闭或服务开始关闭，插入前复检并同步占位。
    const releaseConnectionSlot = this.reserveConnectionSlot();
    let auth: ReturnType<typeof resolveAuth> | { authType: 'password'; ssh: Record<string, never>; keyboardInteractivePassword?: undefined } | undefined;
    let submittedPassword: PasswordAuthMethod | undefined;
    let forwardChannel: ClientChannel | undefined;
    let forwardRelease: (() => void) | undefined;
    const cleanupForward = (): void => {
      const ch = forwardChannel;
      const rel = forwardRelease;
      forwardChannel = undefined;
      forwardRelease = undefined;
      if (ch) {
        try { ch.destroy(); } catch { /* 忽略 */ }
      }
      rel?.();
    };

    try {
      if (params.viaConnectionId !== undefined) {
        this.assertJumpHostEligible(params.viaConnectionId);
      }

      // 先校验并读取 known_hosts，再加载私钥，避免 known_hosts 缺失时白读私钥文件。
      const knownHostsPath = resolve(this.config.knownHostsPath ?? defaultKnownHostsPath());
      const allowMissing = params.auth.type === 'approvedPassword' && this.config.knownHostsPath === undefined;
      const knownHostsContent = readKnownHosts(knownHostsPath, allowMissing,
        this.config.knownHostsPath === undefined ? interactivePasswordHint(this.config) : undefined);
      const algorithms = buildHandshakeAlgorithms(knownHostsContent, host, port, allowLegacy);
      const approved = params.auth.type === 'approvedPassword' ? params.auth : undefined;
      auth = params.auth.type === 'approvedPassword'
        ? { authType: 'password' as const, ssh: {} }
        : resolveAuth(params.auth, this.config, process.env, { windowsOpenSshAgent });

      const startedAt = Date.now();
      const deadlineAt = startedAt + timeoutMs;

      if (params.viaConnectionId !== undefined) {
        const opened = await this.openJumpChannel(
          params.viaConnectionId,
          host,
          port,
          deadlineAt,
          timeoutMs,
          requestSignal,
        );
        forwardChannel = opened.stream;
        forwardRelease = opened.release;
      }

      const id = `c_${crypto.randomBytes(16).toString('hex')}`;
      const client = new Client();

      let hostKeyVerdict: KnownHostsVerdict | undefined;
      let hostKeyError: AppError | undefined;
      let passwordUnavailable = false;
      let serverFingerprint = '';
      let serverKey: Buffer | undefined;
      let settled = false;
      let submittedKbd = false;
      let kbdUsed = false;
      let kbdRejectedChallenge = false;
      let connectTimer: NodeJS.Timeout | undefined;
      const scopeLabel = authScopeOf(params.auth);

      const entry: ConnectionEntry = {
        id,
        host,
        port,
        username,
        state: 'connecting',
        authType: auth.authType,
        authScope: scopeLabel,
        trustScope: approved ? (approved.known ? 'known_hosts' : 'once') : 'known_hosts',
        client,
        connectedAt: startedAt,
        lastActivityAt: startedAt,
        operationCount: 0,
        activeChannels: 0,
        serverFingerprint: '',
        ...(approved ? { unpublished: true } : {}),
        ...(params.viaConnectionId ? { viaConnectionId: params.viaConnectionId } : {}),
        ...(allowLegacy ? { legacyAlgorithms: true } : {}),
        ...(forwardChannel ? { forwardChannel } : {}),
        ...(forwardRelease ? { forwardRelease } : {}),
      };
      forwardChannel?.once('close', () => {
        entry.forwardRelease?.();
        entry.forwardRelease = undefined;
        forwardRelease = undefined;
      });
      this.connections.set(id, entry);
      releaseConnectionSlot();

      await new Promise<void>((resolveConnect, rejectConnect) => {
        const onRequestAbort = (): void => {
          fail(abortError(requestSignal!, 'SSH 连接请求已取消'));
          try {
            client.destroy();
          } catch {
            // 忽略
          }
        };
        const cleanupListeners = (): void => {
          if (connectTimer) clearTimeout(connectTimer);
          connectTimer = undefined;
          requestSignal?.removeEventListener('abort', onRequestAbort);
        };
        const fail = (error: AppError): void => {
          if (settled) return;
          settled = true;
          cleanupListeners();
          entry.state = 'closed';
          entry.forwardChannel = undefined;
          entry.forwardRelease = undefined;
          this.connections.delete(id);
          cleanupForward();
          rejectConnect(error);
        };

        if (requestSignal) {
          if (requestSignal.aborted) {
            fail(abortError(requestSignal, 'SSH 连接请求已取消'));
            return;
          }
          requestSignal.addEventListener('abort', onRequestAbort, { once: true });
        }

        const remainingMs = deadlineAt - Date.now();
        if (remainingMs <= 0) {
          fail(new AppError('CONNECT_TIMEOUT', `SSH 建连超时（${timeoutMs}ms）`, {
            hint: '检查目标地址、端口、防火墙与网络可达性。',
          }));
          try { client.destroy(); } catch { /* 忽略 */ }
          return;
        }

        connectTimer = setTimeout(() => {
          fail(new AppError('CONNECT_TIMEOUT', `SSH 建连超时（${timeoutMs}ms）`, {
            hint: '检查目标地址、端口、防火墙与网络可达性。',
          }));
          client.destroy();
        }, remainingMs);
        connectTimer.unref?.();

        const rejectKbdChallenge = (): void => {
          kbdRejectedChallenge = true;
          fail(new AppError('AUTH_FAILED', 'SSH 认证失败（服务端要求额外的动态验证或交互式输入）', {
            hint: '当前 keyboard-interactive 仅支持单轮静态密码；暂不支持 OTP/MFA 二次挑战。',
          }));
          try { client.destroy(); } catch { /* 忽略 */ }
        };

        client.on('ready', () => {
          if (settled) return;
          if (kbdRejectedChallenge) {
            rejectKbdChallenge();
            return;
          }
          if (approved && !submittedPassword && !kbdUsed) {
            fail(new AppError('AUTH_FAILED', '服务器在密码认证之前接受了连接，无法确认本次密码登录'));
            client.destroy();
            return;
          }
          settled = true;
          cleanupListeners();
          entry.state = 'ready';
          entry.serverFingerprint = serverFingerprint;
          if (serverKey) entry.serverKey = serverKey;
          entry.identityChain = this.buildIdentityChain(entry);
          entry.lastActivityAt = Date.now();
          const logFields = {
            connection: shortId(id),
            host,
            port,
            durationMs: Date.now() - startedAt,
            authType: auth!.authType,
            ...(params.viaConnectionId ? { viaConnection: shortId(params.viaConnectionId) } : {}),
            ...(allowLegacy ? { legacyAlgorithms: true } : {}),
          };
          if (allowLegacy) this.logger.warn('ssh.connected', logFields);
          else this.logger.info('ssh.connected', logFields);
          resolveConnect();
        });

        client.on('error', (rawError: Error & { level?: string }) => {
          const mapped = hostKeyError ?? (passwordUnavailable
            ? new AppError('AUTH_FAILED', '目标 SSH 服务器未提供 password 认证', {
                hint: '请使用服务器允许的认证方式，例如已授权私钥或 SSH Agent。',
              })
            : this.mapConnectError(
                rawError,
                hostKeyVerdict,
                knownHostsPath,
                host,
                port,
                serverFingerprint,
                kbdRejectedChallenge,
              ));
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
          // 建连超时或主动取消后 destroy() 触发的迟到 close，不再转为 lost 或发通知。
          if (entry.state === 'closed') return;
          const wasReady = entry.state === 'ready';
          entry.state = entry.state === 'closing' ? 'closed' : 'lost';
          this.notifyChannelWaiters(entry);
          entry.endedAt = Date.now();
          entry.lastActivityAt = entry.endedAt;
          entry.sftp = undefined;
          entry.sftpLeases = 0;
          entry.sftpRelease?.();
          entry.sftpRelease = undefined;
          entry.forwardChannel = undefined;
          entry.forwardRelease = undefined;
          cleanupForward();
          this.pendingSftp.delete(id);
          if (wasReady || entry.state === 'lost') {
            this.logger.info('ssh.closed', { connection: shortId(id), state: entry.state });
            this.emit('lost', id);
          }
          if (entry.state === 'lost') {
            this.cascadeLostChildren(id);
          }
        });

        client.on('keyboard-interactive', (_name, instructions, _lang, prompts, finish) => {
          if (kbdRejectedChallenge) {
            rejectKbdChallenge();
            return;
          }
          if (prompts.length === 0) {
            finish([]);
            return;
          }
          const staticPassword = auth?.keyboardInteractivePassword;
          const promptText = [instructions, ...prompts.map((p) => p.prompt)].join(' ');
          const looksLikeOtp = /(otp|totp|passcode|token|verification|2fa|动态|口令|验证码)/i.test(promptText);
          if (!staticPassword || kbdUsed || prompts.length !== 1 || prompts[0]?.echo === true || looksLikeOtp) {
            if (auth?.keyboardInteractivePassword !== undefined) delete auth.keyboardInteractivePassword;
            rejectKbdChallenge();
            return;
          }
          kbdUsed = true;
          delete auth!.keyboardInteractivePassword;
          finish([staticPassword]);
        });

        try {
          client.connect({
            ...(forwardChannel ? { sock: forwardChannel } : { host, port }),
            username,
            readyTimeout: Math.max(1, deadlineAt - Date.now()),
            keepaliveInterval: 15_000,
            keepaliveCountMax: 3,
            // 默认仅允许 >= SHA-2 的主机密钥与算法；仅在显式开启时把旧算法附到末尾。
            algorithms,
            // 只使用显式认证：不做“先试 agent 再试密码”的隐式回退。
            ...auth!.ssh,
            authHandler: approved ? (methods) => {
              if (submittedPassword || submittedKbd || requestSignal?.aborted) return false;
              if (methods === null) return 'none';
              if (methods.includes('password')) {
                submittedPassword = { type: 'password', username, password: approved.password.toString('utf8') };
                approved.password.fill(0);
                return submittedPassword;
              }
              if (methods.includes('keyboard-interactive')) {
                submittedKbd = true;
                let secret: string | undefined = approved.password.toString('utf8');
                approved.password.fill(0);
                const kbdMethod: KeyboardInteractiveAuthMethod = {
                  type: 'keyboard-interactive',
                  username,
                  prompt: (_name, instructions, _lang, prompts, finish) => {
                    if (kbdRejectedChallenge) {
                      secret = undefined;
                      rejectKbdChallenge();
                      return;
                    }
                    if (prompts.length === 0) {
                      finish([]);
                      return;
                    }
                    const promptText = [instructions, ...prompts.map((p) => p.prompt)].join(' ');
                    const looksLikeOtp = /(otp|totp|passcode|token|verification|2fa|动态|口令|验证码)/i.test(promptText);
                    if (!secret || kbdUsed || prompts.length !== 1 || prompts[0]?.echo === true || looksLikeOtp) {
                      secret = undefined;
                      rejectKbdChallenge();
                      return;
                    }
                    kbdUsed = true;
                    const answer = secret;
                    secret = undefined;
                    finish([answer]);
                  },
                };
                return kbdMethod;
              }
              passwordUnavailable = true;
              return false;
            } : undefined,
            hostVerifier: (key: Buffer, verified?: (ok: boolean) => void): void => {
              serverFingerprint = fingerprintOf(key);
              serverKey = Buffer.from(key);
              if (approved?.key && !key.equals(approved.key)) {
                hostKeyError = new AppError('HOST_KEY_NOT_TRUSTED', 'SSH 主机公钥在核验后发生变化', {
                  hint: '请通过独立可信渠道重新核验主机指纹后再发起连接。',
                });
                verified?.(false);
                return;
              }
              let accepted = false;
              try {
                const current = approved ? readKnownHosts(knownHostsPath, allowMissing) : knownHostsContent;
                const verdict = verifyHostKey(current, host, port, key);
                const temporary = approved !== undefined && !approved.known && verdict.result === 'unknown';
                accepted = verdict.result === 'match' || temporary;
                hostKeyVerdict = temporary ? undefined : verdict;
                if (approved && !approved.key) {
                  if (verdict.result === 'match') approved.key = Buffer.from(key);
                  if (verdict.result === 'unknown') {
                    hostKeyError = new UnknownPlaintextHost({
                      host,
                      port,
                      username,
                      connectTimeoutMs: timeoutMs,
                      ...(params.viaConnectionId !== undefined ? { viaConnectionId: params.viaConnectionId } : {}),
                      allowLegacyAlgorithms: allowLegacy,
                      key: Buffer.from(key),
                      fingerprint: serverFingerprint,
                      known: false,
                      knownHostsPath,
                    });
                  }
                }
              } catch (error) {
                hostKeyError = error instanceof AppError ? error : new AppError('HOST_KEY_NOT_TRUSTED', '无法核验 SSH 主机公钥');
              }
              verified?.(accepted);
            },
          });
        } catch (error) {
          fail(new AppError('CONNECTION_LOST', '发起 SSH 连接失败', { cause: error }));
        }
      });

      return { ...this.toInfo(entry), serverFingerprint: entry.serverFingerprint, reused: false };
    } catch (error) {
      cleanupForward();
      throw error;
    } finally {
      releaseConnectionSlot();
      if (submittedPassword) submittedPassword.password = '';
      // 认证材料用完即弃，避免长期驻留内存引用；私钥缓冲显式清零。
      if (auth) {
        if ('password' in auth.ssh && auth.ssh.password !== undefined) delete auth.ssh.password;
        if ('passphrase' in auth.ssh && auth.ssh.passphrase !== undefined) delete auth.ssh.passphrase;
        if (auth.keyboardInteractivePassword !== undefined) delete auth.keyboardInteractivePassword;
        if ('privateKey' in auth.ssh && auth.ssh.privateKey !== undefined) {
          auth.ssh.privateKey.fill(0);
          delete auth.ssh.privateKey;
        }
      }
    }
  }

  private mapConnectError(
    rawError: Error & { level?: string },
    verdict: KnownHostsVerdict | undefined,
    knownHostsPath: string,
    host: string,
    port: number,
    fingerprint?: string,
    kbdRejectedChallenge = false,
  ): AppError {
    if (verdict && verdict.result !== 'match') {
      return verdictToError(verdict, host, port, knownHostsPath, fingerprint, interactivePasswordHint(this.config));
    }
    if (rawError.level === 'agent') {
      return new AppError('AUTH_FAILED', 'SSH Agent 不可用或没有可用密钥', {
        hint: '确认 agent 已在运行并加载了密钥；Windows 可检查 OpenSSH Authentication Agent 服务或 Pageant，POSIX 检查 SSH_AUTH_SOCK。',
      });
    }
    if (rawError.level === 'client-authentication') {
      if (kbdRejectedChallenge) {
        return new AppError('AUTH_FAILED', 'SSH 认证失败（服务端要求额外的动态验证或交互式输入）', {
          hint: '当前 keyboard-interactive 仅支持单轮静态密码；暂不支持 OTP/MFA 二次挑战。',
        });
      }
      return new AppError('AUTH_FAILED', 'SSH 认证失败', {
        hint: '检查用户名、认证方式与凭据来源；服务不会在失败时自动改用其他认证方式。',
      });
    }
    const message = rawError.message ?? '';
    if (/no matching (host key format|key exchange|.*cipher|.*mac)/i.test(message)) {
      return new AppError('CONNECTION_LOST', `SSH 算法协商失败（${message}）`, {
        hint: '若确认对端仅支持老旧算法，可设置 SSH_MCP_ALLOW_LEGACY_ALGORITHMS=true 并在建连时传入 allowLegacyAlgorithms=true。',
      });
    }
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
    if (!entry || entry.unpublished) {
      throw new AppError('CONNECTION_NOT_FOUND', 'connectionId 不存在（可能已被关闭或服务已重启）', {
        hint: this.config.toolset === 'full'
          ? '用 ssh_connection_list 查看当前连接。'
          : '用 job_inspect(action="connections", includeAliases=false) 查看当前连接。',
      });
    }
    if (entry.state === 'ready') return entry;
    if (entry.state === 'lost') {
      throw new AppError('CONNECTION_LOST', 'SSH 连接已断开', {
        hint: '断线不会自动重放命令；请重新建立连接后重试。',
      });
    }
    throw new AppError('CONNECTION_NOT_FOUND', `连接当前不可用（state=${entry.state}）`);
  }

  /** 尝试回收指定连接上空闲的共享 SFTP 通道（仅当无在途 SFTP 租用时）。 */
  private reclaimIdleSftp(entry: ConnectionEntry): boolean {
    if (!entry.sftp || (entry.sftpLeases ?? 0) > 0) return false;
    const sftp = entry.sftp;
    const sftpRelease = entry.sftpRelease;
    entry.sftp = undefined;
    entry.sftpRelease = undefined;
    entry.sftpLastUsedAt = undefined;
    sftpRelease?.();
    this.closeLateSftp(entry.id, sftp, 'idle shared SFTP channel close unconfirmed');
    this.logger.debug('sftp.channel.idle_reclaimed', { connection: shortId(entry.id) });
    return true;
  }

  private channelAvailable(entry: ConnectionEntry): boolean {
    return entry.activeChannels < this.config.maxChannelsPerConnection ||
      (!!entry.sftp && !entry.sftpLeases && !this.pendingSftp.has(entry.id));
  }

  private notifyChannelWaiters(entry: ConnectionEntry): void {
    entry.channelWaiters?.notify();
  }

  /** Wait before submitting a batch file, without occupying a global transfer slot. */
  async waitForChannel(connectionId: string, signal: AbortSignal): Promise<void> {
    const entry = this.get(connectionId);
    while (!this.channelAvailable(entry)) {
      if (signal.aborted) throw this.channelWaitError(signal);
      if (entry.state !== 'ready') throw new AppError('CONNECTION_LOST', '等待通道时 SSH 连接已关闭');
      await (entry.channelWaiters ??= new Availability()).wait(signal)
        .catch(() => { throw this.channelWaitError(signal); });
    }
    if (signal.aborted) throw this.channelWaitError(signal);
    if (entry.state !== 'ready') throw new AppError('CONNECTION_LOST', '等待通道时 SSH 连接已关闭');
  }

  private channelWaitError(signal: AbortSignal): AppError {
    return signal.reason?.name === 'TimeoutError'
      ? new AppError('TRANSFER_TIMEOUT', '等待 SFTP 通道超时')
      : abortError(signal, 'SFTP 通道等待已取消');
  }

  /** 占用一个活动通道名额；满槽时优先回收空闲共享 SFTP 通道，仍超限时报 LIMIT_EXCEEDED。 */
  acquireChannel(connectionId: string): { entry: ConnectionEntry; release: () => void } {
    const entry = this.get(connectionId);
    if (entry.activeChannels >= this.config.maxChannelsPerConnection) {
      this.reclaimIdleSftp(entry);
    }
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
        this.notifyChannelWaiters(entry);
      },
    };
  }

  /** 返回规范化的目标连接及跳板链身份序列化键，用于校验批次重试目标一致性。 */
  connectionIdentity(connectionId: string): string {
    const entry = this.get(connectionId);
    return JSON.stringify(entry.identityChain ?? this.buildIdentityChain(entry));
  }

  private buildIdentityChain(entry: ConnectionEntry): Array<[string, number, string, string]> {
    const chain: Array<[string, number, string, string]> = [];
    const visited = new Set<string>();
    let current: ConnectionEntry | undefined = entry;
    while (current && !visited.has(current.id)) {
      visited.add(current.id);
      chain.push([current.host, current.port, current.username, current.serverFingerprint]);
      if (!current.viaConnectionId) break;
      current = this.connections.get(current.viaConnectionId);
    }
    return chain;
  }

  touch(entry: ConnectionEntry): void {
    entry.lastActivityAt = Date.now();
    entry.operationCount += 1;
  }

  /** 校验跳板连接可用性，并限制跳板链路不超过 MAX_JUMP_DEPTH 跳。 */
  private assertJumpHostEligible(viaConnectionId: string): ConnectionEntry {
    const visited = new Set<string>();
    let currentId: string | undefined = viaConnectionId;
    let jumpHops = 0;
    let head: ConnectionEntry | undefined;
    while (currentId !== undefined) {
      if (visited.has(currentId)) {
        throw new AppError('INVALID_ARGUMENT', '检测到循环跳板连接链路');
      }
      visited.add(currentId);
      const entry: ConnectionEntry | undefined =
        currentId === viaConnectionId ? this.get(currentId) : this.connections.get(currentId);
      if (currentId === viaConnectionId) head = entry;
      if (!entry) break;
      jumpHops += 1;
      if (jumpHops > MAX_JUMP_DEPTH) {
        throw new AppError('LIMIT_EXCEEDED', `跳板机跳数超过上限（最多 ${MAX_JUMP_DEPTH} 跳）`);
      }
      currentId = entry.viaConnectionId;
    }
    return head!;
  }

  /** 通过跳板连接发起 direct-tcpip 转发通道；继承跳板通道配额、取消看门狗与迟到关闭宽限期。 */
  private openJumpChannel(
    viaConnectionId: string,
    destHost: string,
    destPort: number,
    deadlineAt: number,
    connectTimeoutMs: number,
    requestSignal?: AbortSignal,
  ): Promise<{ stream: ClientChannel; release: () => void }> {
    if (requestSignal?.aborted) {
      throw abortError(requestSignal, 'SSH 连接请求已取消');
    }
    const { entry: jumpEntry, release } = this.acquireChannel(viaConnectionId);
    this.touch(jumpEntry);
    const remainingMs = deadlineAt - Date.now();
    if (remainingMs <= 0) {
      release();
      throw new AppError('CONNECT_TIMEOUT', `SSH 建连超时（${connectTimeoutMs}ms）`, {
        hint: '通过跳板机转发端口已耗时超出连接时限。',
      });
    }

    return new Promise((resolveForward, rejectForward) => {
      let settled = false;
      let timer: NodeJS.Timeout | undefined;
      let watchdog: NodeJS.Timeout | undefined;

      const clearTimers = (): void => {
        if (timer) clearTimeout(timer);
        timer = undefined;
        if (watchdog) clearTimeout(watchdog);
        watchdog = undefined;
      };
      const cleanupListeners = (): void => {
        requestSignal?.removeEventListener('abort', onAbort);
        jumpEntry.client.removeListener('close', onJumpClose);
      };
      const watchLateOpen = (): void => {
        watchdog = setTimeout(() => {
          watchdog = undefined;
          jumpEntry.client.removeListener('close', onJumpClose);
          this.destroyUnresponsive(viaConnectionId, 'forwardOut channel open unconfirmed');
        }, this.channelOpenWatchdogMs);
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
        rejectForward(abortError(requestSignal!, 'SSH 连接请求已取消'));
      };
      const onJumpClose = (): void => {
        clearTimers();
        if (settled) return;
        settled = true;
        cleanupListeners();
        release();
        rejectForward(new AppError('CONNECTION_LOST', '跳板 SSH 连接在端口转发阶段断开'));
      };

      requestSignal?.addEventListener('abort', onAbort, { once: true });
      jumpEntry.client.once('close', onJumpClose);

      timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        timer = undefined;
        requestSignal?.removeEventListener('abort', onAbort);
        release();
        watchLateOpen();
        rejectForward(new AppError('CONNECT_TIMEOUT', `通过跳板机打开到 ${destHost}:${destPort} 的转发通道超时（${connectTimeoutMs}ms）`, {
          hint: '检查跳板机到目标主机端口的网络连通性或增大 connectTimeoutMs。',
        }));
      }, remainingMs);
      timer.unref?.();

      try {
        jumpEntry.client.forwardOut('127.0.0.1', 0, destHost, destPort, (error, stream) => {
          clearTimers();
          jumpEntry.client.removeListener('close', onJumpClose);
          if (settled) {
            if (!error && stream) {
              this.closeLateChannel(viaConnectionId, stream, () => stream.close(), 'late forwardOut channel close unconfirmed');
            }
            return;
          }
          settled = true;
          cleanupListeners();
          if (error || !stream) {
            release();
            const reason = (error as { reason?: unknown } | undefined)?.reason;
            const hint = reason === 1
              ? '跳板机拒绝了此端口转发（检查 sshd_config 的 AllowTcpForwarding 与 PermitOpen 限制）。'
              : '检查跳板机能否直连目标主机地址与端口，以及 AllowTcpForwarding / PermitOpen 限制。';
            rejectForward(new AppError('CONNECTION_LOST', `无法通过跳板机转发连接到 ${destHost}:${destPort}`, {
              cause: error,
              hint,
            }));
            return;
          }
          stream.on('error', () => undefined);
          if (requestSignal?.aborted) {
            release();
            this.closeLateChannel(viaConnectionId, stream, () => stream.close(), 'cancelled forwardOut channel close unconfirmed');
            rejectForward(abortError(requestSignal, 'SSH 连接请求已取消'));
            return;
          }
          resolveForward({ stream, release });
        });
      } catch (error) {
        clearTimers();
        cleanupListeners();
        if (!settled) {
          settled = true;
          release();
          rejectForward(new AppError('CONNECTION_LOST', '通过跳板机发起转发失败', { cause: error }));
        }
      }
    });
  }

  /** 当跳板连接异常断线时，立即销毁依赖它的存活子连接以释放本地资源并向外发送断线事件。 */
  private cascadeLostChildren(parentId: string): void {
    for (const child of this.connections.values()) {
      if (child.viaConnectionId !== parentId) continue;
      if (child.state !== 'connecting' && child.state !== 'ready') continue;
      try {
        child.client.destroy();
      } catch {
        // 忽略
      }
    }
  }

  /** Quarantine a connection whose channel resources cannot be confirmed closed. */
  destroyUnresponsive(connectionId: string, reason: string): void {
    const entry = this.connections.get(connectionId);
    if (!entry || entry.state !== 'ready') return;
    entry.state = 'lost';
    this.notifyChannelWaiters(entry);
    this.logger.warn('ssh.connection.unresponsive', {
      connection: shortId(connectionId),
      reason,
    });
    entry.client.destroy();
    this.cascadeLostChildren(connectionId);
  }

  /** 关闭取消/超时后迟到的通道（SFTP 或 forwardOut），宽限期内未确认关闭时隔离所在连接。 */
  private closeLateChannel(
    connectionId: string,
    channel: EventEmitter,
    endFn: () => void,
    reason: string,
  ): void {
    const entry = this.connections.get(connectionId);
    let closed = false;
    const onClosed = (): void => {
      if (closed) return;
      closed = true;
      clearTimeout(closeTimer);
      channel.removeListener('close', onClosed);
      entry?.client.removeListener('close', onClosed);
    };
    const closeTimer = setTimeout(() => {
      if (closed) return;
      onClosed();
      this.destroyUnresponsive(connectionId, reason);
    }, this.channelCloseGraceMs);
    closeTimer.unref?.();
    channel.once('close', onClosed);
    channel.on('error', () => undefined);
    entry?.client.once('close', onClosed);
    try {
      endFn();
    } catch {
      onClosed();
      this.destroyUnresponsive(connectionId, reason);
    }
  }

  private closeLateSftp(connectionId: string, sftp: SFTPWrapper, reason: string): void {
    this.closeLateChannel(connectionId, sftp, () => sftp.end(), reason);
  }

  /** 为单个调用方等待共享 SFTP 打开；单个请求超时/取消只结束自身，无人等待时才回收共享打开。 */
  private waitForPendingSftp(
    pending: PendingSftp,
    waitTimeoutMs: number,
    requestSignal?: AbortSignal,
  ): Promise<SFTPWrapper> {
    const token = Symbol('sftp-waiter');
    pending.waiters.add(token);
    return new Promise<SFTPWrapper>((resolve, reject) => {
      let done = false;
      let timer: NodeJS.Timeout | undefined;
      const cleanup = (): void => {
        if (timer) clearTimeout(timer);
        timer = undefined;
        requestSignal?.removeEventListener('abort', onAbort);
        pending.waiters.delete(token);
      };
      const leaveWith = (error: AppError): void => {
        if (done) return;
        done = true;
        cleanup();
        if (pending.waiters.size === 0) {
          pending.abandon();
        }
        reject(error);
      };
      const onAbort = (): void => {
        leaveWith(abortError(requestSignal!, '打开 SFTP 子系统已取消'));
      };
      if (requestSignal) {
        if (requestSignal.aborted) {
          onAbort();
          return;
        }
        requestSignal.addEventListener('abort', onAbort, { once: true });
      }
      timer = setTimeout(() => {
        leaveWith(new AppError('TRANSFER_TIMEOUT', `打开 SFTP 子系统超时（${waitTimeoutMs}ms）`));
      }, waitTimeoutMs);

      pending.promise.then(
        (sftp) => {
          if (done) return;
          done = true;
          cleanup();
          resolve(sftp);
        },
        (error) => {
          if (done) return;
          done = true;
          cleanup();
          reject(error);
        },
      );
    });
  }

  private leaseSharedSftp(entry: ConnectionEntry): () => void {
    entry.sftpLeases = (entry.sftpLeases ?? 0) + 1;
    entry.sftpLastUsedAt = Date.now();
    let released = false;
    return () => {
      if (released) return;
      released = true;
      entry.sftpLeases = Math.max(0, (entry.sftpLeases ?? 1) - 1);
      entry.sftpLastUsedAt = Date.now();
      if (entry.sftpLeases === 0) this.notifyChannelWaiters(entry);
    };
  }

  /** 获取（或按需打开）该连接上的 SFTP 子系统；同连接复用同一个 SFTP 会话并跟踪租用计数。 */
  async getSftp(
    connectionId: string,
    openTimeoutMs = this.config.execTimeoutMs,
    requestSignal?: AbortSignal,
  ): Promise<{ entry: ConnectionEntry; sftp: SFTPWrapper; release: () => void }> {
    if (requestSignal?.aborted) {
      throw abortError(requestSignal, '打开 SFTP 子系统已取消');
    }
    const entry = this.get(connectionId);
    if (entry.sftp) {
      this.touch(entry);
      return { entry, sftp: entry.sftp, release: this.leaseSharedSftp(entry) };
    }
    const waitTimeoutMs = Math.max(1, openTimeoutMs);
    const pending = this.pendingSftp.get(connectionId);
    if (pending) {
      const sftp = await this.waitForPendingSftp(pending, waitTimeoutMs, requestSignal);
      return { entry, sftp, release: this.leaseSharedSftp(entry) };
    }

    const sharedTimeoutMs = Math.max(
      1,
      this.sftpOpenTimeoutMs ?? Math.max(
        this.config.connectTimeoutMs,
        this.config.execTimeoutMs,
        this.config.readTextTimeoutMs,
        waitTimeoutMs,
      ),
    );
    const { release } = this.acquireChannel(connectionId);
    let settled = false;
    let pendingEntry: PendingSftp | undefined;
    let abandonImpl: () => void = () => undefined;
    const waiters = new Set<symbol>();
    const clearPending = (): void => {
      if (pendingEntry && this.pendingSftp.get(connectionId) === pendingEntry) {
        this.pendingSftp.delete(connectionId);
      }
    };
    const promise = new Promise<SFTPWrapper>((resolve, reject) => {
      let sharedTimer: NodeJS.Timeout | undefined;
      let watchdog: NodeJS.Timeout | undefined;

      const clearTimers = (): void => {
        if (sharedTimer) clearTimeout(sharedTimer);
        sharedTimer = undefined;
        if (watchdog) clearTimeout(watchdog);
        watchdog = undefined;
      };
      const onClose = (): void => {
        clearTimers();
        if (settled) return;
        settled = true;
        release();
        clearPending();
        reject(new AppError('CONNECTION_LOST', 'SSH 连接在打开 SFTP 子系统时断开'));
      };
      const finishTimedOut = (message: string): void => {
        if (settled) return;
        settled = true;
        if (sharedTimer) clearTimeout(sharedTimer);
        sharedTimer = undefined;
        release();
        clearPending();
        watchdog = setTimeout(() => {
          watchdog = undefined;
          entry.client.removeListener('close', onClose);
          this.destroyUnresponsive(connectionId, 'SFTP subsystem open unconfirmed');
        }, this.channelOpenWatchdogMs);
        watchdog.unref?.();
        reject(new AppError('TRANSFER_TIMEOUT', message));
      };
      abandonImpl = () => {
        finishTimedOut(`打开 SFTP 子系统超时（${waitTimeoutMs}ms）`);
      };
      entry.client.once('close', onClose);

      sharedTimer = setTimeout(() => {
        finishTimedOut(`打开 SFTP 子系统超时（${sharedTimeoutMs}ms）`);
      }, sharedTimeoutMs);
      sharedTimer.unref?.();

      try {
        entry.client.sftp((error, sftp) => {
          clearTimers();
          entry.client.removeListener('close', onClose);
          if (settled) {
            if (!error && sftp) {
              this.closeLateSftp(connectionId, sftp, 'late shared SFTP channel close unconfirmed');
            }
            return;
          }
          settled = true;
          if (error) {
            release();
            clearPending();
            reject(
              new AppError('SFTP_UNSUPPORTED', '无法打开 SFTP 子系统', {
                hint: '目标 SSH 服务可能未启用 SFTP subsystem（检查 sshd_config 的 Subsystem 配置）。',
              }),
            );
            return;
          }
          entry.sftp = sftp;
          entry.sftpRelease = release;
          entry.sftpLastUsedAt = Date.now();
          sftp.on('close', () => {
            if (entry.sftp === sftp) {
              entry.sftp = undefined;
              entry.sftpLeases = 0;
              entry.sftpRelease?.();
              entry.sftpRelease = undefined;
            }
          });
          clearPending();
          resolve(sftp);
        });
      } catch (error) {
        clearTimers();
        entry.client.removeListener('close', onClose);
        if (!settled) {
          settled = true;
          release();
          clearPending();
          reject(new AppError('SFTP_UNSUPPORTED', '无法打开 SFTP 子系统', { cause: error }));
        }
      }
    });
    // 最后一个等待者离开触发 abandon() 时，共享 promise 可能已无直接订阅者，避免未捕获 rejection。
    void promise.catch(() => undefined);

    if (settled) {
      const sftp = await promise;
      return { entry, sftp, release: this.leaseSharedSftp(entry) };
    }
    pendingEntry = { promise, waiters, abandon: abandonImpl };
    this.pendingSftp.set(connectionId, pendingEntry);
    const sftp = await this.waitForPendingSftp(pendingEntry, waitTimeoutMs, requestSignal);
    return { entry, sftp, release: this.leaseSharedSftp(entry) };
  }

  /** 每次传输使用独立子系统，取消不会关闭同一连接上的其他操作。 */
  async openTransferSftp(connectionId: string, signal: AbortSignal, waitForSlot = false): Promise<{ sftp: SFTPWrapper; close: () => void }> {
    const openingError = (): AppError => signal.reason?.name === 'TimeoutError'
      ? new AppError('TRANSFER_TIMEOUT', '打开 SFTP 通道超时')
      : abortError(signal, 'SFTP 传输通道打开已取消');
    // A different operation can claim the slot after preflight. Re-check and
    // acquire synchronously after the last await. No file operation has run yet.
    while (waitForSlot && !this.channelAvailable(this.get(connectionId))) {
      await this.waitForChannel(connectionId, signal);
    }
    if (signal.aborted) throw openingError();
    const { entry, release } = this.acquireChannel(connectionId);
    this.touch(entry);
    return new Promise((resolve, reject) => {
      let settled = false;
      let watchdog: NodeJS.Timeout | undefined;
      const clearWatchdog = (): void => {
        if (watchdog) clearTimeout(watchdog);
        watchdog = undefined;
      };
      const cleanupListeners = (): void => {
        signal.removeEventListener('abort', onAbort);
        entry.client.removeListener('close', onConnectionClose);
      };
      const onAbort = (): void => {
        if (settled) return;
        settled = true;
        signal.removeEventListener('abort', onAbort);
        release();
        watchdog = setTimeout(() => {
          watchdog = undefined;
          entry.client.removeListener('close', onConnectionClose);
          this.destroyUnresponsive(connectionId, 'SFTP transfer channel open unconfirmed');
        }, this.channelOpenWatchdogMs);
        watchdog.unref?.();
        reject(openingError());
      };
      const onConnectionClose = (): void => {
        clearWatchdog();
        if (settled) return;
        settled = true;
        cleanupListeners();
        release();
        reject(new AppError('CONNECTION_LOST', 'SSH 连接在打开传输通道时断开'));
      };
      signal.addEventListener('abort', onAbort, { once: true });
      entry.client.once('close', onConnectionClose);
      const finish = (error?: Error | null, sftp?: SFTPWrapper) => {
        clearWatchdog();
        entry.client.removeListener('close', onConnectionClose);
        if (settled) {
          if (!error && sftp) {
            this.closeLateSftp(connectionId, sftp, 'late SFTP transfer channel close unconfirmed');
          }
          return;
        }
        settled = true;
        cleanupListeners();
        if (error || !sftp) {
          release();
          reject(new AppError('SFTP_UNSUPPORTED', '无法打开独立 SFTP 传输通道', { cause: error }));
          return;
        }
        const close = () => {
          try { sftp.end(); } catch { /* 连接可能已经关闭 */ }
          release();
        };
        if (signal.aborted) {
          release();
          this.closeLateSftp(connectionId, sftp, 'cancelled SFTP transfer channel close unconfirmed');
          reject(openingError());
          return;
        }
        sftp.once('close', release);
        resolve({ sftp, close });
      };
      try { entry.client.sftp(finish); } catch (error) { finish(error as Error); }
    });
  }

  list(): ConnectionInfo[] {
    return [...this.connections.values()]
      .filter((entry) => entry.state !== 'closed' && !entry.unpublished)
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
      ...(entry.viaConnectionId ? { viaConnectionId: entry.viaConnectionId } : {}),
      ...(entry.legacyAlgorithms ? { legacyAlgorithms: true } : {}),
    };
  }

  /** 获取指定连接及其全部递归跳板子连接树（用于级联断开统计与 dryRun 预览）。 */
  collectDescendantTree(connectionId: string): {
    targetExists: boolean;
    targetActive: boolean;
    connectionIds: string[];
    childConnectionIds: string[];
  } {
    const root = this.connections.get(connectionId);
    if (!root) {
      return { targetExists: false, targetActive: false, connectionIds: [], childConnectionIds: [] };
    }
    const targetActive = root.state === 'ready' || root.state === 'connecting';
    const visited = new Set<string>([connectionId]);
    const queue: string[] = [connectionId];
    const childConnectionIds: string[] = [];
    while (queue.length > 0) {
      const current = queue.shift()!;
      for (const candidate of this.connections.values()) {
        if (candidate.viaConnectionId !== current || visited.has(candidate.id)) continue;
        if (candidate.state !== 'ready' && candidate.state !== 'connecting') continue;
        visited.add(candidate.id);
        childConnectionIds.push(candidate.id);
        queue.push(candidate.id);
      }
    }
    return {
      targetExists: true,
      targetActive,
      connectionIds: targetActive ? [connectionId, ...childConnectionIds] : childConnectionIds,
      childConnectionIds,
    };
  }

  /** 返回连接管理器运行期汇总指标（供可观测性诊断使用）。 */
  stats(): {
    activeConnections: number;
    pendingConnections: number;
    totalTrackedConnections: number;
    usedChannels: number;
    maxChannelsPerConnection: number;
    maxConnections: number;
  } {
    let activeConnections = 0;
    let usedChannels = 0;
    for (const entry of this.connections.values()) {
      if (entry.state === 'ready' || entry.state === 'connecting') {
        activeConnections += 1;
        usedChannels += entry.activeChannels;
      }
    }
    return {
      activeConnections,
      pendingConnections: this.pendingConnections,
      totalTrackedConnections: this.connections.size,
      usedChannels,
      maxChannelsPerConnection: this.config.maxChannelsPerConnection,
      maxConnections: this.config.maxConnections,
    };
  }

  /** 幂等关闭：先级联关闭依赖此连接的子连接，再关闭自身；已关闭/不存在返回 closed=false。 */
  async disconnect(connectionId: string): Promise<{ closed: boolean; alreadyClosed: boolean; affectedChildConnections: number }> {
    const entry = this.connections.get(connectionId);
    if (!entry) return { closed: false, alreadyClosed: true, affectedChildConnections: 0 };
    if (entry.state === 'closed' || entry.state === 'closing') {
      return { closed: false, alreadyClosed: true, affectedChildConnections: 0 };
    }

    const wasConnecting = entry.state === 'connecting';
    const wasLost = entry.state === 'lost';
    entry.state = 'closing';
    this.notifyChannelWaiters(entry);
    this.pendingSftp.delete(connectionId);

    const children = [...this.connections.values()].filter(
      (child) => child.viaConnectionId === connectionId && (child.state === 'ready' || child.state === 'connecting'),
    );
    let affectedChildConnections = 0;
    if (children.length > 0) {
      const childResults = await Promise.all(children.map((child) => this.disconnect(child.id)));
      for (const result of childResults) {
        if (result.closed) affectedChildConnections += 1 + result.affectedChildConnections;
      }
    }

    if (!wasLost) {
      try {
        entry.sftp?.end();
      } catch {
        // 忽略
      }
      try {
        if (wasConnecting) entry.client.destroy();
        else entry.client.end();
      } catch {
        // 忽略
      }
      // 给 SSH 一个优雅关闭窗口，超时则强制销毁。
      await new Promise<void>((resolveClose) => {
        const timer = setTimeout(() => {
          try {
            entry.client.destroy();
          } catch {
            // 忽略
          }
          resolveClose();
        }, 2_000);
        timer.unref?.();
        entry.client.once('close', () => {
          clearTimeout(timer);
          resolveClose();
        });
      });
    }
    entry.state = 'closed';
    entry.endedAt = Date.now();
    entry.lastActivityAt = entry.endedAt;
    entry.sftp = undefined;
    entry.sftpLeases = 0;
    entry.sftpRelease?.();
    entry.sftpRelease = undefined;
    entry.forwardRelease?.();
    entry.forwardRelease = undefined;
    if (entry.forwardChannel) {
      try { entry.forwardChannel.destroy(); } catch { /* 忽略 */ }
      entry.forwardChannel = undefined;
    }
    this.emit('closed', connectionId);
    this.logger.info('ssh.disconnected', { connection: shortId(connectionId) });
    return { closed: !wasLost, alreadyClosed: wasLost, affectedChildConnections };
  }

  private sweepIdle(): void {
    const now = Date.now();
    for (const entry of this.connections.values()) {
      if (entry.state === 'closed' || entry.state === 'lost') {
        const refTime = entry.endedAt ?? entry.lastActivityAt;
        if (now - refTime > 60_000) this.connections.delete(entry.id);
        continue;
      }
      if (entry.state !== 'ready') continue;
      // 存在在途共享 SFTP 租用或正在打开 SFTP 时，连接正忙，禁止空闲回收通道或连接。
      const sftpBusy = (entry.sftpLeases ?? 0) > 0 || this.pendingSftp.has(entry.id);
      if (sftpBusy) continue;
      // 优先回收空闲超时的共享 SFTP 通道，释放通道槽位。
      if (entry.sftp &&
        now - (entry.sftpLastUsedAt ?? entry.lastActivityAt) >= this.config.sftpIdleTimeoutMs) {
        this.reclaimIdleSftp(entry);
      }
      // 空闲的共享 SFTP 子系统本身不算“正在忙”，否则打开过 SFTP 的连接永远不会被空闲回收。
      const heldByIdleSftp = entry.sftp ? 1 : 0;
      if (entry.activeChannels - heldByIdleSftp > 0) continue;
      if (now - entry.lastActivityAt < this.config.idleTimeoutMs) continue;
      this.logger.info('ssh.idle_reaped', { connection: shortId(entry.id) });
      void this.disconnect(entry.id).catch(() => undefined);
    }
  }

  async shutdown(): Promise<void> {
    this.closing = true;
    this.handshakes.cancel(new AppError('TRANSFER_CANCELLED', 'Server is shutting down'));
    if (this.reaper) clearInterval(this.reaper);
    // 先关闭直连根连接（disconnect 内部会按先子后父级联），再兜底清理任何孤儿连接。
    const rootIds = [...this.connections.values()]
      .filter((entry) => !entry.viaConnectionId)
      .map((entry) => entry.id);
    await Promise.all(rootIds.map((id) => this.disconnect(id).catch(() => undefined)));
    const remainingIds = [...this.connections.keys()];
    await Promise.all(remainingIds.map((id) => this.disconnect(id).catch(() => undefined)));
  }
}

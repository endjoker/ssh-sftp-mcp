import { randomBytes } from 'node:crypto';
import type { ToolsetMode } from './config.js';
import type { ConnectResult, ConnectTarget, ConnectionManager, NormalizedConnectTarget, ProbedHost } from './connection-manager.js';
import { AppError, toToolError } from './errors.js';
import type { Logger } from './logger.js';
import type { CredentialPrompt, PromptTarget } from './password-dialog.js';

const USER_TIMEOUT_MS = 120_000;
const RESULT_TTL_MS = 300_000;
const MAX_RESULTS = 64;

type FinishedState = 'ready' | 'failed' | 'cancelled' | 'expired';
type RequestIdentity = { requestId: string; host: string; port: number; username: string };

export type InteractiveStatus = RequestIdentity & (
  | { state: 'probing' | 'connecting' | 'cancelled' | 'expired' }
  | {
      state: 'awaiting_user'; stage: 'host_verification' | 'password';
      serverFingerprint: string; expiresAt: string; promptMode?: PromptTarget['mode'];
    }
  | { state: 'failed'; error: ReturnType<typeof toToolError> }
  | {
      state: 'ready'; connectionId: string; authType: ConnectResult['authType']; serverFingerprint: string;
      reused: boolean; trustScope: 'once' | 'known_hosts'; trustWarning?: string;
      viaConnectionId?: string; legacyAlgorithms?: boolean;
    }
);

function finished(state: InteractiveStatus['state']): state is FinishedState {
  return state === 'ready' || state === 'failed' || state === 'cancelled' || state === 'expired';
}

interface InteractiveRequest {
  status: InteractiveStatus;
  controller: AbortController;
  listeners: Set<() => void>;
  password?: Buffer;
  job?: Promise<void>;
  forget?: NodeJS.Timeout;
}

export class InteractiveConnections {
  private readonly requests = new Map<string, InteractiveRequest>();
  private active?: InteractiveRequest;
  private closing = false;

  constructor(
    private readonly manager: ConnectionManager,
    private readonly prompt: CredentialPrompt,
    private readonly logger: Logger,
    private readonly userTimeoutMs = USER_TIMEOUT_MS,
    private readonly toolset: ToolsetMode = 'full',
  ) {}

  start(params: ConnectTarget, signal: AbortSignal): InteractiveStatus | ConnectResult {
    this.checkRunning(signal);
    if (params.reuseExisting === true) {
      if (!this.manager.passwordAuthEnabled()) {
        throw new AppError('AUTH_FAILED', '密码认证已被服务配置禁用');
      }
      const reused = this.manager.tryReuseConnection(params, 'interactive', true);
      if (reused) return reused;
    }
    const target = this.manager.prepareInteractiveTarget(params);
    return this.enqueue(target, signal);
  }

  async startWithPassword(
    params: ConnectTarget, password: Buffer, signal: AbortSignal,
  ): Promise<ConnectResult | InteractiveStatus> {
    let queued = false;
    let connected: ConnectResult | undefined;
    try {
      this.checkRunning(signal);
      this.manager.assertPlaintextPasswordEnabled();
      const target = this.manager.prepareInteractiveTarget(params);
      const result = await this.manager.connectPlaintext(target, password, signal);
      if ('key' in result) {
        const status = this.enqueue(target, signal, { probed: result, password });
        queued = true;
        return status;
      }
      connected = result;
      this.checkRunning(signal);
      this.manager.publishInteractive(connected.connectionId, 'known_hosts');
      return connected;
    } catch (error) {
      if (connected) await this.disconnectQuietly(connected.connectionId);
      throw error;
    } finally {
      if (!queued) password.fill(0);
    }
  }

  private checkRunning(signal: AbortSignal): void {
    if (signal.aborted) throw new AppError('TRANSFER_CANCELLED', 'SSH 连接请求已取消');
    if (this.closing) throw new AppError('INTERACTION_UNAVAILABLE', 'SSH-MCP 正在关闭');
  }

  private enqueue(
    target: NormalizedConnectTarget, signal: AbortSignal, supplied?: { probed: ProbedHost; password: Buffer },
  ): InteractiveStatus {
    this.checkRunning(signal);
    const previous = this.active;
    if (previous && !finished(previous.status.state)) {
      const requestId = previous.status.requestId;
      const poll = this.toolset === 'full'
        ? `ssh_connect_status(requestId="${requestId}")`
        : `job_inspect(action="status", jobId="${requestId}")`;
      throw new AppError('LIMIT_EXCEEDED', '已有交互式 SSH 连接请求在处理', {
        hint: `用 ${poll} 查询已有请求。`,
      });
    }
    const initial = {
      requestId: 'req_' + randomBytes(16).toString('hex'),
      host: target.host, port: target.port, username: target.username,
    };
    const status = { ...initial, state: 'probing' as const };
    const request: InteractiveRequest = { status, controller: new AbortController(), listeners: new Set(), password: supplied?.password };
    this.requests.set(initial.requestId, request);
    this.active = request;
    // A new request can be accepted as soon as the previous one is terminal. Its dialog
    // only opens after the previous job has reaped its dialog and closed any unused connection.
    request.job = (async () => {
      await previous?.job;
      await this.run(request, target, initial, supplied?.probed);
    })().finally(() => {
      if (this.active === request) this.active = undefined;
    });
    return status;
  }

  get(requestId: string): InteractiveStatus {
    return this.find(requestId).status;
  }

  /** 事件驱动长轮询：登录状态变化或进入终态时立即唤醒，客户端取消只解除监听。 */
  async waitForUpdate(requestId: string, waitMs: number, signal?: AbortSignal): Promise<InteractiveStatus> {
    const request = this.find(requestId);
    if (waitMs <= 0 || finished(request.status.state) || signal?.aborted) return request.status;
    await new Promise<void>((resolve) => {
      let settled = false;
      let timer: NodeJS.Timeout | undefined;
      const done = (): void => {
        if (settled) return;
        settled = true;
        if (timer) clearTimeout(timer);
        request.listeners.delete(done);
        signal?.removeEventListener('abort', done);
        resolve();
      };
      request.listeners.add(done);
      signal?.addEventListener('abort', done, { once: true });
      timer = setTimeout(done, waitMs);
      timer.unref?.();
      if (finished(request.status.state)) done();
    });
    return request.status;
  }

  private setStatus(request: InteractiveRequest, status: InteractiveStatus): void {
    request.status = status;
    for (const listener of [...request.listeners]) listener();
  }

  list(activeOnly = false): InteractiveStatus[] {
    const out: InteractiveStatus[] = [];
    for (const request of this.requests.values()) {
      if (activeOnly && finished(request.status.state)) continue;
      out.push(request.status);
    }
    return out;
  }

  cancel(requestId: string): InteractiveStatus {
    const request = this.find(requestId);
    if (!finished(request.status.state)) this.stop(request, 'cancelled');
    return request.status;
  }

  async shutdown(): Promise<void> {
    this.closing = true;
    const active = this.active;
    if (active && !finished(active.status.state)) this.stop(active, 'cancelled');
    await active?.job;
    for (const request of this.requests.values()) clearTimeout(request.forget);
    this.requests.clear();
  }

  private find(requestId: string): InteractiveRequest {
    const request = this.requests.get(requestId);
    if (!request) throw new AppError('CONNECT_REQUEST_NOT_FOUND', '找不到该 SSH 连接请求，或它已过期');
    return request;
  }

  private stop(request: InteractiveRequest, state: 'cancelled' | 'expired'): void {
    const { requestId, host, port, username } = request.status;
    this.complete(request, { requestId, host, port, username, state });
    request.password?.fill(0);
    request.controller.abort();
  }

  private complete(request: InteractiveRequest, status: InteractiveStatus): void {
    this.setStatus(request, status);
    request.forget = setTimeout(() => this.requests.delete(status.requestId), RESULT_TTL_MS);
    request.forget.unref();
    for (const [id, saved] of this.requests) {
      if (this.requests.size <= MAX_RESULTS) break;
      if (finished(saved.status.state) && saved !== request) {
        clearTimeout(saved.forget);
        this.requests.delete(id);
      }
    }
  }

  private async disconnectQuietly(connectionId: string): Promise<void> {
    try {
      await this.manager.disconnect(connectionId);
    } catch (error) {
      this.logger.warn('ssh.interactive.cleanup_failed', { code: toToolError(error).code });
    }
  }

  private async run(
    request: InteractiveRequest, target: NormalizedConnectTarget, initial: RequestIdentity, suppliedHost?: ProbedHost,
  ): Promise<void> {
    const { signal } = request.controller;
    let userTimer: NodeJS.Timeout | undefined;
    let connection: ConnectResult | undefined;
    try {
      if (signal.aborted) return;
      this.manager.prepareInteractiveTarget(target);
      const probed = suppliedHost ?? await this.manager.probeInteractiveHost(target, signal);
      if (signal.aborted) return;
      const expiresAt = new Date(Date.now() + this.userTimeoutMs).toISOString();
      const mode = suppliedHost ? 'host_confirm_only' : 'password_and_host';
      const awaiting = { ...initial, state: 'awaiting_user' as const, serverFingerprint: probed.fingerprint, expiresAt,
        ...(suppliedHost ? { promptMode: 'host_confirm_only' as const } : {}) };
      let verified = probed.known;
      this.setStatus(request, { ...awaiting, stage: verified ? 'password' : 'host_verification' });
      userTimer = setTimeout(() => this.stop(request, 'expired'), this.userTimeoutMs);
      userTimer.unref();

      const { host, port, username, fingerprint, known, knownHostsPath } = probed;
      const input = await this.prompt({ host, port, username, fingerprint, known, knownHostsPath, mode }, signal, (expected) => {
        if (signal.aborted) return;
        if (expected !== fingerprint) throw new AppError('HOST_KEY_NOT_TRUSTED', '本机确认的主机指纹与探测结果不一致');
        verified = true;
        if (!suppliedHost) this.setStatus(request, { ...awaiting, stage: 'password' });
      });
      clearTimeout(userTimer);
      if (!input) {
        if (!signal.aborted) this.stop(request, 'cancelled');
        return;
      }
      if (suppliedHost) input.password?.fill(0);
      else request.password = input.password;
      if (signal.aborted) return;
      if (!verified) throw new AppError('HOST_KEY_NOT_TRUSTED', '登录前需要核验主机指纹');
      const password = request.password;
      if (!password?.length) throw new AppError('AUTH_FAILED', 'SSH 密码不能为空');
      this.setStatus(request, { ...initial, state: 'connecting' });
      connection = await this.manager.connectInteractive(probed, password, signal);
      password.fill(0);
      if (signal.aborted) return;

      let trustScope: 'once' | 'known_hosts' = known ? 'known_hosts' : 'once';
      let trustWarning: string | undefined;
      if (input.remember && !known) {
        try {
          await this.manager.rememberInteractiveHost(probed, signal);
          trustScope = 'known_hosts';
        } catch (error) {
          if (signal.aborted) return;
          if (error instanceof AppError && error.code === 'HOST_KEY_NOT_TRUSTED') throw error;
          const location = error instanceof AppError && error.code === 'LOCAL_IO_ERROR' ? error.message : knownHostsPath;
          trustWarning = '无法保存主机公钥（' + location + '）。本次连接仍可使用，下次连接需重新核验主机。';
        }
      }
      if (signal.aborted) return;
      const { connectionId, serverFingerprint, authType, reused, viaConnectionId, legacyAlgorithms } = connection;
      this.manager.publishInteractive(connectionId, trustScope);
      this.complete(request, {
        ...initial,
        state: 'ready',
        connectionId,
        serverFingerprint,
        authType,
        reused,
        trustScope,
        ...(viaConnectionId ? { viaConnectionId } : {}),
        ...(legacyAlgorithms ? { legacyAlgorithms } : {}),
        ...(trustWarning ? { trustWarning } : {}),
      });
    } catch (error) {
      if (!signal.aborted) this.complete(request, { ...initial, state: 'failed', error: toToolError(error) });
    } finally {
      clearTimeout(userTimer);
      request.password?.fill(0);
      delete request.password;
      if (connection && request.status.state !== 'ready') await this.disconnectQuietly(connection.connectionId);
    }
  }
}

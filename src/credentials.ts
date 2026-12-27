/**
 * 认证解析。会话密码只在服务显式启用时接收。
 *
 * - keyPath：读取本机私钥文件；口令只从 passphraseEnv 指向的环境变量读取；
 * - agent：使用 SSH_AUTH_SOCK（POSIX），Windows 未设置时尝试 Pageant；
 * - password：只接受 passwordEnv 变量名，且必须匹配启动配置的变量名前缀。
 */

import fs from 'node:fs';
import net from 'node:net';
import { AppError } from './errors.js';
import type { Config } from './config.js';
import { expandHomePath } from './safe-path.js';

export type AuthInput =
  | { type: 'keyPath'; keyPath: string; passphraseEnv?: string }
  | { type: 'agent' }
  | { type: 'password'; passwordEnv: string; allowKeyboardInteractive?: boolean };

export const MAX_PASSWORD_BYTES = 4096;

/** Actionable only on hosts with the local Windows password dialog enabled. */
export function interactivePasswordHint(config: Config, desktopPromptAvailable?: boolean): string | undefined {
  const canPrompt = desktopPromptAvailable ?? (process.platform === 'win32' && Boolean(process.env['SystemRoot']));
  if (!config.enablePasswordAuth || !canPrompt) return undefined;
  const tool = config.toolset === 'full'
    ? 'ssh_connect(auth={"type":"interactivePassword"})'
    : 'ssh_connection(action="connect", auth={"type":"interactivePassword"})';
  return `若要用密码登录，保留主机、端口、账号和原跳板（viaConnectionId），调用 ${tool}。首次连接在本机窗口核验指纹，再输入密码。`;
}

export function takePlaintextPassword(auth: { password: string }, config: Config): Buffer {
  const password = auth.password;
  auth.password = '';
  if (!config.enablePasswordAuth || !config.allowPlaintextPassword) {
    throw new AppError('AUTH_FAILED', '当前服务配置未启用会话密码认证', {
      hint: config.enablePasswordAuth
        ? '设置 SSH_MCP_ALLOW_PLAINTEXT_PASSWORD=true 后重启服务，或使用 interactivePassword、passwordEnv、keyPath 或 agent。'
        : '密码认证已关闭。请使用 keyPath 或 agent，或同时启用两个密码认证开关。',
    });
  }
  if (typeof password !== 'string' || password.length === 0 || Buffer.byteLength(password, 'utf8') > MAX_PASSWORD_BYTES) {
    throw new AppError('INVALID_ARGUMENT', `会话密码须为 1 到 ${MAX_PASSWORD_BYTES} 个 UTF-8 字节`);
  }
  return Buffer.from(password, 'utf8');
}

export interface ResolvedAuth {
  authType: 'keyPath' | 'agent' | 'password';
  /** 直接传给 ssh2 的认证字段。调用方用完即弃，不缓存、不记录。 */
  ssh: {
    privateKey?: Buffer;
    passphrase?: string;
    agent?: string;
    password?: string;
    tryKeyboard?: boolean;
  };
  /** 当服务器采用 keyboard-interactive（PAM 密码提示）时使用的静态密码副本，用后清除。 */
  keyboardInteractivePassword?: string;
}

const ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;

/** Windows OpenSSH 自带 agent 的命名管道。 */
export const OPENSSH_AGENT_PIPE = '\\\\.\\pipe\\openssh-ssh-agent';

/**
 * Short local probe: connecting to the named pipe succeeds only while the
 * Windows OpenSSH agent is listening. The socket is closed immediately; no
 * authentication material is sent.
 */
export function windowsOpenSshAgentAvailable(timeoutMs = 250): Promise<boolean> {
  if (process.platform !== 'win32') return Promise.resolve(false);
  return new Promise((resolve) => {
    let settled = false;
    let timer: NodeJS.Timeout | undefined;
    let socket: net.Socket | undefined;
    const finish = (available: boolean): void => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      socket?.destroy();
      resolve(available);
    };
    try {
      socket = net.connect(OPENSSH_AGENT_PIPE);
    } catch {
      finish(false);
      return;
    }
    timer = setTimeout(() => finish(false), timeoutMs);
    timer.unref?.();
    socket.once('connect', () => finish(true));
    socket.once('error', () => finish(false));
  });
}

function requireEnvSecret(envName: string, env: NodeJS.ProcessEnv, purpose: string, alternative?: string): string {
  if (!ENV_NAME.test(envName)) {
    throw new AppError('INVALID_ARGUMENT', `${purpose} 的环境变量名不合法`);
  }
  const value = env[envName];
  if (value === undefined || value === '') {
    throw new AppError('AUTH_FAILED', `环境变量 ${envName} 未设置或为空`, {
      hint: alternative ?? '请在 MCP 客户端配置中把该变量注入服务进程环境，再重试。',
    });
  }
  return value;
}

/**
 * 读取受 SSH_MCP_PASSWORD_ENV_PREFIX 前缀保护的环境变量秘密值，
 * 供 passwordEnv、stdinEnv、inputEnv 共用。
 */
export function resolvePrefixedEnvSecret(
  envName: string,
  config: Config,
  env: NodeJS.ProcessEnv = process.env,
  fieldLabel = 'passwordEnv',
  purpose = '密码',
): string {
  if (typeof envName !== 'string' || envName === '') {
    throw new AppError('INVALID_ARGUMENT', `${fieldLabel} 不能为空`);
  }
  if (!envName.startsWith(config.passwordEnvPrefix)) {
    throw new AppError('INVALID_ARGUMENT', `${fieldLabel} 必须以 ${config.passwordEnvPrefix} 开头`, {
      hint: '该前缀限制避免把任意环境变量当作敏感输入读取。',
    });
  }
  return requireEnvSecret(envName, env, purpose, fieldLabel === 'passwordEnv' ? interactivePasswordHint(config) : undefined);
}

export interface AuthResolveOptions {
  /** Result of the async Windows named-pipe probe; ignored on other platforms. */
  windowsOpenSshAgent?: boolean;
}

export function resolveAuth(
  auth: AuthInput,
  config: Config,
  env: NodeJS.ProcessEnv = process.env,
  options: AuthResolveOptions = {},
): ResolvedAuth {
  switch (auth.type) {
    case 'keyPath': {
      if (typeof auth.keyPath !== 'string' || auth.keyPath.trim() === '') {
        throw new AppError('INVALID_ARGUMENT', 'keyPath 不能为空');
      }
      const keyPath = expandHomePath(auth.keyPath.trim());
      let privateKey: Buffer;
      try {
        privateKey = fs.readFileSync(keyPath);
      } catch (error) {
        const code = (error as NodeJS.ErrnoException).code;
        throw new AppError('AUTH_FAILED', `无法读取私钥文件：${keyPath}`, {
          hint:
            code === 'ENOENT'
              ? '路径不存在；请确认服务进程所在机器与账号可访问该文件。'
              : '检查文件权限：服务进程的 OS 账号必须可读。',
        });
      }

      let passphrase: string | undefined;
      if (auth.passphraseEnv !== undefined && auth.passphraseEnv !== '') {
        if (!ENV_NAME.test(auth.passphraseEnv)) {
          throw new AppError('INVALID_ARGUMENT', 'passphraseEnv 的环境变量名不合法');
        }
        passphrase = requireEnvSecret(auth.passphraseEnv, env, '私钥口令');
      }

      return {
        authType: 'keyPath',
        ssh: { privateKey, ...(passphrase !== undefined ? { passphrase } : {}) },
      };
    }

    case 'agent': {
      const socket = env['SSH_AUTH_SOCK'];
      if (socket && socket !== '') {
        return { authType: 'agent', ssh: { agent: socket } };
      }
      if (process.platform === 'win32') {
        // Explicit SSH_AUTH_SOCK wins (checked above). Otherwise probe the
        // native OpenSSH agent pipe before falling back to Pageant.
        return {
          authType: 'agent',
          ssh: { agent: options.windowsOpenSshAgent === true ? OPENSSH_AGENT_PIPE : 'pageant' },
        };
      }
      throw new AppError('AUTH_FAILED', '未检测到 SSH Agent（SSH_AUTH_SOCK 未设置）', {
        hint: '先启动 ssh-agent 并加载密钥，或改用 keyPath 认证。服务不会静默回退到密码认证。',
      });
    }

    case 'password': {
      if (!config.enablePasswordAuth) {
        throw new AppError('AUTH_FAILED', '密码认证已被服务配置禁用', {
          hint: '设置 SSH_MCP_ENABLE_PASSWORD_AUTH=true 后重启服务，或改用 keyPath/agent。',
        });
      }
      const password = resolvePrefixedEnvSecret(auth.passwordEnv, config, env, 'passwordEnv', '密码');
      const allowKbd = auth.allowKeyboardInteractive !== false;
      return {
        authType: 'password',
        ssh: { password, ...(allowKbd ? { tryKeyboard: true } : {}) },
        ...(allowKbd ? { keyboardInteractivePassword: password } : {}),
      };
    }

    default: {
      const exhaustive: never = auth;
      throw new AppError('INVALID_ARGUMENT', `不支持的认证类型：${String((exhaustive as { type?: string }).type)}`);
    }
  }
}

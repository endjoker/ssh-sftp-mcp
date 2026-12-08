/**
 * 认证解析：工具参数里只允许“引用本机环境变量”，从不接受明文密码。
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
  | { type: 'password'; passwordEnv: string };

export interface ResolvedAuth {
  authType: 'keyPath' | 'agent' | 'password';
  /** 直接传给 ssh2 的认证字段。调用方用完即弃，不缓存、不记录。 */
  ssh: {
    privateKey?: Buffer;
    passphrase?: string;
    agent?: string;
    password?: string;
  };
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

function requireEnvSecret(envName: string, env: NodeJS.ProcessEnv, purpose: string): string {
  if (!ENV_NAME.test(envName)) {
    throw new AppError('INVALID_ARGUMENT', `${purpose} 的环境变量名不合法`);
  }
  const value = env[envName];
  if (value === undefined || value === '') {
    throw new AppError('AUTH_FAILED', `环境变量 ${envName} 未设置或为空`, {
      hint: '请在 MCP 客户端配置中把该变量注入服务进程环境，再重试。',
    });
  }
  return value;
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
      if (typeof auth.passwordEnv !== 'string' || auth.passwordEnv === '') {
        throw new AppError('INVALID_ARGUMENT', 'passwordEnv 不能为空');
      }
      if (!auth.passwordEnv.startsWith(config.passwordEnvPrefix)) {
        throw new AppError('INVALID_ARGUMENT', `passwordEnv 必须以 ${config.passwordEnvPrefix} 开头`, {
          hint: '该前缀限制避免把任意环境变量当作密码读取。',
        });
      }
      const password = requireEnvSecret(auth.passwordEnv, env, '密码');
      return { authType: 'password', ssh: { password } };
    }

    default: {
      const exhaustive: never = auth;
      throw new AppError('INVALID_ARGUMENT', `不支持的认证类型：${String((exhaustive as { type?: string }).type)}`);
    }
  }
}
#!/usr/bin/env node
/**
 * 入口：MCP stdio 生命周期。
 *
 * stdout 严格保留给 MCP 协议消息；所有诊断、配置错误与日志一律写 stderr。
 */

import { format } from 'node:util';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { loadConfig } from './config.js';
import { ConfigError } from './errors.js';
import { createLogger } from './logger.js';
import { SERVER_NAME, SERVER_VERSION, TARGET_PROTOCOL_VERSION, buildServer } from './server.js';

const HELP = `ssh-sftp-mcp ${SERVER_VERSION} — 独立 SSH/SFTP MCP 服务（stdio）

用法:
  ssh-sftp-mcp            以 MCP stdio 服务运行（由 MCP 客户端启动）
  ssh-sftp-mcp --version  输出版本
  ssh-sftp-mcp --help     输出本帮助

主要环境变量:
  SSH_MCP_KNOWN_HOSTS                 known_hosts 路径（默认 ~/.ssh/known_hosts；不可关闭校验）
  SSH_MCP_ENABLE_PASSWORD_AUTH        是否允许 passwordEnv 认证（默认 true）
  SSH_MCP_PASSWORD_ENV_PREFIX         允许的密码变量名前缀（默认 SSH_MCP_PASSWORD_）
  SSH_MCP_MAX_CONNECTIONS             最大并发 SSH 连接数（默认 8）
  SSH_MCP_MAX_ACTIVE_TRANSFERS        最大并发 SFTP 传输数（默认 2）
  SSH_MCP_MAX_CHANNELS_PER_CONNECTION 每连接最大活动通道数（默认 4）
  SSH_MCP_TRANSFER_TIMEOUT_MS         单次传输时限（默认 3600000）
  SSH_MCP_TRANSFER_RATE_LIMIT_BPS     传输限速，0 表示不限（默认 0）
  SSH_MCP_READ_TEXT_MAX_BYTES         sftp_read_text 单次上限（默认 262144）
  SSH_MCP_READ_TEXT_TIMEOUT_MS        sftp_read_text 总时限（默认 15000）
  SSH_MCP_BATCH_MAX_DURATION_MS       命令批次总时限（默认 600000）
  SSH_MCP_LOG_LEVEL                   debug/info/warn/error/silent（默认 warn）

安全提示: 该服务允许连接任意可达主机，并读写本机 OS 账号可访问的任意路径。
请以低权限专用账号运行，并只在可信的 MCP 会话中启用。
`;

/** 防止任何依赖用 console.log 污染协议通道。 */
function redirectConsoleToStderr(): void {
  const write = (...args: unknown[]): void => {
    try {
      process.stderr.write(`${format(...args)}\n`);
    } catch {
      // 忽略
    }
  };
  console.log = write;
  console.info = write;
  console.debug = write;
  console.warn = write;
}

async function main(): Promise<void> {
  const argv = process.argv.slice(2);
  if (argv.includes('--version') || argv.includes('-v')) {
    process.stdout.write(`${SERVER_VERSION}\n`);
    return;
  }
  if (argv.includes('--help') || argv.includes('-h')) {
    process.stdout.write(HELP);
    return;
  }

  redirectConsoleToStderr();

  let config;
  try {
    config = loadConfig();
  } catch (error) {
    const message = error instanceof ConfigError ? error.message : String(error);
    process.stderr.write(`配置错误: ${message}\n`);
    process.exitCode = 2;
    return;
  }

  const logger = createLogger(config.logLevel, { server: SERVER_NAME });
  const built = buildServer({ config, logger });
  const transport = new StdioServerTransport();

  let exiting = false;
  const shutdown = async (reason: string, exitCode = 0): Promise<void> => {
    if (exiting) return;
    exiting = true;
    // 兜底硬退出：防止异常状态下底层句柄/定时器卡住，导致孤儿进程滞留。
    const forceExit = setTimeout(() => process.exit(exitCode || 1), 5_000);
    forceExit.unref?.();
    logger.info('server.shutdown', { reason });
    try {
      await built.server.close();
    } catch {
      // 忽略
    }
    try {
      await built.shutdown();
    } catch {
      // 忽略
    }
    clearTimeout(forceExit);
    process.exit(exitCode);
  };

  process.on('SIGINT', () => void shutdown('SIGINT'));
  process.on('SIGTERM', () => void shutdown('SIGTERM'));
  process.stdin.on('end', () => void shutdown('stdin_end'));
  process.stdin.on('close', () => void shutdown('stdin_close'));
  process.on('unhandledRejection', (reason) => {
    logger.error('server.unhandled_rejection', { message: String(reason) });
  });
  process.on('uncaughtException', (error) => {
    logger.error('server.uncaught_exception', { message: error.message });
    void shutdown('uncaught_exception', 1);
  });

  await built.server.connect(transport);
  logger.info('server.ready', {
    version: SERVER_VERSION,
    protocolTarget: TARGET_PROTOCOL_VERSION,
    passwordAuth: config.enablePasswordAuth,
    maxConnections: config.maxConnections,
    maxActiveTransfers: config.maxActiveTransfers,
  });
}

void main().catch((error: unknown) => {
  process.stderr.write(`启动失败: ${error instanceof Error ? error.message : String(error)}\n`);
  process.exitCode = 1;
});
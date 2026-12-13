/**
 * 稳定错误码与工具错误映射。
 * 目标：错误文本可被调用方稳定判断，同时不泄露秘密与堆栈。
 */

export type ErrorCode =
  | 'INVALID_ARGUMENT'
  | 'HOST_KEY_NOT_TRUSTED'
  | 'AUTH_FAILED'
  | 'CONNECT_TIMEOUT'
  | 'INTERACTION_UNAVAILABLE'
  | 'CONNECT_REQUEST_NOT_FOUND'
  | 'CONNECTION_NOT_FOUND'
  | 'CONNECTION_LOST'
  | 'LIMIT_EXCEEDED'
  | 'EXEC_TIMEOUT'
  | 'OUTPUT_LIMIT'
  | 'TASK_NOT_FOUND'
  | 'SHELL_NOT_FOUND'
  | 'FILE_NOT_FOUND'
  | 'FILE_EXISTS'
  | 'LOCAL_IO_ERROR'
  | 'SFTP_UNSUPPORTED'
  | 'TRANSFER_FAILED'
  | 'SOURCE_CHANGED'
  | 'BATCH_NOT_FOUND'
  | 'COMMAND_RESULT_UNKNOWN'
  | 'RETRY_NOT_ALLOWED'
  | 'TRANSFER_NOT_FOUND'
  | 'TRANSFER_CANCELLED'
  | 'TRANSFER_TIMEOUT'
  | 'CANCEL_UNCONFIRMED'
  | 'ATOMIC_NO_OVERWRITE_UNSUPPORTED'
  | 'POLICY_DENIED'
  | 'CONFIG_ERROR'
  | 'INTERNAL_ERROR';

export interface AppErrorOptions {
  /** 仅供诊断的补充信息；不得包含秘密、命令全文或文件内容。 */
  details?: Record<string, unknown>;
  /** 建议调用方采取的下一步动作（简短、非命令式）。 */
  hint?: string;
  cause?: unknown;
}

export class AppError extends Error {
  readonly code: ErrorCode;
  readonly details?: Record<string, unknown>;
  readonly hint?: string;

  constructor(code: ErrorCode, message: string, options: AppErrorOptions = {}) {
    super(message);
    this.name = 'AppError';
    this.code = code;
    this.details = options.details;
    this.hint = options.hint;
    if (options.cause !== undefined) {
      // 保留原始错误链，但不把其内容放入对外消息。
      (this as { cause?: unknown }).cause = options.cause;
    }
  }
}

/** 配置错误：启动阶段使用，直接写 stderr 并以非零码退出。 */
export class ConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ConfigError';
  }
}

/**
 * Single source of truth for the string parser. A mapped type forces every
 * ErrorCode member to appear here, so adding a code cannot silently break
 * plain `Error('CODE: message')` handling.
 */
const KNOWN_CODES: Readonly<{ [K in ErrorCode]: true }> = {
  INVALID_ARGUMENT: true,
  HOST_KEY_NOT_TRUSTED: true,
  AUTH_FAILED: true,
  CONNECT_TIMEOUT: true,
  INTERACTION_UNAVAILABLE: true,
  CONNECT_REQUEST_NOT_FOUND: true,
  CONNECTION_NOT_FOUND: true,
  CONNECTION_LOST: true,
  LIMIT_EXCEEDED: true,
  EXEC_TIMEOUT: true,
  OUTPUT_LIMIT: true,
  TASK_NOT_FOUND: true,
  SHELL_NOT_FOUND: true,
  FILE_NOT_FOUND: true,
  FILE_EXISTS: true,
  LOCAL_IO_ERROR: true,
  SFTP_UNSUPPORTED: true,
  TRANSFER_FAILED: true,
  SOURCE_CHANGED: true,
  BATCH_NOT_FOUND: true,
  COMMAND_RESULT_UNKNOWN: true,
  RETRY_NOT_ALLOWED: true,
  TRANSFER_NOT_FOUND: true,
  TRANSFER_CANCELLED: true,
  TRANSFER_TIMEOUT: true,
  CANCEL_UNCONFIRMED: true,
  ATOMIC_NO_OVERWRITE_UNSUPPORTED: true,
  POLICY_DENIED: true,
  CONFIG_ERROR: true,
  INTERNAL_ERROR: true,
};

function isKnownCode(value: string): value is ErrorCode {
  return Object.hasOwn(KNOWN_CODES, value);
}

/**
 * 把任意抛出物归一为 { code, message }。
 * 未识别的错误一律 INTERNAL_ERROR，且只返回通用说明，避免把底层细节（可能含路径/主机）带出去。
 */
export function toToolError(error: unknown): { code: ErrorCode; message: string; hint?: string } {
  if (error instanceof AppError) {
    return { code: error.code, message: error.message, ...(error.hint ? { hint: error.hint } : {}) };
  }
  const raw = error instanceof Error ? error.message : String(error);
  const match = /^([A-Z][A-Z0-9_]+):\s*(.*)$/.exec(raw);
  if (match && isKnownCode(match[1] ?? '')) {
    return { code: match[1] as ErrorCode, message: match[2] ?? '' };
  }
  return { code: 'INTERNAL_ERROR', message: '内部错误；细节已写入服务端 stderr 日志。' };
}

/** 判断某个 SFTP 错误是否为“服务器不支持该扩展/操作”。 */
export function isSftpUnsupported(error: unknown): boolean {
  if (error === null || typeof error !== 'object') return false;
  const code = (error as { code?: unknown }).code;
  // SSH_FX_OP_UNSUPPORTED
  if (code === 8) return true;
  const message = String((error as { message?: unknown }).message ?? '');
  // ssh2 客户端在服务器未声明扩展时抛出 "Server does not support this extended request"
  return /unsupported|not supported|does not support|unknown extension/i.test(message);
}

/** 判断某个 SFTP 错误是否为“目标已存在”。 */
export function isSftpAlreadyExists(error: unknown): boolean {
  if (error === null || typeof error !== 'object') return false;
  const message = String((error as { message?: unknown }).message ?? '');
  const code = (error as { code?: unknown }).code;
  // SSH_FX_FAILURE 经常被服务器用来表示 EEXIST；结合文本判断。
  return code === 4 && /exist/i.test(message);
}

/** 判断某个 SFTP 错误是否为“文件/目录不存在”。 */
export function isSftpNoSuchFile(error: unknown): boolean {
  if (error === null || typeof error !== 'object') return false;
  const code = (error as { code?: unknown }).code;
  // SSH_FX_NO_SUCH_FILE
  return code === 2;
}

import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process';
import path from 'node:path';
import { AppError } from './errors.js';
import type { Logger } from './logger.js';
import { windowsPasswordDialogScript } from './windows-password-dialog.js';

export interface PromptTarget {
  host: string;
  port: number;
  username: string;
  fingerprint: string;
  known: boolean;
  knownHostsPath: string;
  mode: 'password_and_host' | 'host_confirm_only';
}

interface DialogResponse {
  password?: Buffer;
  remember: boolean;
}

export type CredentialPrompt = (
  target: PromptTarget,
  signal: AbortSignal,
  hostVerified: (expectedFingerprint: string) => void,
) => Promise<DialogResponse | undefined>;

const MAX_PRIVATE_OUTPUT = 65_536;
const MAX_DIAGNOSTIC_BYTES = 4096;

function unavailable(): AppError {
  return new AppError('INTERACTION_UNAVAILABLE', '无法打开 SSH-MCP 本机安全输入窗口', {
    hint: '请在当前 Windows 用户的桌面会话中启动本地 SSH-MCP。',
  });
}

export function readPasswordDialog(
  child: ChildProcessWithoutNullStreams, target: PromptTarget, signal: AbortSignal,
  hostVerified: (expectedFingerprint: string) => void, logger?: Logger,
): Promise<DialogResponse | undefined> {
  return new Promise((resolve, reject) => {
    let pending = Buffer.alloc(0);
    let received = 0;
    let response: DialogResponse | undefined;
    let failure: AppError | undefined;
    let verified = target.known;
    const diagnostic = Buffer.alloc(MAX_DIAGNOSTIC_BYTES);
    let diagnosticLength = 0;

    function discardInput(): void {
      pending.fill(0);
      pending = Buffer.alloc(0);
      response?.password?.fill(0);
      response = undefined;
    }
    const onAbort = (): void => {
      discardInput();
      child.kill();
    };
    function stopOnFailure(error: AppError): void {
      failure ??= error;
      discardInput();
      child.kill();
    }

    signal.addEventListener('abort', onAbort, { once: true });
    child.on('error', () => { failure ??= unavailable(); discardInput(); });
    child.stdin.on('error', () => stopOnFailure(unavailable()));
    child.stderr.on('data', (chunk: Buffer) => {
      diagnosticLength += chunk.copy(diagnostic, diagnosticLength);
      chunk.fill(0);
    });
    child.stdout.on('data', (chunk: Buffer) => {
      try {
        if (failure || signal.aborted) return;
        received += chunk.length;
        if (received > MAX_PRIVATE_OUTPUT) throw unavailable();
        const combined = Buffer.concat([pending, chunk]);
        pending.fill(0);
        try {
          let start = 0;
          for (let end = combined.indexOf(10, start); end !== -1; end = combined.indexOf(10, start)) {
            const message = JSON.parse(combined.toString('utf8', start, end)) as Record<string, unknown>;
            start = end + 1;
            if (response) throw unavailable();
            if (target.mode === 'host_confirm_only' && message['type'] === 'confirm_host' &&
                typeof message['remember'] === 'boolean') {
              if (message['fingerprint'] !== target.fingerprint) {
                throw new AppError('HOST_KEY_NOT_TRUSTED', '本机确认的主机指纹与探测结果不一致');
              }
              hostVerified(target.fingerprint);
              response = { remember: message['remember'] };
            } else if (target.mode === 'password_and_host' && message['type'] === 'verified' && !verified &&
                message['fingerprint'] === target.fingerprint) {
              hostVerified(target.fingerprint);
              verified = true;
            } else if (target.mode === 'password_and_host' && message['type'] === 'submit' && verified &&
                typeof message['password'] === 'string' && typeof message['remember'] === 'boolean') {
              response = { password: Buffer.from(message['password'], 'utf8'), remember: message['remember'] };
              message['password'] = '';
            } else {
              throw unavailable();
            }
          }
          pending = Buffer.from(combined.subarray(start));
        } finally {
          combined.fill(0);
        }
      } catch (error) {
        stopOnFailure(error instanceof AppError ? error : unavailable());
      } finally {
        chunk.fill(0);
      }
    });
    child.once('close', (exitCode, exitSignal) => {
      signal.removeEventListener('abort', onAbort);
      if (!signal.aborted && (exitCode !== 0 || pending.length > 0)) failure ??= unavailable();
      if (failure && !signal.aborted) {
        // PowerShell and endpoint security can emit arbitrary text. Record only fixed labels.
        const captured = diagnostic.toString('utf8', 0, diagnosticLength);
        const reason = /PSSecurityException|ConstrainedLanguage|UnauthorizedAccess|execution policy|blocked/i.test(captured)
          ? 'policy_or_access'
          : /Add-Type|TypeDefinition|COMPILER_ERRORS|CompilationErrors/i.test(captured) ? 'add_type' : 'unknown';
        logger?.warn('ssh.dialog.failed', { reason, exitCode, exitSignal, diagnosticBytes: diagnosticLength });
      }
      diagnostic.fill(0);
      if (failure || signal.aborted) {
        discardInput();
        if (signal.aborted) resolve(undefined);
        else reject(failure);
      } else {
        pending.fill(0);
        resolve(response);
      }
    });
    if (signal.aborted) onAbort();
  });
}

export function promptForPassword(logger: Logger): CredentialPrompt {
  return async (target, signal, hostVerified) => {
    if (signal.aborted) return;
    const windows = process.env['SystemRoot'];
    if (process.platform !== 'win32' || !windows || !path.isAbsolute(windows)) throw unavailable();
    const executable = path.join(windows, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
    const script = Buffer.from(windowsPasswordDialogScript, 'utf16le').toString('base64');
    const child = spawn(executable, ['-NoProfile', '-NonInteractive', '-STA', '-EncodedCommand', script], {
      windowsHide: true,
      stdio: ['pipe', 'pipe', 'pipe'],
      env: {
        SystemRoot: windows, windir: windows, USERPROFILE: process.env['USERPROFILE'],
        TEMP: process.env['TEMP'], TMP: process.env['TMP'],
      },
    });
    const result = readPasswordDialog(child, target, signal, hostVerified, logger);
    // These fields are public. The session password stays in the parent process.
    const { host, port, username, fingerprint, known, knownHostsPath, mode } = target;
    child.stdin.end(JSON.stringify({ host, port, username, fingerprint, known, knownHostsPath, mode, parentPid: process.pid }) + '\n', 'utf8');
    return result;
  };
}

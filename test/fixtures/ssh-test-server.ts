/**
 * 测试用 SSH/SFTP 服务端（仅用于集成测试，不是产品代码）。
 *
 * 设计目标：不安装系统 OpenSSH、不依赖 Docker/WSL，纯粹用 ssh2 起一个真实的
 * SSH 服务端，验证 MCP 工具层的连接、exec、长任务与 SFTP 流式传输。
 *
 * 注意：ssh2 服务端的 SFTP 实现不会声明 hardlink@openssh.com / posix-rename@openssh.com
 * 扩展，因此这里正好覆盖“扩展缺失时”的分支（默认上传会得到
 * ATOMIC_NO_OVERWRITE_UNSUPPORTED）。真实 OpenSSH 的扩展路径需在有 sshd 的环境验证。
 */

import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import net from 'node:net';
import type { Algorithms, AuthenticationType, ServerChannel } from 'ssh2';

// ssh2 是 CJS 且未被 Node 的 ESM 静态分析完整识别（Server/utils 不是命名导出），
// 这里用 createRequire 拿到完整模块并保留类型。
const require = createRequire(import.meta.url);
const ssh2 = require('ssh2') as typeof import('ssh2');
const { Server, utils } = ssh2;

const { OPEN_MODE, STATUS_CODE } = utils.sftp;

/** 从 PEM 私钥推导公钥类型与 blob，便于生成 known_hosts 行。 */
export function parsePublicBlob(privateKeyPem: string): { type: string; blob: Buffer } {
  const parsed = utils.parseKey(privateKeyPem);
  if (parsed instanceof Error) throw new Error(`密钥解析失败：${parsed.message}`);
  return { type: parsed.type, blob: parsed.getPublicSSH() };
}

export interface TestSshServerOptions {
  /** 接受任意 publickey（用于测试 keyPath 认证）。 */
  username?: string;
  password?: string;
  passwordEnabled?: boolean;
  listenPort?: number;
  onPasswordAttempt?: () => void;
  onConnection?: () => void;
  /** 命令前缀，便于测试区分。 */
  floodBytes?: number;
  lineCount?: number;
  readBehavior?: (filename: string) => 'stall' | 'corrupt' | undefined;
  closeWithoutReply?: (filename: string) => boolean;
  denyUnlink?: (filename: string) => boolean;
  renameWithoutReply?: (filename: string) => boolean;
  algorithms?: Algorithms;
  allowTcpForwarding?: boolean | 'deny';
  authMode?: 'default' | 'keyboard-interactive' | 'keyboard-interactive-otp' | 'keyboard-interactive-otp-lenient';
}

export interface TestSshServer {
  port: number;
  host: string;
  hostKeyType: string;
  hostKeyBlob: Buffer;
  /** 生成该服务端对应的 known_hosts 行。 */
  knownHostsLine(): string;
  /** SFTP operations observed by this server, for request-count assertions. */
  requests: string[];
  close(): Promise<void>;
}

interface HandleState {
  kind: 'file';
  filename: string;
  fd: number;
}

interface DirState {
  kind: 'dir';
  entries: Array<{ filename: string; longname: string; attrs: Record<string, unknown> }>;
  sent: boolean;
}

type Handle = HandleState | DirState;

interface ServerSftp extends EventEmitter {
  status(reqid: number, code: number, message?: string): void;
  handle(reqid: number, handle: Buffer): void;
  data(reqid: number, data: Buffer): void;
  name(reqid: number, names: Array<Record<string, unknown>>): void;
  attrs(reqid: number, attrs: Record<string, unknown>): void;
}

function toAttrs(stats: fs.Stats): Record<string, unknown> {
  return {
    mode: stats.mode,
    uid: stats.uid,
    gid: stats.gid,
    size: stats.size,
    atime: Math.floor(stats.atimeMs / 1000),
    mtime: Math.floor(stats.mtimeMs / 1000),
  };
}

function errorCode(error: unknown): number {
  const code = (error as NodeJS.ErrnoException).code;
  if (code === 'ENOENT') return STATUS_CODE.NO_SUCH_FILE;
  if (code === 'EACCES' || code === 'EPERM') return STATUS_CODE.PERMISSION_DENIED;
  return STATUS_CODE.FAILURE;
}

function errorMessage(error: unknown): string {
  const code = (error as NodeJS.ErrnoException).code;
  if (code === 'EEXIST') return 'File exists';
  if (code === 'ENOENT') return 'No such file';
  if (code === 'EACCES' || code === 'EPERM') return 'Permission denied';
  return 'Failure';
}

function flagsToNodeFlags(flags: number): string {
  const wantsWrite = (flags & OPEN_MODE.WRITE) !== 0 || (flags & OPEN_MODE.APPEND) !== 0;
  if (!wantsWrite) return 'r';
  if ((flags & OPEN_MODE.EXCL) !== 0) return 'wx';
  if ((flags & OPEN_MODE.APPEND) !== 0) return 'a';
  if ((flags & OPEN_MODE.TRUNC) !== 0) return 'w';
  return 'r+';
}

export function startTestSshServer(options: TestSshServerOptions = {}): Promise<TestSshServer> {
  const username = options.username ?? 'tester';
  const password = options.password ?? 'test-password';
  const passwordEnabled = options.passwordEnabled ?? true;
  const authMethods: AuthenticationType[] = passwordEnabled ? ['password', 'publickey'] : ['publickey'];
  const floodBytes = options.floodBytes ?? 2 * 1024 * 1024;
  const lineCount = options.lineCount ?? 300;

  const { privateKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
    publicKeyEncoding: { type: 'spki', format: 'pem' },
  });
  const parsedHostKey = utils.parseKey(privateKey);
  if (parsedHostKey instanceof Error) {
    throw new Error(`测试主机密钥解析失败：${parsedHostKey.message}`);
  }
  const hostKeyBlob = parsedHostKey.getPublicSSH();
  const hostKeyType = parsedHostKey.type;

  const requests: string[] = [];
  const record = (operation: string): void => {
    requests.push(operation);
  };
  const sockets = new Set<unknown>();
  // 服务器端可能仍持有定时器（例如 test:slow），关闭时必须清理，否则测试进程不退出。
  const timers = new Set<NodeJS.Timeout>();
  const clearAllTimers = (): void => {
    for (const timer of timers) clearInterval(timer);
    timers.clear();
  };

  const server = new Server({
    hostKeys: [privateKey],
    ...(options.algorithms ? { algorithms: options.algorithms } : {}),
  }, (client) => {
    options.onConnection?.();
    // 忽略连接层错误，避免测试进程出现未捕获异常。
    client.on('error', () => undefined);

    client.on('authentication', (ctx) => {
      if (ctx.method === 'password') options.onPasswordAttempt?.();
      if (
        options.authMode === 'keyboard-interactive' ||
        options.authMode === 'keyboard-interactive-otp' ||
        options.authMode === 'keyboard-interactive-otp-lenient'
      ) {
        if (ctx.method !== 'keyboard-interactive') {
          ctx.reject(['keyboard-interactive']);
          return;
        }
        ctx.prompt([{ prompt: 'Password: ', echo: false }], (answers) => {
          if (ctx.username !== username || answers[0] !== password) {
            ctx.reject(['keyboard-interactive']);
            return;
          }
          if (options.authMode === 'keyboard-interactive-otp' || options.authMode === 'keyboard-interactive-otp-lenient') {
            ctx.prompt([{ prompt: 'Verification OTP code: ', echo: false }], (otpAnswers) => {
              // lenient 模式故意接受空应答，验证客户端是否强制终止握手而非静默放行。
              if (options.authMode === 'keyboard-interactive-otp-lenient' || otpAnswers[0] === '654321') ctx.accept();
              else ctx.reject(['keyboard-interactive']);
            });
            return;
          }
          ctx.accept();
        });
        return;
      }
      if (ctx.username !== username) {
        ctx.reject(authMethods);
        return;
      }
      if (passwordEnabled && ctx.method === 'password' && ctx.password === password) {
        ctx.accept();
        return;
      }
      if (ctx.method === 'publickey') {
        ctx.accept();
        return;
      }
      ctx.reject(authMethods);
    });

    client.on('ready', () => {
      if (options.allowTcpForwarding !== 'deny') {
        client.on('tcpip', (accept, reject, info) => {
          const outbound = net.createConnection({ host: info.destIP, port: info.destPort });
          sockets.add(outbound);
          let settled = false;
          outbound.once('connect', () => {
            if (settled) return;
            settled = true;
            const channel = accept();
            channel.on('error', () => outbound.destroy());
            outbound.on('error', () => channel.destroy());
            channel.on('close', () => outbound.destroy());
            outbound.on('close', () => {
              sockets.delete(outbound);
              channel.destroy();
            });
            channel.pipe(outbound);
            outbound.pipe(channel);
          });
          outbound.once('error', () => {
            sockets.delete(outbound);
            if (!settled) {
              settled = true;
              reject();
            }
          });
        });
      }

      client.on('session', (accept) => {
        const session = accept();

        session.on('exec', (acceptExec, _reject, info) => {
          const command = (info.command ?? '').trim();
          if (command === 'test:unacked') {
            client.end();
            return;
          }
          if (command === 'test:exec-hang') {
            // Never acknowledge the exec request: the client must time out its
            // channel-open wait and reclaim the channel slot.
            return;
          }
          const stream: ServerChannel = acceptExec();
          let timer: NodeJS.Timeout | undefined;
          let closed = false;

          stream.on('close', () => {
            closed = true;
            if (timer) {
              clearTimeout(timer);
              timers.delete(timer);
            }
            timer = undefined;
          });

          const finish = (code: number): void => {
            if (closed) return;
            stream.exit(code);
            stream.end();
          };

          switch (command) {
            case 'test:no-exit-status':
              stream.end('partial-output\n');
              break;
            case 'test:echo':
              stream.write('hello-from-remote\n');
              finish(0);
              break;
            case 'test:stderr':
              stream.stderr.write('warn-line\n');
              stream.write('ok\n');
              finish(0);
              break;
            case 'test:stdout-then-stderr':
              stream.write('stdout-first-'.repeat(100));
              timer = setTimeout(() => {
                timers.delete(timer!);
                timer = undefined;
                if (closed) return;
                stream.stderr.write('late-stderr-output\n');
                finish(0);
              }, 300);
              timers.add(timer);
              break;
            case 'test:exit3':
              stream.write('about-to-fail\n');
              finish(3);
              break;
            case 'test:cat-stdin': {
              const chunks: Buffer[] = [];
              stream.on('data', (chunk: Buffer) => chunks.push(chunk));
              stream.on('end', () => {
                stream.write(Buffer.concat(chunks));
                finish(0);
              });
              break;
            }
            case 'test:flood': {
              const chunk = Buffer.alloc(64 * 1024, 0x61);
              let written = 0;
              timer = setInterval(() => {
                if (closed) return;
                stream.write(chunk);
                written += chunk.length;
                if (written >= floodBytes) {
                  if (timer) {
                    clearInterval(timer);
                    timers.delete(timer);
                  }
                  timer = undefined;
                  finish(0);
                }
              }, 1);
              timers.add(timer);
              break;
            }
            case 'test:lines': {
              const lines = Array.from({ length: lineCount }, (_value, index) => `line-${index + 1}\n`).join('');
              stream.write(lines);
              finish(0);
              break;
            }
            case 'test:slow':
              // 故意不退出；客户端关闭通道或服务端关闭时清理定时器。
              timer = setInterval(() => {
                if (closed) return;
                stream.write('tick\n');
              }, 500);
              timers.add(timer);
              break;
            default:
              stream.stderr.write(`unsupported test command: ${command}\n`);
              finish(127);
              break;
          }
        });

        session.on('pty', (acceptPty) => {
          acceptPty?.();
        });

        session.on('shell', (acceptShell) => {
          const stream: ServerChannel = acceptShell();
          let stage: 'menu' | 'secpass' | 'shell' = 'menu';
          let lineBuf = '';
          let closed = false;
          stream.on('close', () => { closed = true; });
          const emitPrompt = () => {
            if (closed) return;
            // 故意拆分 ANSI 颜色前缀与后续字节，验证跨 chunk 转义清洗
            stream.write('\x1b[2J\x1b[H\x1b[3');
            setTimeout(() => {
              if (closed) return;
              stream.write('2m=== iFORT Bastion Menu ===\x1b[0m\r\n1) prod-db-01\r\n2) app-web-02\r\nSelect host> ');
            }, 10);
          };
          emitPrompt();

          stream.on('data', (chunk: Buffer) => {
            lineBuf += chunk.toString('utf8');
            const lines = lineBuf.split(/\r\n|\r|\n/);
            lineBuf = lines.pop() ?? '';
            for (const raw of lines) {
              const line = raw.trim();
              if (stage === 'menu') {
                if (line === '1') {
                  stage = 'secpass';
                  stream.write('\r\nSecondary Password: ');
                } else {
                  stream.write(`\r\nUnknown selection: ${line}\r\nSelect host> `);
                }
              } else if (stage === 'secpass') {
                if (line === password) {
                  stage = 'shell';
                  stream.write('\r\n\x1b[36mConnected to prod-db-01\x1b[0m\r\nops@prod-db-01:~$ ');
                } else {
                  stream.write('\r\nAuth denied\r\nSecondary Password: ');
                }
              } else if (line === 'exit') {
                stream.write('\r\nlogout\r\n');
                stream.exit(0);
                stream.end();
              } else if (line === 'uname -a') {
                stream.write('\r\nLinux prod-db-01 6.8.0\r\nops@prod-db-01:~$ ');
              } else {
                stream.write(`\r\necho:${line}\r\nops@prod-db-01:~$ `);
              }
            }
          });
          stream.on('end', () => {
            if (!closed) {
              stream.exit(0);
              stream.end();
            }
          });
        });

        session.on('sftp', (acceptSftp) => {
          const sftp = acceptSftp() as unknown as ServerSftp;
          const handles = new Map<number, Handle>();
          let nextHandle = 1;
          let closed = false;
          sftp.once('close', () => {
            closed = true;
            for (const handle of handles.values()) {
              if (handle.kind === 'file') fs.close(handle.fd, () => undefined);
            }
            handles.clear();
          });

          const addHandle = (state: Handle): Buffer => {
            const id = nextHandle;
            nextHandle += 1;
            handles.set(id, state);
            const buffer = Buffer.alloc(4);
            buffer.writeUInt32BE(id, 0);
            return buffer;
          };

          const getHandle = (buffer: Buffer): Handle | undefined => {
            if (!Buffer.isBuffer(buffer) || buffer.length !== 4) return undefined;
            return handles.get(buffer.readUInt32BE(0));
          };

          const toFsPath = (target: string): string =>
            process.platform === 'win32' && /^\/[A-Za-z]:\//.test(target) ? target.slice(1) : target;

          sftp.on('OPEN', (reqid: number, filename: string, flags: number) => {
            record('open');
            const nodeFlags = flagsToNodeFlags(flags);
            const fsPath = toFsPath(filename);
            fs.open(fsPath, nodeFlags, 0o600, (error, fd) => {
              if (error) {
                sftp.status(reqid, errorCode(error), errorMessage(error));
                return;
              }
              if (closed) { fs.close(fd, () => undefined); return; }
              sftp.handle(reqid, addHandle({ kind: 'file', fd, filename }));
            });
          });

          sftp.on('READ', (reqid: number, handle: Buffer, offset: number, length: number) => {
            record('read');
            const state = getHandle(handle);
            if (!state || state.kind !== 'file') {
              sftp.status(reqid, STATUS_CODE.FAILURE, 'Invalid handle');
              return;
            }
            const behavior = options.readBehavior?.(state.filename);
            if (behavior === 'stall') return;
            const buffer = Buffer.alloc(length);
            fs.read(state.fd, buffer, 0, length, offset, (error, bytesRead) => {
              if (error) {
                sftp.status(reqid, errorCode(error), errorMessage(error));
                return;
              }
              if (bytesRead === 0) {
                sftp.status(reqid, STATUS_CODE.EOF);
                return;
              }
              if (behavior === 'corrupt') buffer[0] = buffer[0]! ^ 1;
              sftp.data(reqid, buffer.subarray(0, bytesRead));
            });
          });

          sftp.on('WRITE', (reqid: number, handle: Buffer, offset: number, data: Buffer) => {
            const state = getHandle(handle);
            if (!state || state.kind !== 'file') {
              sftp.status(reqid, STATUS_CODE.FAILURE, 'Invalid handle');
              return;
            }
            fs.write(state.fd, data, 0, data.length, offset, (error) => {
              if (error) {
                sftp.status(reqid, errorCode(error), errorMessage(error));
                return;
              }
              sftp.status(reqid, STATUS_CODE.OK);
            });
          });

          sftp.on('CLOSE', (reqid: number, handle: Buffer) => {
            const state = getHandle(handle);
            if (state && state.kind === 'file') {
              if (options.closeWithoutReply?.(state.filename)) return;
              fs.close(state.fd, () => undefined);
            }
            handles.delete(handle.readUInt32BE(0));
            sftp.status(reqid, STATUS_CODE.OK);
          });

          sftp.on('FSTAT', (reqid: number, handle: Buffer) => {
            const state = getHandle(handle);
            if (!state || state.kind !== 'file') {
              sftp.status(reqid, STATUS_CODE.FAILURE, 'Invalid handle');
              return;
            }
            fs.fstat(state.fd, (error, stats) => {
              if (error) sftp.status(reqid, errorCode(error), errorMessage(error));
              else sftp.attrs(reqid, toAttrs(stats));
            });
          });

          sftp.on('STAT', (reqid: number, target: string) => {
            record('stat');
            fs.stat(toFsPath(target), (error, stats) => {
              if (error) sftp.status(reqid, errorCode(error), errorMessage(error));
              else sftp.attrs(reqid, toAttrs(stats));
            });
          });

          sftp.on('LSTAT', (reqid: number, target: string) => {
            record('lstat');
            fs.lstat(toFsPath(target), (error, stats) => {
              if (error) sftp.status(reqid, errorCode(error), errorMessage(error));
              else sftp.attrs(reqid, toAttrs(stats));
            });
          });

          sftp.on('SETSTAT', (reqid: number) => {
            sftp.status(reqid, STATUS_CODE.OK);
          });

          sftp.on('FSETSTAT', (reqid: number) => {
            sftp.status(reqid, STATUS_CODE.OK);
          });

          sftp.on('REALPATH', (reqid: number, target: string) => {
            fs.realpath(toFsPath(target), (error, resolved) => {
              if (error) {
                sftp.status(reqid, errorCode(error), errorMessage(error));
                return;
              }
              let normalized = resolved.replaceAll('\\', '/');
              if (/^[A-Za-z]:\//.test(normalized)) normalized = `/${normalized}`;
              sftp.name(reqid, [{ filename: normalized, longname: normalized, attrs: {} }]);
            });
          });

          sftp.on('OPENDIR', (reqid: number, target: string) => {
            record('opendir');
            const fsDir = toFsPath(target);
            fs.readdir(fsDir, (error, names) => {
              if (error) {
                sftp.status(reqid, errorCode(error), errorMessage(error));
                return;
              }
              const entries = names.map((name) => {
                const full = `${fsDir.replace(/\/$/, '')}/${name}`;
                let attrs: Record<string, unknown> = {};
                try {
                  attrs = toAttrs(fs.lstatSync(full));
                } catch {
                  attrs = {};
                }
                return { filename: name, longname: name, attrs };
              });
              sftp.handle(reqid, addHandle({ kind: 'dir', entries, sent: false }));
            });
          });

          sftp.on('READDIR', (reqid: number, handle: Buffer) => {
            record('readdir');
            const state = getHandle(handle);
            if (!state || state.kind !== 'dir') {
              sftp.status(reqid, STATUS_CODE.FAILURE, 'Invalid handle');
              return;
            }
            if (state.sent) {
              sftp.status(reqid, STATUS_CODE.EOF);
              return;
            }
            state.sent = true;
            sftp.name(reqid, state.entries);
          });

          sftp.on('REMOVE', (reqid: number, target: string) => {
            record('unlink');
            if (options.denyUnlink?.(target)) {
              sftp.status(reqid, STATUS_CODE.PERMISSION_DENIED);
              return;
            }
            fs.unlink(toFsPath(target), (error) => {
              if (error) sftp.status(reqid, errorCode(error), errorMessage(error));
              else sftp.status(reqid, STATUS_CODE.OK);
            });
          });

          sftp.on('RENAME', (reqid: number, oldPath: string, newPath: string) => {
            record('rename');
            fs.rename(toFsPath(oldPath), toFsPath(newPath), (error) => {
              if (error) sftp.status(reqid, errorCode(error), errorMessage(error));
              else if (!options.renameWithoutReply?.(newPath)) sftp.status(reqid, STATUS_CODE.OK);
            });
          });

          sftp.on('MKDIR', (reqid: number, target: string) => {
            record('mkdir');
            fs.mkdir(toFsPath(target), (error) => {
              if (error) sftp.status(reqid, errorCode(error), errorMessage(error));
              else sftp.status(reqid, STATUS_CODE.OK);
            });
          });

          sftp.on('RMDIR', (reqid: number, target: string) => {
            fs.rmdir(toFsPath(target), (error) => {
              if (error) sftp.status(reqid, errorCode(error), errorMessage(error));
              else sftp.status(reqid, STATUS_CODE.OK);
            });
          });

          sftp.on('READLINK', (reqid: number, target: string) => {
            fs.readlink(toFsPath(target), (error, resolved) => {
              if (error) {
                sftp.status(reqid, errorCode(error), errorMessage(error));
                return;
              }
              sftp.name(reqid, [{ filename: resolved, longname: resolved, attrs: {} }]);
            });
          });

          sftp.on('SYMLINK', (reqid: number, target: string, linkPath: string) => {
            fs.symlink(toFsPath(target), toFsPath(linkPath), (error) => {
              if (error) sftp.status(reqid, errorCode(error), errorMessage(error));
              else sftp.status(reqid, STATUS_CODE.OK);
            });
          });
        });
      });
    });
  });

  server.on('connection', (socket) => {
    sockets.add(socket);
    socket.on('close', () => sockets.delete(socket));
  });

  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(options.listenPort ?? 0, '127.0.0.1', () => {
      const address = server.address();
      if (address === null || typeof address === 'string') {
        reject(new Error('无法获取测试服务端端口'));
        return;
      }
      resolve({
        port: address.port,
        host: '127.0.0.1',
        hostKeyType,
        hostKeyBlob,
        knownHostsLine: () =>
          `[127.0.0.1]:${address.port} ${hostKeyType} ${hostKeyBlob.toString('base64')}`,
        requests,
        close: async () => {
          clearAllTimers();
          for (const socket of sockets) {
            const closable = socket as { destroy?: () => void; end?: () => void };
            if (typeof closable.destroy === 'function') closable.destroy();
            else if (typeof closable.end === 'function') closable.end();
          }
          await new Promise<void>((done) => server.close(() => done()));
        },
      });
    });
  });
}

/** 生成测试用客户端私钥（PKCS#1 PEM，ssh2 可直接解析）。 */
export function createClientKeyPair(): { privateKeyPem: string; publicKeyBlob: Buffer } {
  const { privateKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
    publicKeyEncoding: { type: 'spki', format: 'pem' },
  });
  const parsed = utils.parseKey(privateKey);
  if (parsed instanceof Error) throw new Error(`客户端测试密钥解析失败：${parsed.message}`);
  return { privateKeyPem: privateKey, publicKeyBlob: parsed.getPublicSSH() };
}

import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { SFTPWrapper } from 'ssh2';
import { AppError } from '../../src/errors.js';
import { publishRemoteFile } from '../../src/sftp.js';

type Callback = (error?: Error | null) => void;

interface StubSftp {
  ext_openssh_hardlink(from: string, to: string, callback: Callback): void;
  ext_openssh_rename(from: string, to: string, callback: Callback): void;
  rename(from: string, to: string, callback: Callback): void;
  unlink(path: string, callback: Callback): void;
}

function unsupported(): Error {
  // 与 ssh2 客户端在服务器未声明扩展时的行为一致：同步抛出。
  return new Error('Server does not support this extended request');
}

function makeStub(overrides: Partial<StubSftp> = {}): { sftp: SFTPWrapper; calls: string[] } {
  const calls: string[] = [];
  const stub: StubSftp = {
    ext_openssh_hardlink: (_from, _to, callback) => {
      calls.push('hardlink');
      callback(null);
    },
    ext_openssh_rename: (_from, _to, callback) => {
      calls.push('posix-rename');
      callback(null);
    },
    rename: (_from, _to, callback) => {
      calls.push('rename');
      callback(null);
    },
    unlink: (target, callback) => {
      calls.push(`unlink:${target}`);
      callback(null);
    },
    ...overrides,
  };
  return { sftp: stub as unknown as SFTPWrapper, calls };
}

test('overwrite=false：hardlink 成功 → 原子不覆盖，并清理临时文件', async () => {
  const { sftp, calls } = makeStub();
  const result = await publishRemoteFile(sftp, '/tmp/.a.part', '/tmp/a', false);
  assert.deepEqual(result, { atomicPublish: true, overwritten: false });
  assert.deepEqual(calls, ['hardlink', 'unlink:/tmp/.a.part']);
});

test('overwrite=false：目标已存在 → FILE_EXISTS，且不清理已发布内容', async () => {
  const { sftp } = makeStub({
    ext_openssh_hardlink: (_from, _to, callback) => {
      const error = new Error('File exists') as Error & { code?: number };
      error.code = 4; // SSH_FX_FAILURE
      callback(error);
    },
  });
  await assert.rejects(
    () => publishRemoteFile(sftp, '/tmp/.a.part', '/tmp/a', false),
    (error: unknown) => error instanceof AppError && error.code === 'FILE_EXISTS',
  );
});

test('overwrite=false：扩展不支持 → ATOMIC_NO_OVERWRITE_UNSUPPORTED，绝不降级覆盖', async () => {
  const { sftp, calls } = makeStub({
    ext_openssh_hardlink: () => {
      throw unsupported();
    },
  });
  await assert.rejects(
    () => publishRemoteFile(sftp, '/tmp/.a.part', '/tmp/a', false),
    (error: unknown) =>
      error instanceof AppError && error.code === 'ATOMIC_NO_OVERWRITE_UNSUPPORTED',
  );
  // 不得尝试 rename 之类可能覆盖目标的降级路径
  assert.deepEqual(calls, []);
});

test('overwrite=false：SSH_FX_OP_UNSUPPORTED 状态码同样按不支持处理', async () => {
  const { sftp } = makeStub({
    ext_openssh_hardlink: (_from, _to, callback) => {
      const error = new Error('Operation unsupported') as Error & { code?: number };
      error.code = 8;
      callback(error);
    },
  });
  await assert.rejects(
    () => publishRemoteFile(sftp, '/tmp/.a.part', '/tmp/a', false),
    (error: unknown) =>
      error instanceof AppError && error.code === 'ATOMIC_NO_OVERWRITE_UNSUPPORTED',
  );
});

test('overwrite=true：posix-rename 可用时报告原子替换', async () => {
  const { sftp, calls } = makeStub();
  const result = await publishRemoteFile(sftp, '/tmp/.a.part', '/tmp/a', true);
  assert.deepEqual(result, { atomicPublish: true, overwritten: true });
  assert.deepEqual(calls, ['posix-rename']);
});

test('overwrite=true：无 posix-rename 时退化为 rename 并如实报告非原子', async () => {
  const { sftp, calls } = makeStub({
    ext_openssh_rename: () => {
      throw unsupported();
    },
  });
  const result = await publishRemoteFile(sftp, '/tmp/.a.part', '/tmp/a', true);
  assert.deepEqual(result, { atomicPublish: false, overwritten: true });
  assert.deepEqual(calls, ['rename']);
});
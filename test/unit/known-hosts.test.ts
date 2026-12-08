import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { test } from 'node:test';
import {
  fingerprintOf,
  keyTypeOf,
  preferredHostKeyAlgorithms,
  verifyHostKey,
  verdictToError,
} from '../../src/known-hosts.js';

function keyBlob(type = 'ssh-ed25519', seed = 7): Buffer {
  const typeBuf = Buffer.from(type, 'ascii');
  const length = Buffer.alloc(4);
  length.writeUInt32BE(typeBuf.length, 0);
  return Buffer.concat([length, typeBuf, Buffer.alloc(32, seed)]);
}

function line(hosts: string, blob: Buffer, marker?: string): string {
  return `${marker ? `${marker} ` : ''}${hosts} ${keyTypeOf(blob)} ${blob.toString('base64')}`;
}

test('keyTypeOf / fingerprintOf 生成 OpenSSH 风格值', () => {
  const blob = keyBlob();
  assert.equal(keyTypeOf(blob), 'ssh-ed25519');
  const fingerprint = fingerprintOf(blob);
  assert.match(fingerprint, /^SHA256:[A-Za-z0-9+/]+$/);
  assert.equal(fingerprint.endsWith('='), false);
});

test('明文条目匹配成功', () => {
  const blob = keyBlob();
  const verdict = verifyHostKey(line('example.com', blob), 'example.com', 22, blob);
  assert.equal(verdict.result, 'match');
});

test('密钥不一致被识别为变更', () => {
  const stored = keyBlob('ssh-ed25519', 1);
  const offered = keyBlob('ssh-ed25519', 2);
  const verdict = verifyHostKey(line('example.com', stored), 'example.com', 22, offered);
  assert.equal(verdict.result, 'key-mismatch');
});

test('未知主机不匹配（fail closed）', () => {
  const blob = keyBlob();
  const verdict = verifyHostKey(line('other.example.com', blob), 'example.com', 22, blob);
  assert.equal(verdict.result, 'unknown');
  assert.equal(verdictToError(verdict, 'example.com', 22, '/tmp/known_hosts').code, 'HOST_KEY_NOT_TRUSTED');
});

test('非 22 端口只匹配 [host]:port，不回落裸主机名', () => {
  const blob = keyBlob();
  const bare = line('example.com', blob);
  assert.equal(verifyHostKey(bare, 'example.com', 2222, blob).result, 'unknown');

  const withPort = line('[example.com]:2222', blob);
  assert.equal(verifyHostKey(withPort, 'example.com', 2222, blob).result, 'match');
  // 同一份文件在 22 端口下也不应命中带端口的条目
  assert.equal(verifyHostKey(withPort, 'example.com', 22, blob).result, 'unknown');
});

test('hashed host 条目可匹配', () => {
  const blob = keyBlob();
  const salt = crypto.randomBytes(20);
  const digest = crypto.createHmac('sha1', salt).update('example.com').digest('base64');
  const hashed = `|1|${salt.toString('base64')}|${digest} ${keyTypeOf(blob)} ${blob.toString('base64')}`;
  assert.equal(verifyHostKey(hashed, 'example.com', 22, blob).result, 'match');
  assert.equal(verifyHostKey(hashed, 'other.example.com', 22, blob).result, 'unknown');
});

test('通配符与否定模式', () => {
  const blob = keyBlob();
  const wildcard = line('*.example.com', blob);
  assert.equal(verifyHostKey(wildcard, 'a.example.com', 22, blob).result, 'match');
  assert.equal(verifyHostKey(wildcard, 'example.com', 22, blob).result, 'unknown');

  const negated = line('*.example.com,!bad.example.com', blob);
  assert.equal(verifyHostKey(negated, 'ok.example.com', 22, blob).result, 'match');
  assert.equal(verifyHostKey(negated, 'bad.example.com', 22, blob).result, 'unknown');
});

test('@revoked 条目直接拒绝', () => {
  const blob = keyBlob();
  const verdict = verifyHostKey(line('example.com', blob, '@revoked'), 'example.com', 22, blob);
  assert.equal(verdict.result, 'revoked');
  assert.equal(verdictToError(verdict, 'example.com', 22, 'kh').code, 'HOST_KEY_NOT_TRUSTED');
});

test('@revoked 优先于同主机普通信任记录，不受条目顺序影响', () => {
  const blob = keyBlob();
  const trusted = line('example.com', blob);
  const revoked = line('example.com', blob, '@revoked');

  assert.equal(verifyHostKey(`${trusted}\n${revoked}`, 'example.com', 22, blob).result, 'revoked');
  assert.equal(verifyHostKey(`${revoked}\n${trusted}`, 'example.com', 22, blob).result, 'revoked');
});

test('@cert-authority 在首版按不支持处理', () => {
  const blob = keyBlob();
  const verdict = verifyHostKey(line('example.com', blob, '@cert-authority'), 'example.com', 22, blob);
  assert.equal(verdict.result, 'ca-unsupported');
});

test('注释与空行被忽略', () => {
  const blob = keyBlob();
  const content = `# comment\n\n${line('example.com', blob)}\n`;
  assert.equal(verifyHostKey(content, 'example.com', 22, blob).result, 'match');
});

test('主机密钥算法偏好：ssh-rsa 记录映射为 rsa-sha2，且跳过 revoked 条目', () => {
  const rsa = keyBlob('ssh-rsa');
  const ed = keyBlob('ssh-ed25519', 9);
  const content = [
    line('example.com', rsa, '@revoked'),
    line('example.com', rsa),
    line('example.com', ed),
  ].join('\n');
  assert.deepEqual(preferredHostKeyAlgorithms(content, 'example.com', 22), [
    'rsa-sha2-512', 'rsa-sha2-256', 'ssh-ed25519',
  ]);
});

test('主机密钥算法偏好遵守端口匹配且不产生 ssh-rsa', () => {
  const rsa = keyBlob('ssh-rsa');
  const content = line('[example.com]:2222', rsa);
  assert.deepEqual(preferredHostKeyAlgorithms(content, 'example.com', 2222), ['rsa-sha2-512', 'rsa-sha2-256']);
  assert.deepEqual(preferredHostKeyAlgorithms(content, 'example.com', 22), []);
});

test('拒连错误展示对端指纹并标注待核验', () => {
  const stored = keyBlob('ssh-ed25519', 1);
  const offered = keyBlob('ssh-ed25519', 2);
  const verdict = verifyHostKey(line('example.com', stored), 'example.com', 22, offered);
  const error = verdictToError(verdict, 'example.com', 22, '/tmp/known_hosts', fingerprintOf(offered));
  assert.match(error.message, /SHA256:/);
  assert.match(error.message, /待独立核验/);
  assert.equal(error.details?.['serverFingerprint'], fingerprintOf(offered));
});
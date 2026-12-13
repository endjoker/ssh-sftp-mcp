/**
 * OpenSSH 客户端配置（~/.ssh/config）轻量只读解析器。
 *
 * 设计约束：
 * - 遵循 OpenSSH“首次匹配优先”原则，只提取连接参数：HostName / Port / User / IdentityFile。
 * - 支持顶层（首个 Host/Match 块之前）全局默认指令。
 * - 显式忽略 StrictHostKeyChecking / UserKnownHostsFile 等弱化安全配置，
 *   始终保持 known_hosts fail-closed 校验。
 * - 支持 *、? 通配符与 !否定模式，跨 Windows 与 Linux/WSL 展开 ~ 路径及 %h/%p/%r/%n/%%。
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { expandHomePath } from './safe-path.js';

export interface SshConfigEntry {
  alias: string;
  hostName?: string;
  port?: number;
  user?: string;
  identityFiles: string[];
}

export interface SshConfigAliasInfo {
  alias: string;
  hostName?: string;
  port?: number;
  user?: string;
  hasIdentityFile?: boolean;
}

interface HostBlock {
  /** 是否为首个 Host/Match 块之前的顶层全局块（对所有目标生效）。 */
  global?: boolean;
  patterns: string[];
  hostName?: string;
  port?: number;
  user?: string;
  identityFiles: string[];
}

export function defaultSshConfigPath(): string {
  return path.join(os.homedir(), '.ssh', 'config');
}

function wildcardToRegExp(pattern: string): RegExp {
  const escaped = pattern.replace(/[.+^${}()|[\]\\]/g, '\\$&').replaceAll('*', '.*').replaceAll('?', '.');
  return new RegExp(`^${escaped}$`, 'i');
}

function matchesHostPatterns(target: string, patterns: readonly string[]): boolean {
  let matchedPositive = false;
  for (const raw of patterns) {
    if (raw === '') continue;
    if (raw.startsWith('!')) {
      const neg = raw.slice(1);
      if (neg !== '' && wildcardToRegExp(neg).test(target)) return false;
    } else if (wildcardToRegExp(raw).test(target)) {
      matchedPositive = true;
    }
  }
  return matchedPositive;
}

function stripInlineComment(line: string): string {
  let inQuotes = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (ch === '"') {
      inQuotes = !inQuotes;
    } else if (ch === '#' && !inQuotes) {
      return line.slice(0, i);
    }
  }
  return line;
}

function splitTokens(raw: string): string[] {
  const tokens: string[] = [];
  let current = '';
  let inQuotes = false;
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i]!;
    if (ch === '"') {
      inQuotes = !inQuotes;
    } else if (!inQuotes && (ch === ' ' || ch === '\t')) {
      if (current !== '') {
        tokens.push(current);
        current = '';
      }
    } else {
      current += ch;
    }
  }
  if (current !== '') tokens.push(current);
  return tokens;
}

function parseDirective(line: string): { key: string; value: string } | null {
  const trimmed = stripInlineComment(line).trim();
  if (trimmed === '') return null;
  const match = /^([A-Za-z][A-Za-z0-9_-]*)(?:\s*=\s*|\s+)(.+)$/.exec(trimmed);
  if (!match) return null;
  const key = match[1]!.toLowerCase();
  let value = match[2]!.trim();
  if (value.startsWith('"') && value.endsWith('"') && value.length >= 2) {
    value = value.slice(1, -1);
  }
  return { key, value };
}

function expandConfigTokens(
  raw: string,
  ctx: { alias: string; hostName?: string; port?: number; user?: string },
): string {
  let out = '';
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i]!;
    if (ch === '%' && i + 1 < raw.length) {
      const next = raw[i + 1]!;
      if (next === '%') {
        out += '%';
        i += 1;
        continue;
      }
      if (next === 'h') {
        out += ctx.hostName ?? ctx.alias;
        i += 1;
        continue;
      }
      if (next === 'n') {
        out += ctx.alias;
        i += 1;
        continue;
      }
      if (next === 'p') {
        out += String(ctx.port ?? 22);
        i += 1;
        continue;
      }
      if (next === 'r' && ctx.user !== undefined) {
        out += ctx.user;
        i += 1;
        continue;
      }
    }
    out += ch;
  }
  return out;
}

export function parseSshConfig(content: string): HostBlock[] {
  const blocks: HostBlock[] = [];
  const globalBlock: HostBlock = { global: true, patterns: ['*'], identityFiles: [] };
  let hasGlobalDirectives = false;
  let current: HostBlock | null = globalBlock;
  let inMatchBlock = false;

  for (const rawLine of content.split(/\r?\n/)) {
    const directive = parseDirective(rawLine);
    if (!directive) continue;

    if (directive.key === 'host') {
      inMatchBlock = false;
      const patterns = splitTokens(directive.value);
      if (patterns.length === 0) {
        current = null;
        continue;
      }
      current = { patterns, identityFiles: [] };
      blocks.push(current);
      continue;
    }

    if (directive.key === 'match') {
      // 复杂 Match 条件（exec/canonical 等）不在轻量只读解析器支持范围内，跳过整个块。
      inMatchBlock = true;
      current = null;
      continue;
    }

    if (inMatchBlock || !current) continue;

    let applied = false;
    switch (directive.key) {
      case 'hostname':
        if (current.hostName === undefined && directive.value !== '') {
          current.hostName = directive.value;
          applied = true;
        }
        break;
      case 'port':
        if (current.port === undefined) {
          const parsed = Number(directive.value);
          if (Number.isInteger(parsed) && parsed >= 1 && parsed <= 65_535) {
            current.port = parsed;
            applied = true;
          }
        }
        break;
      case 'user':
        if (current.user === undefined && directive.value !== '') {
          current.user = directive.value;
          applied = true;
        }
        break;
      case 'identityfile': {
        const cleaned = directive.value.trim();
        if (cleaned !== '') {
          current.identityFiles.push(cleaned);
          applied = true;
        }
        break;
      }
      default:
        // 忽略 StrictHostKeyChecking / UserKnownHostsFile / ProxyCommand 等其他指令。
        break;
    }
    if (applied && current === globalBlock) {
      hasGlobalDirectives = true;
    }
  }

  return hasGlobalDirectives ? [globalBlock, ...blocks] : blocks;
}

function readConfigBlocks(configPath?: string): HostBlock[] {
  const resolvedPath = configPath ? expandHomePath(configPath) : defaultSshConfigPath();
  let content: string;
  try {
    content = fs.readFileSync(resolvedPath, 'utf8');
  } catch {
    return [];
  }
  return parseSshConfig(content);
}

export interface SshConfigTokenOverrides {
  hostName?: string;
  port?: number;
  user?: string;
}

function resolveAliasFromBlocks(
  alias: string,
  blocks: readonly HostBlock[],
  overrides?: SshConfigTokenOverrides,
): SshConfigEntry | null {
  const trimmed = alias.trim();
  if (trimmed === '' || blocks.length === 0) return null;

  let matchedAny = false;
  let hostName: string | undefined;
  let port: number | undefined;
  let user: string | undefined;
  const rawIdentityFiles: string[] = [];

  for (const block of blocks) {
    if (!block.global && !matchesHostPatterns(trimmed, block.patterns)) continue;
    matchedAny = true;
    if (hostName === undefined && block.hostName !== undefined) {
      hostName = expandConfigTokens(block.hostName, { alias: trimmed });
    }
    if (port === undefined && block.port !== undefined) {
      port = block.port;
    }
    if (user === undefined && block.user !== undefined) {
      user = block.user;
    }
    for (const file of block.identityFiles) {
      if (!rawIdentityFiles.includes(file)) rawIdentityFiles.push(file);
    }
  }

  if (!matchedAny) return null;
  const effectiveHostName = overrides?.hostName ?? hostName;
  const effectivePort = overrides?.port ?? port;
  const effectiveUser = overrides?.user ?? user;
  const tokenCtx = {
    alias: trimmed,
    ...(effectiveHostName !== undefined ? { hostName: effectiveHostName } : {}),
    ...(effectivePort !== undefined ? { port: effectivePort } : {}),
    ...(effectiveUser !== undefined ? { user: effectiveUser } : {}),
  };
  const identityFiles: string[] = [];
  for (const rawFile of rawIdentityFiles) {
    const expanded = expandHomePath(expandConfigTokens(rawFile, tokenCtx));
    if (!identityFiles.includes(expanded)) identityFiles.push(expanded);
  }
  return {
    alias: trimmed,
    ...(hostName !== undefined ? { hostName } : {}),
    ...(port !== undefined ? { port } : {}),
    ...(user !== undefined ? { user } : {}),
    identityFiles,
  };
}

/**
 * 解析指定主机名/别名在 ~/.ssh/config 中命中的合并配置（首次匹配优先）。
 * 若调用方显式覆盖了 hostName / port / user，应通过 overrides 传入，确保 IdentityFile 中的 %h/%p/%r 按最终生效值展开。
 * 若未命中任何非空规则则返回 null。
 */
export function resolveSshConfigAlias(
  alias: string,
  configPath?: string,
  overrides?: SshConfigTokenOverrides,
): SshConfigEntry | null {
  const blocks = readConfigBlocks(configPath);
  return resolveAliasFromBlocks(alias, blocks, overrides);
}

/** 从候选 IdentityFile 列表中优先选择本地存在的文件，否则回落第一条。 */
export function pickIdentityFile(identityFiles: readonly string[]): string | undefined {
  if (identityFiles.length === 0) return undefined;
  for (const candidate of identityFiles) {
    try {
      if (fs.statSync(candidate).isFile()) return candidate;
    } catch {
      // 继续尝试下一个候选密钥
    }
  }
  return identityFiles[0];
}

/** 列出 ~/.ssh/config 中显式声明的非通配符主机别名（只读一次文件，不暴露本机私钥绝对路径）。 */
export function listSshConfigAliases(configPath?: string): SshConfigAliasInfo[] {
  const blocks = readConfigBlocks(configPath);
  const names = new Set<string>();
  const exact = new Map<string, number[]>();
  const shared: number[] = [];
  for (const [index, block] of blocks.entries()) {
    const positives = block.patterns.filter(pattern => !pattern.startsWith('!'));
    const broad = block.global || positives.some(pattern => /[*?]/.test(pattern));
    if (broad) shared.push(index);
    for (const pattern of positives) {
      if (/[*?]/.test(pattern)) continue;
      names.add(pattern);
      if (broad) continue;
      const key = pattern.toUpperCase();
      const indices = exact.get(key);
      if (!indices) exact.set(key, [index]);
      else if (indices.at(-1) !== index) indices.push(index);
    }
  }
  // Keep file order (first value wins), but skip unrelated literal Host blocks.
  return Array.from(names, alias => {
    const indices = [...shared, ...(exact.get(alias.toUpperCase()) ?? [])].sort((a, b) => a - b);
    const resolved = resolveAliasFromBlocks(alias, indices.map(i => blocks[i]!));
    return {
      alias,
      ...(resolved?.hostName ? { hostName: resolved.hostName } : {}),
      ...(resolved?.port ? { port: resolved.port } : {}),
      ...(resolved?.user ? { user: resolved.user } : {}),
      ...(resolved?.identityFiles.length ? { hasIdentityFile: true } : {}),
    };
  });
}

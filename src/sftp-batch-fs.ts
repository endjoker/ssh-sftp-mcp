import fs from 'node:fs/promises';
import path from 'node:path';
import type { SFTPWrapper, Stats, FileEntryWithStats } from 'ssh2';
import { AppError, isSftpNoSuchFile } from './errors.js';
import { localSourceVersion, type SourceVersion } from './sftp.js';
import { abortable, cleanupWithin } from './transfer-abort.js';

export type Entry = { kind: 'file'; version: SourceVersion } | { kind: 'directory' | 'other' };

/** A directory entry whose metadata may already be available from readdir. */
export interface NamedEntry {
  name: string;
  /** undefined means the directory listing did not contain reliable metadata. */
  entry?: Entry;
}

export interface DirectoryIndex {
  entries: Map<string, Entry | undefined>;
  /** The listing exceeded maxEntries; a missing name must be checked with stat. */
  truncated: boolean;
}

function describe(stats: Stats | Awaited<ReturnType<typeof fs.lstat>>): Entry {
  if (stats.isFile()) {
    return { kind: 'file', version: 'mtimeMs' in stats ? localSourceVersion(stats as import('node:fs').Stats) : { size: stats.size, mtime: stats.mtime } };
  }
  return { kind: stats.isDirectory() ? 'directory' : 'other' };
}

/** readdir attributes are reused only when type, size and mtime are all reliable. */
function describeRemoteAttrs(attrs: Stats | undefined): Entry | undefined {
  if (!attrs || typeof attrs.mode !== 'number') return undefined;
  if (attrs.isFile()) {
    if (!Number.isSafeInteger(attrs.size) || attrs.size < 0 || !Number.isFinite(attrs.mtime)) return undefined;
    return { kind: 'file', version: { size: attrs.size, mtime: attrs.mtime } };
  }
  return { kind: attrs.isDirectory() ? 'directory' : 'other' };
}

export interface BatchFs {
  join(root: string, ...names: string[]): string;
  stat(filename: string): Promise<Entry | undefined>;
  names(dirname: string): AsyncIterable<NamedEntry>;
  /** Optional one-shot directory snapshot used to avoid a stat per child. */
  index?(dirname: string, maxEntries?: number): Promise<DirectoryIndex>;
  mkdir(dirname: string): Promise<void>;
  unlink(filename: string): Promise<void>;
}

export const localBatchFs: BatchFs = {
  join: path.join,
  async stat(filename) {
    try { return describe(await fs.lstat(filename)); }
    catch (error) { if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error; }
  },
  async *names(dirname) {
    const dir = await fs.opendir(dirname);
    for await (const entry of dir) yield { name: entry.name };
  },
  async mkdir(dirname) { await fs.mkdir(dirname); },
  async unlink(filename) {
    try { await fs.unlink(filename); }
    catch (error) { if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error; }
  },
};

export function remoteBatchFs(sftp: SFTPWrapper, signal: AbortSignal): BatchFs {
  type Callback<T> = (error: Error | undefined | null, value: T) => void;
  const call = <T>(action: (callback: Callback<T>) => void) => {
    signal.throwIfAborted();
    return abortable(new Promise<T>((resolve, reject) => {
      action((error, value) => { if (error) reject(error); else resolve(value); });
    }), signal);
  };
  const voidCall = (action: (callback: (error?: Error | null) => void) => void) =>
    call<void>((callback) => action((error) => callback(error, undefined)));

  const readDirectory = async (dirname: string, visit: (items: FileEntryWithStats[]) => void): Promise<void> => {
    const handle = await call<Buffer>((done) => sftp.opendir(dirname, done));
    try {
      while (true) {
        let entries: FileEntryWithStats[];
        try { entries = await call<FileEntryWithStats[]>((done) => sftp.readdir(handle, done)); }
        catch (error) { if ((error as { code?: number })?.code === 1) return; throw error; }
        if (!entries.length) return;
        visit(entries);
      }
    } finally {
      if (!signal.aborted) await cleanupWithin(voidCall((done) => sftp.close(handle, done)));
    }
  };

  return {
    // Preserve the configured root spelling and avoid normalizing remote symlink/.. semantics.
    join(root, ...names) { return names.length ? root.replace(/\/$/, '') + '/' + names.join('/') : root; },
    async stat(filename) {
      try { return describe(await call<Stats>((done) => sftp.lstat(filename, done))); }
      catch (error) { if (!isSftpNoSuchFile(error)) throw error; }
    },
    async *names(dirname) {
      // Queue one readdir batch at a time so the generator stays bounded.
      const pending: NamedEntry[] = [];
      const visit = (entries: FileEntryWithStats[]): void => {
        for (const item of entries) {
          if (item.filename === '.' || item.filename === '..') continue;
          const entry = describeRemoteAttrs(item.attrs);
          pending.push(entry ? { name: item.filename, entry } : { name: item.filename });
        }
      };
      const handle = await call<Buffer>((done) => sftp.opendir(dirname, done));
      try {
        while (true) {
          let entries: FileEntryWithStats[];
          try { entries = await call<FileEntryWithStats[]>((done) => sftp.readdir(handle, done)); }
          catch (error) { if ((error as { code?: number })?.code === 1) break; throw error; }
          if (!entries.length) break;
          visit(entries);
          while (pending.length > 0) yield pending.shift()!;
        }
      } finally {
        if (!signal.aborted) await cleanupWithin(voidCall((done) => sftp.close(handle, done)));
      }
    },
    async index(dirname, maxEntries) {
      const entries = new Map<string, Entry | undefined>();
      let truncated = false;
      await readDirectory(dirname, (items) => {
        for (const item of items) {
          if (item.filename === '.' || item.filename === '..') continue;
          if (maxEntries !== undefined && entries.size >= maxEntries && !entries.has(item.filename)) {
            truncated = true;
            continue;
          }
          entries.set(item.filename, describeRemoteAttrs(item.attrs));
        }
      });
      return { entries, truncated };
    },
    mkdir: (dirname) => voidCall((done) => sftp.mkdir(dirname, done)),
    async unlink(filename) {
      try { await voidCall((done) => sftp.unlink(filename, done)); }
      catch (error) { if (!isSftpNoSuchFile(error)) throw error; }
    },
  };
}

export function validBatchName(name: string, windows: boolean): boolean {
  if (!name || name === '.' || name === '..' || /[/\\\u0000-\u001f\u007f]/.test(name)) return false;
  if (!windows) return true;
  return !/[<>:"|?*]|[. ]$/.test(name) && !/^(?:con|prn|aux|nul|com[1-9¹²³]|lpt[1-9¹²³])(?:\.|$)/i.test(name);
}

/** Check each component under the explicitly selected root using lstat. */
export async function directoryChain(side: BatchFs, root: string, parts: string[], create = false): Promise<boolean> {
  for (let index = 0; index <= parts.length; index += 1) {
    const dirname = side.join(root, ...parts.slice(0, index));
    let entry = await side.stat(dirname);
    if (!entry && create && index > 0) {
      try { await side.mkdir(dirname); }
      catch (error) {
        if ((await side.stat(dirname))?.kind !== 'directory') throw error;
      }
      entry = await side.stat(dirname);
    }
    if (!entry && index > 0) return false;
    if (entry?.kind !== 'directory') throw new AppError('INVALID_ARGUMENT', 'Batch root or parent is not a regular directory');
  }
  return true;
}

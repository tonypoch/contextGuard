import { createHash } from 'node:crypto';
import { lstat, mkdir, open, opendir, unlink } from 'node:fs/promises';
import { constants } from 'node:fs';
import { dirname, join } from 'node:path';
import { decisionPolicyPath, type Host } from './guard.ts';

// The only persisted value is a positive sensitivity bit. Do not retain tool
// arguments, paths or negative results; always check the current path too.
const lifetime = 86_400_000;

function checkPrivate(info: { isDirectory(): boolean; mode: number; uid: number }) {
  const uid = process.getuid?.();
  if (!info.isDirectory() || (uid !== undefined && (info.uid !== uid || (info.mode & 0o022) !== 0))) {
    throw new Error('Untrusted ContextGuard state directory');
  }
}

async function marker(host: Host, session: string, call: string, create: boolean) {
  const policy = dirname(decisionPolicyPath());
  const state = join(policy, 'path-context');
  if (create) await mkdir(policy, { recursive: true, mode: 0o700 });
  checkPrivate(await lstat(policy));
  if (create) await mkdir(state, { mode: 0o700 }).catch(error => {
    if (error.code !== 'EEXIST') throw error;
  });
  checkPrivate(await lstat(state));
  const key = createHash('sha256').update(JSON.stringify([host, session, call])).digest('hex');
  return { state, file: join(state, key) };
}

export async function rememberPath(host: Host, session: string, call: string) {
  const { state, file } = await marker(host, session, call, true);
  try {
    const handle = await open(file, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL, 0o600);
    await handle.close();
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error;
  }
  // Clean up interrupted calls on subsequent use without walking other directories.
  const cutoff = Date.now() - lifetime;
  const directory = await opendir(state);
  for await (const entry of directory) {
    if (!entry.isFile() || !/^[0-9a-f]{64}$/.test(entry.name)) continue;
    const path = join(state, entry.name);
    try {
      if ((await lstat(path)).mtimeMs < cutoff) await unlink(path);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
    }
  }
}

export async function takePath(host: Host, session: string, call: string): Promise<boolean> {
  try {
    const { file } = await marker(host, session, call, false);
    await unlink(file);
    return true;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return false;
    throw error;
  }
}

export function pathContexts() {
  const sensitive = new Set<string>();
  return {
    remember(id: string) {
      if (sensitive.size >= 4096) throw new Error('ContextGuard: too many pending sensitive tool calls.');
      sensitive.add(id);
    },
    take(id: string | undefined) {
      return id !== undefined && sensitive.delete(id);
    },
    clear() { sensitive.clear(); },
  };
}

/**
 * M40 (openspec/changes/m40-database-tab, design.md 2 "Free space"): how full the drives are that
 * hold an engine's own database, asked from the file system of the gateway's own machine.
 *
 * That is only true of the database when it is on this machine, so the caller proves first that
 * the connection ends here (engine-database.ts, `same_machine`), and this file then proves that
 * the server's folder is here. Any "no" is `not_same_machine`; a folder that is here and may not
 * be asked is `not_available`. The two are never mixed: one says where the database is, the other
 * that Fivo cannot tell.
 *
 * A path comes in and none goes out: the answer is numbers, what a drive holds, and a digest. An
 * error of the file system carries the path in its message, so only its `code` is ever read.
 */
import { createHash } from 'node:crypto';
import fs from 'node:fs/promises';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { DATABASE_DRIVE_HOLDS, DATABASE_MAX_DRIVES, ENGINE_DATABASE_LIMITS } from '@fivo/protocol';
import type { DatabaseDrive, DatabaseDriveHolds, RecipeData } from '@fivo/protocol';

/** The two ends of a connection's own socket. */
export interface SocketEnds {
  localAddress: string | undefined;
  localPort: number | undefined;
  remoteAddress: string | undefined;
  remotePort: number | undefined;
}

/** What is asked of the file system. A test may choose the drives; the real one is below. */
export interface FileSystem {
  readText(file: string): Promise<string>;
  /** The folder's real place: links and junctions followed. */
  realpath(folder: string): Promise<string>;
  /** Throws when it is not a folder. */
  device(folder: string): Promise<bigint>;
  space(folder: string): Promise<{ free: bigint; total: bigint }>;
}

export const realFileSystem: FileSystem = {
  readText: (file) => fs.readFile(file, 'utf8'),
  realpath: (folder) => fs.realpath(folder),
  device: async (folder) => {
    const found = await fs.stat(folder, { bigint: true });
    if (!found.isDirectory()) throw Object.assign(new Error('not a folder'), { code: 'ENOTDIR' });
    return found.dev;
  },
  space: async (folder) => {
    const s = await fs.statfs(folder, { bigint: true });
    return { free: s.bavail * s.bsize, total: s.blocks * s.bsize };
  },
};

/** An address as `inet` takes it, or undefined: no zone, and IPv4 inside IPv6 as IPv4. */
export function plainAddress(address: string | undefined): string | undefined {
  const plain = address?.replace(/%.*$/, '').replace(/^::ffff:(?=\d+\.)/i, '');
  return plain !== undefined && net.isIP(plain) !== 0 ? plain : undefined;
}

/** Whether both ends of a socket are addresses of this machine. */
export function endsHere(
  ends: SocketEnds,
  own: readonly string[] = Object.values(os.networkInterfaces()).flatMap((list) =>
    (list ?? []).map((entry) => entry.address),
  ),
): boolean {
  const here = new Set(own.map(plainAddress));
  return [ends.localAddress, ends.remoteAddress].every((end) => {
    const address = plainAddress(end);
    if (address === undefined) return false;
    return address === '::1' || (net.isIPv4(address) && address.startsWith('127.'))
      ? true
      : here.has(address);
  });
}

/** The server's folders as it names them. They stay in the gateway's memory. */
export interface ServerFolders {
  data: string;
  /** The tablespaces the engine's database uses, beside the server's own two. */
  tablespaces: readonly string[];
  /** More tablespaces than are looked at. */
  more: boolean;
  versionNum: number;
}

export type DiskAnswer = RecipeData<'disk'> | 'not_same_machine' | 'not_available';

const codeOf = (error: unknown): string => {
  const code = (error as { code?: unknown } | null)?.code;
  return typeof code === 'string' ? code : '';
};
const GONE = new Set(['ENOENT', 'ENOTDIR']);

/** Questions that ran out of time and still have no answer (a share that is gone). */
let stuck = 0;
/** One question, with a time limit. While an earlier one is stuck no new one is asked: each holds
 * a thread of the gateway. */
async function limited<T>(ms: number, question: () => Promise<T>): Promise<T> {
  if (stuck > 0) throw Object.assign(new Error('an earlier one is stuck'), { code: 'EBUSY' });
  const answer = question();
  let timer: NodeJS.Timeout | undefined;
  try {
    return await Promise.race([
      answer,
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => {
          stuck += 1;
          const free = (): void => {
            stuck -= 1;
          };
          answer.then(free, free);
          reject(Object.assign(new Error('too slow'), { code: 'ETIMEDOUT' }));
        }, ms);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

/**
 * The drives of the server's folders. The caller has proved that the connection ends on this
 * machine; this proves that the data folder is here, and never says where.
 */
export async function readDrives(
  folders: ServerFolders,
  engineId: string,
  options: { files?: FileSystem; ms?: number; platform?: NodeJS.Platform } = {},
): Promise<DiskAnswer> {
  const files = options.files ?? realFileSystem;
  const ms = options.ms ?? ENGINE_DATABASE_LIMITS.diskMs;
  const ask = <T>(question: () => Promise<T>): Promise<T> => limited(ms, question);
  const windows = (options.platform ?? process.platform) === 'win32';
  const at = windows ? path.win32 : path.posix;
  const { data } = folders;
  // A path of another system: `/var/lib/...` on Windows would be read as a folder of drive C.
  const root = at.parse(data).root;
  if (!at.isAbsolute(data) || (windows && /^[\\/]?$/.test(root))) return 'not_same_machine';

  let version: string | undefined;
  try {
    version = (await ask(() => files.readText(at.join(data, 'PG_VERSION')))).trim();
  } catch (error) {
    if (GONE.has(codeOf(error))) return 'not_same_machine';
    // Not readable for this account, which is common: then the folder must at least be there.
    try {
      await ask(() => files.device(data));
    } catch (inner) {
      return GONE.has(codeOf(inner)) ? 'not_same_machine' : 'not_available';
    }
  }
  // A folder of another server that has the same name here.
  if (
    version !== undefined &&
    Number.parseInt(version, 10) !== Math.floor(folders.versionNum / 10_000)
  ) {
    return 'not_same_machine';
  }

  const wanted: [DatabaseDriveHolds, string][] = [
    ['data', data],
    ['wal', at.join(data, 'pg_wal')],
    ...folders.tablespaces.map((folder): [DatabaseDriveHolds, string] => [
      'tablespace',
      at.resolve(data, folder),
    ]),
  ];
  const drives = new Map<string, DatabaseDrive>();
  let complete = !folders.more;
  for (const [holds, folder] of wanted) {
    try {
      const real = await ask(() => files.realpath(folder));
      const device = await ask(() => files.device(real));
      const drive = createHash('sha256')
        .update(`${engineId.toLowerCase()}:${device}`)
        .digest('hex')
        .slice(0, 16);
      const known = drives.get(drive);
      if (known !== undefined) {
        known.holds = DATABASE_DRIVE_HOLDS.filter((h) => h === holds || known.holds.includes(h));
        continue;
      }
      if (drives.size >= DATABASE_MAX_DRIVES) throw new Error('too many drives');
      const { free, total } = await ask(() => files.space(real));
      const [freeBytes, totalBytes] = [Number(free), Number(total)];
      if (totalBytes <= 0 || freeBytes < 0 || freeBytes > totalBytes) throw new Error('no size');
      drives.set(drive, {
        drive,
        holds: [holds],
        free_bytes: freeBytes,
        total_bytes: totalBytes,
      });
    } catch {
      complete = false;
    }
  }
  return drives.size === 0 ? 'not_available' : { drives: [...drives.values()], complete };
}

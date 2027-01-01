/**
 * M40 slice 2: how full the drives of an engine's database are, without a database: which end of a
 * connection is on this machine, and what the server's folders say. The choice of drives runs on a
 * made-up file system; one test asks the real one. A server that really runs on this machine is in
 * engine-database-local.test.ts.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { recipeDataSchemas } from '@fivo/protocol';
import { endsHere, plainAddress, readDrives, realFileSystem } from '../src/engine-database-disk';
import type { FileSystem, ServerFolders } from '../src/engine-database-disk';

const MARKER = 'PLANTED-FOLDER-VEXILLO-2207';
const DATA = `/srv/${MARKER}/data`;
const ENGINE = '00000000-0000-4000-8000-0000000000e1';
const GB = 1024n ** 3n;

const refuse = (code: string): never => {
  // As Node's own errors do: the path is in the message.
  throw Object.assign(new Error(`${code}: no such thing, stat '${DATA}'`), { code });
};

interface Place {
  device: bigint;
  /** Where a link leads. */
  real?: string;
  fails?: string;
}
/** A made-up machine: folders on devices, and how full each device is. */
function machine(
  places: Record<string, Place>,
  o: { version?: string; versionFails?: string; noSpace?: bigint } = {},
): FileSystem & { asked: string[] } {
  const asked: string[] = [];
  const at = (folder: string): Place => {
    asked.push(folder);
    const place = places[folder];
    if (place === undefined) return refuse('ENOENT');
    return place.fails === undefined ? place : refuse(place.fails);
  };
  return {
    asked,
    readText: (file) => {
      asked.push(file);
      return Promise.resolve().then(() =>
        o.versionFails === undefined ? `${o.version ?? '17'}\n` : refuse(o.versionFails),
      );
    },
    realpath: (folder) => Promise.resolve().then(() => at(folder).real ?? folder),
    device: (folder) => Promise.resolve().then(() => at(folder).device),
    space: (folder) =>
      Promise.resolve().then(() => {
        const { device } = at(folder);
        if (device === o.noSpace) return refuse('EIO');
        return { free: device * GB, total: 100n * GB };
      }),
  };
}
const folders = (over: Partial<ServerFolders> = {}): ServerFolders => ({
  data: DATA,
  tablespaces: [],
  more: false,
  versionNum: 170006,
  ...over,
});
const linux = { platform: 'linux' as const };
const plain = { [DATA]: { device: 5n }, [`${DATA}/pg_wal`]: { device: 5n } };

describe('whether a connection ends on this machine', () => {
  const ends = (local: string | undefined, remote: string | undefined) => ({
    localAddress: local,
    localPort: 40_000,
    remoteAddress: remote,
    remotePort: 5432,
  });

  it('takes loopback and the machine’s own addresses, both ends, and nothing else', () => {
    const own = ['192.0.2.10', 'fe80::1%eth0', '2001:db8::10'];
    for (const [local, remote] of [
      ['127.0.0.1', '127.0.0.1'],
      ['127.0.0.1', '127.0.1.1'],
      ['::1', '::1'],
      ['::ffff:127.0.0.1', '::ffff:127.0.0.1'],
      ['192.0.2.10', '192.0.2.10'],
      ['fe80::1%eth0', 'fe80::1%eth0'],
      ['2001:db8::10', '2001:db8::10'],
    ]) {
      expect(endsHere(ends(local, remote), own), `${local} ${remote}`).toBe(true);
    }
    for (const [local, remote] of [
      ['192.0.2.10', '192.0.2.11'],
      ['192.0.2.11', '192.0.2.10'],
      ['127.0.0.1', undefined],
      [undefined, '127.0.0.1'],
      ['127.0.0.1', 'localhost'],
      ['2001:db8::10', '2001:db8::11'],
    ]) {
      expect(endsHere(ends(local, remote), own), `${local} ${remote}`).toBe(false);
    }
    expect(plainAddress('fe80::1%eth0')).toBe('fe80::1');
    expect(plainAddress('/run/postgresql')).toBeUndefined();
  });

  it('reads the addresses of the real machine when none are given', () => {
    expect(endsHere(ends('127.0.0.1', '127.0.0.1'))).toBe(true);
    expect(endsHere(ends('127.0.0.1', '192.0.2.77'))).toBe(false);
  });
});

describe('the drives of the server’s folders', () => {
  it('one drive for the data and the log; a second one for the log and a third for a tablespace', async () => {
    const one = await readDrives(folders(), ENGINE, { ...linux, files: machine(plain) });
    expect(one).toMatchObject({
      complete: true,
      drives: [
        { holds: ['data', 'wal'], free_bytes: Number(5n * GB), total_bytes: Number(100n * GB) },
      ],
    });
    // The log's folder is a link to another drive: its real place counts.
    const three = await readDrives(
      folders({ tablespaces: ['/mnt/fast', '/mnt/other', '/srv/again'] }),
      ENGINE,
      {
        ...linux,
        files: machine({
          [DATA]: { device: 5n },
          [`${DATA}/pg_wal`]: { device: 5n, real: '/wal/here' },
          '/wal/here': { device: 6n },
          '/mnt/fast': { device: 7n },
          '/mnt/other': { device: 6n },
          '/srv/again': { device: 5n },
        }),
      },
    );
    if (typeof three === 'string') throw new Error(three);
    expect(three.complete).toBe(true);
    expect(three.drives.map((d) => [d.holds, d.free_bytes / Number(GB)])).toEqual([
      [['data', 'tablespace'], 5],
      [['wal', 'tablespace'], 6],
      [['tablespace'], 7],
    ]);
    expect(recipeDataSchemas.disk.safeParse(three).success).toBe(true);
    // The digest: the same drive keeps it, another engine gets another one.
    const again = await readDrives(folders(), ENGINE, { ...linux, files: machine(plain) });
    expect(again).toEqual(one);
    const other = await readDrives(folders(), ENGINE.replace('e1', 'e2'), {
      ...linux,
      files: machine(plain),
    });
    if (typeof one === 'string' || typeof other === 'string') throw new Error('no drives');
    expect(other.drives[0]?.drive).not.toBe(one.drives[0]?.drive);
    expect(new Set(three.drives.map((d) => d.drive)).size).toBe(3);
  });

  it('says that it is not complete when one of the drives could not be read', async () => {
    const answers = {
      'the log is closed to this account': await readDrives(folders(), ENGINE, {
        ...linux,
        files: machine({ ...plain, [`${DATA}/pg_wal`]: { device: 6n, fails: 'EACCES' } }),
      }),
      'a tablespace is gone': await readDrives(folders({ tablespaces: ['/mnt/gone'] }), ENGINE, {
        ...linux,
        files: machine(plain),
      }),
      'the size of one drive is not given': await readDrives(folders(), ENGINE, {
        ...linux,
        files: machine({ ...plain, [`${DATA}/pg_wal`]: { device: 6n } }, { noSpace: 6n }),
      }),
      'more tablespaces than are looked at': await readDrives(folders({ more: true }), ENGINE, {
        ...linux,
        files: machine(plain),
      }),
    };
    for (const [what, answer] of Object.entries(answers)) {
      expect(answer, what).toMatchObject({
        complete: false,
        drives: [{ free_bytes: 5 * 2 ** 30 }],
      });
      expect(JSON.stringify(answer), what).not.toContain(MARKER);
    }
  });

  it('at most sixteen drives, and the rest is said to be missing', async () => {
    const many = Array.from({ length: 16 }, (_, n) => `/mnt/t${n}`);
    const answer = await readDrives(folders({ tablespaces: many }), ENGINE, {
      ...linux,
      files: machine({
        ...plain,
        ...Object.fromEntries(many.map((m, n) => [m, { device: BigInt(20 + n) }])),
      }),
    });
    if (typeof answer === 'string') throw new Error(answer);
    expect(answer.drives).toHaveLength(16);
    expect(answer.complete).toBe(false);
  });

  it('tells "not this machine" from "cannot be asked"', async () => {
    const ask = (files: FileSystem, over: Partial<ServerFolders> = {}, platform = 'linux') =>
      readDrives(folders(over), ENGINE, { files, platform: platform as NodeJS.Platform });
    // The folder is not here, or is another server's.
    expect(await ask(machine({}, { versionFails: 'ENOENT' }))).toBe('not_same_machine');
    expect(await ask(machine(plain, { version: '16' }))).toBe('not_same_machine');
    expect(await ask(machine({}, { versionFails: 'EACCES' }))).toBe('not_same_machine');
    expect(await ask(machine(plain), { data: 'data' })).toBe('not_same_machine');
    // A path of Linux on Windows would mean a folder of drive C: it is not even asked for.
    const windows = machine(plain);
    expect(await ask(windows, {}, 'win32')).toBe('not_same_machine');
    expect(windows.asked).toEqual([]);
    // It is here and closed: the folder is proof enough, and its drive is read.
    expect(await ask(machine(plain, { versionFails: 'EACCES' }))).toMatchObject({ complete: true });
    // Here or not cannot be told.
    expect(
      await ask(machine({ [DATA]: { device: 5n, fails: 'EACCES' } }, { versionFails: 'EPERM' })),
    ).toBe('not_available');
    expect(await ask(machine(plain, { noSpace: 5n }))).toBe('not_available');
    // Control: a drive of Windows, as PostgreSQL writes it.
    const c = String.raw`C:/pg/data`;
    const answer = await ask(
      machine({ [c]: { device: 9n }, 'C:\\pg\\data\\pg_wal': { device: 9n } }),
      { data: c },
      'win32',
    );
    expect(answer).toMatchObject({ complete: true, drives: [{ holds: ['data', 'wal'] }] });
  });

  it('gives up on a drive that never answers, and asks nothing more until it does', async () => {
    let answer: (text: string) => void = () => undefined;
    const files = machine(plain);
    const hanging: FileSystem = {
      ...files,
      readText: () => new Promise<string>((resolve) => (answer = resolve)),
    };
    const started = performance.now();
    expect(await readDrives(folders(), ENGINE, { ...linux, files: hanging, ms: 50 })).toBe(
      'not_available',
    );
    expect(performance.now() - started).toBeLessThan(2_000);
    expect(await readDrives(folders(), ENGINE, { ...linux, files })).toBe('not_available');
    expect(files.asked).toEqual([]);
    answer('17');
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(await readDrives(folders(), ENGINE, { ...linux, files })).toMatchObject({
      complete: true,
    });
  });

  it('the real file system: a folder made here, with the drive’s own numbers', async () => {
    const data = fs.mkdtempSync(path.join(os.tmpdir(), `${MARKER}-`));
    try {
      fs.mkdirSync(path.join(data, 'pg_wal'));
      fs.writeFileSync(path.join(data, 'PG_VERSION'), '17\n');
      const answer = await readDrives(folders({ data }), ENGINE);
      const counted = fs.statfsSync(data);
      if (typeof answer === 'string') throw new Error(answer);
      expect(answer).toMatchObject({ complete: true, drives: [{ holds: ['data', 'wal'] }] });
      expect(answer.drives[0]?.total_bytes).toBe(counted.blocks * counted.bsize);
      // Other programs write meanwhile: within one percent of the drive.
      expect(
        Math.abs((answer.drives[0]?.free_bytes ?? 0) - counted.bavail * counted.bsize),
      ).toBeLessThan((answer.drives[0]?.total_bytes ?? 0) / 100);
      expect(JSON.stringify(answer)).not.toContain(MARKER);
      // Controls: the error does hold the path, and a file is not a folder.
      await expect(realFileSystem.device(path.join(data, 'gone'))).rejects.toThrow(MARKER);
      await expect(realFileSystem.device(path.join(data, 'PG_VERSION'))).rejects.toMatchObject({
        code: 'ENOTDIR',
      });
      expect(await readDrives(folders({ data: path.join(data, 'gone') }), ENGINE)).toBe(
        'not_same_machine',
      );
    } finally {
      fs.rmSync(data, { recursive: true, force: true });
    }
  });
});

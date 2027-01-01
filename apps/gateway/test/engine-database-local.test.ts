/**
 * M40 slice 2: `disk` where it may answer: a PostgreSQL that runs on the test's own machine. The
 * test makes its own server in a temporary folder with the programs of ENGINE_DB_LOCAL_BIN
 * (initdb, pg_ctl), on a loopback port, and stops it: no service, nothing installed.
 *
 *   Windows:  ENGINE_DB_LOCAL_BIN="C:/Program Files/PostgreSQL/17/bin" pnpm exec vitest run \
 *               apps/gateway/test/engine-database-local.test.ts
 *   Linux:    sh apps/gateway/test/engine-database-local.sh   (server and test in one container)
 *
 * Skipped without ENGINE_DB_LOCAL_BIN; CI runs the script. The folder's name holds a harmless
 * marker, which must be in no frame, answer or log line.
 */
import { execFileSync } from 'node:child_process';
import { createHash, randomBytes, X509Certificate } from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import forge from 'node-forge';
import pg from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  DATABASE_RECIPES,
  ENGINE_DATABASE_PASSWORD_PLACEHOLDER,
  engineDatabaseLoginSql,
  engineDatabasePayloadSchema,
} from '@fivo/protocol';
import type {
  DatabaseLogin,
  DatabaseProfile,
  EngineDatabasePass,
  RecipeAnswer,
} from '@fivo/protocol';
import { ENGINE_SQL } from '../src/engine-database';
import type { SqlParts } from '../src/engine-database';
import { realFileSystem } from '../src/engine-database-disk';
import type { FileSystem } from '../src/engine-database-disk';
import { EngineDatabaseSync } from '../src/engine-database-pass';
import { CHANNELS_DDL, channelTables, engineWith, profileAt } from './helpers/engine-tables';

const BIN = process.env.ENGINE_DB_LOCAL_BIN;
const PRINT = process.env.ENGINE_DB_PRINT === '1';
const MARKER = 'PLANTED-FOLDER-VEXILLO-2207';
const ENGINE = '00000000-0000-4000-8000-0000000000e1';
const PASSWORD = randomBytes(12).toString('hex');
const DB = 'mirthdb_local';
const [ADMIN, READER, NO_MONITOR] = ['made_up_admin', 'fivo_reader', 'fivo_no_monitor'];

const freePort = (): Promise<number> =>
  new Promise((resolve, reject) => {
    const probe = net.createServer();
    probe.once('error', reject);
    probe.listen(0, '127.0.0.1', () => {
      const { port } = probe.address() as net.AddressInfo;
      probe.close(() => resolve(port));
    });
  });

(BIN === undefined ? describe.skip : describe)(
  'the free space of a database on this machine (a real PostgreSQL, started here)',
  () => {
    let base: string;
    let data: string;
    let space: string;
    let port: number;
    let fingerprint: string;
    let started = false;
    let admin: pg.Client;
    const out = {
      frames: [] as EngineDatabasePass[],
      reads: [] as unknown[],
      logs: [] as string[],
      sql: [] as string[],
    };
    const tool = (name: string, args: string[]): void => {
      // No pipes: the server that pg_ctl starts would hold them open.
      execFileSync(path.join(BIN ?? '', name), args, { stdio: 'ignore', timeout: 60_000 });
    };

    beforeAll(async () => {
      base = fs.mkdtempSync(path.join(os.tmpdir(), `${MARKER}-`));
      data = path.join(base, 'data');
      space = path.join(base, 'space');
      fs.mkdirSync(space);
      const secret = path.join(base, 'pw');
      fs.writeFileSync(secret, PASSWORD, { mode: 0o600 });
      tool('initdb', [
        '-D',
        data,
        '-U',
        ADMIN,
        '-A',
        'scram-sha-256',
        `--pwfile=${secret}`,
        '-E',
        'UTF8',
        '--no-locale',
        '-N',
      ]);
      const keys = forge.pki.rsa.generateKeyPair(2048);
      const cert = forge.pki.createCertificate();
      cert.publicKey = keys.publicKey;
      cert.serialNumber = '01';
      cert.validity.notBefore = new Date(Date.now() - 86_400_000);
      cert.validity.notAfter = new Date(Date.now() + 86_400_000);
      cert.setSubject([{ name: 'commonName', value: 'made-up.example.test' }]);
      cert.setIssuer([{ name: 'commonName', value: 'made-up.example.test' }]);
      cert.sign(keys.privateKey, forge.md.sha256.create());
      const pem = forge.pki.certificateToPem(cert);
      fs.writeFileSync(path.join(data, 'server.crt'), pem, { mode: 0o600 });
      fs.writeFileSync(path.join(data, 'server.key'), forge.pki.privateKeyToPem(keys.privateKey), {
        mode: 0o600,
      });
      fingerprint = (
        createHash('sha256').update(new X509Certificate(pem).raw).digest('hex').match(/../g) ?? []
      )
        .join(':')
        .toUpperCase();
      port = await freePort();
      fs.appendFileSync(
        path.join(data, 'postgresql.conf'),
        `\nlisten_addresses = '127.0.0.1'\nport = ${port}\nssl = on\nfsync = off\n` +
          (process.platform === 'win32' ? '' : `unix_socket_directories = ''\n`),
      );
      tool('pg_ctl', ['start', '-D', data, '-w', '-l', path.join(base, 'server.log')]);
      started = true;
      admin = new pg.Client({
        host: '127.0.0.1',
        port,
        user: ADMIN,
        password: PASSWORD,
        database: 'postgres',
      });
      await admin.connect();
      await admin.query(
        `CREATE TABLESPACE made_up_space LOCATION '${space.replaceAll('\\', '/')}'`,
      );
      await admin.query(`CREATE DATABASE ${DB}`);
      await admin.end();
      admin = new pg.Client({
        host: '127.0.0.1',
        port,
        user: ADMIN,
        password: PASSWORD,
        database: DB,
      });
      admin.on('error', () => undefined);
      await admin.connect();
      await admin.query(CHANNELS_DDL + channelTables(1));
      await admin.query(
        engineDatabaseLoginSql(READER).replace(ENGINE_DATABASE_PASSWORD_PLACEHOLDER, PASSWORD),
      );
      await admin.query(
        `CREATE ROLE ${NO_MONITOR} LOGIN PASSWORD '${PASSWORD}'; GRANT pg_read_all_data TO ${NO_MONITOR}`,
      );
    }, 120_000);

    afterAll(async () => {
      await admin?.end().catch(() => undefined);
      if (started) tool('pg_ctl', ['stop', '-D', data, '-m', 'immediate', '-w']);
      fs.rmSync(base, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 });
      expect(fs.existsSync(base)).toBe(false);
    }, 90_000);

    /** One pass and one live read of `disk`, as they leave the gateway. */
    const disk = async (
      o: { port?: number; user?: string; tls?: unknown; files?: FileSystem } = {},
    ): Promise<RecipeAnswer<'disk'> | undefined> => {
      const at = { host: '127.0.0.1', port: o.port ?? port, database: DB };
      const profile: DatabaseProfile = profileAt(at, o.tls === undefined ? {} : { tls: o.tls });
      const login: DatabaseLogin = { ...at, user: o.user ?? READER, password: PASSWORD };
      const line = (event: string, fields?: unknown) =>
        out.logs.push(JSON.stringify({ event, fields }));
      const sync = new EngineDatabaseSync({
        login: () => Promise.resolve(login),
        send: (pass) => {
          out.frames.push(pass);
          return Promise.resolve(true);
        },
        now: () => Date.now(),
        log: { info: line, warn: line, error: line },
        trace: (sql) => out.sql.push(sql),
        ...(o.files === undefined ? {} : { files: o.files }),
      });
      const engine = engineWith(ENGINE, profile);
      sync.configure([engine]);
      try {
        const pass = await sync.runPass(ENGINE);
        const read = await sync.read(engine, { recipe: 'disk' }, 'agent');
        out.reads.push(read);
        expect(pass?.outcome).toBe('ok');
        expect(engineDatabasePayloadSchema.parse(pass)).toEqual(pass);
        // Whatever `disk` says, the other recipes answer.
        for (const recipe of DATABASE_RECIPES) {
          if (recipe === 'disk' || (recipe === 'slow_queries' && o.user === NO_MONITOR)) continue;
          expect(pass?.recipes?.[recipe]?.status, recipe).toBe('ok');
        }
        const answer = pass?.recipes?.disk;
        expect(read).toMatchObject({
          status: 'ok',
          data: { answer: answer?.status === 'ok' ? { status: 'ok' } : answer },
        });
        if (PRINT)
          process.stdout.write(`\ndisk on ${process.platform}: ${JSON.stringify(answer)}\n`);
        return answer;
      } finally {
        sync.stop();
      }
    };

    it('gives the drive’s own numbers, in clear and over TLS', async () => {
      for (const tls of [undefined, { mode: 'pin', fingerprint }]) {
        const answer = await disk({ tls });
        const counted = fs.statfsSync(data);
        if (answer?.status !== 'ok') throw new Error(`disk: ${answer?.code}`);
        expect(answer.data).toMatchObject({ complete: true, drives: [{ holds: ['data', 'wal'] }] });
        expect(answer.data.drives).toHaveLength(1);
        const drive = answer.data.drives[0]!;
        expect(drive.total_bytes).toBe(counted.blocks * counted.bsize);
        expect(Math.abs(drive.free_bytes - counted.bavail * counted.bsize)).toBeLessThan(
          drive.total_bytes / 100,
        );
      }
    }, 60_000);

    it('names a tablespace once the database uses it, and a second drive when there is one', async () => {
      await admin.query('CREATE TABLE made_up_elsewhere (n int) TABLESPACE made_up_space');
      try {
        expect(await disk()).toMatchObject({
          data: { complete: true, drives: [{ holds: ['data', 'wal', 'tablespace'] }] },
        });
        // The same server and folders, on a machine that has the tablespace on another drive.
        const real = fs.realpathSync(space);
        const two: FileSystem = {
          ...realFileSystem,
          device: async (folder) =>
            (await realFileSystem.device(folder)) + (folder === real ? 1n : 0n),
          space: (folder) =>
            folder === real
              ? Promise.resolve({ free: 1n, total: 9n })
              : realFileSystem.space(folder),
        };
        expect(await disk({ files: two })).toMatchObject({
          data: {
            complete: true,
            drives: [
              { holds: ['data', 'wal'] },
              { holds: ['tablespace'], free_bytes: 1, total_bytes: 9 },
            ],
          },
        });
      } finally {
        await admin.query('DROP TABLE made_up_elsewhere');
      }
    }, 60_000);

    it('a forwarded port is not this machine, though the folder is really here', async () => {
      const forward = net.createServer((client) => {
        const server = net.connect(port, '127.0.0.1');
        client.pipe(server).pipe(client);
        for (const end of [client, server])
          end.on('error', () => (client.destroy(), server.destroy()));
      });
      await new Promise<void>((resolve) => forward.listen(0, '127.0.0.1', resolve));
      try {
        out.sql.length = 0;
        const answer = await disk({ port: (forward.address() as net.AddressInfo).port });
        expect(answer).toEqual({ status: 'failed', code: 'not_same_machine' });
        // The server is not even asked for its folder.
        expect(out.sql).toContain(ENGINE_SQL.same_machine());
        expect(out.sql).not.toContain(ENGINE_SQL.folders());
      } finally {
        await new Promise((resolve) => forward.close(resolve));
      }
      // Control: the same server without the forward.
      expect((await disk())?.status).toBe('ok');
    }, 60_000);

    it('a right that is missing or a folder that cannot be asked is not available; a folder that is not there is not this machine', async () => {
      // Nor does it leave an ERROR in the server's log at each pass (M40 proof, finding 4).
      const refused = (): number =>
        fs
          .readFileSync(path.join(base, 'server.log'), 'utf8')
          .split('\n')
          .filter((line) => /ERROR: .*data_directory/.test(line)).length;
      expect(await disk({ user: NO_MONITOR })).toEqual({ status: 'failed', code: 'not_available' });
      expect(refused()).toBe(0);
      // Control: asking for the setting without the right does leave one.
      const limited = new pg.Client({
        host: '127.0.0.1',
        port,
        user: NO_MONITOR,
        password: PASSWORD,
        database: DB,
      });
      await limited.connect();
      await expect(limited.query(`SELECT current_setting('data_directory')`)).rejects.toThrow();
      await limited.end();
      await expect.poll(refused).toBe(1);
      const closed = (code: string) => (file: string) =>
        Promise.reject(Object.assign(new Error(`${code}: '${file}'`), { code }));
      const files = (over: Partial<FileSystem>): FileSystem => ({ ...realFileSystem, ...over });
      expect(
        await disk({ files: files({ readText: closed('EACCES'), device: closed('EACCES') }) }),
      ).toEqual({ status: 'failed', code: 'not_available' });
      expect(await disk({ files: files({ readText: closed('ENOENT') }) })).toEqual({
        status: 'failed',
        code: 'not_same_machine',
      });
      // The version file is closed and the folder is here: that is proof enough.
      expect((await disk({ files: files({ readText: closed('EACCES') }) }))?.status).toBe('ok');
    }, 60_000);

    it('no path in any frame, answer or log line; every text sent is on the one list', async () => {
      // Controls: the server does say its folder, and the marker is in it.
      const said = await admin.query({ text: ENGINE_SQL.folders(), values: [17] });
      expect(JSON.stringify(said.rows)).toContain(MARKER);
      const everything = JSON.stringify([out.frames, out.reads, out.logs]);
      expect(out.frames.length).toBeGreaterThan(6);
      expect(out.logs.length).toBeGreaterThan(6);
      for (const word of [
        MARKER,
        'pg_wal',
        'PG_VERSION',
        os.tmpdir(),
        os.tmpdir().replaceAll('\\', '/'),
      ]) {
        expect(everything.includes(JSON.stringify(word).slice(1, -1)), word).toBe(false);
      }
      const versionNum = Number(
        (await admin.query('SHOW server_version_num')).rows[0].server_version_num,
      );
      const allowed = new Set(
        Object.values(ENGINE_SQL).map((text) =>
          (text as (p: SqlParts) => string)({ schema: 'public', versionNum, localId: '1' }),
        ),
      );
      const schemaless = out.sql.filter((sql) => !allowed.has(sql));
      expect(schemaless).toEqual([]);
      expect(out.sql).toContain(ENGINE_SQL.folders());
    });
  },
);

if (BIN === undefined && process.env.ENGINE_DB_LOCAL_REQUIRED === '1') {
  it('needs ENGINE_DB_LOCAL_BIN here', () => {
    throw new Error('ENGINE_DB_LOCAL_BIN is not set');
  });
}

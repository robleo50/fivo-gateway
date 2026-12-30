import fs from 'node:fs';
import net from 'node:net';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import {
  SUPPORTING_DATABASE_COMMANDS,
  SUPPORTING_DATABASE_REMOVE_SQL,
  fromBase64Url,
  sealDatabaseLogin,
  sealSupportingDatabaseLogin,
} from '@fivo/protocol';
import { runCli } from '../src/cli';
import { Gateway } from '../src/gateway';
import { fileLogger } from '../src/log';
import { StateDir } from '../src/state';
import { FakeHub, TEST_HEARTBEAT_MS } from './helpers/fake-hub';

// M30 L6 is switched off by the code (packages/protocol supporting-databases-release.ts): a
// gateway that is given a `databases` part all the same, signed and with a login that opens,
// takes the rest of the config and nothing of that part. Every name and login is made up. Two
// listeners on this machine stand for the two databases and count who connects.

const released = vi.hoisted(() => ({ on: false }));
vi.mock('../../../packages/protocol/src/supporting-databases-release', () => ({
  get SUPPORTING_DATABASES_RELEASED() {
    return released.on;
  },
}));

const ENGINE = 'made-up-engine';
const DATABASE = '00000000-0000-4000-8000-00000000ff01';
const SENTENCE = 'Supporting databases are not available yet.';

const ARGS: Record<(typeof SUPPORTING_DATABASE_COMMANDS)[number], Record<string, unknown>> = {
  'read.database_test': { admin: true },
  'read.database_structure': { view: 'confirmed' },
  'read.database_screen': { schema: 'public', table: 'intake', admin: true },
  'read.database_count': { count_id: 'by-status' },
};

class Listener {
  connections = 0;
  readonly #server = net.createServer((socket) => {
    this.connections += 1;
    socket.on('error', () => undefined);
    socket.destroy();
  });
  start = (): Promise<number> =>
    new Promise((resolve) =>
      this.#server.listen(0, '127.0.0.1', () =>
        resolve((this.#server.address() as AddressInfo).port),
      ),
    );
  stop = (): Promise<void> => new Promise((resolve) => this.#server.close(() => resolve()));
}

describe.each([{ on: false }, { on: true }])(
  'a gateway given a `databases` part, released: $on',
  ({ on }) => {
    const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'fivo-gw-supdb-off-'));
    const beside = new Listener();
    const own = new Listener();
    let hub: FakeHub;
    let gateway: Gateway | undefined;
    let state: StateDir;

    const run = async (tool: string, args: Record<string, unknown>, over = {}) => {
      const id = hub.command(tool, ENGINE, { args, ...over });
      return hub.waitFor('result', (result) => result.command_id === id);
    };

    beforeAll(async () => {
      released.on = on;
      hub = await FakeHub.start();
      state = new StateDir(path.join(folder, 'state'));
      const ca = path.join(folder, 'hub-ca.pem');
      fs.writeFileSync(ca, hub.caPem);
      const env = { FIVO_GATEWAY_STATE: state.dir, FIVO_GATEWAY_STATUS_PORT: '1' };
      const enroll = ['enroll', 'made-up-enrollment-token-0001', '--url', hub.url, '--ca', ca];
      expect(await runCli(enroll, { env, out: () => undefined })).toBe(0);
      const place = { host: '127.0.0.1', database: 'madeup' };
      const login = { user: 'made_up_reader', password: 'made-up pass phrase 2', ...place };
      const besidePort = await beside.start();
      const ownPort = await own.start();
      const key = fromBase64Url(hub.sealingPublicKey);
      const ids = { orgId: hub.orgId, gatewayId: hub.gatewayId };
      hub.setConfig(
        [
          {
            engine_id: ENGINE,
            base_url: 'https://127.0.0.1:1',
            fingerprint: Array(32).fill('AB').join(':'),
            server_id: 'made-up-server',
            agent_control_level: 'operate',
            database: {
              kind: 'engine',
              system: 'postgres',
              ...place,
              port: ownPort,
              tls: { mode: 'loopback_clear' },
              credentials: await sealDatabaseLogin(
                key,
                { ...ids, engineId: ENGINE },
                { ...login, port: ownPort },
              ),
            },
          },
        ],
        {
          databases: [
            {
              database_id: DATABASE,
              engine_ids: [ENGINE],
              system: 'postgres',
              ...place,
              port: besidePort,
              tls: { mode: 'loopback_clear' },
              agents_may_ask: true,
              marks: { connection: DATABASE, columns: DATABASE },
              columns: [
                {
                  schema: 'public',
                  table: 'intake',
                  column: 'status',
                  type: 'text',
                  kind: 'text',
                  label: 'code',
                  words: ['HELD', 'NEW'],
                },
              ],
              counts: [
                { count_id: 'by-status', schema: 'public', table: 'intake', code_column: 'status' },
              ],
              credentials: await sealSupportingDatabaseLogin(
                key,
                { ...ids, databaseId: DATABASE },
                { ...login, port: besidePort },
              ),
            },
          ],
        },
      );
      gateway = new Gateway({
        state,
        version: '0.1.58',
        log: fileLogger(state),
        timing: {
          backoffMinMs: 20,
          backoffMaxMs: 80,
          heartbeatMs: TEST_HEARTBEAT_MS,
          repollMs: 40,
        },
      });
      await gateway.start();
      await vi.waitFor(
        () =>
          expect(fs.readFileSync(path.join(state.dir, 'gateway.log'), 'utf8')).toContain(
            'config.applied',
          ),
        { timeout: 5000 },
      );
    }, 30_000);

    afterAll(async () => {
      await gateway?.stop();
      await hub.close();
      await beside.stop();
      await own.stop();
      fs.rmSync(folder, { recursive: true, force: true });
      released.on = false;
    });

    it.each(SUPPORTING_DATABASE_COMMANDS.map((command) => [command]))(
      `${on ? 'control: opens the database for' : 'refuses, for a person and an agent,'} %s`,
      async (command) => {
        const args = { database_id: DATABASE, ...ARGS[command] };
        const before = beside.connections;
        const person = await run(command, args);
        if (on) {
          expect(person).toMatchObject({ status: 'ok', data: { outcome: 'failed' } });
          expect(beside.connections).toBeGreaterThan(before);
          return;
        }
        const refusal = { status: 'refused', reason: 'supporting_databases_not_released' };
        expect(person).toMatchObject(refusal);
        expect(await run(command, args, { issued_by: 'agent' })).toMatchObject(refusal);
        // The refusal comes first: an unknown database and wrong arguments read alike.
        for (const other of [{ ...args, database_id: ENGINE }, { made: 'up' }]) {
          expect(await run(command, other)).toMatchObject(refusal);
        }
        expect(beside.connections).toBe(0);
      },
    );

    it('the rest of the config is applied and not refused; the engine’s own database is read', async () => {
      const log = () => fs.readFileSync(path.join(state.dir, 'gateway.log'), 'utf8');
      expect(log()).not.toContain('config.refused');
      expect(hub.received.filter((one) => one.type === 'error')).toEqual([]);
      const before = own.connections;
      expect(await run('read.engine_database', { recipe: 'reachable' })).toMatchObject({
        status: 'ok',
      });
      expect(own.connections).toBeGreaterThan(before);
      if (!on) {
        expect(beside.connections).toBe(0);
        // The refusals are there by their code; no event of the feature is.
        expect(log()).not.toMatch(/"event":"[^"]*(supporting_database|second_look)/);
      }
    });

    it('a `databases` part of a form this gateway does not know', async () => {
      const log = () => fs.readFileSync(path.join(state.dir, 'gateway.log'), 'utf8');
      const applied = () => log().split('config.applied').length - 1;
      const before = applied();
      hub.setConfig([], { databases: [{ made: 'up' }] });
      await vi.waitFor(() => expect(log()).toMatch(/config\.applied.*"seq":2|config\.refused/), {
        timeout: 5000,
      });
      // Switched off it is not looked at; the strict schema of a released one refuses it.
      expect(applied()).toBe(on ? before : before + 1);
      expect(log().includes('config.refused')).toBe(on);
    });
  },
);

describe('the commands of the supporting databases, switched off', () => {
  const cli = async (...args: string[]) => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fivo-gw-supdb-cli-'));
    const lines: string[] = [];
    try {
      const code = await runCli(args, {
        env: { FIVO_GATEWAY_STATE: dir },
        out: (line) => lines.push(line),
      });
      return { code, text: lines.join('\n'), left: fs.readdirSync(dir) };
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  };

  it('the setup script and the install of the second look are refused; nothing is written', async () => {
    for (const args of [
      ['supporting-database-setup-script'],
      ['second-look', 'install', '--download'],
      ['second-look', 'install', os.tmpdir()],
    ]) {
      const answer = await cli(...args);
      expect(answer, args.join(' ')).toMatchObject({ code: 1, text: SENTENCE });
      expect(answer.left).not.toContain('second-look');
    }
  });

  it('what only takes away still works: the remove script and `second-look remove`', async () => {
    expect(await cli('supporting-database-remove-script')).toMatchObject({
      code: 0,
      text: SUPPORTING_DATABASE_REMOVE_SQL,
    });
    expect(await cli('second-look', 'remove')).toMatchObject({ code: 0 });
  });

  it('the help names none of it, and still names the script of the engine’s own database', async () => {
    const { text } = await cli('help');
    expect(text).not.toMatch(/supporting|second-look|second look/i);
    expect(text).toContain('fivo-gateway database-setup-script');
    expect(text).toContain('fivo-gateway support-bundle');
  });
});

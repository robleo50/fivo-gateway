import { afterEach, describe, expect, it } from 'vitest';
import {
  EngineBackoffError,
  EngineCallError,
  EngineSession,
  PinMismatchError,
  RuntimeAllowList,
  RuntimeAllowListError,
  SessionPool,
  runtimeCalls,
} from '../src/index';
import type { EngineSessionOptions } from '../src/index';
import { FakeEngine } from './helpers/fake-engine';

const CHANNEL = '11111111-2222-4333-8444-555555555555';
const OTHER = '99999999-2222-4333-8444-555555555555';

let engine: FakeEngine;
let clock = 1_000_000;
afterEach(async () => {
  await (engine as FakeEngine | undefined)?.close();
});

function options(overrides: Partial<EngineSessionOptions> = {}): EngineSessionOptions {
  return {
    baseUrl: engine.url,
    fingerprint: engine.fingerprint,
    serverId: engine.serverId,
    credentials: () => Promise.resolve({ username: engine.user, password: engine.password }),
    now: () => clock,
    ...overrides,
  };
}

describe('runtime allow-list', () => {
  const list = new RuntimeAllowList();
  const control = (action: string, id = CHANNEL) => ({
    method: 'POST' as const,
    path: `/api/channels/${id}/_${action}`,
    query: { returnErrors: 'true' },
  });

  it('holds exactly the calls of the design note', () => {
    expect(runtimeCalls().map((call) => call.id)).toEqual([
      'login',
      'logout',
      'server-id',
      'server-version',
      'system-stats',
      'channel-statuses',
      'channel-statistics',
      'channel-status',
      'start-channel',
      'stop-channel',
      'pause-channel',
      'resume-channel',
      'deploy-channel',
      'undeploy-channel',
      // M10 AC6a: halt and the two connector controls.
      'halt-channel',
      'start-connector',
      'stop-connector',
      // M10 AC6a: the PUT of a person's rollback.
      'update-channel',
      'update-code-template',
      'update-global-scripts',
      'update-configuration-map',
      'update-server-settings',
      // M20 U8c: one engine alert: change or rollback, create, and the two switches.
      'update-engine-alert',
      'create-engine-alert',
      'enable-engine-alert',
      'disable-engine-alert',
      'create-channel',
      // M10 AC6b1: an agent's enable, initial state, reprocess and clear statistics.
      'set-channel-enabled',
      'set-channel-initial-state',
      'reprocess-message',
      'clear-channel-statistics',
      // M32 R1: one signed rule set to the engine's Fivo plugin.
      'plugin-rules',
      // M15: the two certificate store PUTs, for the session's store writer only.
      'write-tls-local-certificates',
      'write-tls-trusted-certificates',
    ]);
  });

  it('accepts the six controls and the status read for any channel id', () => {
    for (const action of ['start', 'stop', 'pause', 'resume', 'deploy', 'undeploy']) {
      expect(list.check(control(action)).id).toBe(`${action}-channel`);
    }
    const status = { method: 'GET' as const, path: `/api/channels/${OTHER}/status` };
    expect(list.check(status).id).toBe('channel-status');
  });

  it('M10 AC2a: reads a channel definition only as the read-channel GET', () => {
    const definition = { method: 'GET' as const, path: `/api/channels/${CHANNEL}` };
    expect(list.check(definition).id).toBe('read-channel');
  });

  it.each([
    ['message search', { method: 'GET' as const, path: `/api/channels/${CHANNEL}/messages` }],
    ['channel delete', { method: 'DELETE' as const, path: `/api/channels/${CHANNEL}` }],
    ['channel create', { method: 'POST' as const, path: '/api/channels' }],
    [
      'channel export with its code template libraries',
      {
        method: 'GET' as const,
        path: `/api/channels/${CHANNEL}`,
        query: { includeCodeTemplateLibraries: 'true' },
      },
    ],
    ['an id that is not a UUID', control('stop', '..%2Fusers')],
    ['a control without returnErrors', { method: 'POST' as const, path: control('stop').path }],
    ['an extra query', { ...control('stop'), query: { returnErrors: 'true', x: '1' } }],
    ['an unknown control', control('remove')],
    ['statuses without the bulk query', { method: 'GET' as const, path: '/api/channels/statuses' }],
    // M13 CC4 put GET /users on the list (the access pass); a single user and a write are not.
    ['one user', { method: 'GET' as const, path: '/api/users/1' }],
    ['a user write', { method: 'POST' as const, path: '/api/users' }],
  ])('refuses %s before the network', (_name, request) => {
    expect(() => list.check(request)).toThrow(RuntimeAllowListError);
  });
});

describe('engine session', () => {
  it('logs in on first use, checks the server id and reuses the cookie', async () => {
    engine = await FakeEngine.start({ [CHANNEL]: 'Made-up Channel A', [OTHER]: 'Made-up B' });
    const session = new EngineSession(options());
    expect(engine.loginAttempts).toBe(0);
    const statuses = await session.channelStatuses();
    expect(statuses.map((status) => status.channelId)).toEqual([CHANNEL, OTHER]);
    expect((await session.channelStatistics()).length).toBe(2);
    expect(await session.version()).toBe('4.5.2');
    expect((await session.systemStats()).cpuUsagePct).toBe(0.25);
    expect(engine.logins).toBe(1);
    expect(engine.count('/api/server/id')).toBe(1);
  });

  it('sends one login when many calls arrive at once', async () => {
    engine = await FakeEngine.start({ [CHANNEL]: 'Made-up Channel A' });
    engine.loginDelayMs = 50;
    const session = new EngineSession(options());
    await Promise.all([session.channelStatuses(), session.version(), session.channelStatistics()]);
    expect(engine.loginAttempts).toBe(1);
  });

  it('on 401 logs in once and sends the call once more', async () => {
    engine = await FakeEngine.start({ [CHANNEL]: 'Made-up Channel A' });
    const session = new EngineSession(options());
    await session.version();
    engine.expireSessions();
    expect((await session.channelStatuses()).length).toBe(1);
    expect(engine.logins).toBe(2);
    expect(engine.count('/api/channels/statuses')).toBe(2);
  });

  it('backs off after a refused login without sending another one', async () => {
    engine = await FakeEngine.start();
    const session = new EngineSession(
      options({ credentials: () => Promise.resolve({ username: engine.user, password: 'wrong' }) }),
    );
    await expect(session.version()).rejects.toMatchObject({ code: 'login_refused' });
    await expect(session.version()).rejects.toThrow(EngineBackoffError);
    await expect(session.channelStatuses()).rejects.toThrow(EngineBackoffError);
    expect(engine.loginAttempts).toBe(1);
    expect(session.backoffUntil).toBe(clock + 5_000);
    clock += 5_001;
    await expect(session.version()).rejects.toThrow(EngineCallError);
    expect(engine.loginAttempts).toBe(2);
    expect(session.backoffUntil).toBe(clock + 10_000);
    clock += 3_600_000;
    for (let attempt = 0; attempt < 12; attempt++) {
      await session.version().catch(() => undefined);
      clock += 16 * 60_000;
    }
    clock -= 16 * 60_000;
    expect(session.backoffUntil - clock).toBe(15 * 60_000);
  });

  it('stops and logs out when the server id is not the expected one', async () => {
    engine = await FakeEngine.start();
    const session = new EngineSession(options({ serverId: 'another-made-up-id' }));
    await expect(session.version()).rejects.toMatchObject({ code: 'server_id_mismatch' });
    expect(session.loggedIn).toBe(false);
    expect(engine.count('/api/users/_logout')).toBe(1);
    expect(engine.count('/api/server/version')).toBe(0);
  });

  it('keeps the certificate pin: a wrong fingerprint sends nothing', async () => {
    engine = await FakeEngine.start();
    const wrong = engine.fingerprint.replace(
      /^../,
      engine.fingerprint.startsWith('00') ? '11' : '00',
    );
    const session = new EngineSession(options({ fingerprint: wrong }));
    await expect(session.version()).rejects.toThrow(PinMismatchError);
    expect(engine.requests).toHaveLength(0);
  });

  it('M10 AC6a: halts a channel and controls one connector; a metaDataId that is not a non-negative integer is refused before any call', async () => {
    engine = await FakeEngine.start({ [CHANNEL]: 'Made-up Channel A' });
    const pool = new SessionPool();
    await pool.configure(new Map([['eng-1', options()]]));
    const session = pool.get('eng-1');
    if (session === undefined) throw new Error('no session');
    await session.connectorControl('stop', CHANNEL, 1);
    await session.connectorControl('start', CHANNEL, 0);
    await session.control('halt', CHANNEL);
    expect((await session.channelStatus(CHANNEL))?.state).toBe('STOPPED');
    expect(
      engine.requests.filter((r) => r.method === 'POST' && r.path.includes('/channels/')),
    ).toEqual([
      { method: 'POST', path: `/api/channels/${CHANNEL}/connector/1/_stop` },
      { method: 'POST', path: `/api/channels/${CHANNEL}/connector/0/_start` },
      { method: 'POST', path: `/api/channels/${CHANNEL}/_halt` },
    ]);
    const before = engine.requests.length;
    for (const bad of [-1, 1.5, Number.NaN, Infinity, 2147483648, '1', null, undefined]) {
      await expect(
        session.connectorControl('start', CHANNEL, bad as number),
        String(bad),
      ).rejects.toBeInstanceOf(RuntimeAllowListError);
    }
    expect(engine.requests).toHaveLength(before);
    await pool.close();
  });

  it('sends controls, reads 404 as not deployed and logs out on close', async () => {
    engine = await FakeEngine.start({ [CHANNEL]: 'Made-up Channel A' });
    const pool = new SessionPool();
    await pool.configure(new Map([['eng-1', options()]]));
    const session = pool.get('eng-1');
    if (session === undefined) throw new Error('no session');
    await session.control('stop', CHANNEL);
    expect((await session.channelStatus(CHANNEL))?.state).toBe('STOPPED');
    await session.control('undeploy', CHANNEL);
    expect(await session.channelStatus(CHANNEL)).toBeUndefined();
    await expect(session.control('start', OTHER)).rejects.toMatchObject({ status: 404 });
    await pool.configure(new Map([['eng-1', options()]]));
    expect(pool.get('eng-1')).toBe(session);
    await pool.close();
    expect(engine.count('/api/users/_logout')).toBe(1);
    expect(pool.get('eng-1')).toBeUndefined();
  });
});

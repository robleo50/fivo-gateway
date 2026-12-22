import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import type { ChannelStatistics, DashboardStatus, EngineSession } from '@fivo/engine-connector';
import { joinAccess } from '@fivo/protocol';
import type { AccessPass, EngineConfig, MessageType, Payload } from '@fivo/protocol';
import { AccessSync } from '../src/access';
import type { CursorStore } from '../src/access';
import { allRedeployed, Poller } from '../src/poller';
import { DiskQueue } from '../src/queue';
import { StateDir } from '../src/state';

// M20 engine lifecycle (openspec change m20-engine-lifecycle) on the gateway: the access
// pass with the signed switch `lifecycle_events`, and the poller asking for a pass early.
// A made-up engine; every name, id and time is made up.

const ENGINE = '00000000-0000-4000-8000-0000000000e1';
const DAY = Date.UTC(2026, 11, 10);
const NOW = DAY + 86_400_000;
const PLANTED = 'PLANTED-ATTRIBUTE';

const mirthEvent = (id: number, name: string, userId = 0, over: Record<string, unknown> = {}) => ({
  id,
  eventTime: { time: DAY + id * 1000, timezone: 'UTC' },
  level: 'INFORMATION',
  name,
  attributes: { entry: [{ string: ['filter', PLANTED] }] },
  outcome: 'SUCCESS',
  userId,
  ipAddress: '203.0.113.5',
  ...over,
});
const USERS = {
  list: {
    user: [
      { id: 1, username: 'Admin' },
      { id: 2, username: 'made.up' },
    ],
  },
};

function accessBench(
  options: { lifecycle?: boolean; cursors?: Record<string, number> } = {},
  events: Record<string, unknown>[] = [],
) {
  const cursors = options.cursors ?? {};
  const fake = { events, failUsers: false, failBacklog: false };
  const frames: Payload<'access'>[] = [];
  const logs: string[] = [];
  const calls: string[] = [];
  const store: CursorStore = {
    read: () => ({ ...cursors }),
    write: (next) => {
      for (const key of Object.keys(cursors)) delete cursors[key];
      Object.assign(cursors, next);
    },
  };
  const log = (event: string, fields?: unknown) => logs.push(`${event} ${JSON.stringify(fields)}`);
  const sync = new AccessSync({
    session: () => ({
      call: (spec) => {
        const query = spec.query ?? {};
        calls.push(`${spec.path}?${new URLSearchParams(query).toString()}`);
        const answer = (body: unknown) =>
          Promise.resolve({ status: 200, body: JSON.stringify(body) });
        if (spec.path === '/api/users') {
          return fake.failUsers ? Promise.resolve({ status: 500, body: '' }) : answer(USERS);
        }
        if (spec.path === '/api/events') {
          if (query.name !== undefined && fake.failBacklog) {
            return Promise.resolve({ status: 500, body: '' });
          }
          const min = Number(query.minEventId ?? 0);
          const max = Number(query.maxEventId ?? Number.MAX_SAFE_INTEGER);
          // The engine matches a part of the name, in any case.
          const part = query.name?.toLowerCase();
          const page = fake.events
            .filter((e) => (e.id as number) >= min && (e.id as number) <= max)
            .filter((e) => part === undefined || String(e.name).toLowerCase().includes(part))
            .sort((a, b) => (b.id as number) - (a.id as number))
            .slice(0, Number(query.limit));
          return answer({ list: { event: page } });
        }
        return Promise.resolve({ status: 404, body: '' });
      },
    }),
    send: (payload) => {
      frames.push(payload);
      return Promise.resolve(true);
    },
    now: () => NOW,
    log: { info: log, warn: log, error: log },
    ownUsername: () => Promise.resolve('admin'),
    cursors: store,
    intervalMs: 3_600_000,
  });
  const config = (lifecycle: boolean) =>
    sync.configure([
      { engine_id: ENGINE, ...(lifecycle ? { lifecycle_events: true } : {}) } as EngineConfig,
    ]);
  config(options.lifecycle ?? true);
  const passes = (): AccessPass[] => {
    const out: AccessPass[] = [];
    let parts: string[] = [];
    for (const frame of frames) {
      parts.push(frame.data);
      if (frame.part === frame.parts) {
        out.push(joinAccess(parts) as AccessPass);
        parts = [];
      }
    }
    return out;
  };
  const backlogCalls = () => calls.filter((call) => call.includes('name='));
  return { sync, fake, frames, logs, calls, cursors, passes, config, backlogCalls };
}

const RESTART = [
  mirthEvent(10, 'Login', 2),
  mirthEvent(11, 'Server shutdown'),
  mirthEvent(12, 'Server startup'),
  mirthEvent(13, 'Server startup complete'),
  mirthEvent(14, 'Login', 2),
];
const at = (id: number) => DAY + id * 1000;

describe('gateway access pass: engine lifecycle (M20)', () => {
  it('without the switch the pass is what it was: no lifecycle key, no extra read, no early pass', async () => {
    const off = accessBench({ lifecycle: false, cursors: { [ENGINE]: 9 } }, RESTART);
    await off.sync.run(ENGINE);
    await off.sync.request(ENGINE, NOW - 60_000);
    const [pass] = off.passes();
    expect(off.passes()).toHaveLength(1);
    expect(pass && Object.keys(pass)).not.toContain('lifecycle');
    expect(off.backlogCalls()).toEqual([]);
    expect(off.cursors).toEqual({ [ENGINE]: 14 });
    // The three events still go as they always did: the code `other`, no name.
    expect(pass?.events.map((e) => [e.id, e.action])).toEqual([
      [10, 'login'],
      [11, 'other'],
      [12, 'other'],
      [13, 'other'],
      [14, 'login'],
    ]);
    expect(off.logs.join('\n')).not.toContain('lifecycle');
  });

  it('a clean restart: three items, each a kind, the event id and the event time, and nothing else', async () => {
    const bench = accessBench({ cursors: { [ENGINE]: 9, [`lifecycle:${ENGINE}`]: 1 } }, RESTART);
    await bench.sync.run(ENGINE);
    const [pass] = bench.passes();
    expect(pass?.lifecycle).toEqual([
      { kind: 'stopping', event_id: 11, at: at(11) },
      { kind: 'starting', event_id: 12, at: at(12) },
      { kind: 'started', event_id: 13, at: at(13) },
    ]);
    const wire = JSON.stringify(bench.frames) + bench.logs.join('\n');
    for (const never of ['Server s', 'server s', PLANTED]) expect(wire).not.toContain(never);
    // The access events are unchanged by the switch.
    expect(pass?.events).toHaveLength(5);
  });

  it('a crash: a start with no stop before it sends only starting and started', async () => {
    const bench = accessBench({ cursors: { [ENGINE]: 9, [`lifecycle:${ENGINE}`]: 1 } }, [
      mirthEvent(12, 'Server startup'),
      mirthEvent(13, 'Server startup complete'),
    ]);
    await bench.sync.run(ENGINE);
    expect(bench.passes()[0]?.lifecycle?.map((l) => l.kind)).toEqual(['starting', 'started']);
  });

  it('a stop and its start in different passes, then two restarts in one pass', async () => {
    const bench = accessBench({ cursors: { [ENGINE]: 9, [`lifecycle:${ENGINE}`]: 1 } }, [
      mirthEvent(11, 'Server shutdown'),
    ]);
    await bench.sync.run(ENGINE);
    bench.fake.events.push(mirthEvent(12, 'Server startup'));
    await bench.sync.run(ENGINE);
    bench.fake.events.push(
      mirthEvent(20, 'Server shutdown'),
      mirthEvent(21, 'Server startup'),
      mirthEvent(22, 'Server startup complete'),
      mirthEvent(30, 'Server startup'),
      mirthEvent(31, 'Server startup complete'),
    );
    await bench.sync.run(ENGINE);
    const sent = bench
      .passes()
      .map((p) => p.lifecycle?.map((l) => `${l.kind}:${'event_id' in l ? l.event_id : ''}`));
    expect(sent).toEqual([
      ['stopping:11'],
      ['starting:12'],
      ['stopping:20', 'starting:21', 'started:22', 'starting:30', 'started:31'],
    ]);
  });

  it('the first pass reads the three names back from the event log, once, by two fixed name values', async () => {
    const old = [
      mirthEvent(100, 'Server shutdown'),
      mirthEvent(101, 'Server startup'),
      mirthEvent(102, 'Server startup complete'),
      mirthEvent(103, 'Server startup completely made up'),
      mirthEvent(104, 'Update server settings', 2),
    ];
    const bench = accessBench({ cursors: { [ENGINE]: 9000 } }, [
      ...old,
      mirthEvent(9001, 'Login', 2),
    ]);
    await bench.sync.run(ENGINE);
    const names = bench
      .backlogCalls()
      .map((call) => new URLSearchParams(call.split('?')[1]).get('name'));
    expect(names).toEqual(['Server startup', 'Server shutdown']);
    for (const call of bench.backlogCalls()) {
      const query = new URLSearchParams(call.split('?')[1]);
      // 30 days before the pass, in the engine's time format.
      expect(query.get('startDate')).toBe(
        new Date(NOW - 30 * 86_400_000).toISOString().replace('Z', '+0000'),
      );
      expect([...query.keys()].sort()).toEqual(['limit', 'name', 'offset', 'startDate']);
    }
    // Below the cursor, exact names only.
    expect(bench.passes()[0]?.lifecycle).toEqual([
      { kind: 'started', event_id: 102, at: at(102) },
      { kind: 'starting', event_id: 101, at: at(101) },
      { kind: 'stopping', event_id: 100, at: at(100) },
    ]);
    expect(bench.cursors[`lifecycle:${ENGINE}`]).toBe(1);
    await bench.sync.run(ENGINE);
    expect(bench.backlogCalls()).toHaveLength(2);
    expect(bench.passes()[1]?.lifecycle).toEqual([]);
  });

  it('a failed read back is tried again at the next pass and does not fail the pass', async () => {
    const bench = accessBench({ cursors: { [ENGINE]: 9000 } }, [mirthEvent(100, 'Server startup')]);
    bench.fake.failBacklog = true;
    await bench.sync.run(ENGINE);
    expect(bench.passes()[0]).toMatchObject({ complete: true, lifecycle: [] });
    expect(bench.cursors[`lifecycle:${ENGINE}`]).toBeUndefined();
    bench.fake.failBacklog = false;
    await bench.sync.run(ENGINE);
    expect(bench.passes()[1]?.lifecycle).toEqual([
      { kind: 'starting', event_id: 100, at: at(100) },
    ]);
  });

  it('the hub refusing the pass puts the read back and a possible restart back in debt', async () => {
    const bench = accessBench({ cursors: { [ENGINE]: 9000 } }, [mirthEvent(100, 'Server startup')]);
    await bench.sync.request(ENGINE, NOW - 60_000);
    expect(bench.passes()[0]?.lifecycle).toEqual([
      { kind: 'starting', event_id: 100, at: at(100) },
      { kind: 'possible_restart' },
    ]);
    bench.sync.rejected(ENGINE);
    expect(bench.cursors[`lifecycle:${ENGINE}`]).toBeUndefined();
    await bench.sync.run(ENGINE);
    expect(bench.passes()[1]?.lifecycle).toEqual(bench.passes()[0]?.lifecycle);
  });

  describe('possible_restart', () => {
    const marked = (events: Record<string, unknown>[] = []) =>
      accessBench({ cursors: { [ENGINE]: 9, [`lifecycle:${ENGINE}`]: 1 } }, events);
    const kinds = (pass: AccessPass | undefined) => pass?.lifecycle?.map((l) => l.kind);

    it('every channel deployed again and no start event: one possible_restart, once', async () => {
      const bench = marked([mirthEvent(10, 'Login', 2)]);
      await bench.sync.request(ENGINE, NOW - 60_000);
      await bench.sync.run(ENGINE);
      expect(bench.passes().map(kinds)).toEqual([['possible_restart'], []]);
    });

    it('none when the pass reads the start event (a restart between two polls)', async () => {
      const bench = marked(RESTART);
      await bench.sync.request(ENGINE, NOW - 60_000);
      expect(kinds(bench.passes()[0])).toEqual(['stopping', 'starting', 'started']);
    });

    it('none when an earlier pass read the start event since the poll before', async () => {
      const bench = marked(RESTART);
      await bench.sync.run(ENGINE);
      await bench.sync.request(ENGINE, NOW - 60_000);
      expect(bench.passes().map(kinds)).toEqual([['stopping', 'starting', 'started'], []]);
    });

    it('none when a user deployed the channels again', async () => {
      const bench = marked([mirthEvent(10, 'Redeploy all channels', 2)]);
      await bench.sync.request(ENGINE, NOW - 60_000);
      expect(kinds(bench.passes()[0])).toEqual([]);
    });

    it('waits while the events cannot be read, and never guesses', async () => {
      const bench = marked([]);
      bench.fake.failUsers = true;
      await bench.sync.request(ENGINE, NOW - 60_000);
      expect(bench.passes()[0]).toMatchObject({ complete: false, lifecycle: [] });
      // The start event is there once the events can be read: no possible_restart.
      bench.fake.failUsers = false;
      bench.fake.events.push(mirthEvent(12, 'Server startup'));
      await bench.sync.run(ENGINE);
      expect(kinds(bench.passes()[1])).toEqual(['starting']);
      await bench.sync.run(ENGINE);
      expect(kinds(bench.passes()[2])).toEqual([]);
    });

    it('a pass asked for without that reason (the engine came back, a network fault) says nothing', async () => {
      const bench = marked([mirthEvent(10, 'Login', 2)]);
      await bench.sync.request(ENGINE);
      expect(kinds(bench.passes()[0])).toEqual([]);
    });
  });

  it('asking many times while a pass runs leaves one pass waiting, never more', async () => {
    const bench = accessBench({ cursors: { [ENGINE]: 9, [`lifecycle:${ENGINE}`]: 1 } }, []);
    const running = bench.sync.run(ENGINE);
    const asked = [
      bench.sync.request(ENGINE),
      bench.sync.request(ENGINE),
      bench.sync.request(ENGINE),
    ];
    await Promise.all([running, ...asked]);
    expect(bench.passes()).toHaveLength(2);
    expect(asked[1]).toBe(asked[0]);
  });
});

// ---------------------------------------------------------------------------------------
// The poller: when it asks for an access pass.
// ---------------------------------------------------------------------------------------

const CHANNELS = ['aaaaaaaa', 'bbbbbbbb', 'cccccccc'].map(
  (p) => `${p}-2222-4333-8444-555555555555`,
);
const baseConfig: EngineConfig = {
  engine_id: ENGINE,
  kind: 'mirth',
  base_url: 'https://engine.example.invalid:8443',
  fingerprint: Array.from({ length: 32 }, () => 'AB').join(':'),
  server_id: 'made-up-server',
  poll_interval_s: 3600,
  controls_enabled: false,
  agent_control_level: 'off',
  credentials: null,
};
const status = (channelId: string, deployed?: number): DashboardStatus =>
  ({
    channelId,
    name: `Made-up ${channelId.slice(0, 2)}`,
    state: 'STARTED',
    queued: 0,
    connectors: [],
    ...(deployed === undefined ? {} : { deployedDate: { time: deployed, timezone: 'UTC' } }),
  }) as unknown as DashboardStatus;

const dirs: string[] = [];
afterEach(() => {
  for (const dir of dirs.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
});

function pollerBench(lifecycle: boolean) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fivo-lifecycle-test-'));
  dirs.push(dir);
  const engine = {
    reachable: true,
    version: '4.5.2',
    dates: [1000, 1000, 1000] as (number | undefined)[],
  };
  const asked: (number | undefined)[] = [];
  const sent: MessageType[] = [];
  let clock = 5_000_000;
  const session = {
    channelStatuses: async () => {
      if (!engine.reachable) throw new Error('made-up connection refused');
      return CHANNELS.map((id, index) => status(id, engine.dates[index]));
    },
    channelStatistics: async (): Promise<ChannelStatistics[]> => [],
    version: async () => engine.version,
  } as unknown as EngineSession;
  const poller = new Poller({
    session: () => session,
    send: async (type) => {
      sent.push(type);
      return true;
    },
    queue: new DiskQueue(new StateDir(dir)),
    now: () => (clock += 60_000),
    log: { info: () => undefined, warn: () => undefined, error: () => undefined },
    requestAccess: async (_id, since) => {
      asked.push(since);
    },
  });
  poller.configure([{ ...baseConfig, ...(lifecycle ? { lifecycle_events: true } : {}) }]);
  const poll = async () => {
    await poller.poll(ENGINE);
    await new Promise((resolve) => setImmediate(resolve));
  };
  return { poller, engine, asked, sent, poll, stop: () => poller.stop() };
}

describe('allRedeployed', () => {
  const before = new Map([
    ['a', 1],
    ['b', 1],
    ['c', 1],
  ]);
  const now = (a: number, b: number, c: number) =>
    new Map([
      ['a', a],
      ['b', b],
      ['c', c],
    ]);
  it('one channel or some channels deployed again never count', () => {
    expect(allRedeployed(before, now(2, 1, 1))).toBe(false);
    expect(allRedeployed(before, now(2, 2, 1))).toBe(false);
    expect(allRedeployed(before, now(1, 1, 1))).toBe(false);
  });
  it('every channel deployed again counts, with two channels at least', () => {
    expect(allRedeployed(before, now(2, 2, 3))).toBe(true);
    expect(allRedeployed(new Map([['a', 1]]), new Map([['a', 2]]))).toBe(false);
    expect(
      allRedeployed(
        before,
        new Map([
          ['a', 2],
          ['b', 2],
        ]),
      ),
    ).toBe(true);
  });
  it('a first poll and a channel that was not deployed before never count', () => {
    expect(allRedeployed(undefined, now(2, 2, 2))).toBe(false);
    expect(
      allRedeployed(
        new Map([
          ['a', 1],
          ['b', 1],
        ]),
        now(2, 2, 2),
      ),
    ).toBe(false);
  });
});

describe('poller: asking for an access pass (M20)', () => {
  it('without the switch it never asks', async () => {
    const bench = pollerBench(false);
    await bench.poll();
    bench.engine.dates = [2000, 2000, 2000];
    bench.engine.version = '4.7.0';
    await bench.poll();
    bench.engine.reachable = false;
    await bench.poll();
    bench.engine.reachable = true;
    await bench.poll();
    expect(bench.asked).toEqual([]);
    bench.stop();
  });

  it('never on the first poll, nor on a quiet one, nor for one or some channels deployed again', async () => {
    const bench = pollerBench(true);
    await bench.poll();
    await bench.poll();
    bench.engine.dates = [2000, 1000, 1000];
    await bench.poll();
    bench.engine.dates = [3000, 3000, 1000];
    await bench.poll();
    expect(bench.asked).toEqual([]);
    bench.stop();
  });

  it('a restart between two polls: every channel has a new date, asked with the time of the poll before', async () => {
    const bench = pollerBench(true);
    await bench.poll();
    bench.engine.dates = [2000, 2000, 2000];
    await bench.poll();
    expect(bench.asked).toHaveLength(1);
    expect(typeof bench.asked[0]).toBe('number');
    // Once: the next poll sees the same dates.
    await bench.poll();
    expect(bench.asked).toHaveLength(1);
    bench.stop();
  });

  it('a network fault with no restart: asked when the engine answers again, with no redeploy reason', async () => {
    const bench = pollerBench(true);
    await bench.poll();
    bench.engine.reachable = false;
    await bench.poll();
    await bench.poll();
    bench.engine.reachable = true;
    await bench.poll();
    expect(bench.asked).toEqual([undefined]);
    bench.stop();
  });

  it('a restart across a failed poll: asked once, with the time of the last poll that answered', async () => {
    const bench = pollerBench(true);
    await bench.poll();
    bench.engine.reachable = false;
    await bench.poll();
    bench.engine.reachable = true;
    bench.engine.dates = [2000, 2000, 2000];
    await bench.poll();
    expect(bench.asked).toHaveLength(1);
    expect(typeof bench.asked[0]).toBe('number');
    bench.stop();
  });

  it('an upgrade: asked when the version changed', async () => {
    const bench = pollerBench(true);
    await bench.poll();
    bench.engine.version = '4.7.0';
    await bench.poll();
    expect(bench.asked).toEqual([undefined]);
    bench.stop();
  });
});
